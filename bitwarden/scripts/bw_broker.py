#!/usr/bin/env python3
"""bitwarden broker: the only process that holds the vault's secrets.

It runs as its own user and answers one request per connection on a unix
socket. The kernel says who is calling; anyone but ``--allowed-uid`` is refused
before a byte of their request is read. Fills drive Chrome with playwright's CDP
client, so ``playwright/scripts`` must be importable, with ``httpx`` and
``websockets``.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
import time
from collections import deque
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Protocol

import bw_fill
import cdp_client
import httpx
import tab_lookup
from bw_peer import peer_uid
from bw_protocol import MAX_REQUEST_BYTES, BadRequest, encode, read_request
from bw_vault import (
    BwVault,
    ItemProblem,
    Login,
    VaultUnavailable,
    load_credentials,
)

logger = logging.getLogger("bitwarden-broker")

REFUSED = "error: refused: this socket only serves the chief user"
UNREACHABLE = (
    "error: Bitwarden is unreachable and the local copy is older than the sync "
    "window; try again later"
)
BAD_REQUEST = "error: bad request: {reason}"
RATE_LIMITED = "error: rate limited: at most {n} fills per hour"
NO_FILL = "error: filling is not set up on this broker"
FILL_FAILED = "error: the fill failed"
FILL_TIMED_OUT = "error: the fill timed out"
NO_TAB = (
    "error: this session has no browser tab; open the login page in the browser first"
)
FILL_TIMEOUT_SECONDS = 60
FILLS_PER_HOUR = 20

# (session, login) -> ``logged_in``, ``needs_code`` or ``push_prompt``
Fill = Callable[[str, Login], Awaitable[str]]


class Vault(Protocol):
    async def list_items(self) -> list[dict[str, Any]]: ...

    async def login(self, name: str) -> Login: ...


class Syncable(Protocol):
    async def sync(self) -> None: ...


class FillLimit:
    """At most ``per_hour`` fills in any hour."""

    def __init__(
        self, per_hour: int, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.per_hour = per_hour
        self._clock = clock
        self._taken: deque[float] = deque()

    def take(self) -> bool:
        now = self._clock()
        while self._taken and now - self._taken[0] >= 3600:
            self._taken.popleft()
        if len(self._taken) >= self.per_hour:
            return False
        self._taken.append(now)
        return True


def tab_filler(tab_socket: Path, cdp_port: int) -> Fill:
    """Fill into the tab the browser host says the session has."""

    async def fill(session: str, login: Login) -> str:
        try:
            target = await tab_lookup.lookup(tab_socket, session)
            return str(await bw_fill.fill_in_tab(cdp_port, target, login))
        except (cdp_client.CdpError, httpx.HTTPError, OSError):
            raise bw_fill.FillError(
                "the session's browser tab could not be reached"
            ) from None

    return fill


def _error(message: str) -> dict[str, Any]:
    return {"ok": False, "error": message}


async def _fill(item: str, session: str, vault: Vault, fill: Fill) -> dict[str, Any]:
    try:
        login = await vault.login(item)
        status = await asyncio.wait_for(fill(session, login), FILL_TIMEOUT_SECONDS)
    except (ItemProblem, bw_fill.FillError) as exc:
        return _error(f"error: {exc}")
    except LookupError:
        return _error(NO_TAB)
    except TimeoutError:
        return _error(FILL_TIMED_OUT)
    except VaultUnavailable:
        raise
    except Exception as exc:  # its text could hold anything: log only its type
        logger.warning("fill failed: %s", type(exc).__name__)
        return _error(FILL_FAILED)
    return {"ok": True, "status": status}


async def _answer(
    reader: asyncio.StreamReader, vault: Vault, fill: Fill | None, limit: FillLimit
) -> dict[str, Any]:
    try:
        request = await read_request(reader)
        if request["op"] == "vault_list":
            return {"ok": True, "items": await vault.list_items()}
        if fill is None:
            return _error(NO_FILL)
        if not limit.take():  # before the vault is touched
            return _error(RATE_LIMITED.format(n=limit.per_hour))
        return await _fill(request["item"], request["session"], vault, fill)
    except BadRequest as exc:
        return _error(BAD_REQUEST.format(reason=exc))
    except VaultUnavailable as exc:
        logger.warning("vault unavailable: %s", exc)
        return _error(UNREACHABLE)


async def serve(
    socket_path: str,
    allowed_uid: int,
    vault: Vault,
    fill: Fill | None = None,
    limit: FillLimit | None = None,
) -> asyncio.Server:
    limit = limit or FillLimit(FILLS_PER_HOUR)

    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            uid = peer_uid(writer.get_extra_info("socket"))
            if uid != allowed_uid:
                logger.warning("refused a connection from uid %d", uid)
                reply = _error(REFUSED)
            else:
                reply = await _answer(reader, vault, fill, limit)
            writer.write(encode(reply))
            await writer.drain()
        except ConnectionError:
            pass  # the caller left; nothing to tell them
        finally:
            writer.close()

    server = await asyncio.start_unix_server(
        handle, path=socket_path, limit=MAX_REQUEST_BYTES + 1
    )
    os.chmod(socket_path, 0o660)
    return server


async def sync_forever(vault: Syncable, every: float) -> None:
    while True:
        await asyncio.sleep(every)
        try:
            await vault.sync()
        except Exception:  # keep syncing; never log what bw said
            logger.warning("sync failed")


async def _run(
    socket_path: str,
    allowed_uid: int,
    vault: BwVault,
    every: float,
    fill: Fill | None,
    limit: FillLimit,
) -> None:
    server = await serve(socket_path, allowed_uid, vault, fill, limit)
    async with server:
        syncing = asyncio.create_task(sync_forever(vault, every))
        try:
            await server.serve_forever()
        finally:
            syncing.cancel()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="bitwarden broker")
    parser.add_argument("--socket", required=True)
    parser.add_argument("--allowed-uid", required=True, type=int)
    parser.add_argument("--credentials", required=True, type=Path)
    parser.add_argument("--bw", required=True)
    parser.add_argument("--server-url", required=True)
    parser.add_argument("--appdata", required=True, type=Path)
    parser.add_argument("--sync-seconds", type=float, default=300)
    parser.add_argument("--ca-cert", type=Path, default=None)
    parser.add_argument("--tab-socket", type=Path, default=None)  # enables fills
    parser.add_argument("--cdp-port", type=int, default=9322)
    parser.add_argument("--fills-per-hour", type=int, default=FILLS_PER_HOUR)
    args = parser.parse_args(argv)
    logging.basicConfig(stream=sys.stderr, level=logging.INFO)

    vault = BwVault(
        args.bw,
        args.appdata,
        args.server_url,
        load_credentials(args.credentials),
        args.sync_seconds,
        ca_cert=args.ca_cert,
    )
    stale = Path(args.socket)
    if stale.is_socket():
        stale.unlink()
    fill = tab_filler(args.tab_socket, args.cdp_port) if args.tab_socket else None
    limit = FillLimit(args.fills_per_hour)
    asyncio.run(
        _run(args.socket, args.allowed_uid, vault, args.sync_seconds, fill, limit)
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
