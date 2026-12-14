#!/usr/bin/env python3
"""bitwarden broker: the only process that holds the vault's secrets.

It runs as its own user and answers one request per connection on a unix
socket. The kernel says who is calling; anyone but ``--allowed-uid`` is refused
before a byte of their request is read. Stdlib only.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path
from typing import Any, Protocol

from bw_peer import peer_uid
from bw_protocol import MAX_REQUEST_BYTES, BadRequest, encode, read_request
from bw_vault import BwVault, VaultUnavailable, load_credentials

logger = logging.getLogger("bitwarden-broker")

REFUSED = "error: refused: this socket only serves the chief user"
UNREACHABLE = (
    "error: Bitwarden is unreachable and the local copy is older than the sync "
    "window; try again later"
)
BAD_REQUEST = "error: bad request: {reason}"


class Vault(Protocol):
    async def list_items(self) -> list[dict[str, Any]]: ...


class Syncable(Protocol):
    async def sync(self) -> None: ...


def _error(message: str) -> dict[str, Any]:
    return {"ok": False, "error": message}


async def _answer(reader: asyncio.StreamReader, vault: Vault) -> dict[str, Any]:
    try:
        await read_request(reader)  # ``vault_list`` is the only op there is
        return {"ok": True, "items": await vault.list_items()}
    except BadRequest as exc:
        return _error(BAD_REQUEST.format(reason=exc))
    except VaultUnavailable as exc:
        logger.warning("vault unavailable: %s", exc)
        return _error(UNREACHABLE)


async def serve(socket_path: str, allowed_uid: int, vault: Vault) -> asyncio.Server:
    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            uid = peer_uid(writer.get_extra_info("socket"))
            if uid != allowed_uid:
                logger.warning("refused a connection from uid %d", uid)
                reply = _error(REFUSED)
            else:
                reply = await _answer(reader, vault)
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
    socket_path: str, allowed_uid: int, vault: BwVault, every: float
) -> None:
    server = await serve(socket_path, allowed_uid, vault)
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
    asyncio.run(_run(args.socket, args.allowed_uid, vault, args.sync_seconds))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
