#!/usr/bin/env python3
"""bitwarden broker: the only process that holds the vault's secrets.

It runs as its own user and answers one request per connection on a unix
socket. The kernel says who is calling; anyone but ``--allowed-uid`` is refused
before a byte of their request is read. A fill, a run with a secret, a new login
and a password change each need the owner's approval
(``bw_approvals``), given on the page served on
``--approval-host:--approval-port``: with a passkey, or with a PIN when
``--approval-url`` is plain LAN http. An approved run's value goes back to the
relay, which starts the command as chief.
Fills drive Chrome with playwright's CDP client, so ``playwright/scripts`` must
be importable, with ``httpx`` and ``websockets``; the page needs ``starlette``,
``uvicorn`` and ``webauthn``.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import sys
import time
from collections import deque
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import bw_approval_page
import bw_fill
import cdp_client
import httpx
import tab_lookup
import uvicorn
from bw_approvals import (
    ALWAYS,
    CREATE,
    FILL,
    PASSKEY,
    RETRY,
    ROTATE,
    ROTATIONS,
    RUN,
    UNKNOWN,
    ApprovalError,
    Approvals,
    approval_mode,
)
from bw_match import ItemUri, origin
from bw_peer import peer_uid
from bw_protocol import MAX_REQUEST_BYTES, BadRequest, encode, read_request
from bw_vault import (
    BwVault,
    EditUnconfirmed,
    ItemProblem,
    Login,
    Secret,
    VaultUnavailable,
    generate_password,
    load_credentials,
)

logger = logging.getLogger("bitwarden-broker")

REFUSED = "error: refused: this socket only serves the chief user"
UNREACHABLE = (
    "error: Bitwarden is unreachable and the local copy is older than the sync "
    "window; try again later"
)
BAD_REQUEST = "error: bad request: {reason}"
RATE_LIMITED = "error: rate limited: at most {n} fills and runs per hour"
NO_FILL = "error: filling is not set up on this broker"
FILL_FAILED = "error: the fill failed"
FILL_TIMED_OUT = "error: the fill timed out"
NO_TAB = (
    "error: this session has no browser tab; open the login page in the browser first"
)
NO_ID = "error: this login has no id"
ITEM_CHANGED = "error: the item changed since it was approved; ask again"
UNCOUNTED = (
    "could not save the passkey's use count; chief's Bitwarden account needs "
    "edit access to the item"
)
NO_WRITE = "error: creating and rotating logins is not set up on this broker"
NOT_WEB = "error: this tab is not on a web page"
EXISTS = "error: a login named {name!r} already exists; pick another name"
CREATE_SAVE_FAILED = (
    "error: saving the new login to Bitwarden failed, so the sign-up form was not "
    "touched. If {item} shows up in the vault anyway, it was never used on the site."
)
CREATE_SITE_FAILED = (
    "error: saved to the vault, sign-up not finished: {item} is in Bitwarden with a "
    "new password, but the sign-up on {site} failed ({reason}). Check the page: if "
    "the account was made, nothing more is needed; if not, ask the owner to delete "
    "{item} from the shared collection."
)
ROTATE_SAVE_FAILED = (
    "error: saving the new password to Bitwarden failed, so the site was not "
    "touched. If {item}'s password changed anyway, its old one is first in its "
    "password history."
)
ROTATE_UNFINISHED = (
    " The broker will not change {item}'s password again until the owner approves "
    "another try, after checking that the password in Bitwarden logs in to the site."
)
ROTATE_SITE_FAILED = (
    "error: vault updated, site not changed: the new password for {item} is saved "
    "in Bitwarden and the old one is first in its password history, but changing it "
    "on {site} failed ({reason}). To fix by hand: log in to {site} with the old "
    "password from the item's password history and change it to the item's current "
    "password, or put the old password back as the item's password. If the site did "
    "take the new password, nothing needs fixing: check with vault_fill_login."
    + ROTATE_UNFINISHED
)
FILL_TIMEOUT_SECONDS = 60
FILLS_PER_HOUR = 20
APPROVAL_PORT = 8132

# (session, login) -> ``logged_in``, ``needs_code`` or ``push_prompt``
Fill = Callable[[str, Login], Awaitable[str]]
# session -> the URL of its tab's top page
Site = Callable[[str], Awaitable[str]]


class Write(Protocol):
    """Puts a new password into the session's tab."""

    async def check(self, session: str, login: Login, mode: str) -> None:
        """Raise unless the tab has a ``signup`` or ``change`` form."""

    async def __call__(self, session: str, login: Login, old: str | None) -> None:
        """Fill ``login.password`` as a new one; with no ``old``, it is a sign-up."""


class Vault(Protocol):
    async def list_items(self) -> list[dict[str, Any]]: ...

    async def login(self, name: str) -> Login: ...

    async def secret(self, name: str, field_name: str | None) -> Secret: ...

    async def count_passkey_use(self, login: Login) -> Login: ...
    async def create_login(
        self, name: str, username: str, uri: str, password: str
    ) -> Login: ...

    async def set_password(self, item_id: str, password: str) -> str: ...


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


@contextlib.contextmanager
def _reaching_the_tab() -> Iterator[None]:
    try:
        yield
    except (cdp_client.CdpError, httpx.HTTPError, OSError):
        raise bw_fill.FillError(
            "the session's browser tab could not be reached"
        ) from None


def tab_filler(tab_socket: Path, cdp_port: int) -> Fill:
    """Fill into the tab the browser host says the session has."""

    async def fill(session: str, login: Login) -> str:
        with _reaching_the_tab():
            target = await tab_lookup.lookup(tab_socket, session)
            return str(await bw_fill.fill_in_tab(cdp_port, target, login))

    return fill


class TabWriter:
    """Writes into the tab the browser host says the session has."""

    def __init__(self, tab_socket: Path, cdp_port: int) -> None:
        self.tab_socket = tab_socket
        self.cdp_port = cdp_port

    async def check(self, session: str, login: Login, mode: str) -> None:
        with _reaching_the_tab():
            target = await tab_lookup.lookup(self.tab_socket, session)
            await bw_fill.check_form_in_tab(self.cdp_port, target, login, mode)

    async def __call__(self, session: str, login: Login, old: str | None) -> None:
        with _reaching_the_tab():
            target = await tab_lookup.lookup(self.tab_socket, session)
            await bw_fill.set_password_in_tab(self.cdp_port, target, login, old)


def tab_site(tab_socket: Path, cdp_port: int) -> Site:
    """Where the session's tab is."""

    async def site(session: str) -> str:
        with _reaching_the_tab():
            target = await tab_lookup.lookup(tab_socket, session)
            return await bw_fill.tab_url(cdp_port, target)

    return site


def _error(message: str) -> dict[str, Any]:
    return {"ok": False, "error": message}


def _pending(request_id: str, approvals: Approvals) -> dict[str, Any]:
    link = approvals.link(request_id)
    return {"ok": True, "status": "pending", "id": request_id, "link": link}


async def _tab_url(session: str, site: Site) -> str | dict[str, Any]:
    """The URL of the session's tab; else why it cannot be read."""
    try:
        return await asyncio.wait_for(site(session), FILL_TIMEOUT_SECONDS)
    except LookupError:
        return _error(NO_TAB)
    except bw_fill.FillError as exc:
        return _error(f"error: {exc}")


async def _locate(session: str, login: Login, site: Site) -> str | dict[str, Any]:
    """The session's tab URL, if it is one of the item's sites; else why not."""
    url = await _tab_url(session, site)
    if isinstance(url, str):
        try:
            bw_fill.check_site(login, url)
        except bw_fill.FillError as exc:
            return _error(f"error: {exc}")
    return url


async def _counted(login: Login, vault: Vault) -> Login:
    """``login`` ready to sign: a passkey that counts its uses has this one saved."""
    if login.passkey is None or not login.passkey.counter:
        return login  # a count of zero is none kept: nothing to save
    try:
        return await vault.count_passkey_use(login)
    except VaultUnavailable as exc:
        logger.warning("passkey count not saved: %s", exc)
        if not login.password:
            raise ItemProblem(UNCOUNTED) from None
        return replace(login, passkey=None)


async def _run_fill(
    login: Login,
    session: str,
    url: str,
    approval: str,
    approvals: Approvals,
    fill: Fill,
    vault: Vault,
) -> dict[str, Any]:
    approvals.audit(  # first: a fill that fails may still have typed something
        "fill",
        item=login.name,
        item_id=login.item_id,
        site=origin(url),
        session=session,
        approval=approval,
    )
    login = await _counted(login, vault)
    status = await asyncio.wait_for(fill(session, login), FILL_TIMEOUT_SECONDS)
    return {"ok": True, "status": status}


async def _fill_login(
    request: dict[str, str],
    vault: Vault,
    fill: Fill,
    site: Site,
    approvals: Approvals,
) -> dict[str, Any]:
    session = request["session"]
    login = await vault.login(request["item"])
    if not login.item_id:
        return _error(NO_ID)
    url = await _locate(session, login, site)
    if not isinstance(url, str):
        return url
    if approvals.standing(login.item_id):
        approvals.use_standing(login.item_id)
        return await _run_fill(login, session, url, ALWAYS, approvals, fill, vault)
    request_id = approvals.request(login.item_id, login.name, origin(url), session)
    return _pending(request_id, approvals)


def _run_reply(
    secret: Secret,
    var: str,
    command: str,
    session: str,
    approval: str,
    approvals: Approvals,
) -> dict[str, Any]:
    """Hand the relay the approved run. The one reply that carries a secret."""
    approvals.audit(
        "run",
        item=secret.name,
        item_id=secret.item_id,
        site="",
        session=session,
        approval=approval,
    )
    return {
        "ok": True,
        "status": "run",
        "var": var,
        "command": command,
        "value": secret.value,
    }


async def _run_with_secret(
    request: dict[str, str], vault: Vault, approvals: Approvals
) -> dict[str, Any]:
    session, var, command = request["session"], request["var"], request["command"]
    secret = await vault.secret(request["item"], request.get("field"))
    if not secret.item_id:
        return _error(NO_ID)
    if approvals.standing(secret.item_id, RUN):
        approvals.use_standing(secret.item_id, RUN)
        return _run_reply(secret, var, command, session, ALWAYS, approvals)
    request_id = approvals.request(
        secret.item_id,
        secret.name,
        "",
        session,
        action=RUN,
        var=var,
        command=command,
        field=request.get("field", ""),
    )
    return _pending(request_id, approvals)


async def _write_site(
    write: Write, session: str, login: Login, old: str | None
) -> str | None:
    """Why the site did not take the new password; None if it did."""
    try:
        await asyncio.wait_for(write(session, login, old), FILL_TIMEOUT_SECONDS)
    except bw_fill.FillError as exc:
        return str(exc)
    except TimeoutError:
        return "it timed out"
    except Exception as exc:  # its text could hold anything: log only its type
        logger.warning("write failed: %s", type(exc).__name__)
        return "it failed"
    return None


async def _run_create(
    name: str,
    username: str,
    approved_site: str,
    session: str,
    approval: str,
    vault: Vault,
    approvals: Approvals,
    write: Write,
) -> dict[str, Any]:
    """Save a login with a new password, and only then fill the sign-up form."""
    wanted = Login(
        name,
        username,
        "",
        (ItemUri(approved_site),),
        approved_site=approved_site,
    )
    await asyncio.wait_for(
        write.check(session, wanted, "signup"), FILL_TIMEOUT_SECONDS
    )  # no form, no new item
    approvals.audit(
        "create",
        item=name,
        item_id="",
        site=approved_site,
        session=session,
        approval=approval,
    )
    password = generate_password()
    try:
        login = await vault.create_login(name, username, approved_site, password)
    except VaultUnavailable as exc:
        logger.warning("vault unavailable: %s", exc)
        return _error(CREATE_SAVE_FAILED.format(item=name))
    login = replace(login, approved_site=approved_site)
    reason = await _write_site(write, session, login, None)
    if reason is not None:
        return _error(
            CREATE_SITE_FAILED.format(item=name, site=approved_site, reason=reason)
        )
    return {"ok": True, "status": "created"}


async def _run_rotate(
    login: Login,
    session: str,
    url: str,
    approval: str,
    vault: Vault,
    approvals: Approvals,
    write: Write,
    retry: bool = False,
) -> dict[str, Any]:
    """Save a new password, and only then change it on the site."""
    login = replace(login, passkey=None)  # it plays no part in a password change
    await asyncio.wait_for(
        write.check(session, login, "change"), FILL_TIMEOUT_SECONDS
    )  # no form, no vault write
    approvals.audit(
        "rotate",
        item=login.name,
        item_id=login.item_id,
        site=origin(url),
        session=session,
        approval=approval,
    )
    password = generate_password()
    was_unfinished = approvals.begin_rotation(login.item_id, retry)
    unfinished = True  # unless it is known better: the vault may hold an unused one
    try:
        try:
            old = await vault.set_password(login.item_id, password)
        except EditUnconfirmed as exc:
            logger.warning("vault unavailable: %s", exc)
            return _error(
                (ROTATE_SAVE_FAILED + ROTATE_UNFINISHED).format(item=login.name)
            )
        except VaultUnavailable as exc:
            logger.warning("vault unavailable: %s", exc)
            unfinished = was_unfinished  # nothing was sent
            return _error(ROTATE_SAVE_FAILED.format(item=login.name))
        except ItemProblem:
            unfinished = was_unfinished
            raise
        changed = replace(login, password=password)
        reason = await _write_site(write, session, changed, old)
        if reason is not None:
            return _error(
                ROTATE_SITE_FAILED.format(
                    item=login.name, site=origin(url), reason=reason
                )
            )
        unfinished = False
        return {"ok": True, "status": "rotated"}
    finally:
        approvals.end_rotation(login.item_id, unfinished)


async def _create_login(
    request: dict[str, str],
    vault: Vault,
    site: Site,
    approvals: Approvals,
    write: Write,
) -> dict[str, Any]:
    session = request["session"]
    name, username = request["item"], request["username"]
    url = await _tab_url(session, site)
    if not isinstance(url, str):
        return url
    if urlsplit(url).scheme not in ("http", "https"):
        return _error(NOT_WEB)
    if any(item["name"] == name for item in await vault.list_items()):
        return _error(EXISTS.format(name=name))
    key = origin(url)  # there is no item yet: the site is what is approved
    if approvals.standing(key, CREATE):
        approvals.use_standing(key, CREATE)
        return await _run_create(
            name, username, key, session, ALWAYS, vault, approvals, write
        )
    request_id = approvals.request(key, name, key, session, CREATE, username=username)
    return _pending(request_id, approvals)


async def _rotate(
    request: dict[str, str],
    vault: Vault,
    site: Site,
    approvals: Approvals,
    write: Write,
) -> dict[str, Any]:
    session = request["session"]
    login = await vault.login(request["item"])
    if not login.item_id:
        return _error(NO_ID)
    url = await _locate(session, login, site)
    if not isinstance(url, str):
        return url
    action = ROTATE
    if approvals.unfinished(login.item_id):
        action = RETRY  # no "always" covers it: the owner has to look first
    elif approvals.standing(login.item_id, ROTATE):
        approvals.use_standing(login.item_id, ROTATE)
        return await _run_rotate(login, session, url, ALWAYS, vault, approvals, write)
    request_id = approvals.request(
        login.item_id, login.name, origin(url), session, action
    )
    return _pending(request_id, approvals)


async def _status(
    request: dict[str, str],
    vault: Vault,
    fill: Fill,
    site: Site,
    approvals: Approvals,
    write: Write | None,
) -> dict[str, Any]:
    """Where an approved fill, run, sign-up or password change happens."""
    request_id, session = request["id"], request["session"]
    if approvals.status(request_id, session) == "pending":
        return _pending(request_id, approvals)
    approved = approvals.claim(request_id, session)  # spent, whatever happens next
    choice = str(approved.choice)
    if choice == ALWAYS and approvals.standing(approved.item_id, approved.action):
        approvals.use_standing(approved.item_id, approved.action)
    if approved.action == RUN:
        secret = await vault.secret(approved.item, approved.field or None)
        if secret.item_id != approved.item_id:
            return _error(ITEM_CHANGED)
        var, command = approved.var, approved.command  # what the owner saw
        return _run_reply(secret, var, command, session, choice, approvals)
    if approved.action == CREATE:
        if write is None:
            return _error(NO_WRITE)
        url = await _tab_url(session, site)
        if not isinstance(url, str):
            return url
        if origin(url) != approved.site:
            return _error(
                f"error: this tab is on {origin(url)}, but the sign-up was approved "
                f"for {approved.site}; ask again"
            )
        return await _run_create(
            approved.item,
            approved.username or "",
            approved.site,
            session,
            choice,
            vault,
            approvals,
            write,
        )
    login = await vault.login(approved.item)
    if login.item_id != approved.item_id:
        return _error(ITEM_CHANGED)
    # The owner saw one site: not another of the item's, then or during the fill.
    login = replace(login, approved_site=approved.site)
    url = await _locate(session, login, site)
    if not isinstance(url, str):
        return url
    if approved.action == FILL:
        return await _run_fill(login, session, url, choice, approvals, fill, vault)
    if approved.action not in ROTATIONS:
        return _error(f"error: {UNKNOWN}")
    if write is None:
        return _error(NO_WRITE)
    retry = approved.action == RETRY
    return await _run_rotate(
        login, session, url, choice, vault, approvals, write, retry
    )


async def _guarded(work: Awaitable[dict[str, Any]]) -> dict[str, Any]:
    try:
        return await work
    except (ItemProblem, bw_fill.FillError, ApprovalError) as exc:
        return _error(f"error: {exc}")
    except TimeoutError:
        return _error(FILL_TIMED_OUT)
    except VaultUnavailable:
        raise
    except Exception as exc:  # its text could hold anything: log only its type
        logger.warning("fill failed: %s", type(exc).__name__)
        return _error(FILL_FAILED)


async def _answer(
    reader: asyncio.StreamReader,
    vault: Vault,
    fill: Fill | None,
    limit: FillLimit,
    site: Site | None,
    approvals: Approvals | None,
    write: Write | None,
) -> dict[str, Any]:
    try:
        request = await read_request(reader)
        if request["op"] == "vault_list":
            return {"ok": True, "items": await vault.list_items()}
        if fill is None or site is None or approvals is None:
            return _error(NO_FILL)
        if request["op"] == "vault_status":  # its action was counted when asked for
            return await _guarded(_status(request, vault, fill, site, approvals, write))
        writing = request["op"] in ("vault_create_login", "vault_rotate")
        if writing and write is None:
            return _error(NO_WRITE)
        if not limit.take():  # before the vault is touched
            return _error(RATE_LIMITED.format(n=limit.per_hour))
        if request["op"] == "vault_run_with_secret":
            return await _guarded(_run_with_secret(request, vault, approvals))
        if write is not None and request["op"] == "vault_create_login":
            return await _guarded(_create_login(request, vault, site, approvals, write))
        if write is not None and request["op"] == "vault_rotate":
            return await _guarded(_rotate(request, vault, site, approvals, write))
        return await _guarded(_fill_login(request, vault, fill, site, approvals))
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
    site: Site | None = None,
    approvals: Approvals | None = None,
    write: Write | None = None,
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
                reply = await _answer(
                    reader, vault, fill, limit, site, approvals, write
                )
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
    site: Site | None,
    approvals: Approvals | None,
    approval_port: int,
    approval_host: str,
    mode: str,
    *,
    write: Write | None = None,
) -> None:
    server = await serve(
        socket_path, allowed_uid, vault, fill, limit, site, approvals, write
    )
    async with server:
        serving = [asyncio.create_task(server.serve_forever())]
        if approvals is not None:
            page = uvicorn.Server(
                uvicorn.Config(
                    bw_approval_page.build_app(approvals, mode),
                    host=approval_host,
                    port=approval_port,
                    access_log=False,  # its paths hold enrolment tokens
                    log_config=None,
                    lifespan="off",
                )
            )
            serving.append(asyncio.create_task(page.serve()))
        syncing = asyncio.create_task(sync_forever(vault, every))
        try:
            done, _ = await asyncio.wait(serving, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in [syncing, *serving]:
                task.cancel()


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
    parser.add_argument("--collection", default=None)  # id; new logins go there
    parser.add_argument("--tab-socket", type=Path, default=None)  # enables fills
    parser.add_argument("--cdp-port", type=int, default=9322)
    parser.add_argument("--fills-per-hour", type=int, default=FILLS_PER_HOUR)
    parser.add_argument("--approvals", type=Path, default=None)  # a 0700 directory
    parser.add_argument("--approval-url", default=None)  # as the phone reaches it
    parser.add_argument("--approval-port", type=int, default=APPROVAL_PORT)
    parser.add_argument("--approval-host", default="127.0.0.1")  # the LAN for a PIN
    args = parser.parse_args(argv)
    if args.tab_socket and not (args.approvals and args.approval_url):
        parser.error("--tab-socket needs --approvals and --approval-url")
    mode = PASSKEY
    if args.approval_url:
        try:
            directory = args.approvals or Path("/nonexistent")
            mode = approval_mode(args.approval_url, directory)
        except ValueError as exc:
            parser.error(str(exc))
    logging.basicConfig(stream=sys.stderr, level=logging.INFO)

    vault = BwVault(
        args.bw,
        args.appdata,
        args.server_url,
        load_credentials(args.credentials),
        args.sync_seconds,
        ca_cert=args.ca_cert,
        collection=args.collection,
    )
    stale = Path(args.socket)
    if stale.is_socket():
        stale.unlink()
    fill = site = approvals = write = None
    if args.tab_socket:
        fill = tab_filler(args.tab_socket, args.cdp_port)
        site = tab_site(args.tab_socket, args.cdp_port)
        write = TabWriter(args.tab_socket, args.cdp_port)
        approvals = Approvals(args.approvals, args.approval_url)
    limit = FillLimit(args.fills_per_hour)
    asyncio.run(
        _run(
            args.socket,
            args.allowed_uid,
            vault,
            args.sync_seconds,
            fill,
            limit,
            site,
            approvals,
            args.approval_port,
            args.approval_host,
            mode,
            write=write,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
