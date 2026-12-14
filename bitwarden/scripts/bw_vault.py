"""The broker's ``bw`` (Bitwarden CLI) wrapper.

Secrets travel to ``bw`` only in its environment or on its stdin, never in argv
(``ps`` shows argv to other users), and nothing ``bw`` prints is ever logged or
raised.
Only :func:`summarize`'s allowlisted fields are listed; a password leaves this
module only inside a :class:`Login`, for the broker's own fill.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import string
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bw_match import ItemUri

BW_TIMEOUT_SECONDS = 60
LOGIN_TYPE = 1
PASSWORD_LENGTH = 24
PASSWORD_SYMBOLS = "!#$%*+-=?@_"


class VaultUnavailable(Exception):
    pass


class EditUnconfirmed(VaultUnavailable):
    """An edit was sent: the vault may or may not have changed."""


class ItemProblem(Exception):
    """Why a login cannot be filled; safe to show chief."""


@dataclass(frozen=True)
class Login:
    name: str
    username: str | None
    password: str = field(repr=False)
    uris: tuple[ItemUri, ...]
    item_id: str = ""  # what an approval is tied to: a name can be reused
    approved_site: str = ""  # origin the owner approved; the only top page to fill


@dataclass(frozen=True)
class Credentials:
    client_id: str = field(repr=False)
    client_secret: str = field(repr=False)
    master_password: str = field(repr=False)


# (argv, env) and, when there is something to send, ``stdin=``
Runner = Callable[..., Awaitable[str]]


def load_credentials(path: Path) -> Credentials:
    """Read the credentials file, refusing one anyone else could read."""
    with path.open(encoding="utf-8") as f:
        st = os.fstat(f.fileno())
        if st.st_mode & 0o077 or st.st_uid != os.geteuid():
            raise PermissionError(f"{path} must be owned by the broker, mode 0600")
        data = json.load(f)
    return Credentials(
        data["client_id"], data["client_secret"], data["master_password"]
    )


def summarize(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Logins as name, sites, username. An allowlist: no other key is copied."""
    out = []
    for item in items:
        if item.get("type") != LOGIN_TYPE:
            continue
        login = item.get("login") or {}
        uris = login.get("uris") or []
        out.append(
            {
                "name": item.get("name"),
                "sites": [u["uri"] for u in uris if u.get("uri")],
                "username": login.get("username") or None,
            }
        )
    return out


def login_from_item(item: dict[str, Any]) -> Login:
    name = str(item.get("name"))
    login = item.get("login") or {}
    if not login.get("password"):
        raise ItemProblem(f"the login {name!r} has no password")
    uris = tuple(
        ItemUri(u["uri"], u.get("match"))
        for u in login.get("uris") or []
        if u.get("uri")
    )
    return Login(
        name,
        login.get("username") or None,
        login["password"],
        uris,
        str(item.get("id") or ""),
    )


def generate_password(length: int = PASSWORD_LENGTH) -> str:
    """A random password with a lower, an upper, a digit and a symbol."""
    classes = (
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        PASSWORD_SYMBOLS,
    )
    alphabet = "".join(classes)
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in password for c in kind) for kind in classes):
            return password


async def run_bw(
    args: list[str], env: dict[str, str], stdin: bytes | None = None
) -> str:
    """Run ``args`` (the ``bw`` binary first) with exactly ``env``."""
    what = f"bw {args[1]}"
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            "--nointeraction",
            env=env,
            stdin=(
                asyncio.subprocess.DEVNULL if stdin is None else asyncio.subprocess.PIPE
            ),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except OSError:
        raise VaultUnavailable(f"{what} could not start") from None
    try:
        out, _ = await asyncio.wait_for(proc.communicate(stdin), BW_TIMEOUT_SECONDS)
    except TimeoutError:
        raise VaultUnavailable(f"{what} timed out") from None
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    if proc.returncode != 0:
        raise VaultUnavailable(f"{what} failed (exit {proc.returncode})")
    return out.decode()


def _encode(item: dict[str, Any]) -> bytes:
    """An item as ``bw create`` and ``bw edit`` read it."""
    return base64.b64encode(json.dumps(item).encode())


def _parse(text: str, what: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        raise VaultUnavailable(f"bw {what} printed no JSON") from None


class BwVault:
    def __init__(
        self,
        bw: str,
        appdata: Path,
        server_url: str,
        creds: Credentials,
        sync_seconds: float,
        runner: Runner = run_bw,
        clock: Callable[[], float] = time.monotonic,
        ca_cert: Path | None = None,
        collection: str | None = None,
    ) -> None:
        self._bw = bw
        self._appdata = appdata
        self._server_url = server_url
        self._creds = creds
        self._sync_seconds = sync_seconds
        self._runner = runner
        self._clock = clock
        self._ca_cert = ca_cert
        self._collection = collection  # where new logins are saved
        self._lock = asyncio.Lock()  # one ``bw`` at a time: they share state
        self._session: str | None = None
        self._last_sync: float | None = None

    async def _run(self, *args: str, stdin: bytes | None = None, **extra: str) -> str:
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": str(self._appdata),
            "BITWARDENCLI_APPDATA_DIR": str(self._appdata),
            **extra,
        }
        if self._ca_cert is not None:  # a server with a private CA
            env["NODE_EXTRA_CA_CERTS"] = str(self._ca_cert)
        if self._session is not None:
            env["BW_SESSION"] = self._session
        if stdin is None:
            return await self._runner([self._bw, *args], env)
        return await self._runner([self._bw, *args], env, stdin=stdin)

    async def _status(self) -> str:
        status = _parse(await self._run("status"), "status")
        return str(status.get("status"))

    async def ensure_unlocked(self) -> None:
        status = await self._status()
        if status == "unauthenticated":
            self._session = None
            self._last_sync = None
            await self._run("config", "server", self._server_url)
            await self._run(
                "login",
                "--apikey",
                BW_CLIENTID=self._creds.client_id,
                BW_CLIENTSECRET=self._creds.client_secret,
            )
        if self._session is None or status == "locked":
            self._session = None
            out = await self._run(
                "unlock",
                "--passwordenv",
                "BW_PASSWORD",
                "--raw",
                BW_PASSWORD=self._creds.master_password,
            )
            self._session = out.strip()

    async def _sync(self) -> None:
        try:
            await self._run("sync")
        except VaultUnavailable:
            if await self._status() == "locked":
                self._session = None
            raise
        self._last_sync = self._clock()

    async def sync(self) -> None:
        async with self._lock:
            await self.ensure_unlocked()
            await self._sync()

    async def _items(self) -> list[dict[str, Any]]:
        """Every item, never older than the sync window. Hold the lock."""
        last = self._last_sync
        if last is None or self._clock() - last > self._sync_seconds:
            await self._sync()
        items: list[dict[str, Any]] = _parse(await self._run("list", "items"), "list")
        return items

    async def list_items(self) -> list[dict[str, Any]]:
        """The shared logins, never older than the sync window."""
        async with self._lock:
            await self.ensure_unlocked()
            return summarize(await self._items())

    async def login(self, name: str) -> Login:
        """The one shared login called exactly ``name``."""

        def named(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return [
                i
                for i in items
                if i.get("type") == LOGIN_TYPE and i.get("name") == name
            ]

        async with self._lock:
            await self.ensure_unlocked()
            found = named(await self._items())
            if not found:  # it may have been shared since the last sync
                await self._sync()
                found = named(await self._items())
            if not found:
                raise ItemProblem(f"no login named {name!r} is shared to chief")
            if len(found) > 1:
                raise ItemProblem(
                    f"several logins are named {name!r}; ask the owner to rename one"
                )
            return login_from_item(found[0])

    async def create_login(
        self, name: str, username: str, uri: str, password: str
    ) -> Login:
        """Save a new login into the shared collection."""
        async with self._lock:
            await self.ensure_unlocked()
            if any(i.get("name") == name for i in await self._items()):
                raise ItemProblem(f"a login named {name!r} already exists")
            collections = _parse(await self._run("list", "collections"), "list")
            found = [c for c in collections if c.get("id") == self._collection]
            if not found:
                raise ItemProblem("no shared collection is set up for new logins")
            item = {
                "type": LOGIN_TYPE,
                "name": name,
                "organizationId": found[0]["organizationId"],
                "collectionIds": [self._collection],
                "login": {
                    "username": username,
                    "password": password,
                    "uris": [{"uri": uri}],
                },
            }
            out = await self._run("create", "item", stdin=_encode(item))
            return login_from_item(_parse(out, "create"))

    async def set_password(self, item_id: str, password: str) -> str:
        """Change the item's password and return the old one, which ``bw`` keeps
        in the item's history; anything else is a failure. ``EditUnconfirmed``
        unless nothing was sent."""

        async def read() -> dict[str, Any]:
            item: dict[str, Any] = _parse(
                await self._run("get", "item", item_id), "get"
            )
            return item

        async with self._lock:
            await self.ensure_unlocked()
            item = await read()
            if item.get("type") != LOGIN_TYPE:
                raise ItemProblem(f"{item.get('name')!r} is not a login")
            old = login_from_item(item).password
            changed = {**item, "login": {**item["login"], "password": password}}
            try:
                await self._run("edit", "item", item_id, stdin=_encode(changed))
                saved = await read()
            except VaultUnavailable as exc:
                raise EditUnconfirmed(str(exc)) from None
            history = saved.get("passwordHistory") or [{}]
            if (saved.get("login") or {}).get("password") != password or history[0].get(
                "password"
            ) != old:
                raise EditUnconfirmed(
                    "bw edit did not keep the new password and the old one"
                )
            return old
