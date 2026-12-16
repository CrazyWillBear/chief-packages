"""The broker's ``bw`` (Bitwarden CLI) wrapper.

Secrets travel to ``bw`` only in its environment or on its stdin, never in argv
(``ps`` shows argv to other users), and nothing ``bw`` prints is ever logged or
raised. What is written back: a counting passkey's use count, a new login, and
a new password.
Only :func:`summarize`'s allowlisted fields are listed; a password or a passkey
leaves this module only inside a :class:`Login`, for the broker's own fill, and
a secret value only inside a :class:`Secret`, for a run chief's gate let through.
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
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from bw_match import ItemUri
from bw_passkey import SitePasskey, site_passkey

BW_TIMEOUT_SECONDS = 60
LOGIN_TYPE = 1
HIDDEN_FIELD = 1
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
    passkey: SitePasskey | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Secret:
    name: str
    item_id: str
    value: str = field(repr=False)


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


def _passkey(name: str, fido2: list[dict[str, Any]]) -> SitePasskey | None:
    if len(fido2) > 1:
        raise ItemProblem(f"the login {name!r} holds several passkeys; keep one")
    try:
        return site_passkey(fido2[0]) if fido2 else None
    except ValueError:
        raise ItemProblem(f"the passkey in {name!r} is not one chief can use") from None


def login_from_item(item: dict[str, Any]) -> Login:
    name = str(item.get("name"))
    login = item.get("login") or {}
    password = login.get("password") or ""
    try:
        passkey = _passkey(name, login.get("fido2Credentials") or [])
    except ItemProblem:
        if not password:
            raise
        passkey = None  # its passkeys never stop a password from being filled
    if not password and passkey is None:
        raise ItemProblem(f"the login {name!r} has no password")
    uris = tuple(
        ItemUri(u["uri"], u.get("match"))
        for u in login.get("uris") or []
        if u.get("uri")
    )
    return Login(
        name,
        login.get("username") or None,
        password,
        uris,
        str(item.get("id") or ""),
        passkey=passkey,
    )


def secret_from_item(item: dict[str, Any], field_name: str | None) -> Secret:
    """The item's password, or its hidden custom field called ``field_name``."""
    name = str(item.get("name"))
    if field_name is None:
        value = (item.get("login") or {}).get("password")
        missing = f"the login {name!r} has no password"
    else:
        value = next(
            (
                f.get("value")
                for f in item.get("fields") or []
                if f.get("type") == HIDDEN_FIELD and f.get("name") == field_name
            ),
            None,
        )
        missing = f"the login {name!r} has no hidden field {field_name!r}"
    if not value:
        raise ItemProblem(missing)
    return Secret(name, str(item.get("id") or ""), value)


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

    async def items_for_check(self) -> list[dict[str, Any]]:
        """Each item's type and organization, for install's main-vault warning."""
        async with self._lock:
            await self.ensure_unlocked()
            return [
                {"type": i.get("type"), "organizationId": i.get("organizationId")}
                for i in await self._items()
            ]

    async def _named_item(self, name: str) -> dict[str, Any]:
        """The one shared login item called exactly ``name``. Hold the lock."""

        def named(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return [
                i
                for i in items
                if i.get("type") == LOGIN_TYPE and i.get("name") == name
            ]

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
        return found[0]

    async def login(self, name: str) -> Login:
        """The one shared login called exactly ``name``."""
        async with self._lock:
            await self.ensure_unlocked()
            return login_from_item(await self._named_item(name))

    async def secret(self, name: str, field_name: str | None) -> Secret:
        """One secret value of the login called exactly ``name``."""
        async with self._lock:
            await self.ensure_unlocked()
            return secret_from_item(await self._named_item(name), field_name)

    async def count_passkey_use(self, login: Login) -> Login:
        """Save one more use of the item's passkey, before any site sees it.

        Returns ``login`` carrying the count as the vault just had it, which the
        browser signs one above. A site takes a count that does not rise for a
        cloned key.
        """
        assert login.passkey is not None
        async with self._lock:
            await self.ensure_unlocked()
            await self._sync()  # the owner's own sign-ins count too
            item = _parse(await self._run("get", "item", login.item_id), "get")
            fido2 = (item.get("login") or {}).get("fido2Credentials") or []
            if [c.get("credentialId") for c in fido2] != [login.passkey.credential_id]:
                raise ItemProblem(f"the passkey in {login.name!r} changed; ask again")
            used = int(fido2[0].get("counter") or 0)
            fido2[0]["counter"] = str(used + 1)
            await self._run("edit", "item", login.item_id, stdin=_encode(item))
        return replace(login, passkey=replace(login.passkey, counter=used))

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
            if not old:  # a passkey-only login: there is no password to change
                raise ItemProblem(f"the login {item.get('name')!r} has no password")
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
