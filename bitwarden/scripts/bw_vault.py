"""The broker's ``bw`` (Bitwarden CLI) wrapper.

Secrets travel to ``bw`` only in its environment, never in argv (``ps`` shows
argv to other users), and nothing ``bw`` prints is ever logged or raised.
Only :func:`summarize`'s allowlisted fields leave this module.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

BW_TIMEOUT_SECONDS = 60
LOGIN_TYPE = 1


class VaultUnavailable(Exception):
    pass


@dataclass(frozen=True)
class Credentials:
    client_id: str = field(repr=False)
    client_secret: str = field(repr=False)
    master_password: str = field(repr=False)


Runner = Callable[[list[str], dict[str, str]], Awaitable[str]]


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


async def run_bw(args: list[str], env: dict[str, str]) -> str:
    """Run ``args`` (the ``bw`` binary first) with exactly ``env``."""
    what = f"bw {args[1]}"
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            "--nointeraction",
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except OSError:
        raise VaultUnavailable(f"{what} could not start") from None
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), BW_TIMEOUT_SECONDS)
    except TimeoutError:
        raise VaultUnavailable(f"{what} timed out") from None
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    if proc.returncode != 0:
        raise VaultUnavailable(f"{what} failed (exit {proc.returncode})")
    return out.decode()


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
    ) -> None:
        self._bw = bw
        self._appdata = appdata
        self._server_url = server_url
        self._creds = creds
        self._sync_seconds = sync_seconds
        self._runner = runner
        self._clock = clock
        self._ca_cert = ca_cert
        self._lock = asyncio.Lock()  # one ``bw`` at a time: they share state
        self._session: str | None = None
        self._last_sync: float | None = None

    async def _run(self, *args: str, **extra: str) -> str:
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
        return await self._runner([self._bw, *args], env)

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

    async def list_items(self) -> list[dict[str, Any]]:
        """The shared logins, never older than the sync window."""
        async with self._lock:
            await self.ensure_unlocked()
            last = self._last_sync
            if last is None or self._clock() - last > self._sync_seconds:
                await self._sync()
            items = _parse(await self._run("list", "items"), "list")
            return summarize(items)
