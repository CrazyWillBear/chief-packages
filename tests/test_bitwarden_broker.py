"""The broker socket: who it answers, what it accepts, what it says."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import socket
import stat
import tempfile
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

import bw_broker
import bw_vault
import pytest

ITEMS = [{"name": "Example", "sites": ["https://example.com"], "username": "alice"}]
GOOD = b'{"op":"vault_list"}\n'


class FakeVault:
    def __init__(self, unavailable: bool = False) -> None:
        self.unavailable = unavailable
        self.calls = 0

    async def list_items(self) -> list[dict[str, Any]]:
        self.calls += 1
        if self.unavailable:
            raise bw_vault.VaultUnavailable("bw sync failed (exit 1)")
        return ITEMS


@pytest.fixture
def socket_path() -> Iterator[str]:
    # AF_UNIX paths max out near 108 bytes; pytest's tmp_path can exceed it.
    directory = tempfile.mkdtemp(prefix="bw", dir="/tmp")
    yield f"{directory}/s"
    shutil.rmtree(directory)


def _ask(path: str, data: bytes) -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect(path)
        try:
            sock.sendall(data)
        except BrokenPipeError:
            pass  # refused before we finished writing; the answer is waiting
        reply = sock.makefile("rb").readline()
    result = json.loads(reply)
    assert isinstance(result, dict)
    return result


def _serve(
    path: str,
    uid: int,
    vault: FakeVault,
    scenario: Callable[[], Awaitable[None]],
) -> None:
    async def go() -> None:
        async with await bw_broker.serve(path, uid, vault):
            await scenario()

    asyncio.run(go())


def test_the_allowed_user_gets_the_items(socket_path: str) -> None:
    async def scenario() -> None:
        reply = await asyncio.to_thread(_ask, socket_path, GOOD)
        assert reply == {"ok": True, "items": ITEMS}

    _serve(socket_path, os.getuid(), FakeVault(), scenario)


def test_another_user_is_refused_before_the_vault_is_touched(
    socket_path: str, caplog: pytest.LogCaptureFixture
) -> None:
    vault = FakeVault()

    async def scenario() -> None:
        for data in (GOOD, b"junk\n", b""):
            reply = await asyncio.to_thread(_ask, socket_path, data)
            assert reply == {"ok": False, "error": bw_broker.REFUSED}

    with caplog.at_level(logging.WARNING):
        _serve(socket_path, os.getuid() + 1, vault, scenario)
    assert vault.calls == 0
    assert str(os.getuid()) in caplog.text


@pytest.mark.parametrize(
    "data",
    [
        b"junk\n",
        b"[]\n",
        b'{"op":"nope"}\n',
        b'{"op":"vault_list","extra":1}\n',
        b"x" * 5000 + b"\n",
    ],
)
def test_bad_request_is_rejected_and_the_broker_keeps_serving(
    socket_path: str, data: bytes
) -> None:
    vault = FakeVault()

    async def scenario() -> None:
        reply = await asyncio.to_thread(_ask, socket_path, data)
        assert reply["ok"] is False
        assert reply["error"].startswith("error: bad request: ")
        assert vault.calls == 0
        assert (await asyncio.to_thread(_ask, socket_path, GOOD))["ok"] is True

    _serve(socket_path, os.getuid(), vault, scenario)


def test_unavailable_vault_reads_as_unreachable(socket_path: str) -> None:
    async def scenario() -> None:
        reply = await asyncio.to_thread(_ask, socket_path, GOOD)
        assert reply == {"ok": False, "error": bw_broker.UNREACHABLE}

    _serve(socket_path, os.getuid(), FakeVault(unavailable=True), scenario)


class CachedBw:
    """A ``bw`` whose server can go away while its local cache stays."""

    def __init__(self) -> None:
        self.server_up = True

    async def __call__(self, args: list[str], env: dict[str, str]) -> str:
        if args[1] == "status":
            return '{"status":"locked"}' if "BW_SESSION" not in env else "{}"
        if args[1] == "sync" and not self.server_up:
            raise bw_vault.VaultUnavailable("bw sync failed (exit 1)")
        if args[1] == "list":
            return json.dumps([{"type": 1, "name": "Example", "login": {}}])
        return "session"


def test_stale_cache_is_not_served_when_bitwarden_is_down(
    socket_path: str, tmp_path: Path
) -> None:
    bw, now = CachedBw(), [0.0]
    creds = bw_vault.Credentials("i", "s", "m")
    vault = bw_vault.BwVault(
        "bw", tmp_path, "u", creds, 300, runner=bw, clock=lambda: now[0]
    )

    async def go() -> None:
        async with await bw_broker.serve(socket_path, os.getuid(), vault):
            assert (await asyncio.to_thread(_ask, socket_path, GOOD))["ok"]
            bw.server_up = False
            assert (await asyncio.to_thread(_ask, socket_path, GOOD))["ok"]
            now[0] = 301
            reply = await asyncio.to_thread(_ask, socket_path, GOOD)
            assert reply == {"ok": False, "error": bw_broker.UNREACHABLE}

    asyncio.run(go())


def test_socket_mode(socket_path: str) -> None:
    async def scenario() -> None:
        assert stat.S_IMODE(os.stat(socket_path).st_mode) == 0o660

    _serve(socket_path, os.getuid(), FakeVault(), scenario)


def test_sync_forever_keeps_going_and_says_little(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class Flaky:
        calls = 0

        async def sync(self) -> None:
            self.calls += 1
            raise RuntimeError("DETAIL-SECRET")

    vault = Flaky()

    async def go() -> None:
        task = asyncio.create_task(bw_broker.sync_forever(vault, 0.01))
        while vault.calls < 2:
            await asyncio.sleep(0.01)
        task.cancel()

    asyncio.run(go())
    assert "sync failed" in caplog.text
    assert "SECRET" not in caplog.text
