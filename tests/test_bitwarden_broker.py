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
import bw_fill
import bw_match
import bw_vault
import pytest
import tab_lookup

ITEMS = [{"name": "Example", "sites": ["https://example.com"], "username": "alice"}]
GOOD = b'{"op":"vault_list"}\n'
FILL = b'{"op":"vault_fill_login","item":"Example","session":"s1"}\n'
LOGIN = bw_vault.Login(
    "Example", "alice", "pw-SECRET", (bw_match.ItemUri("https://example.com"),)
)


class FakeVault:
    def __init__(
        self, unavailable: bool = False, problem: Exception | None = None
    ) -> None:
        self.unavailable = unavailable
        self.problem = problem
        self.calls = 0

    async def login(self, name: str) -> Any:
        self.calls += 1
        if self.problem is not None:
            raise self.problem
        return LOGIN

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


class FakeFill:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls: list[tuple[str, Any]] = []

    async def __call__(self, session: str, login: Any) -> str:
        self.calls.append((session, login))
        if self.error is not None:
            raise self.error
        return "logged_in"


def _serve(
    path: str,
    uid: int,
    vault: FakeVault,
    scenario: Callable[[], Awaitable[None]],
    fill: Any = None,
    limit: Any = None,
) -> None:
    async def go() -> None:
        async with await bw_broker.serve(path, uid, vault, fill, limit):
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


def _fill_replies(
    path: str,
    vault: FakeVault,
    fill: Any,
    count: int = 1,
    limit: Any = None,
    uid: int | None = None,
) -> list[dict[str, Any]]:
    replies: list[dict[str, Any]] = []

    async def scenario() -> None:
        for _ in range(count):
            replies.append(await asyncio.to_thread(_ask, path, FILL))

    _serve(path, os.getuid() if uid is None else uid, vault, scenario, fill, limit)
    return replies


def test_a_fill_gets_the_login_and_replies_only_a_status(socket_path: str) -> None:
    fill = FakeFill()
    [reply] = _fill_replies(socket_path, FakeVault(), fill)
    assert reply == {"ok": True, "status": "logged_in"}
    assert fill.calls == [("s1", LOGIN)]
    assert "SECRET" not in json.dumps(reply)


def test_no_filler_configured(socket_path: str) -> None:
    vault = FakeVault()
    [reply] = _fill_replies(socket_path, vault, None)
    assert reply == {"ok": False, "error": bw_broker.NO_FILL}
    assert vault.calls == 0


def test_fills_are_rate_limited_before_the_vault(socket_path: str) -> None:
    now = [1000.0]
    limit = bw_broker.FillLimit(2, clock=lambda: now[0])
    vault, fill = FakeVault(), FakeFill()
    replies = _fill_replies(socket_path, vault, fill, count=3, limit=limit)
    assert [r["ok"] for r in replies] == [True, True, False]
    assert replies[2]["error"] == bw_broker.RATE_LIMITED.format(n=2)
    assert vault.calls == 2
    assert len(fill.calls) == 2
    now[0] += 3601
    assert limit.take() and limit.take() and not limit.take()


@pytest.mark.parametrize(
    "problem,fill_error,expected",
    [
        (bw_vault.ItemProblem("no such login"), None, "error: no such login"),
        (bw_vault.VaultUnavailable("x"), None, bw_broker.UNREACHABLE),
        (None, bw_fill.FillError("wrong site"), "error: wrong site"),
        (None, LookupError("no browser tab for session s1"), bw_broker.NO_TAB),
        (None, TimeoutError(), "error: the fill timed out"),
        (None, RuntimeError("pw-SECRET"), bw_broker.FILL_FAILED),
    ],
)
def test_fill_failures_say_only_what_is_safe(
    socket_path: str,
    caplog: pytest.LogCaptureFixture,
    problem: Exception | None,
    fill_error: Exception | None,
    expected: str,
) -> None:
    [reply] = _fill_replies(
        socket_path, FakeVault(problem=problem), FakeFill(fill_error)
    )
    assert reply == {"ok": False, "error": expected}
    assert "pw-SECRET" not in caplog.text


def test_a_slow_fill_times_out(
    socket_path: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def forever(session: str, login: Any) -> str:
        await asyncio.sleep(30)
        return "logged_in"

    monkeypatch.setattr(bw_broker, "FILL_TIMEOUT_SECONDS", 0.05)
    [reply] = _fill_replies(socket_path, FakeVault(), forever)
    assert reply == {"ok": False, "error": "error: the fill timed out"}


def test_another_user_cannot_fill(socket_path: str) -> None:
    vault, fill = FakeVault(), FakeFill()
    [reply] = _fill_replies(socket_path, vault, fill, uid=os.getuid() + 1)
    assert reply == {"ok": False, "error": bw_broker.REFUSED}
    assert vault.calls == 0 and fill.calls == []


@pytest.mark.parametrize("with_host", [False, True])
def test_tab_filler_without_a_reachable_tab(tmp_path: Path, with_host: bool) -> None:
    directory = tempfile.mkdtemp(prefix="bw", dir="/tmp")
    tabs = Path(directory) / "t"

    async def go() -> None:
        fill = bw_broker.tab_filler(tabs, 1)  # nothing listens on port 1
        if not with_host:
            with pytest.raises(bw_fill.FillError, match="could not be reached"):
                await fill("s1", LOGIN)
            return
        listener = await tab_lookup.serve(tabs, {"s1": "T"}.get)
        try:
            with pytest.raises(bw_fill.FillError, match="could not be reached"):
                await fill("s1", LOGIN)
            with pytest.raises(LookupError):
                await fill("s2", LOGIN)
        finally:
            await listener.close()

    try:
        asyncio.run(go())
    finally:
        shutil.rmtree(directory)
