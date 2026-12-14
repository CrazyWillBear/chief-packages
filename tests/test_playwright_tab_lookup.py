"""The browser host's session→tab lookup: the Unix socket the bitwarden broker
asks "which Chrome tab is this chief session's?".

The answer logic, server and client run over real sockets with a fake
``target_of``. The last test wires the real host pieces — ``build_server``, the
pool, playwright-mcp children and a headless Chrome — and skips without a
Chrome or a playwright-mcp binary (``$PLAYWRIGHT_MCP`` or on ``PATH``).
"""

from __future__ import annotations

import asyncio
import grp
import json
import os
import shutil
import socket
import stat
import subprocess
import tempfile
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

import browser_host
import cdp_client
import chrome_launch
import pytest
import tab_lookup
from browser_pool import BrowserPool
from conftest import repo_root
from mcp.shared.memory import create_connected_server_and_client_session
from playwright_child import ChildSpec, PlaywrightChild

TARGET_OF = {"a": "T1", "b": "T2"}.get


@pytest.fixture
def sock() -> Iterator[Path]:
    # Not tmp_path: it can exceed the 104/108-byte limit on socket paths.
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        yield Path(tmp) / "tabs.sock"


def _served(
    path: Path,
    scenario: Callable[[], Awaitable[Any]],
    group: str | None = None,
) -> Any:
    async def go() -> Any:
        lookups = await tab_lookup.serve(path, TARGET_OF, group)
        try:
            return await scenario()
        finally:
            await lookups.close()

    return asyncio.run(go())


async def _raw(path: Path, request: bytes) -> Any:
    reader, writer = await asyncio.open_unix_connection(path)
    try:
        writer.write(request)
        await writer.drain()
        return json.loads(await reader.readline())
    finally:
        writer.close()


def test_each_session_gets_its_own_tab(sock: Path) -> None:
    async def scenario() -> list[str]:
        return [
            await tab_lookup.lookup(sock, "a"),
            await tab_lookup.lookup(sock, "b"),
        ]

    assert _served(sock, scenario) == ["T1", "T2"]


def test_an_unknown_session_is_an_error(sock: Path) -> None:
    async def scenario() -> None:
        with pytest.raises(LookupError, match="no browser tab for session nobody"):
            await tab_lookup.lookup(sock, "nobody")

    _served(sock, scenario)


@pytest.mark.parametrize(
    "request_line",
    [
        b"not json\n",
        b"\xff\xfe\n",
        b'["a"]\n',
        b"{}\n",
        b'{"session": ""}\n',
        b'{"session": 1}\n',
        b"[" * 4000 + b"\n",
        json.dumps({"session": "a", "pad": "x" * 5000}).encode() + b"\n",
    ],
    ids=[
        "non-json",
        "non-utf8",
        "array",
        "no-session",
        "empty-session",
        "non-string-session",
        "deeply-nested",
        "oversized",
    ],
)
def test_a_malformed_request_is_refused(sock: Path, request_line: bytes) -> None:
    async def scenario() -> Any:
        return await _raw(sock, request_line)

    assert _served(sock, scenario) == {"error": "malformed request"}


def test_a_client_that_sends_nothing_is_timed_out(
    sock: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tab_lookup, "READ_TIMEOUT_SECONDS", 0.05)

    async def scenario() -> Any:
        return await _raw(sock, b"")

    assert _served(sock, scenario) == {"error": "malformed request"}


def test_only_the_owner_can_connect_by_default(sock: Path) -> None:
    async def scenario() -> int:
        return stat.S_IMODE(sock.stat().st_mode)

    assert _served(sock, scenario) == 0o600


def test_a_configured_group_can_connect_too(sock: Path) -> None:
    async def scenario() -> os.stat_result:
        return sock.stat()

    info = _served(sock, scenario, group=grp.getgrgid(os.getgid()).gr_name)
    assert stat.S_IMODE(info.st_mode) == 0o660
    assert info.st_gid == os.getgid()


def test_a_stale_socket_is_replaced(sock: Path) -> None:
    with socket.socket(socket.AF_UNIX) as dead:
        dead.bind(str(sock))  # closed without unlinking, as a crashed host leaves it

    async def scenario() -> str:
        return str(await tab_lookup.lookup(sock, "a"))

    assert _served(sock, scenario) == "T1"


def test_a_regular_file_is_never_overwritten(sock: Path) -> None:
    sock.write_text("precious")

    async def scenario() -> None:
        return None

    with pytest.raises(RuntimeError, match="not a socket"):
        _served(sock, scenario)
    assert sock.read_text() == "precious"


def test_a_live_hosts_socket_is_not_taken_over(sock: Path) -> None:
    async def scenario() -> str:
        with pytest.raises(RuntimeError, match="in use"):
            await tab_lookup.serve(sock, {"a": "T9"}.get)
        return str(await tab_lookup.lookup(sock, "a"))

    assert _served(sock, scenario) == "T1"


def test_closing_removes_the_socket(sock: Path) -> None:
    async def scenario() -> None:
        return None

    _served(sock, scenario)
    assert not sock.exists()


def test_closing_leaves_a_newer_hosts_socket(sock: Path) -> None:
    async def go() -> str:
        old = await tab_lookup.serve(sock, TARGET_OF)
        sock.unlink()
        new = await tab_lookup.serve(sock, {"a": "T9"}.get)
        try:
            await old.close()
            return str(await tab_lookup.lookup(sock, "a"))
        finally:
            await new.close()

    assert asyncio.run(go()) == "T9"


def test_install_copies_the_module_the_host_imports() -> None:
    assert "tab_lookup.py" in (repo_root() / "playwright" / "install.sh").read_text()


# --- the real host and Chrome -------------------------------------------------


class FakeLogin:
    async def login_link(self, url: str) -> str:
        return "unused"


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


async def _two_sessions(binary: str, port: int, tmp: Path) -> None:
    deadline = asyncio.get_running_loop().time() + 20
    while not await chrome_launch.cdp_up(port):
        assert asyncio.get_running_loop().time() < deadline, "Chrome never opened CDP"
        await asyncio.sleep(0.25)
    spec = ChildSpec(
        binary, port, output_dir=str(tmp), workspace=str(tmp), path=os.environ["PATH"]
    )
    pool = BrowserPool(
        lambda: PlaywrightChild.start(spec),
        lambda: cdp_client.page_ids(port),
        lambda t: cdp_client.close_tab(port, t),
    )
    probe = await PlaywrightChild.start(spec)
    try:
        tools = await probe.list_tools()
    finally:
        await probe.close()
    server = browser_host.build_server(pool, FakeLogin(), tools)
    sock = tmp / "tabs.sock"
    lookups = None
    try:
        async with create_connected_server_and_client_session(server) as client:
            for name in ("a", "b"):
                result = await client.call_tool(
                    "browser_evaluate",
                    {"function": f"() => {{ document.title = '{name}'; }}"},
                    meta={"chief/thread": name},
                )
                assert not result.isError, result.content
            lookups = await tab_lookup.serve(
                sock, lambda t: browser_host.session_tab(pool, t)
            )
            a = await tab_lookup.lookup(sock, "a")
            b = await tab_lookup.lookup(sock, "b")
            assert a != b
            titles = {
                t["id"]: t["title"] for t in await cdp_client._json(port, "/json/list")
            }
            assert (titles[a], titles[b]) == ("a", "b")
            for stranger in ("nobody", browser_host.UNSCOPED):
                with pytest.raises(LookupError):
                    await tab_lookup.lookup(sock, stranger)
    finally:
        await pool.close_all()
        if lookups is not None:
            await lookups.close()


@pytest.mark.timeout(120)
def test_real_host_two_sessions_each_get_their_own_tab() -> None:
    try:
        chrome = chrome_launch.chrome_binary()
    except RuntimeError as missing:
        pytest.skip(f"real host test needs Chrome: {missing}")
    binary = os.environ.get("PLAYWRIGHT_MCP") or shutil.which("playwright-mcp")
    if not binary:
        pytest.skip("real host test needs playwright-mcp: set $PLAYWRIGHT_MCP")
    port = _free_port()
    # Chrome's helper processes can still be writing as the directory goes.
    with tempfile.TemporaryDirectory(dir="/tmp", ignore_cleanup_errors=True) as tmp:
        process = subprocess.Popen(
            [
                chrome,
                "--headless=new",
                *chrome_launch.chrome_args(Path(tmp) / "profile", port),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            asyncio.run(_two_sessions(binary, port, Path(tmp)))
        finally:
            process.kill()
            process.wait()
