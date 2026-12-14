"""The browser host's session→tab lookup: the Unix socket the bitwarden broker
asks "which Chrome tab is this chief session's?".

The answer logic, server and client run over real sockets with a fake
``target_of``.
"""

from __future__ import annotations

import asyncio
import grp
import json
import os
import socket
import stat
import tempfile
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import tab_lookup
from conftest import repo_root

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
        server = await tab_lookup.serve(path, TARGET_OF, group)
        try:
            return await scenario()
        finally:
            server.close()
            await server.wait_closed()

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


def test_install_copies_the_module_the_host_imports() -> None:
    assert "tab_lookup.py" in (repo_root() / "playwright" / "install.sh").read_text()
