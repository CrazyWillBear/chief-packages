"""The MCP relay: what chief sees, driven by a real client against a real
broker socket (only the vault behind it is fake)."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import bw_approvals
import bw_broker
import bw_fill
import bw_match
import bw_relay
import bw_vault
import pytest
from mcp import types
from mcp.shared.memory import create_connected_server_and_client_session

ITEMS = [{"name": "Example", "sites": ["https://example.com"], "username": "alice"}]


LOGIN = bw_vault.Login(
    "Example",
    "alice",
    "pw-SECRET",
    (bw_match.ItemUri("https://example.com"),),
    "id-1",
)


class FakeVault:
    def __init__(self) -> None:
        self.secrets_asked: list[tuple[str, str | None]] = []

    async def secret(self, name: str, field_name: str | None) -> Any:
        self.secrets_asked.append((name, field_name))
        return bw_vault.Secret(name, "id-1", "pw-SECRET")

    async def list_items(self) -> list[dict[str, Any]]:
        return ITEMS

    async def login(self, name: str) -> Any:
        return LOGIN

    async def set_password(self, item_id: str, password: str) -> str:
        return "pw-SECRET"

    async def create_login(
        self, name: str, username: str, uri: str, password: str
    ) -> Any:
        return dataclasses.replace(LOGIN, name=name, password=password)


class FailingWrite:
    async def check(self, session: str, login: Any, mode: str) -> None:
        pass

    async def __call__(self, session: str, login: Any, old: str | None) -> None:
        raise bw_fill.FillError("x")


class FakeFill:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    async def __call__(self, session: str, login: Any) -> str:
        self.calls.append((session, login))
        return "logged_in"


@pytest.fixture
def socket_path() -> Iterator[str]:
    directory = tempfile.mkdtemp(prefix="bw", dir="/tmp")
    yield f"{directory}/s"
    shutil.rmtree(directory)


def _text(result: types.CallToolResult) -> str:
    block = result.content[0]
    assert isinstance(block, types.TextContent)
    return block.text


def _call(
    path: str | None, name: str = "vault_list", uid: int | None = None
) -> types.CallToolResult:
    """One tool call; with ``uid``, a broker allowing it listens on ``path``."""

    async def go() -> types.CallToolResult:
        broker = None
        if uid is not None:
            assert path is not None
            broker = await bw_broker.serve(path, uid, FakeVault())
        try:
            server = bw_relay.build_server(path)
            async with create_connected_server_and_client_session(server) as client:
                return await client.call_tool(name, {"ignored": True})
        finally:
            if broker is not None:
                broker.close()

    return asyncio.run(go())


def test_the_tools() -> None:
    async def go() -> list[str]:
        server = bw_relay.build_server("/nowhere")
        async with create_connected_server_and_client_session(server) as client:
            return [t.name for t in (await client.list_tools()).tools]

    assert asyncio.run(go()) == [
        "vault_list",
        "vault_fill_login",
        "vault_create_login",
        "vault_rotate",
        "vault_status",
        "vault_run_with_secret",
    ]


def test_vault_list_round_trips(socket_path: str) -> None:
    result = _call(socket_path, uid=os.getuid())
    assert not result.isError
    assert json.loads(_text(result)) == {"items": ITEMS}


def test_a_refusal_is_an_error(socket_path: str) -> None:
    result = _call(socket_path, uid=os.getuid() + 1)
    assert result.isError
    assert _text(result) == bw_broker.REFUSED


def test_no_broker(socket_path: str) -> None:
    result = _call(socket_path)
    assert result.isError
    assert "not running" in _text(result)


def test_a_socket_nobody_listens_on(socket_path: str) -> None:
    import socket

    with socket.socket(socket.AF_UNIX) as dead:
        dead.bind(socket_path)
    result = _call(socket_path)
    assert result.isError
    assert "not running" in _text(result)


def test_no_socket_configured() -> None:
    result = _call(None)
    assert result.isError
    assert "BW_BROKER_SOCKET" in _text(result)


def test_unknown_tool() -> None:
    result = _call("/nowhere", name="vault_get_password")
    assert result.isError


async def _site(session: str) -> str:
    return "https://example.com/login"


@pytest.fixture
def approvals(tmp_path: Path) -> Any:
    directory = tmp_path / "approvals"
    directory.mkdir()
    directory.chmod(0o700)
    return bw_approvals.Approvals(directory, "https://box.example.ts.net/bitwarden")


def _grant(approvals: Any) -> None:
    request_id = approvals.request("id-1", "Example", "https://example.com", "s1")
    approvals.approve(request_id, bw_approvals.ALWAYS)


def _tool(
    path: str,
    fill: FakeFill,
    approvals: Any,
    meta: dict[str, Any] | None,
    name: str = "vault_fill_login",
    arguments: dict[str, Any] | None = None,
    vault: FakeVault | None = None,
    write: Any = None,
) -> types.CallToolResult:
    async def go() -> types.CallToolResult:
        broker = await bw_broker.serve(
            path,
            os.getuid(),
            vault or FakeVault(),
            fill,
            site=_site,
            approvals=approvals,
            write=write,
        )
        try:
            server = bw_relay.build_server(path)
            async with create_connected_server_and_client_session(server) as client:
                return await client.call_tool(
                    name, arguments or {"item": "Example"}, meta=meta
                )
        finally:
            broker.close()

    return asyncio.run(go())


def test_a_fill_goes_to_the_calling_session(socket_path: str, approvals: Any) -> None:
    _grant(approvals)
    fill = FakeFill()
    result = _tool(socket_path, fill, approvals, {"chief/thread": "s1"})
    assert not result.isError, _text(result)
    assert _text(result) == "logged_in"
    assert fill.calls == [("s1", LOGIN)]


def test_a_pending_fill_says_where_to_approve_it(
    socket_path: str, approvals: Any
) -> None:
    fill = FakeFill()
    meta = {"chief/thread": "s1"}
    result = _tool(socket_path, fill, approvals, meta)
    assert not result.isError, _text(result)
    request_id = _text(result).rpartition(" ")[2]
    assert _text(result) == bw_relay.PENDING.format(
        link=approvals.link(request_id), id=request_id
    )
    assert fill.calls == []

    approvals.approve(request_id, bw_approvals.ONCE)
    arguments = {"id": request_id}
    done = _tool(socket_path, fill, approvals, meta, "vault_status", arguments)
    assert not done.isError, _text(done)
    assert _text(done) == "logged_in"
    pinned = dataclasses.replace(LOGIN, approved_site="https://example.com")
    assert fill.calls == [("s1", pinned)]


@pytest.mark.parametrize("meta", [None, {"chief/thread": ""}])
@pytest.mark.parametrize(
    "name",
    [
        "vault_fill_login",
        "vault_create_login",
        "vault_rotate",
        "vault_status",
        "vault_run_with_secret",
    ],
)
def test_a_call_without_a_session_is_refused(
    socket_path: str, approvals: Any, meta: dict[str, Any] | None, name: str
) -> None:
    _grant(approvals)
    fill = FakeFill()
    result = _tool(socket_path, fill, approvals, meta, name, {"item": "Example"})
    assert result.isError
    assert "session" in _text(result)
    assert fill.calls == []


RUN_ARGUMENTS = {"item": "Example", "var": "X", "command": 'echo "$X"'}
RAN = "exit code: 0\nstdout:\n[redacted]\n\nstderr:\n"


def _run_tool(
    path: str,
    approvals: Any,
    arguments: dict[str, Any],
    vault: FakeVault | None = None,
    name: str = "vault_run_with_secret",
) -> types.CallToolResult:
    meta = {"chief/thread": "s1"}
    return _tool(path, FakeFill(), approvals, meta, name, arguments, vault)


def test_an_unapproved_run_is_pending_then_runs_on_status(
    socket_path: str, approvals: Any, capfd: pytest.CaptureFixture[str]
) -> None:
    result = _run_tool(socket_path, approvals, RUN_ARGUMENTS)
    assert not result.isError, _text(result)
    request_id = _text(result).rpartition(" ")[2]
    assert _text(result) == bw_relay.PENDING.format(
        link=approvals.link(request_id), id=request_id
    )

    approvals.approve(request_id, bw_approvals.ONCE)
    arguments = {"id": request_id}
    done = _run_tool(socket_path, approvals, arguments, name="vault_status")
    assert (done.isError, _text(done)) == (False, RAN)
    assert "SECRET" not in capfd.readouterr().err


@pytest.mark.parametrize("field", [None, "", "pin"])
def test_a_granted_run_returns_scrubbed_output(
    socket_path: str,
    approvals: Any,
    capfd: pytest.CaptureFixture[str],
    field: str | None,
) -> None:
    request_id = approvals.request("id-1", "Example", "", "s1", action=bw_approvals.RUN)
    approvals.approve(request_id, bw_approvals.ALWAYS)
    vault = FakeVault()
    arguments = dict(RUN_ARGUMENTS)
    if field is not None:
        arguments["field"] = field
    result = _run_tool(socket_path, approvals, arguments, vault)
    assert (result.isError, _text(result)) == (False, RAN)
    assert vault.secrets_asked == [("Example", field or None)]
    assert "SECRET" not in capfd.readouterr().err


def test_a_command_that_cannot_start_is_an_error(
    socket_path: str, approvals: Any
) -> None:
    request_id = approvals.request("id-1", "Example", "", "s1", action=bw_approvals.RUN)
    approvals.approve(request_id, bw_approvals.ALWAYS)
    arguments = {**RUN_ARGUMENTS, "command": "echo \0"}
    result = _run_tool(socket_path, approvals, arguments)
    assert result.isError
    assert _text(result) == "error: the command could not start"


def test_a_pending_create_sends_the_username(socket_path: str, approvals: Any) -> None:
    arguments = {"item": "New", "username": "bob@example.com"}
    result = _tool(
        socket_path,
        FakeFill(),
        approvals,
        {"chief/thread": "s1"},
        "vault_create_login",
        arguments,
        write=FailingWrite(),
    )
    assert not result.isError, _text(result)
    request_id = _text(result).rpartition(" ")[2]
    assert approvals.get(request_id).username == "bob@example.com"


def test_a_half_done_rotate_is_an_error(socket_path: str, approvals: Any) -> None:
    request_id = approvals.request(
        "id-1", "Example", "https://example.com", "s1", bw_approvals.ROTATE
    )
    approvals.approve(request_id, bw_approvals.ALWAYS)
    result = _tool(
        socket_path,
        FakeFill(),
        approvals,
        {"chief/thread": "s1"},
        "vault_rotate",
        write=FailingWrite(),
    )
    assert result.isError
    assert _text(result).startswith("error: vault updated, site not changed")
