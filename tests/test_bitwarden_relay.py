"""The MCP relay: what chief sees, driven by a real client against a real
broker socket (only the vault behind it is fake)."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
from collections.abc import Iterator
from typing import Any

import bw_broker
import bw_match
import bw_relay
import bw_vault
import pytest
from mcp import types
from mcp.shared.memory import create_connected_server_and_client_session

ITEMS = [{"name": "Example", "sites": ["https://example.com"], "username": "alice"}]


LOGIN = bw_vault.Login(
    "Example", "alice", "pw-SECRET", (bw_match.ItemUri("https://example.com"),)
)


class FakeVault:
    async def list_items(self) -> list[dict[str, Any]]:
        return ITEMS

    async def login(self, name: str) -> Any:
        return LOGIN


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


def test_the_tools_are_vault_list_and_vault_fill_login() -> None:
    async def go() -> list[str]:
        server = bw_relay.build_server("/nowhere")
        async with create_connected_server_and_client_session(server) as client:
            return [t.name for t in (await client.list_tools()).tools]

    assert asyncio.run(go()) == ["vault_list", "vault_fill_login"]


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


def _fill(
    path: str, fill: FakeFill, meta: dict[str, Any] | None
) -> types.CallToolResult:
    async def go() -> types.CallToolResult:
        broker = await bw_broker.serve(path, os.getuid(), FakeVault(), fill)
        try:
            server = bw_relay.build_server(path)
            async with create_connected_server_and_client_session(server) as client:
                return await client.call_tool(
                    "vault_fill_login", {"item": "Example"}, meta=meta
                )
        finally:
            broker.close()

    return asyncio.run(go())


def test_a_fill_goes_to_the_calling_session(socket_path: str) -> None:
    fill = FakeFill()
    result = _fill(socket_path, fill, {"chief/thread": "s1"})
    assert not result.isError, _text(result)
    assert _text(result) == "logged_in"
    assert fill.calls == [("s1", LOGIN)]


@pytest.mark.parametrize("meta", [None, {"chief/thread": ""}])
def test_a_fill_without_a_session_is_refused(
    socket_path: str, meta: dict[str, Any] | None
) -> None:
    fill = FakeFill()
    result = _fill(socket_path, fill, meta)
    assert result.isError
    assert "session" in _text(result)
    assert fill.calls == []
