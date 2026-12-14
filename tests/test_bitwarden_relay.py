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
import bw_relay
import pytest
from mcp import types
from mcp.shared.memory import create_connected_server_and_client_session

ITEMS = [{"name": "Example", "sites": ["https://example.com"], "username": "alice"}]


class FakeVault:
    async def list_items(self) -> list[dict[str, Any]]:
        return ITEMS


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


def test_the_only_tool_is_vault_list() -> None:
    async def go() -> list[str]:
        server = bw_relay.build_server("/nowhere")
        async with create_connected_server_and_client_session(server) as client:
            return [t.name for t in (await client.list_tools()).tools]

    assert asyncio.run(go()) == ["vault_list"]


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
