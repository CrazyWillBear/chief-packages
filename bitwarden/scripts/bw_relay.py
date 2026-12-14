#!/usr/bin/env python3
"""bitwarden: the MCP server chief talks to.

It holds no secrets and makes no decisions: each tool call is one request to the
broker's socket (``BW_BROKER_SOCKET``), and the broker decides what comes back.
stdout belongs to the MCP protocol.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
from typing import Any

from bw_protocol import MAX_RESPONSE_BYTES, encode
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

TIMEOUT_SECONDS = 90  # longer than the broker's own wait on ``bw``

VAULT_LIST_TOOL = types.Tool(
    name="vault_list",
    description=(
        "List the logins shared to chief: item name, sites, username. "
        "Never returns passwords or other secret values."
    ),
    inputSchema={"type": "object", "properties": {}},
)
NO_BROKER = "error: the bitwarden broker is not running (no socket at {path})"
NO_ANSWER = "error: the bitwarden broker did not answer"
NO_SOCKET = "error: BW_BROKER_SOCKET is not set"
UNKNOWN_TOOL = "error: unknown tool {name}"


async def _exchange(socket_path: str, payload: bytes) -> bytes:
    # A raw socket, not streams: a broker that refuses us closes without reading,
    # and streams drop its answer when our write then fails.
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.setblocking(False)
        await loop.sock_connect(sock, socket_path)
        try:
            await loop.sock_sendall(sock, payload)
        except (BrokenPipeError, ConnectionResetError):
            pass
        reply = bytearray()
        while not reply.endswith(b"\n") and len(reply) <= MAX_RESPONSE_BYTES:
            chunk = await loop.sock_recv(sock, 65536)
            if not chunk:
                break
            reply += chunk
    return bytes(reply)


async def relay(socket_path: str, request: dict[str, str]) -> dict[str, Any]:
    """The broker's reply to ``request``, or an ``ok: false`` of our own."""
    try:
        async with asyncio.timeout(TIMEOUT_SECONDS):
            line = await _exchange(socket_path, encode(request))
        if len(line) > MAX_RESPONSE_BYTES or not line.endswith(b"\n"):
            raise ValueError("truncated or oversized reply")
        reply: dict[str, Any] = json.loads(line)
    except (FileNotFoundError, ConnectionRefusedError):
        return {"ok": False, "error": NO_BROKER.format(path=socket_path)}
    except (OSError, ValueError):  # TimeoutError is an OSError
        return {"ok": False, "error": NO_ANSWER}
    return reply


def _result(text: str, is_error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)], isError=is_error
    )


def build_server(socket_path: str | None) -> Server[Any, Any]:
    server: Server[Any, Any] = Server("bitwarden")

    @server.list_tools()
    async def _list_tools() -> list[types.Tool]:
        return [VAULT_LIST_TOOL]

    @server.call_tool(validate_input=False)
    async def _call_tool(
        name: str, arguments: dict[str, Any] | None
    ) -> types.CallToolResult:
        if name != VAULT_LIST_TOOL.name:
            return _result(UNKNOWN_TOOL.format(name=name), is_error=True)
        if socket_path is None:
            return _result(NO_SOCKET, is_error=True)
        reply = await relay(socket_path, {"op": "vault_list"})
        if reply.get("ok") is True:
            return _result(json.dumps({"items": reply["items"]}))
        return _result(str(reply.get("error", NO_ANSWER)), is_error=True)

    return server


async def main() -> None:
    server = build_server(os.environ.get("BW_BROKER_SOCKET"))
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
