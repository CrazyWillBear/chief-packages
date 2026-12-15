#!/usr/bin/env python3
"""bitwarden: the MCP server chief talks to.

It makes no decisions: each tool call is one request to the broker's socket
(``BW_BROKER_SOCKET``), and the broker decides what comes back. It holds a secret
only when the broker answers an approved run: it runs the command as chief and
returns the scrubbed output (``bw_run``). A fill, a run, a new login, a password
change and their status also name the calling chief session (the ``chief/thread``
request meta). stdout belongs to the MCP protocol.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
from typing import Any

import bw_run
from bw_protocol import MAX_RESPONSE_BYTES, encode
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

# Outlasts the broker's slowest answer: a password change whose 15 ``bw`` calls
# and 3 browser steps each run to their timeout, about 18 minutes, so its recovery
# message still reaches chief. ponytail: time spent queued behind another
# request's ``bw`` calls is not counted; raise this if that ever bites.
TIMEOUT_SECONDS = 1200

VAULT_LIST_TOOL = types.Tool(
    name="vault_list",
    description=(
        "List the logins shared to chief: item name, sites, username. "
        "Never returns passwords or other secret values."
    ),
    inputSchema={"type": "object", "properties": {}},
)
VAULT_FILL_LOGIN_TOOL = types.Tool(
    name="vault_fill_login",
    description=(
        "Log in on the page open in this session's browser tab with a shared "
        "login. The broker checks the page's site against the item's sites, "
        "fills username and password and submits, or signs in with the item's "
        "passkey, all in one step. Returns "
        "logged_in, needs_code (type the 2FA code into the page), push_prompt "
        "(tell the owner to approve), or an error. Unless the owner has chosen "
        "'always' for the item it returns pending first, with a link: send the "
        "owner that link, and once they approve call vault_status with the id. "
        "Never returns the password."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "item": {
                "type": "string",
                "description": "the item name as vault_list shows it",
            }
        },
        "required": ["item"],
    },
)
_APPROVAL = (
    "Unless the owner has chosen 'always' for this it returns pending first, with "
    "a link: send the owner that link, and once they approve call vault_status "
    "with the id. Never returns a password. "
)
_HALF_DONE = (
    "An error starting with 'vault updated, site not changed' must be passed on "
    "to the owner, with its recovery steps."
)
VAULT_CREATE_LOGIN_TOOL = types.Tool(
    name="vault_create_login",
    description=(
        "Sign up on the page open in this session's browser tab. The broker makes "
        "a new password, saves a login for this site to the shared collection, "
        "then fills the sign-up form and submits. Returns created, or an error. "
        + _APPROVAL
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "item": {
                "type": "string",
                "description": "a name for the new item, not yet in vault_list",
            },
            "username": {
                "type": "string",
                "description": "the username or email address to sign up with",
            },
        },
        "required": ["item", "username"],
    },
)
VAULT_ROTATE_TOOL = types.Tool(
    name="vault_rotate",
    description=(
        "Change a shared login's password on the change-password page open in this "
        "session's browser tab. The broker makes a new password, saves it to the "
        "vault first (the old one stays in the item's password history), then "
        "fills the form and submits. Returns rotated, or an error. After a change "
        "that did not finish, the owner must approve the next one, even under "
        "'always'. " + _APPROVAL + _HALF_DONE
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "item": {
                "type": "string",
                "description": "the item name as vault_list shows it",
            }
        },
        "required": ["item"],
    },
)
VAULT_STATUS_TOOL = types.Tool(
    name="vault_status",
    description=(
        "Follow up a pending vault_fill_login, vault_run_with_secret, "
        "vault_create_login or vault_rotate. Once the owner has approved, this does "
        "it in this session's current tab, or runs the approved command, and "
        "returns what that tool would. An approval can be used once. " + _HALF_DONE
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "id": {"type": "string", "description": "the id from the pending reply"}
        },
        "required": ["id"],
    },
)
VAULT_RUN_WITH_SECRET_TOOL = types.Tool(
    name="vault_run_with_secret",
    description=(
        "Run a shell command with a shared login's secret in an environment "
        "variable: its password, or a hidden custom field named by 'field'. The "
        "command refers to it as $VAR. Returns the exit code, stdout and stderr "
        "with the literal value replaced by [redacted]; encoded or split output "
        "gets through, so do not print or transform it. Unless the owner has "
        "chosen 'always' for running commands with the item it returns pending "
        "first, with a link: send the owner that link, and once they approve call "
        "vault_status with the id. The command is killed after 120 s, and output "
        "is capped at 32 KiB per stream."
    ),
    inputSchema={
        "type": "object",
        "properties": {
            "item": {
                "type": "string",
                "description": "the item name as vault_list shows it",
            },
            "var": {"type": "string", "description": "environment variable to set"},
            "command": {"type": "string", "description": "run by /bin/sh -c"},
            "field": {
                "type": "string",
                "description": "a hidden custom field, instead of the password",
            },
        },
        "required": ["item", "var", "command"],
    },
)
# tool -> the arguments it passes on, beside the calling session
SESSION_TOOLS: dict[str, tuple[str, ...]] = {
    VAULT_FILL_LOGIN_TOOL.name: ("item",),
    VAULT_CREATE_LOGIN_TOOL.name: ("item", "username"),
    VAULT_ROTATE_TOOL.name: ("item",),
    VAULT_STATUS_TOOL.name: ("id",),
    VAULT_RUN_WITH_SECRET_TOOL.name: ("item", "var", "command"),
}
PENDING = (
    "pending: ask the owner to approve at {link}, then call vault_status with id {id}"
)
NO_SESSION = (
    "error: {name} needs the calling chief session (set "
    "session_context: true on the bitwarden server)"
)
NO_BROKER = "error: the bitwarden broker is not running (no socket at {path})"
NO_ANSWER = "error: the bitwarden broker did not answer"
NO_SOCKET = "error: BW_BROKER_SOCKET is not set"
NOT_STARTED = "error: the command could not start"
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
    tools = [
        VAULT_LIST_TOOL,
        VAULT_FILL_LOGIN_TOOL,
        VAULT_CREATE_LOGIN_TOOL,
        VAULT_ROTATE_TOOL,
        VAULT_STATUS_TOOL,
        VAULT_RUN_WITH_SECRET_TOOL,
    ]

    def calling_thread() -> str | None:
        meta = server.request_context.meta
        extra = (meta.model_extra if meta is not None else None) or {}
        return str(extra.get("chief/thread") or "") or None

    @server.list_tools()
    async def _list_tools() -> list[types.Tool]:
        return tools

    @server.call_tool(validate_input=False)
    async def _call_tool(
        name: str, arguments: dict[str, Any] | None
    ) -> types.CallToolResult:
        if name not in {tool.name for tool in tools}:
            return _result(UNKNOWN_TOOL.format(name=name), is_error=True)
        if socket_path is None:
            return _result(NO_SOCKET, is_error=True)
        request = {"op": name}
        keys = SESSION_TOOLS.get(name)
        if keys is not None:
            thread = calling_thread()
            if thread is None:  # never guess whose tab to fill
                return _result(NO_SESSION.format(name=name), is_error=True)
            given = arguments or {}
            request.update({key: str(given.get(key, "")) for key in keys})
            if name == VAULT_RUN_WITH_SECRET_TOOL.name and given.get("field"):
                request["field"] = str(given["field"])
            request["session"] = thread
        reply = await relay(socket_path, request)
        if reply.get("ok") is not True:
            return _result(str(reply.get("error", NO_ANSWER)), is_error=True)
        if reply.get("status") == "pending":
            return _result(PENDING.format(link=reply["link"], id=reply["id"]))
        if reply.get("status") == "run":
            try:
                outcome = await bw_run.run(
                    reply["command"], reply["var"], reply["value"]
                )
            except (OSError, ValueError):  # its text could hold the value
                return _result(NOT_STARTED, is_error=True)
            return _result(outcome)
        if keys is not None:
            return _result(str(reply["status"]))
        return _result(json.dumps({"items": reply["items"]}))

    return server


async def main() -> None:
    server = build_server(os.environ.get("BW_BROKER_SOCKET"))
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
