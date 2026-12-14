"""Which Chrome tab belongs to a chief session: a local query on the browser host.

The bitwarden broker (another OS user) asks over a Unix domain socket which tab
a fill goes into, so chief never names it. Not an MCP tool; the socket's file
permissions are the access control.

One request per connection: the client sends ``{"session": "<chief/thread>"}``
and a newline, the host answers ``{"target_id": "<CDP id>"}`` or
``{"error": "<text>"}`` and closes.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import stat
from collections.abc import Callable
from pathlib import Path

logger = logging.getLogger(__name__)

REQUEST_LIMIT = 4096  # bytes
READ_TIMEOUT_SECONDS = 5.0
MALFORMED = {"error": "malformed request"}

TargetOf = Callable[[str], str | None]


def answer(target_of: TargetOf, line: bytes) -> dict[str, str]:
    try:
        request = json.loads(line)
    except (ValueError, RecursionError):
        return MALFORMED
    session = request.get("session") if isinstance(request, dict) else None
    if not isinstance(session, str) or not session:
        return MALFORMED
    target_id = target_of(session)
    if target_id is None:
        return {"error": f"no browser tab for session {session}"}
    return {"target_id": target_id}


async def serve(
    path: Path, target_of: TargetOf, group: str | None = None
) -> asyncio.Server:
    """Listen on ``path``: owner-only, or also ``group`` when one is given."""

    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            try:
                line = await asyncio.wait_for(reader.readline(), READ_TIMEOUT_SECONDS)
            except (ValueError, asyncio.LimitOverrunError, TimeoutError):
                reply = MALFORMED
            else:
                reply = answer(target_of, line)
            writer.write(json.dumps(reply).encode() + b"\n")
            await writer.drain()
        except Exception:
            logger.exception("tab lookup failed")
        finally:
            writer.close()

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if not stat.S_ISSOCK(path.stat().st_mode):
            raise RuntimeError(f"{path} exists and is not a socket")
        path.unlink()  # left by a host that crashed
    # Owner-only from the moment it exists; widened below if asked.
    umask = os.umask(0o177)
    try:
        server = await asyncio.start_unix_server(handle, path, limit=REQUEST_LIMIT)
    finally:
        os.umask(umask)
    if group:
        shutil.chown(path, group=group)
        os.chmod(path, 0o660)
    else:
        os.chmod(path, 0o600)
    return server


async def lookup(path: Path, session: str) -> str:
    """Ask the host at ``path`` for ``session``'s tab (CDP target id)."""
    reader, writer = await asyncio.open_unix_connection(path)
    try:
        writer.write(json.dumps({"session": session}).encode() + b"\n")
        await writer.drain()
        reply = json.loads(await reader.readline())
    finally:
        writer.close()
    if "error" in reply:
        raise LookupError(reply["error"])
    return str(reply["target_id"])
