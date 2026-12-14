"""The broker's wire protocol: one newline-terminated JSON object each way.

The request side is a trust boundary — the broker holds the vault and the
caller is the agent — so it accepts exactly one shape and nothing else.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

MAX_REQUEST_BYTES = 4096
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
READ_TIMEOUT_SECONDS = 5
OPS = frozenset({"vault_list"})


class BadRequest(Exception):
    pass


async def read_request(reader: asyncio.StreamReader) -> dict[str, str]:
    """Read one request. The reader's ``limit`` must be ``MAX_REQUEST_BYTES + 1``
    so an endless line is cut off instead of buffered."""
    try:
        line = await asyncio.wait_for(reader.readline(), READ_TIMEOUT_SECONDS)
    except TimeoutError:
        raise BadRequest("timed out waiting for the request") from None
    except ValueError:  # readline's form of LimitOverrunError
        raise BadRequest("request too long") from None
    if len(line) > MAX_REQUEST_BYTES:
        raise BadRequest("request too long")
    if not line.endswith(b"\n"):
        raise BadRequest("request is not newline-terminated")
    try:
        request = json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):
        raise BadRequest("request is not UTF-8 JSON") from None
    if not isinstance(request, dict) or set(request) != {"op"}:
        raise BadRequest('expected exactly {"op": ...}')
    op = request["op"]
    if not isinstance(op, str) or op not in OPS:
        raise BadRequest("unknown op")
    return {"op": op}


def encode(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode() + b"\n"
