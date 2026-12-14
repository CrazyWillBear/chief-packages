"""The broker's wire protocol: one newline-terminated JSON object each way.

The request side is a trust boundary — the broker holds the vault and the
caller is the agent — so it accepts exactly one shape and nothing else.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

MAX_REQUEST_BYTES = 4096
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
READ_TIMEOUT_SECONDS = 5
OPS: dict[str, frozenset[str]] = {  # op -> exactly the keys its request has
    "vault_list": frozenset({"op"}),
    "vault_fill_login": frozenset({"op", "item", "session"}),
    "vault_create_login": frozenset({"op", "item", "username", "session"}),
    "vault_rotate": frozenset({"op", "item", "session"}),
    "vault_status": frozenset({"op", "id", "session"}),
    "vault_run_with_secret": frozenset({"op", "item", "var", "command", "session"}),
}
OPTIONAL = {"vault_run_with_secret": frozenset({"field"})}
VAR_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")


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
    if not isinstance(request, dict):
        raise BadRequest("expected a JSON object")
    op = request.get("op")
    if not isinstance(op, str) or op not in OPS:
        raise BadRequest("unknown op")
    if not OPS[op] <= set(request) <= OPS[op] | OPTIONAL.get(op, frozenset()):
        raise BadRequest(f"{op} takes exactly {', '.join(sorted(OPS[op]))}")
    if not all(isinstance(v, str) and v for v in request.values()):
        raise BadRequest("every value must be a non-empty string")
    if op == "vault_run_with_secret" and not VAR_NAME.fullmatch(request["var"]):
        raise BadRequest("var must be an environment variable name")
    return request


def encode(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode() + b"\n"
