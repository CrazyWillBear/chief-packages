"""Wire (or unwire) Exa's hosted MCP server into chief's ``config.yaml``.

``chief.config_apply`` replaces lists wholesale, which would clobber the
owner's ``gate.approved`` and ``typesafe.screen_tools``; this unions instead,
and ``unwire`` removes only what ``wire`` added.

The API key never enters config: when the ``exa_api_key`` secret exists
(``secrets/exa_api_key`` or env ``EXA_API_KEY``) the entry carries an
``x-api-key: ${secret:exa_api_key}`` header that core expands at connect time.
Without it the header is left off and the server runs anonymously. A header
pointing at a missing secret would make core drop the whole server, so the
header is only written when the secret is really there.

Usage: exa_wire.py {wire|unwire|tools} ROOT
"""

from __future__ import annotations

import copy
import os
import sys
from pathlib import Path
from typing import Any

SERVER_NAME = "exa"
BASE_URL = "https://mcp.exa.ai/mcp"
# Read-only tools. agent_run is left out on purpose: it runs long, paid
# multi-step research jobs and needs a key; opt in by editing TOOLS.
TOOLS = ("web_search_exa", "web_fetch_exa", "web_search_advanced_exa")
SECRET = "exa_api_key"
SCREEN_PATTERN = f"mcp_{SERVER_NAME}_*"
CONNECT_TIMEOUT_SECONDS = 60


def gated_name(tool: str) -> str:
    """The name core registers ``tool`` under, the one the gate decides on."""
    return f"mcp_{SERVER_NAME}_{tool}"


def gated_tools() -> list[str]:
    return [gated_name(t) for t in TOOLS]


def has_key(root: Path, environ: dict[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    if env.get(SECRET.upper(), "").strip():
        return True
    path = root / "secrets" / SECRET
    return path.is_file() and bool(path.read_text().strip())


def server_entry(with_key: bool) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "url": f"{BASE_URL}?tools={','.join(TOOLS)}",
        "timeout": CONNECT_TIMEOUT_SECONDS,
    }
    if with_key:
        entry["headers"] = {"x-api-key": f"${{secret:{SECRET}}}"}
    return entry


def _union(current: object, additions: list[str]) -> list[str]:
    merged = list(current) if isinstance(current, list) else []
    merged += [item for item in additions if item not in merged]
    return merged


def wire(config: dict[str, Any], with_key: bool) -> dict[str, Any]:
    """``config`` with the server, gate approvals, and screening wired in."""
    out = copy.deepcopy(config)
    servers = out["mcp_servers"] = out.get("mcp_servers") or {}
    servers[SERVER_NAME] = server_entry(with_key)
    gate = out["gate"] = out.get("gate") or {}
    gate["approved"] = _union(gate.get("approved"), gated_tools())
    # Only extend an explicit screen list. Absent means core's default, which
    # already screens mcp_*; writing a list would replace (narrow) it.
    typesafe = out.get("typesafe")
    if isinstance(typesafe, dict) and "screen_tools" in typesafe:
        typesafe["screen_tools"] = _union(typesafe["screen_tools"], [SCREEN_PATTERN])
    return out


def unwire(config: dict[str, Any]) -> dict[str, Any]:
    """``config`` with everything ``wire`` added removed; all else kept."""
    out = copy.deepcopy(config)
    servers = out.get("mcp_servers")
    if isinstance(servers, dict):
        servers.pop(SERVER_NAME, None)
    gate = out.get("gate")
    if isinstance(gate, dict) and isinstance(gate.get("approved"), list):
        ours = set(gated_tools())
        gate["approved"] = [t for t in gate["approved"] if t not in ours]
    typesafe = out.get("typesafe")
    if isinstance(typesafe, dict) and isinstance(typesafe.get("screen_tools"), list):
        typesafe["screen_tools"] = [
            p for p in typesafe["screen_tools"] if p != SCREEN_PATTERN
        ]
    return out


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] in ("wire", "unwire"):
        import yaml

        root = Path(argv[1]).resolve()
        path = root / "config.yaml"
        raw = yaml.safe_load(path.read_text()) if path.exists() else None
        if argv[0] == "wire":
            key = has_key(root)
            new = wire(raw or {}, key)
            print(f"exa: wired ({'API key' if key else 'anonymous, no API key'})")
        else:
            new = unwire(raw or {})
            print("exa: unwired")
        path.write_text(yaml.safe_dump(new, sort_keys=False))
        return 0
    if argv == ["tools"]:
        print("\n".join(gated_tools()))
        return 0
    print("usage: exa_wire.py {wire ROOT|unwire ROOT|tools}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
