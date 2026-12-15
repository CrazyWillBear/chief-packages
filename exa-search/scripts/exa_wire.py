"""Wire (or unwire) Exa's hosted MCP server into chief's ``config.yaml``.

``chief.config_apply`` replaces lists wholesale, which would clobber the
owner's ``gate.approved`` and ``typesafe.screen_tools``; this unions instead,
and ``unwire`` removes only what ``wire`` added.

The API key never enters config, and wiring never looks for it: chief's shell
runs in a sandbox that cannot read ``secrets/`` (macOS denies the read; Linux
shows an empty directory), so a presence check would be wrong or fail. ``wire
ROOT --key`` writes an ``x-api-key: ${secret:exa_api_key}`` header that the daemon
expands at connect time; plain ``wire ROOT`` leaves it off and the server runs
anonymously. The owner chooses ``--key`` after writing ``secrets/exa_api_key``
themselves. A header naming a missing secret makes core skip the whole server
and log why (the daemon-side report), so check the log if Exa is absent after
``--key``.

``wire`` merges into an existing ``mcp_servers.exa`` entry: it manages ``url``
and the ``x-api-key`` header, sets ``timeout`` only when absent, and keeps any
other field the owner added. Config is rewritten with ``yaml.safe_dump``, so
YAML comments in ``config.yaml`` are not preserved.

Usage: exa_wire.py {wire ROOT [--key]|unwire ROOT|tools}
"""

from __future__ import annotations

import copy
import os
import sys
import tempfile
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
    current = servers.get(SERVER_NAME)
    entry = dict(current) if isinstance(current, dict) else {}
    managed = server_entry(with_key)
    entry["url"] = managed["url"]
    entry.setdefault("timeout", managed["timeout"])
    headers = entry.get("headers")
    headers = dict(headers) if isinstance(headers, dict) else {}
    headers.pop("x-api-key", None)
    headers.update(managed.get("headers", {}))
    if headers:
        entry["headers"] = headers
    else:
        entry.pop("headers", None)
    servers[SERVER_NAME] = entry
    gate = out["gate"] = out.get("gate") or {}
    gate["approved"] = _union(gate.get("approved"), gated_tools())
    # Only extend an explicit screen list. Absent means core's default, which
    # already screens mcp_*; writing a list would replace (narrow) it.
    typesafe = out.get("typesafe")
    if isinstance(typesafe, dict) and "screen_tools" in typesafe:
        typesafe["screen_tools"] = _union(typesafe["screen_tools"], [SCREEN_PATTERN])
    return out


def unwire(config: dict[str, Any]) -> dict[str, Any]:
    """``config`` with everything ``wire`` added removed; all else kept.

    Containers left empty (``mcp_servers``, ``gate.approved``, ``gate``) are
    dropped: core reads absent and empty the same. ``screen_tools`` is never
    dropped, since an absent list means core's default, not "screen nothing".
    Exa tools the owner approved before install are removed too.
    """
    out = copy.deepcopy(config)
    servers = out.get("mcp_servers")
    if isinstance(servers, dict):
        servers.pop(SERVER_NAME, None)
        if not servers:
            del out["mcp_servers"]
    gate = out.get("gate")
    if isinstance(gate, dict) and isinstance(gate.get("approved"), list):
        ours = set(gated_tools())
        gate["approved"] = [t for t in gate["approved"] if t not in ours]
        if not gate["approved"]:
            del gate["approved"]
        if not gate:
            del out["gate"]
    typesafe = out.get("typesafe")
    if isinstance(typesafe, dict) and isinstance(typesafe.get("screen_tools"), list):
        typesafe["screen_tools"] = [
            p for p in typesafe["screen_tools"] if p != SCREEN_PATTERN
        ]
    return out


def _write_atomic(path: Path, text: str) -> None:
    """Write via a temp file in the same dir so a crash never half-writes."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def main(argv: list[str]) -> int:
    flags = [a for a in argv[2:] if a.startswith("-")]
    with_key = argv[:1] == ["wire"] and flags == ["--key"]
    plain = len(argv) == 2 or (argv[:1] == ["wire"] and len(argv) == 3 and with_key)
    if plain and argv[0] in ("wire", "unwire"):
        import yaml

        root = Path(argv[1]).resolve()
        path = root / "config.yaml"
        if argv[0] == "unwire" and not path.exists():
            print("exa: no config.yaml, nothing to unwire")
            return 0
        raw = yaml.safe_load(path.read_text()) if path.exists() else None
        if argv[0] == "wire":
            new = wire(raw or {}, with_key)
            print(f"exa: wired ({'API key' if with_key else 'anonymous, no API key'})")
        else:
            new = unwire(raw or {})
            print("exa: unwired")
        _write_atomic(path, yaml.safe_dump(new, sort_keys=False))
        return 0
    if argv == ["tools"]:
        print("\n".join(gated_tools()))
        return 0
    print("usage: exa_wire.py {wire ROOT [--key]|unwire ROOT|tools}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
