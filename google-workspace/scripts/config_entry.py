#!/usr/bin/env python3
"""Wire google-workspace's two servers into config.yaml without moving tokens.

The running servers come from ``config.yaml``'s ``mcp_servers``; the manifest is
only the declaration. A live install may already carry a hand-edited entry whose
env says where its tokens live, so this only ever *adds*: the main server entry
is left alone when present, and the login server is pointed at the token dir and
client file the main entry already uses. ``${repo}`` in the manifest's env is the
repo root; paths are written absolute so the server's cwd cannot matter.

    uv run python data/packages/google-workspace/scripts/config_entry.py show
    uv run python data/packages/google-workspace/scripts/config_entry.py merge

Run from the chief repo root (the cloned package, where it finds manifest.yaml,
is the script path) with chief's own env: it writes through core's
``chief.config.write.merge_config`` and refuses when ``config.yaml`` is absent.
"""

from __future__ import annotations

import os
import posixpath
import sys
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

MAIN, LOGIN = "google-workspace", "google-workspace-login"
_DIR_KEYS = ("WORKSPACE_MCP_CREDENTIALS_DIR", "GOOGLE_MCP_CREDENTIALS_DIR")
_CLIENT_KEYS = ("GOOGLE_CLIENT_SECRET_PATH", "GOOGLE_CLIENT_SECRETS")


class PlanError(Exception):
    """The existing entry cannot be wired safely; nothing is written."""


def desired_servers(manifest: Mapping[str, Any], repo: Path) -> dict[str, dict]:
    """The manifest's mcp_servers with ``${repo}`` expanded and ``cwd`` set."""
    out: dict[str, dict] = {}
    for name, entry in manifest["mcp_servers"].items():
        entry = dict(entry)
        env = entry.get("env")
        if env:
            entry["env"] = {
                k: str(v).replace("${repo}", str(repo)) for k, v in env.items()
            }
        out[name] = entry
    out[LOGIN]["cwd"] = str(repo)
    return out


def _env_value(entry: Mapping[str, Any], keys: tuple[str, ...]) -> str | None:
    env = entry.get("env") or {}
    return next((env[k] for k in keys if env.get(k)), None)


def _directory_arg(command: list[str]) -> str | None:
    """The value of uv's ``--directory X`` / ``--directory=X``, if any."""
    for i, part in enumerate(command):
        if part == "--directory" and i + 1 < len(command):
            return command[i + 1]
        if part.startswith("--directory="):
            return part.split("=", 1)[1]
    return None


def _base_dir(entry: Mapping[str, Any], repo: Path) -> PurePosixPath:
    """Where the entry's server resolves relative paths: the daemon's cwd (repo),
    then the entry's ``cwd``, then uv's ``--directory`` (uv resolves that against
    the process cwd). An absolute part replaces what came before it."""
    base = PurePosixPath(str(repo))
    for part in (entry.get("cwd"), _directory_arg(entry.get("command") or [])):
        if part:
            base = base / os.path.expanduser(str(part))
    return base


def _absolute(value: str, base: PurePosixPath) -> str:
    return posixpath.normpath(str(base / os.path.expanduser(value)))


def plan(
    existing: Mapping[str, Any], desired: Mapping[str, dict], repo: Path
) -> dict[str, dict]:
    """What to merge into ``mcp_servers``: only entries/keys not already there."""
    adds: dict[str, dict] = {}
    main = existing.get(MAIN)
    token_dir = desired[LOGIN]["env"][_DIR_KEYS[0]]
    client = desired[LOGIN]["env"][_CLIENT_KEYS[0]]
    if main is None:
        adds[MAIN] = desired[MAIN]
    else:
        found = _env_value(main, _DIR_KEYS)
        if found is None:
            raise PlanError(
                f"the existing {MAIN} entry sets no token directory, so its tokens "
                "live in upstream's default (~/.google_workspace_mcp/credentials); "
                "adding one would move them. Report this to the owner; do not merge."
            )
        token_dir = _absolute(found, _base_dir(main, repo))
        found_client = _env_value(main, _CLIENT_KEYS)
        if found_client is not None:
            client = _absolute(found_client, _base_dir(main, repo))
    wanted_env = {_DIR_KEYS[0]: token_dir, _CLIENT_KEYS[0]: client}
    have = existing.get(LOGIN)
    if have is None:
        adds[LOGIN] = {**desired[LOGIN], "env": wanted_env}
    else:
        have_env = have.get("env") or {}
        missing = {
            k: v
            for k, v in wanted_env.items()
            if not _env_value({"env": have_env}, _group(k))
        }
        if missing:
            adds[LOGIN] = {"env": missing}
    return adds


def _group(key: str) -> tuple[str, ...]:
    return _DIR_KEYS if key in _DIR_KEYS else _CLIENT_KEYS


def describe(existing: Mapping[str, Any], repo: Path) -> str:
    """Where tokens live, from the current config; env values other than the
    token dir and client path are never shown."""
    main = existing.get(MAIN)
    if main is None:
        return f"{MAIN}: not configured"
    dir_value = _env_value(main, _DIR_KEYS)
    if dir_value is None:
        return (
            f"{MAIN}: no env token dir — tokens live in upstream's default "
            "(~/.google_workspace_mcp/credentials)"
        )
    where = _absolute(dir_value, _base_dir(main, repo))
    base = _base_dir(main, repo)
    client = _env_value(main, _CLIENT_KEYS)
    client_note = f"; client file {_absolute(client, base)}" if client else ""
    login = "present" if LOGIN in existing else "missing"
    return f"{MAIN}: tokens in {where}{client_note}; {LOGIN}: {login}"


def main(argv: list[str]) -> int:
    import yaml

    if not argv or argv[0] not in ("show", "merge"):
        print("usage: config_entry.py show|merge [config.yaml]", file=sys.stderr)
        return 2
    path = Path(argv[1] if len(argv) > 1 else "config.yaml")
    if not path.is_file():
        print(
            f"config_entry: {path} not found — run from the chief repo root",
            file=sys.stderr,
        )
        return 1
    repo = Path.cwd()
    manifest = yaml.safe_load(
        (Path(__file__).resolve().parent.parent / "manifest.yaml").read_text()
    )
    raw = yaml.safe_load(path.read_text())
    existing = (raw or {}).get("mcp_servers") or {}
    if argv[0] == "show":
        print(describe(existing, repo))
        return 0
    try:
        adds = plan(existing, desired_servers(manifest, repo), repo)
    except PlanError as exc:
        print(f"config_entry: {exc}", file=sys.stderr)
        return 1
    if adds:
        from chief.config.write import merge_config

        merge_config({"mcp_servers": adds}, path)
    print("merged: " + (", ".join(adds) or "nothing to do"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
