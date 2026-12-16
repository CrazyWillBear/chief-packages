"""The ``scope`` hook: which site the calling session's browser tab is on.

``wire`` scopes every write tool by it (``gate.always_scope``), so the owner's
"always" covers one tool on one site, and core asks again before running a
carded call, so a page that moved under its card is carded anew.

It runs in chief's daemon, so it may import only what core ships.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import urlsplit

_SCRIPTS = Path(__file__).resolve().parent / "scripts"


def _script(name: str) -> ModuleType:
    """A sibling script, loaded by path: the daemon's ``sys.path`` has neither
    it nor room for a module by so plain a name."""
    unique = f"chief_playwright_{name}"
    if unique not in sys.modules:
        spec = importlib.util.spec_from_file_location(unique, _SCRIPTS / f"{name}.py")
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[unique] = module  # dataclasses looks its module up here
        spec.loader.exec_module(module)
    return sys.modules[unique]


def site_of(url: str) -> str | None:
    """``site=<origin>`` for a web page's URL; None for anything else."""
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not host:
        return None
    if ":" in host:
        host = f"[{host}]"
    return f"site={parts.scheme}://{host}" + ("" if port is None else f":{port}")


async def tab_site(socket: Path, port: int, session: str) -> str | None:
    """The site of ``session``'s own tab, or None when it can't be told."""
    import httpx

    tab_lookup, cdp_client = _script("tab_lookup"), _script("cdp_client")
    try:
        target_id = await tab_lookup.lookup(socket, session)
        url = await cdp_client.tab_url(port, target_id)
    except (LookupError, OSError, httpx.HTTPError):
        return None
    return None if url is None else site_of(url)


def register(context: Any, hooks: Any) -> None:
    env = context.config["mcp_servers"]["playwright"].get("env") or {}
    socket = Path(env.get("TAB_SOCKET") or "data/playwright/tabs.sock")
    port = int(env.get("CDP_PORT") or 9322)

    @hooks.scope
    async def site(call: Any, ctx: Any) -> str | None:
        return await tab_site(socket, port, ctx.thread_key)
