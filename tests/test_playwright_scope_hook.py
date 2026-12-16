"""The playwright package's ``scope`` hook: a ❤️ on a write tool covers one site.

The hook is loaded from the manifest the way core's loader does it and asks a
real tab-lookup socket and a fake DevTools ``/json/list``; the gate is core's.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import tempfile
import threading
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import playwright_tools
import pytest
import tab_lookup
import yaml
from conftest import repo_root

PACKAGE = repo_root() / "playwright"
CLICK = playwright_tools.gated_name("browser_click")
SITE_A = "https://a.example/inbox?q=1"
SITE_B = "https://b.example/"


@dataclass
class Chrome:
    """One session's tab, its URL the test's to move."""

    url: str
    port: int = 0


@pytest.fixture
def chrome() -> Iterator[Chrome]:
    state = Chrome(SITE_A)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            tabs = [{"id": "T1", "type": "page", "url": state.url}]
            body = json.dumps(tabs if self.path == "/json/list" else []).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state.port = server.server_address[1]
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def sock() -> Iterator[Path]:
    # Not tmp_path: it can exceed the 104/108-byte limit on socket paths.
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        yield Path(tmp) / "tabs.sock"


def _config(sock: Path, port: int) -> dict[str, Any]:
    host = playwright_tools.Host(Path("/n/bin"), Path("/r/.venv/bin/python"), "b")
    config: dict[str, Any] = playwright_tools.wire({}, Path("/r"), host)
    env = config["mcp_servers"]["playwright"]["env"]
    env["TAB_SOCKET"] = str(sock)
    env["CDP_PORT"] = str(port)
    return config


def _load(config: dict[str, Any]) -> Any:
    """The package's scope hook, registered as core's loader registers it: the
    module and entry point its manifest names, and only its ``config_keys``."""
    from chief.hooks.registry import HookRegistry, PackageHookRegistrar

    manifest = yaml.safe_load((PACKAGE / "manifest.yaml").read_text())
    spec = importlib.util.spec_from_file_location(
        "chief_hook_playwright", PACKAGE / manifest["hooks"]["module"]
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    context = SimpleNamespace(
        config={k: config[k] for k in manifest["config_keys"] if k in config}
    )
    registry = HookRegistry()
    register = getattr(module, manifest["hooks"]["register"])
    register(context, PackageHookRegistrar(registry, "playwright"))
    hook = registry.scope("playwright")
    assert hook is not None
    return hook


def _served(sock: Path, scenario: Callable[[], Awaitable[Any]]) -> Any:
    async def go() -> Any:
        lookups = await tab_lookup.serve(sock, {"cli:t": "T1", "cli:gone": "T9"}.get)
        try:
            return await scenario()
        finally:
            await lookups.close()

    return asyncio.run(go())


def _ask(hook: Any, session: str) -> Awaitable[str | None]:
    answer: Awaitable[str | None] = hook(None, SimpleNamespace(thread_key=session))
    return answer


@pytest.mark.parametrize(
    ("url", "scope"),
    [
        (SITE_A, "site=https://a.example"),
        ("https://A.Example:443/x", "site=https://a.example:443"),
        ("http://user:pw@127.0.0.1:8080/x#y", "site=http://127.0.0.1:8080"),
        ("http://[::1]:8080/", "site=http://[::1]:8080"),
    ],
)
def test_the_hook_answers_the_sessions_tab_site(
    url: str,
    scope: str,
    core_available: bool,
    chrome: Chrome,
    sock: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not core_available:
        pytest.skip("needs a chief core checkout")
    # The daemon runs the hook, and core does not ship websockets.
    for name in [n for n in sys.modules if n.startswith("chief_playwright_")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "websockets", None)
    hook = _load(_config(sock, chrome.port))
    chrome.url = url

    assert _served(sock, lambda: _ask(hook, "cli:t")) == scope


@pytest.mark.parametrize(
    ("session", "url"),
    [
        ("cli:nobody", SITE_A),  # no tab for the session
        ("cli:gone", SITE_A),  # its tab is no longer in Chrome
        ("cli:t", "about:blank"),
        ("cli:t", "file:///etc/passwd"),
        ("cli:t", "data:text/html,hi"),
        ("cli:t", "https://a.example:notaport/"),
    ],
)
def test_no_tab_or_a_non_web_page_gives_no_scope(
    session: str, url: str, core_available: bool, chrome: Chrome, sock: Path
) -> None:
    if not core_available:
        pytest.skip("needs a chief core checkout")
    hook = _load(_config(sock, chrome.port))
    chrome.url = url

    assert _served(sock, lambda: _ask(hook, session)) is None


def test_no_browser_host_gives_no_scope(
    core_available: bool, chrome: Chrome, sock: Path
) -> None:
    if not core_available:
        pytest.skip("needs a chief core checkout")
    hook = _load(_config(sock, chrome.port))

    async def nobody() -> str | None:
        return await _ask(hook, "cli:t")

    assert asyncio.run(nobody()) is None


def _gated(config: dict[str, Any], tmp_path: Path) -> Any:
    import chief_gate

    async def click(**_: object) -> str:
        return "clicked"

    return chief_gate.gate_from_config(
        config, {CLICK: click}, tmp_path, scope=("playwright", _load(config))
    )


def test_a_heart_on_site_a_allows_a_and_cards_b(
    core_available: bool, chrome: Chrome, sock: Path, tmp_path: Path
) -> None:
    if not core_available:
        pytest.skip("needs a chief core checkout")
    from chief.gate_text import pending_text

    box = _gated(_config(sock, chrome.port), tmp_path)

    async def scenario() -> None:
        assert await box.call(CLICK, ref="e1") == pending_text(1)
        assert "clicked" in await box.settle()
        assert box.promoted == [f"{CLICK}(site=https://a.example)"]
        assert await box.call(CLICK, ref="e2") == "clicked"
        chrome.url = SITE_B
        assert await box.call(CLICK, ref="e1") == pending_text(2)

    _served(sock, scenario)
    assert box.ran == [CLICK, CLICK]


def test_a_page_that_moves_under_a_card_recards(
    core_available: bool, chrome: Chrome, sock: Path, tmp_path: Path
) -> None:
    if not core_available:
        pytest.skip("needs a chief core checkout")
    box = _gated(_config(sock, chrome.port), tmp_path)

    async def scenario() -> None:
        await box.call(CLICK, ref="e1")
        chrome.url = SITE_B
        told = await box.settle()
        assert "did not run" in told

    _served(sock, scenario)
    assert box.ran == []
    assert box.promoted == []
    assert "scope:changed" in box.outcomes()
    assert len(box.questions) == 2
    assert "site=https://b.example" in box.questions[1]
