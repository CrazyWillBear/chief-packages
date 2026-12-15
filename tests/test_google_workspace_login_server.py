"""The daemon-side Google login: a stdio MCP server wrapping oauth_consent.

The daemon spawns it outside the shell sandbox, so it can read the client
secret and write tokens under ``secrets/``; the model only ever sees status
text. The tools take the account and the pasted redirect, never a path or the
token endpoint.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import login_server as ls
import oauth_consent as oc
import pytest
from test_google_workspace_oauth import (  # noqa: F401  (fixture import)
    GRANTED_EMAIL,
    token_endpoint,
)

SECRET = "shh-secret-value"


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    client = tmp_path / "client.json"
    client.write_text(
        json.dumps(
            {
                "installed": {
                    "client_id": "1234.apps.googleusercontent.com",
                    "client_secret": SECRET,
                    "redirect_uris": ["http://localhost"],
                }
            }
        )
    )
    return {
        "WORKSPACE_MCP_CREDENTIALS_DIR": str(tmp_path / "tokens"),
        "GOOGLE_CLIENT_SECRET_PATH": str(client),
    }


def test_settings_require_explicit_dir_and_client() -> None:
    with pytest.raises(ls.LoginConfigError, match="WORKSPACE_MCP_CREDENTIALS_DIR"):
        ls.settings_from_env({"GOOGLE_CLIENT_SECRET_PATH": "/x"})
    with pytest.raises(ls.LoginConfigError, match="GOOGLE_CLIENT_SECRET_PATH"):
        ls.settings_from_env({"WORKSPACE_MCP_CREDENTIALS_DIR": "/x"})


def test_settings_accept_legacy_names() -> None:
    s = ls.settings_from_env(
        {"GOOGLE_MCP_CREDENTIALS_DIR": "/t", "GOOGLE_CLIENT_SECRETS": "/c.json"}
    )
    assert (s.credentials_dir, s.client_path) == (Path("/t"), Path("/c.json"))


def test_start_returns_consent_url_without_the_client_secret(
    env: dict[str, str],
) -> None:
    out = ls.login_start("Owner@Company.com", ls.settings_from_env(env))
    assert out.startswith("https://accounts.google.com/")
    assert SECRET not in out
    # the session state lands in the configured dir, where complete finds it
    assert oc.pending_state_path(
        "owner@company.com", env["WORKSPACE_MCP_CREDENTIALS_DIR"]
    ).exists()


def test_complete_stores_token_and_reports_only_status(
    env: dict[str, str],
    token_endpoint: str,  # noqa: F811
) -> None:
    settings = ls.settings_from_env(env)
    url = ls.login_start(GRANTED_EMAIL, settings)
    state = _state(url)
    out = ls.login_complete(
        GRANTED_EMAIL,
        f"http://localhost/?state={state}&code=good",
        settings,
        token_endpoint=token_endpoint,
    )
    assert GRANTED_EMAIL in out
    for leaked in ("ya29.access", "1//refresh", SECRET):
        assert leaked not in out
    stored = oc.load_credential(
        GRANTED_EMAIL, credentials_dir=env["WORKSPACE_MCP_CREDENTIALS_DIR"]
    )
    assert stored["refresh_token"] == "1//refresh"


def test_complete_failure_is_an_error_without_secrets(
    env: dict[str, str],
    token_endpoint: str,  # noqa: F811
) -> None:
    settings = ls.settings_from_env(env)
    url = ls.login_start(GRANTED_EMAIL, settings)
    with pytest.raises(ls.LoginError) as exc:
        ls.login_complete(
            GRANTED_EMAIL,
            f"http://localhost/?state={_state(url)}&code=bad-code",
            settings,
            token_endpoint=token_endpoint,
        )
    assert SECRET not in str(exc.value)


def test_complete_rejects_forged_state(env: dict[str, str]) -> None:
    settings = ls.settings_from_env(env)
    ls.login_start(GRANTED_EMAIL, settings)
    with pytest.raises(ls.LoginError):
        ls.login_complete(
            GRANTED_EMAIL, "http://localhost/?state=forged&code=x", settings
        )


def test_server_exposes_two_tools_without_path_or_endpoint_params(
    env: dict[str, str],
) -> None:
    server = ls.build_server(env)
    tools = {t.name: t for t in asyncio.run(server.list_tools())}
    assert set(tools) == {"google_login_start", "google_login_complete"}
    for tool in tools.values():
        props = set(tool.inputSchema["properties"])
        assert props <= {"account", "redirect"}


def _state(url: str) -> str:
    state = oc.extract_state(url)
    assert state
    return str(state)


def test_build_server_uses_standalone_fastmcp_when_mcp_2_lacks_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The pinned upstream moved to mcp 2.x, where mcp.server.fastmcp is gone
    # but the standalone fastmcp package (an upstream dependency) remains.
    import sys
    import types

    made: list[str] = []

    class FakeFastMCP:
        def __init__(self, name: str) -> None:
            made.append(name)

        def tool(self):  # type: ignore[no-untyped-def]
            return lambda fn: fn

    standalone = types.ModuleType("fastmcp")
    standalone.FastMCP = FakeFastMCP  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fastmcp", standalone)
    monkeypatch.setitem(sys.modules, "mcp.server.fastmcp", None)  # import fails
    ls.build_server({})
    assert made == ["google-workspace-login"]
