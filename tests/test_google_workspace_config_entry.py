"""Wiring the two google-workspace servers into config.yaml without moving tokens.

A live install already has a config.yaml entry (maybe with hand-added env that
says where its tokens live). The merge may add the login server but must never
rewrite what is there.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

import config_entry as ce
import pytest
import yaml
from conftest import repo_root

REPO = Path("/srv/chief")
MANIFEST = repo_root() / "google-workspace" / "manifest.yaml"


def _desired() -> dict[str, dict[str, object]]:
    desired: dict[str, dict[str, object]] = ce.desired_servers(
        yaml.safe_load(MANIFEST.read_text()), REPO
    )
    return desired


def test_fresh_install_gets_both_entries_with_absolute_env() -> None:
    adds = ce.plan({}, _desired(), REPO)
    main, login = adds["google-workspace"], adds["google-workspace-login"]
    expected = {
        "WORKSPACE_MCP_CREDENTIALS_DIR": "/srv/chief/secrets/google_tokens",
        "GOOGLE_CLIENT_SECRET_PATH": "/srv/chief/secrets/google_workspace_credentials",
    }
    assert main["env"] == expected
    assert login["env"] == expected
    assert login["cwd"] == "/srv/chief"
    assert "${repo}" not in str(adds)


def test_existing_main_entry_is_never_rewritten() -> None:
    existing = {
        "google-workspace": {
            "command": ["uv", "run", "--directory", "data/gw/server", "workspace-mcp"],
            "env": {
                "WORKSPACE_MCP_CREDENTIALS_DIR": "/Users/chief/tokens",
                "GOOGLE_OAUTH_CLIENT_ID": "id",
                "GOOGLE_OAUTH_CLIENT_SECRET": "s",
            },
        }
    }
    adds = ce.plan(existing, _desired(), REPO)
    assert "google-workspace" not in adds
    login_env = adds["google-workspace-login"]["env"]
    assert login_env["WORKSPACE_MCP_CREDENTIALS_DIR"] == "/Users/chief/tokens"
    assert login_env["GOOGLE_CLIENT_SECRET_PATH"].endswith(
        "secrets/google_workspace_credentials"
    )


def test_relative_dir_resolves_against_the_servers_directory() -> None:
    existing = {
        "google-workspace": {
            "command": ["uv", "run", "--directory", "data/gw/server", "workspace-mcp"],
            "env": {"GOOGLE_MCP_CREDENTIALS_DIR": "../tokens"},
        }
    }
    login_env = ce.plan(existing, _desired(), REPO)["google-workspace-login"]["env"]
    assert login_env["WORKSPACE_MCP_CREDENTIALS_DIR"] == "/srv/chief/data/gw/tokens"


def test_relative_dir_resolves_against_explicit_cwd() -> None:
    existing = {
        "google-workspace": {
            "command": ["workspace-mcp"],
            "cwd": "/opt/gw",
            "env": {"WORKSPACE_MCP_CREDENTIALS_DIR": "tokens"},
        }
    }
    login_env = ce.plan(existing, _desired(), REPO)["google-workspace-login"]["env"]
    assert login_env["WORKSPACE_MCP_CREDENTIALS_DIR"] == "/opt/gw/tokens"


def test_existing_entry_without_a_token_dir_is_refused() -> None:
    """Tokens then live in upstream's home-dir default; adding a dir would move
    them. Stop and report instead."""
    existing = {"google-workspace": {"command": ["workspace-mcp"]}}
    with pytest.raises(ce.PlanError, match="default"):
        ce.plan(existing, _desired(), REPO)


def test_existing_login_entry_keeps_its_env_and_gets_only_missing_keys() -> None:
    existing = {
        "google-workspace": {
            "command": ["workspace-mcp"],
            "env": {"WORKSPACE_MCP_CREDENTIALS_DIR": "/t"},
        },
        "google-workspace-login": {"command": ["x"], "env": {"A": "1"}},
    }
    adds = ce.plan(existing, _desired(), REPO)
    assert set(adds) == {"google-workspace-login"}
    assert set(adds["google-workspace-login"]) == {"env"}  # no command/cwd rewrite
    assert "A" not in adds["google-workspace-login"]["env"]


def test_plan_is_idempotent() -> None:
    first = ce.plan({}, _desired(), REPO)
    assert ce.plan(first, _desired(), REPO) == {}


def test_show_reports_the_client_file_too() -> None:
    existing = {
        "google-workspace": {
            "command": ["x"],
            "env": {
                "WORKSPACE_MCP_CREDENTIALS_DIR": "/t",
                "GOOGLE_CLIENT_SECRET_PATH": "/c.json",
                "GOOGLE_OAUTH_CLIENT_SECRET": "never-shown",
            },
        }
    }
    out = ce.describe(existing, REPO)
    assert "/c.json" in out and "never-shown" not in out


def test_show_reports_where_tokens_live() -> None:
    existing = {
        "google-workspace": {
            "command": ["workspace-mcp"],
            "env": {"WORKSPACE_MCP_CREDENTIALS_DIR": "/Users/chief/tokens"},
        }
    }
    out = ce.describe(existing, REPO)
    assert "/Users/chief/tokens" in out
    assert "GOOGLE_OAUTH_CLIENT_SECRET" not in out  # never print env values broadly
    assert "no env" in ce.describe({"google-workspace": {"command": ["x"]}}, REPO)
    assert "not configured" in ce.describe({}, REPO)


def test_manifest_env_is_harmless_to_the_real_loader(core_available: bool) -> None:
    if not core_available:
        pytest.skip("chief core checkout not found")
    from chief.mcp_manifest import parse_mcp_servers, validate_mcp_servers

    servers = yaml.safe_load(MANIFEST.read_text())["mcp_servers"]
    assert validate_mcp_servers(MANIFEST, servers) == []
    assert {s.name for s in parse_mcp_servers(servers)} == {
        "google-workspace",
        "google-workspace-login",
    }


def _dir_of(entry: Mapping[str, object]) -> str:
    existing = {"google-workspace": entry}
    env = ce.plan(existing, _desired(), REPO)["google-workspace-login"]["env"]
    return str(env["WORKSPACE_MCP_CREDENTIALS_DIR"])


def test_tilde_is_expanded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", "/Users/chief")
    got = _dir_of(
        {"command": ["x"], "env": {"WORKSPACE_MCP_CREDENTIALS_DIR": "~/tokens"}}
    )
    assert got == "/Users/chief/tokens"


def test_cwd_and_directory_compose() -> None:
    """uv resolves --directory against the process cwd, so an absolute cwd must
    not drop it, and a relative one hangs off the repo."""
    cmd = ["uv", "run", "--directory", "srv", "workspace-mcp"]
    env = {"WORKSPACE_MCP_CREDENTIALS_DIR": "t"}
    assert _dir_of({"command": cmd, "cwd": "/opt/gw", "env": env}) == "/opt/gw/srv/t"
    assert _dir_of({"command": cmd, "cwd": "sub", "env": env}) == "/srv/chief/sub/srv/t"


def test_directory_equals_form_and_absolute_directory() -> None:
    env = {"WORKSPACE_MCP_CREDENTIALS_DIR": "t"}
    eq = {"command": ["uv", "run", "--directory=srv", "x"], "env": env}
    assert _dir_of(eq) == "/srv/chief/srv/t"
    absolute = {"command": ["uv", "run", "--directory", "/abs/srv", "x"], "env": env}
    assert _dir_of(absolute) == "/abs/srv/t"


def test_missing_config_is_refused_not_created(tmp_path: Path) -> None:
    target = tmp_path / "config.yaml"
    assert ce.main(["merge", str(target)]) == 1
    assert ce.main(["show", str(target)]) == 1
    assert not target.exists()
