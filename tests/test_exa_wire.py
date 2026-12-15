"""exa-search's config wiring: unions lists, gates the key header, unwires cleanly."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "exa-search" / "scripts"))

import exa_wire  # noqa: E402


def _config() -> dict[str, Any]:
    return {
        "mcp_servers": {"other": {"url": "https://example.com/mcp"}},
        "gate": {"approved": ["send_msg"], "never": ["x"]},
        "typesafe": {"screen_tools": ["mcp_playwright_*"]},
    }


def test_wire_without_key_has_no_header() -> None:
    out = exa_wire.wire(_config(), with_key=False)
    entry = out["mcp_servers"]["exa"]
    assert entry["url"].startswith("https://mcp.exa.ai/mcp?tools=")
    assert "headers" not in entry
    assert out["mcp_servers"]["other"] == {"url": "https://example.com/mcp"}


def test_wire_with_key_uses_secret_reference_not_value() -> None:
    entry = exa_wire.wire(_config(), with_key=True)["mcp_servers"]["exa"]
    assert entry["headers"] == {"x-api-key": "${secret:exa_api_key}"}


def test_wire_unions_gate_and_screening() -> None:
    out = exa_wire.wire(_config(), with_key=False)
    assert out["gate"]["approved"][0] == "send_msg"
    assert set(exa_wire.gated_tools()) <= set(out["gate"]["approved"])
    assert out["gate"]["never"] == ["x"]
    assert out["typesafe"]["screen_tools"] == ["mcp_playwright_*", "mcp_exa_*"]


def test_wire_is_idempotent() -> None:
    once = exa_wire.wire(_config(), with_key=False)
    assert exa_wire.wire(once, with_key=False) == once


def test_wire_leaves_absent_screen_list_absent() -> None:
    config = _config()
    del config["typesafe"]
    assert "typesafe" not in exa_wire.wire(config, with_key=False)


def test_unwire_restores_original() -> None:
    original = _config()
    assert exa_wire.unwire(exa_wire.wire(original, with_key=True)) == original


def _run_wire(tmp_path: Path, *flags: str) -> dict[str, Any]:
    (tmp_path / "config.yaml").write_text("{}\n")
    assert exa_wire.main(["wire", str(tmp_path), *flags]) == 0
    loaded = yaml.safe_load((tmp_path / "config.yaml").read_text())
    assert isinstance(loaded, dict)
    return loaded


def test_wiring_never_looks_at_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The shell is sandboxed away from secrets/, so wiring cannot know whether
    the key exists: the owner says so with --key, whatever secrets/ holds."""
    assert not hasattr(exa_wire, "has_key")
    monkeypatch.setenv("EXA_API_KEY", "k")
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "exa_api_key").write_text("k\n")
    entry = _run_wire(tmp_path)["mcp_servers"]["exa"]
    assert "headers" not in entry  # present key, no --key: still anonymous


def test_key_flag_wires_the_secret_reference_without_a_secrets_dir(
    tmp_path: Path,
) -> None:
    entry = _run_wire(tmp_path, "--key")["mcp_servers"]["exa"]
    assert entry["headers"] == {"x-api-key": "${secret:exa_api_key}"}


def test_gated_names_match_core_prefix() -> None:
    assert all(t.startswith("mcp_exa_") for t in exa_wire.gated_tools())


def test_wire_keeps_owner_fields_on_existing_entry() -> None:
    config = _config()
    config["mcp_servers"]["exa"] = {
        "url": "https://old.example/mcp",
        "timeout": 120,
        "opt_in": True,
        "headers": {"x-trace": "1"},
    }
    entry = exa_wire.wire(config, with_key=False)["mcp_servers"]["exa"]
    assert entry["url"].startswith("https://mcp.exa.ai/mcp?tools=")
    assert entry["timeout"] == 120
    assert entry["opt_in"] is True
    assert entry["headers"] == {"x-trace": "1"}


def test_rewire_toggles_key_header() -> None:
    keyed = exa_wire.wire(_config(), with_key=True)
    assert "headers" in keyed["mcp_servers"]["exa"]
    unkeyed = exa_wire.wire(keyed, with_key=False)
    assert "headers" not in unkeyed["mcp_servers"]["exa"]


def test_unwire_prunes_containers_wire_created() -> None:
    assert exa_wire.unwire(exa_wire.wire({}, with_key=False)) == {}
    kept = exa_wire.unwire(exa_wire.wire({"gate": {"never": ["x"]}}, with_key=False))
    assert kept == {"gate": {"never": ["x"]}}


def test_unwire_keeps_empty_screen_list() -> None:
    config: dict[str, Any] = {"typesafe": {"screen_tools": []}}
    wired = exa_wire.wire(config, with_key=False)
    assert exa_wire.unwire(wired) == {"typesafe": {"screen_tools": []}}


def test_main_round_trips_config_file(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(_config(), sort_keys=False))
    assert exa_wire.main(["wire", str(tmp_path)]) == 0
    assert "exa" in yaml.safe_load(path.read_text())["mcp_servers"]
    assert exa_wire.main(["unwire", str(tmp_path)]) == 0
    assert yaml.safe_load(path.read_text()) == _config()
    assert [p.name for p in tmp_path.iterdir()] == ["config.yaml"]


def test_main_unwire_without_config_writes_nothing(tmp_path: Path) -> None:
    assert exa_wire.main(["unwire", str(tmp_path)]) == 0
    assert not (tmp_path / "config.yaml").exists()


def test_manifest_matches_wiring() -> None:
    manifest_path = Path(__file__).resolve().parents[1] / "exa-search" / "manifest.yaml"
    manifest = yaml.safe_load(manifest_path.read_text())
    url = manifest["mcp_servers"]["exa"]["url"]
    assert url == exa_wire.server_entry(with_key=False)["url"]
    assert "typesafe.screen_tools" in manifest["config_keys"]
