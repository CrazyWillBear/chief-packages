"""exa-search's config wiring: unions lists, gates the key header, unwires cleanly."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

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


def test_has_key(tmp_path: Path) -> None:
    assert not exa_wire.has_key(tmp_path, environ={})
    assert exa_wire.has_key(tmp_path, environ={"EXA_API_KEY": "k"})
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "exa_api_key").write_text("  \n")
    assert not exa_wire.has_key(tmp_path, environ={})
    (tmp_path / "secrets" / "exa_api_key").write_text("k\n")
    assert exa_wire.has_key(tmp_path, environ={})


def test_gated_names_match_core_prefix() -> None:
    assert all(t.startswith("mcp_exa_") for t in exa_wire.gated_tools())
