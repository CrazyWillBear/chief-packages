"""Shared test fixtures.

The interesting checks run each package's ``mcp_servers`` block through chief
core's *real* manifest loader (``chief.mcp_manifest``). That module is
stdlib-only and imports standalone, so we reach it by putting a core checkout's
``src/`` on ``sys.path`` — no pip install, no core changes. This runs at import
time (pytest imports conftest before collecting), so test modules can just
``import chief.mcp_manifest``.
"""

from __future__ import annotations

import os
import socket
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest


def repo_root() -> Path:
    """Repo root = the directory holding the per-package dirs (and this repo's
    ``tests/``)."""
    return Path(__file__).resolve().parents[1]


def _has_loader(cand: Path) -> bool:
    return (cand / "src" / "chief" / "mcp_manifest.py").is_file()


def _core_candidates() -> list[Path]:
    """Where a chief core checkout might live, most-specific first.

    A set ``$CHIEF_CORE`` is authoritative: if it points at something without
    the loader module we do NOT fall through to the defaults (a typo'd pin
    would otherwise validate against a *different* core with no signal), so it
    is intentionally omitted here — ``_resolve_core`` handles it up front.
    """
    return [
        Path.home() / "code" / "chief",
        Path.home() / "chief-gf",
        # repo-relative sibling checkout (…/chief next to …/chief-packages)
        repo_root().parent / "chief",
    ]


def _truthy(val: str | None) -> bool:
    return val is not None and val.strip().lower() not in {"", "0", "false", "no"}


def _resolve_core() -> Path | None:
    """First candidate that actually contains the loader module wins.

    Fails loud in two cases the reviewer flagged:
    - ``$CHIEF_CORE`` set but invalid → the pin is authoritative, so a bad
      path is an error (never a silent fall-through to the defaults).
    - ``$CHIEF_CORE_REQUIRED`` truthy but nothing resolves → the real-loader
      tests would otherwise skip while the suite stays green; refuse instead.
    """
    env = os.environ.get("CHIEF_CORE")
    if env:
        pinned = Path(env).expanduser()
        if _has_loader(pinned):
            return pinned
        pytest.exit(
            f"$CHIEF_CORE={env!r} does not contain src/chief/mcp_manifest.py "
            "(expected a chief core checkout) — fix or unset the pin; "
            "not falling through to the default candidates",
            returncode=1,
        )

    for cand in _core_candidates():
        if _has_loader(cand):
            return cand

    if _truthy(os.environ.get("CHIEF_CORE_REQUIRED")):
        searched = ", ".join(str(c) for c in _core_candidates())
        pytest.exit(
            "CHIEF_CORE_REQUIRED is set but no chief core checkout was found "
            f"(searched: {searched}) — the real-loader tests would skip; set "
            "$CHIEF_CORE to a checkout or unset CHIEF_CORE_REQUIRED",
            returncode=1,
        )
    return None


def _ensure_core_on_path() -> bool:
    core = _resolve_core()
    if core is None:
        return False
    src = str(core / "src")
    if src not in sys.path:
        sys.path.insert(0, src)
    return True


# Set by ``pytest_configure`` (before collection, so ``import chief.mcp_manifest``
# / ``import gw_aliases`` in test modules resolve). Wiring runs in the hook, not
# at import time, so ``_resolve_core``'s fail-loud ``pytest.exit`` produces a
# clean one-line message with an honored exit code — an import-time exit is
# wrapped in ``ConftestImportFailure`` and reported as USAGE_ERROR(4) with a
# traceback, discarding the ``returncode``.
CORE_AVAILABLE: bool = False


def _package_scripts_on_path(package: str) -> None:
    """Put a package's ``scripts/`` dir on ``sys.path`` so its sandbox-run
    modules import bare in tests (e.g. ``import gw_aliases`` / ``sender_trust``).

    The package dirs are hyphenated (not importable as packages), so their
    scripts are reached the same way core is: by path insertion, at import
    time. Slices that ship testable package code (google-workspace #3–#6) reuse
    this instead of each re-deriving the path.
    """
    scripts = repo_root() / package / "scripts"
    if scripts.is_dir():
        src = str(scripts)
        if src not in sys.path:
            sys.path.insert(0, src)


def pytest_configure(config: pytest.Config) -> None:
    """Wire core + package scripts onto ``sys.path`` before collection.

    Runs after conftest import but before any test module is collected, so the
    top-level ``import chief.mcp_manifest`` / ``import gw_aliases`` in the test
    modules still resolve — and ``_resolve_core``'s fail-loud ``pytest.exit``
    now fires from a hook (honored exit code, no ``ConftestImportFailure``).
    """
    global CORE_AVAILABLE
    CORE_AVAILABLE = _ensure_core_on_path()
    _package_scripts_on_path("google-workspace")
    _package_scripts_on_path("playwright")
    _package_scripts_on_path("bitwarden")


@pytest.fixture
def core_available() -> bool:
    return CORE_AVAILABLE


@pytest.fixture
def instance(
    core_available: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Path]:
    """A running chief instance as the cwd, wired into the bitwarden relay, which
    runs a command in the box of its shell."""
    if not core_available:
        pytest.skip("chief core not found")
    from chief.instance_lock import acquire_instance_lock
    from chief.tools.shell.sandbox import sandbox_prefix

    if not sandbox_prefix([], network=True):
        reason = "no sandbox tool (bwrap or sandbox-exec) on this box"
        if _truthy(os.environ.get("BITWARDEN_E2E_REQUIRED")):
            pytest.fail(reason)
        pytest.skip(reason)
    for name in [n for n in os.environ if n.startswith("CHIEF_") and "_CORE" not in n]:
        monkeypatch.delenv(name)
    (tmp_path / "config.yaml").write_text("{}\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BW_CHIEF_ROOT", str(tmp_path))
    # What a booted daemon leaves: its approvals, its audit log, its instance
    # lock, held, and its owner socket.
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "gate_approved.json").write_text("[]\n")
    (tmp_path / "data" / "audit.jsonl").touch()
    with (
        acquire_instance_lock(tmp_path / "data" / "chief.lock"),
        socket.socket(socket.AF_UNIX) as owner,
    ):
        owner.bind("data/chief.sock")
        owner.listen(64)
        yield tmp_path
