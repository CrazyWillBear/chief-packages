"""What chief's sandboxed shell can reach of what guards the vault: the browser's
CDP port, and the broker's socket once ``bw_install.py wire`` blocks its
directory. Core's real sandbox, on this platform."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

import bitwarden_site
import pytest

TCP = "import socket; socket.create_connection(('127.0.0.1', {port}), 2)"
UNIX = "import socket; socket.socket(socket.AF_UNIX).connect({path!r})"


def _box(core_available: bool, *hidden: Path, network: bool = False) -> list[str]:
    """The argv prefix of core's shell sandbox."""
    if not core_available:
        pytest.skip("chief core not found")
    from chief.tools.shell.sandbox import sandbox_prefix

    prefix = list(sandbox_prefix(list(hidden), network=network))
    if not prefix:
        reason = "no sandbox tool (bwrap or sandbox-exec) on this box"
        truthy = os.environ.get("BITWARDEN_E2E_REQUIRED", "").strip().lower()
        if truthy not in {"", "0", "false", "no"}:
            pytest.fail(reason)
        pytest.skip(reason)
    return prefix


def _runs(prefix: list[str], script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*prefix, "python3", "-c", script], capture_output=True, text=True, timeout=20
    )


@pytest.fixture
def listening() -> Iterator[Path]:
    """A unix server's socket in a directory of its own."""
    directory = Path(tempfile.mkdtemp(prefix="box", dir="/tmp"))
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(directory / "broker.sock"))
        server.listen(8)
        yield directory / "broker.sock"
    shutil.rmtree(directory)


def test_the_shell_box_cannot_reach_chromes_cdp_port(core_available: bool) -> None:
    box = _box(core_available)
    with bitwarden_site.chrome() as port:
        script = TCP.format(port=port)
        outside = _runs([], script)
        assert outside.returncode == 0, outside.stderr
        inside = _runs(box, script)
    assert inside.returncode != 0
    assert "ConnectionRefusedError" in inside.stderr, inside.stderr


@pytest.mark.parametrize("network", [False, True], ids=["shell", "granted-network"])
def test_the_shell_box_cannot_reach_a_blocked_broker_socket(
    core_available: bool, listening: Path, network: bool
) -> None:
    script = UNIX.format(path=str(listening))
    unblocked = _runs(_box(core_available, network=network), script)
    assert unblocked.returncode == 0, unblocked.stderr  # the block is what stops it
    inside = _runs(_box(core_available, listening.parent, network=network), script)
    assert inside.returncode != 0
    assert "FileNotFoundError" in inside.stderr, inside.stderr
