"""Running chief's command with a secret in its environment, and scrubbing it."""

from __future__ import annotations

import asyncio
import os
import shutil
import socket
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path

import bw_run
import pytest

VALUE = "pw-SECRET-0123456789"


def _run(command: str, **options: float) -> str:
    return str(asyncio.run(bw_run.run(command, "TOKEN", VALUE, **options)))


def test_scrub_replaces_every_occurrence() -> None:
    out = bw_run.scrub(b"a SECRET b SECRET", b"SECRET", cut=False)
    assert out == b"a [redacted] b [redacted]"


@pytest.mark.parametrize(
    "data,secret,expected",
    [
        (b"a SEC", b"SECRET", b"a "),
        (b"xx abab", b"abab", b"xx [redacted]"),  # ends like its own start
        (b"xx ababab", b"abab", b"xx [redacted]"),
        (b"abcabca", b"abcab", b"[redacted]"),  # a second copy, cut short
    ],
)
def test_scrub_of_cut_output_leaves_no_part_of_the_secret(
    data: bytes, secret: bytes, expected: bytes
) -> None:
    assert bw_run.scrub(data, secret, cut=True) == expected


def test_the_output_is_scrubbed() -> None:
    text = _run('echo "$TOKEN"; echo "$TOKEN" >&2')
    assert text == "exit code: 0\nstdout:\n[redacted]\n\nstderr:\n[redacted]\n"


def test_the_variable_is_set() -> None:
    assert "stdout:\nyes\n" in _run(f'test "$TOKEN" = {VALUE} && echo yes')


def test_a_nonzero_exit_is_reported() -> None:
    assert _run("exit 3").startswith("exit code: 3\n")


@pytest.mark.parametrize("command", ["sleep 30", "sleep 30 & echo started"])
def test_a_command_that_runs_too_long_is_killed(command: str, tmp_path: Path) -> None:
    pid = tmp_path / "pid"
    started = time.monotonic()
    text = _run(f"sh -c 'echo $$ > {pid}; exec sleep 30' & {command}", timeout=0.5)
    assert time.monotonic() - started < 10
    assert text.startswith("timed out after 0.5s; killed\n")
    child = int(pid.read_text())
    for _ in range(100):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    pytest.fail("a process of the group survived")


def test_a_child_that_left_the_group_cannot_hang_the_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bw_run, "DRAIN_SECONDS", 0.2)

    async def go() -> tuple[str, float]:
        started = time.monotonic()
        text = await bw_run.run("setsid sleep 2", "TOKEN", VALUE, timeout=0.5)
        took = time.monotonic() - started
        await asyncio.sleep(2)  # let it go, so its pipes close on this loop
        return str(text), took

    text, took = asyncio.run(go())
    assert text.startswith("timed out") and took < 1.8


def test_output_cut_while_the_secret_is_printed_leaks_no_part_of_it() -> None:
    for read_cap in range(1, 3 * len(VALUE)):
        text = str(
            asyncio.run(
                bw_run.run(
                    'printf %s%s%s "$TOKEN" "$TOKEN" "$TOKEN"',
                    "TOKEN",
                    VALUE,
                    read_cap=read_cap,
                )
            )
        )
        assert not any(VALUE[i : i + 4] in text for i in range(len(VALUE) - 3))


def test_long_output_is_truncated_after_scrubbing() -> None:
    text = asyncio.run(bw_run.run('printf "ab$TOKEN"', "TOKEN", VALUE, output_cap=5))
    assert text == "exit code: 0\nstdout:\nab[re\n[output truncated]\nstderr:\n"


def test_a_command_in_the_box_that_runs_too_long_is_killed(instance: Path) -> None:
    prefix = bw_run.box(instance / "sock" / "broker.sock", instance)
    started = time.monotonic()
    text = asyncio.run(
        bw_run.run("sleep 30 & sleep 30", "TOKEN", VALUE, prefix, timeout=0.5)
    )
    assert time.monotonic() - started < 10
    assert text.startswith("timed out after 0.5s; killed\n")


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_the_box_hides_the_brokers_socket(
    instance: Path, monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    """On macOS a hidden directory's socket still connects, so it is denied by
    name too; on Linux naming a file inside a hidden directory stops bwrap."""
    from chief.tools.shell import sandbox

    built: dict[str, list[Path]] = {}

    def prefix(hidden: list[Path], sockets: list[Path], **_: object) -> list[str]:
        built.update(hidden=list(hidden), sockets=list(sockets))
        return ["env"]

    monkeypatch.setattr(sandbox, "sandbox_prefix", prefix)
    monkeypatch.setattr(sys, "platform", platform)
    broker = instance / "sock" / "broker.sock"
    bw_run.box(broker, instance)
    assert broker.parent in built["hidden"]
    assert instance / "secrets" in built["hidden"]
    assert (broker in built["sockets"]) is (platform == "darwin")


@pytest.fixture
def built(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[Path]]:
    """The walls ``box`` asks the sandbox for."""
    from chief.tools.shell import sandbox

    walls: dict[str, list[Path]] = {}

    def prefix(
        hidden: list[Path], sockets: list[Path], *, read_only: list[Path], **_: object
    ) -> list[str]:
        walls.update(
            hidden=list(hidden), sockets=list(sockets), read_only=list(read_only)
        )
        return ["env"]

    monkeypatch.setattr(sandbox, "sandbox_prefix", prefix)
    return walls


@pytest.fixture
def outside() -> Iterator[Path]:
    """A directory outside the instance, short enough to hold a unix socket."""
    directory = tempfile.mkdtemp(prefix="bw", dir="/tmp")
    yield Path(directory)
    shutil.rmtree(directory)


def _box(root: Path | None) -> tuple[str, ...]:
    return tuple(bw_run.box(Path("sock/broker.sock").resolve(), root))


def test_the_box_follows_the_daemons_overrides(
    instance: Path,
    outside: Path,
    built: dict[str, list[Path]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (outside / "gate_approved.json").write_text("[]\n")
    (outside / "audit.jsonl").touch()
    monkeypatch.setenv("CHIEF_SOCKET_PATH", str(outside / "owner.sock"))
    monkeypatch.setenv("CHIEF_DB_PATH", str(outside / "chief.db"))
    from chief.instance_lock import acquire_instance_lock

    with (
        acquire_instance_lock(outside / "chief.lock"),
        socket.socket(socket.AF_UNIX) as owner,
    ):
        owner.bind(str(outside / "owner.sock"))
        owner.listen()
        _box(instance)
    assert outside / "owner.sock" in built["sockets"]
    assert outside / "gate_approved.json" in built["read_only"]
    assert outside / "audit.jsonl" in built["read_only"]


@pytest.mark.parametrize("kind", ["missing", "regular file", "dead socket"])
def test_a_box_whose_owner_socket_is_not_live_refuses(
    instance: Path, built: dict[str, list[Path]], kind: str
) -> None:
    path = instance / "data" / "chief.sock"
    path.unlink()
    if kind == "regular file":
        path.touch()
    elif kind == "dead socket":
        with socket.socket(socket.AF_UNIX) as dead:
            dead.bind("data/chief.sock")
    with pytest.raises(OSError):
        _box(instance)
    assert built == {}


def _tree(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes() if p.is_file() else b""
        for p in sorted(root.rglob("*"))
    }


@pytest.mark.parametrize("name", ["gate_approved.json", "audit.jsonl"])
def test_a_box_refuses_when_the_daemons_approvals_are_not_where_it_resolved_them(
    instance: Path, built: dict[str, list[Path]], name: str
) -> None:
    (instance / "data" / name).unlink()
    before = _tree(instance)
    with pytest.raises(OSError):
        _box(instance)
    assert _tree(instance) == before  # nothing was made
    assert built == {}


@pytest.mark.parametrize("state", ["stale", "missing"])
def test_a_box_refuses_when_no_daemon_holds_its_data_dir(
    instance: Path, built: dict[str, list[Path]], state: str
) -> None:
    """The daemon's data dir moved after install: the default socket still answers
    and the old approvals and audit files are still there."""
    (instance / "data" / "chief.lock").unlink()
    if state == "stale":
        (instance / "data" / "chief.lock").touch()  # a new inode nobody holds
    before = _tree(instance)
    with pytest.raises(OSError):
        _box(instance)
    assert _tree(instance) == before  # nothing was made
    assert built == {}


@pytest.mark.parametrize("root", [None, "elsewhere"])
def test_a_box_with_no_pinned_root_refuses(
    instance: Path, built: dict[str, list[Path]], root: str | None
) -> None:
    with pytest.raises(OSError):
        _box(None if root is None else instance / root)
    assert built == {}


def test_an_instance_too_deep_to_name_its_socket_in_full_still_boxes(
    instance: Path, built: dict[str, list[Path]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """chief binds its socket by a relative name, so the full one may be longer
    than a unix socket's name can be."""
    deep = instance / ("d" * 120)
    (deep / "data").mkdir(parents=True)
    (deep / "config.yaml").write_text("{}\n")
    (deep / "data" / "gate_approved.json").write_text("[]\n")
    (deep / "data" / "audit.jsonl").touch()
    monkeypatch.chdir(deep)
    from chief.instance_lock import acquire_instance_lock

    with (
        acquire_instance_lock(deep / "data" / "chief.lock"),
        socket.socket(socket.AF_UNIX) as owner,
    ):
        owner.bind("data/chief.sock")
        owner.listen()
        _box(deep)
    assert deep / "data" / "chief.sock" in built["sockets"]
