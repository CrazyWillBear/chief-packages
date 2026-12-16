"""Running chief's command with a secret in its environment, and scrubbing it."""

from __future__ import annotations

import asyncio
import os
import sys
import time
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
