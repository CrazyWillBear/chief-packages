"""Run chief's command with a secret in one environment variable.

This is the relay's work, not the broker's: the command runs as chief, inside
chief's own shell sandbox with a network (:func:`box`). The broker asks the
owner nothing, so a command that could reach its socket could use the whole
vault with no card. Only the literal value is scrubbed from what it prints;
encoded, transformed or split output gets through, and chief can read its own
child's environment. Nothing here is logged.
"""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import os
import signal
import socket
import sys
from collections.abc import Sequence
from pathlib import Path

RUN_TIMEOUT_SECONDS = 120
READ_CAP_BYTES = 1 << 20  # per stream
OUTPUT_CAP_BYTES = 32 << 10  # per stream
DRAIN_SECONDS = 5  # for the pipes to close once the group is killed
REDACTED = b"[redacted]"
TRUNCATED = "\n[output truncated]"
LOCK_NAME = "chief.lock"  # chief.entrypoint's: the daemon flocks it for its whole life


def scrub(data: bytes, secret: bytes, cut: bool) -> bytes:
    """``data`` with ``secret`` redacted. ``cut`` says ``data`` may stop short, so
    a tail that could be the start of ``secret`` is dropped too."""
    end = len(data)
    if cut:
        for size in range(min(len(secret) - 1, len(data)), 0, -1):
            if data.endswith(secret[:size]):
                end -= size
                break
    spans: list[list[int]] = []  # overlapping copies are redacted as one
    start = data.find(secret)
    while start >= 0:
        if spans and start < spans[-1][1]:
            spans[-1][1] = start + len(secret)
        else:
            spans.append([start, start + len(secret)])
        start = data.find(secret, start + 1)
    out, done = bytearray(), 0
    for first, last in spans:
        out += data[done:first] + REDACTED
        done = last
    out += data[done:end]
    return bytes(out)


def _kill_group(pid: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, signal.SIGKILL)


def _held(lock: Path) -> None:
    """Raises unless some process holds ``lock``'s flock, as the running daemon
    holds its data dir's."""
    fd = os.open(lock, os.O_RDONLY | os.O_NONBLOCK)  # never creates it
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return  # held: a daemon runs on this data dir
    finally:
        os.close(fd)  # also lets go of ours
    raise OSError(f"no running chief holds {lock}")


def box(broker_socket: Path, root: Path | None) -> tuple[str, ...]:
    """The argv prefix a run's command starts behind: the walls of the shell of
    the chief instance at ``root``, with a network, and no way to the broker.

    ``root`` and the ``CHIEF_*`` path overrides are what install.sh copied into
    the relay's env. They are believed only while the running daemon bears them
    out: its owner socket answers, its approvals and audit files are there, and it
    holds the instance lock of the data directory they name.

    Raises if the walls cannot be built: a command is never run without them.
    """
    from chief.audit import AUDIT_NAME
    from chief.boot.walls import prepare_read_only
    from chief.config.load import load_config
    from chief.gate_store import APPROVED_NAME
    from chief.tools.shell.sandbox import blocked_dirs, sandbox_prefix

    if root is None:
        raise FileNotFoundError("BW_CHIEF_ROOT is not set")
    config_path = root / "config.yaml"
    if not config_path.is_file():  # not an instance: its walls are unknown
        raise FileNotFoundError(config_path)
    config = load_config(config_path)
    owner_socket = root / config.socket_path
    with socket.socket(socket.AF_UNIX) as probe:
        probe.settimeout(5)
        # The shorter name: a unix socket's is limited to about 100 bytes.
        probe.connect(min(str(owner_socket), os.path.relpath(owner_socket), key=len))
    _held(root / config.db_path.parent / LOCK_NAME)
    # The daemon made these at boot; prepare_read_only would make them anywhere.
    for name in (APPROVED_NAME, AUDIT_NAME):
        os.stat(root / config.db_path.parent / name)
    hidden = dict.fromkeys(
        (
            root / "secrets",
            *blocked_dirs(config.shell_blocked_paths),
            broker_socket.parent,  # even if config.yaml no longer lists it
        )
    )
    sockets = [owner_socket]
    if sys.platform == "darwin":  # a hidden directory's socket still connects
        sockets.append(broker_socket)
    prefix = sandbox_prefix(
        tuple(hidden),
        sockets,
        read_only=prepare_read_only(config, root),
        network=True,
    )
    if not prefix:
        raise OSError("no sandbox tool")
    return prefix


async def run(
    command: str,
    var: str,
    value: str,
    prefix: Sequence[str] = (),
    timeout: float = RUN_TIMEOUT_SECONDS,
    read_cap: int = READ_CAP_BYTES,
    output_cap: int = OUTPUT_CAP_BYTES,
) -> str:
    """Run ``command`` in ``/bin/sh``, behind ``prefix``, with ``var`` set; its
    scrubbed outcome."""
    env = {k: v for k, v in os.environ.items() if k != "BW_BROKER_SOCKET"}
    proc = await asyncio.create_subprocess_exec(
        *prefix,
        "/bin/sh",
        "-c",
        command,
        env={**env, var: value},
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,  # its own group, so all of it can be killed
    )
    assert proc.stdout is not None and proc.stderr is not None
    streams = (proc.stdout, proc.stderr)
    read = (bytearray(), bytearray())  # outlives a reader that is cancelled
    cut = [False, False]

    async def drain(i: int) -> None:
        while chunk := await streams[i].read(65536):
            room = read_cap - len(read[i])
            read[i].extend(chunk[:room])
            cut[i] = cut[i] or len(chunk) > room

    tasks = [asyncio.create_task(c) for c in (drain(0), drain(1), proc.wait())]
    timed_out = False
    try:
        _, running = await asyncio.wait(tasks, timeout=timeout)
        if running:
            timed_out = True
            _kill_group(proc.pid)
            await asyncio.wait(running, timeout=DRAIN_SECONDS)
    finally:
        if not all(task.done() for task in tasks):  # also a cancelled call
            _kill_group(proc.pid)
            for task in tasks:
                task.cancel()

    texts = []
    for data, short in zip(read, cut, strict=True):
        clean = scrub(bytes(data), value.encode(), short or timed_out)
        text = clean[:output_cap].decode(errors="replace")
        texts.append(text + TRUNCATED if short or len(clean) > output_cap else text)
    ended = (
        f"timed out after {timeout:g}s; killed"
        if timed_out
        else f"exit code: {proc.returncode}"
    )
    return f"{ended}\nstdout:\n{texts[0]}\nstderr:\n{texts[1]}"
