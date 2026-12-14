"""Run chief's command with a secret in one environment variable.

This is the relay's work, not the broker's: the command runs as chief. Only the
literal value is scrubbed from what it prints; encoded, transformed or split
output gets through, and chief can read its own child's environment. Nothing
here is logged.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal

RUN_TIMEOUT_SECONDS = 120
READ_CAP_BYTES = 1 << 20  # per stream
OUTPUT_CAP_BYTES = 32 << 10  # per stream
DRAIN_SECONDS = 5  # for the pipes to close once the group is killed
REDACTED = b"[redacted]"
TRUNCATED = "\n[output truncated]"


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


async def run(
    command: str,
    var: str,
    value: str,
    timeout: float = RUN_TIMEOUT_SECONDS,
    read_cap: int = READ_CAP_BYTES,
    output_cap: int = OUTPUT_CAP_BYTES,
) -> str:
    """Run ``command`` in ``/bin/sh`` with ``var`` set; its scrubbed outcome."""
    proc = await asyncio.create_subprocess_exec(
        "/bin/sh",
        "-c",
        command,
        env={**os.environ, var: value},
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
