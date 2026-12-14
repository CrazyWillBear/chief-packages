"""The whole slice against a real Vaultwarden and the real ``bw``:
MCP client -> relay -> broker process -> ``bw`` -> server (over HTTPS).

Needs docker and ``bw`` (``npm i -g @bitwarden/cli``). Without them the tests
skip; with ``BITWARDEN_E2E_REQUIRED=1`` they fail instead. The tests run in file
order, and the last one stops the server.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import bitwarden_seed
import bw_relay
import httpx
import pytest
from conftest import repo_root
from mcp import types
from mcp.shared.memory import create_connected_server_and_client_session

pytestmark = pytest.mark.timeout(300)

IMAGE = "vaultwarden/server:1.37.5"
EMAIL = "e2e@example.com"
PASSWORD = "e2e-master-password-SECRET"
SECRETS = ("pw-SECRET-e2e", "notes-SECRET-e2e", "field-SECRET-e2e")
ITEMS = [
    {
        "name": "E2E Login",
        "sites": ["https://example.com", "https://login.example.com"],
        "username": "alice",
    },
    {"name": "E2E Bare", "sites": [], "username": "bare"},
]
SEED = [
    {
        "type": 1,
        "name": "E2E Login",
        "notes": "notes-SECRET-e2e",
        "fields": [{"type": 1, "name": "pin", "value": "field-SECRET-e2e"}],
        "login": {
            "username": "alice",
            "password": "pw-SECRET-e2e",
            "uris": [{"uri": uri} for uri in ITEMS[0]["sites"]],
        },
    },
    {"type": 1, "name": "E2E Bare", "login": {"username": "bare"}},
]


@dataclass
class Server:
    container: str
    url: str
    bw: str
    credentials: Path
    cert: Path


def _docker(*args: str) -> str:
    done = subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=240
    )
    assert done.returncode == 0, f"docker {args[0]} failed: {done.stderr}"
    return done.stdout.strip()


def _wait_alive(url: str, cert: Path) -> None:
    deadline = time.monotonic() + 60
    while True:
        try:
            httpx.get(
                f"{url}/alive", timeout=2, verify=bitwarden_seed.trust(cert)
            ).raise_for_status()
            return
        except httpx.HTTPError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)


@pytest.fixture(scope="module")
def workdir() -> Iterator[Path]:
    # Short on purpose: it holds AF_UNIX sockets (108-byte path limit).
    directory = tempfile.mkdtemp(prefix="bwe2e", dir="/tmp")
    yield Path(directory)
    shutil.rmtree(directory)


@pytest.fixture(scope="module")
def server(workdir: Path) -> Iterator[Server]:
    bw = shutil.which("bw")
    if bw is None or shutil.which("docker") is None:
        reason = "the bitwarden e2e needs docker and bw on PATH"
        truthy = os.environ.get("BITWARDEN_E2E_REQUIRED", "").strip().lower()
        if truthy not in {"", "0", "false", "no"}:
            pytest.fail(reason)
        pytest.skip(reason)

    tls = workdir / "ssl"
    tls.mkdir()
    cert = bitwarden_seed.make_certificate(tls)
    ca_env = {"NODE_EXTRA_CA_CERTS": str(cert)}

    # No --rm: the last test stops the server and starts it again.
    container = _docker(
        "run",
        "-d",
        "-p",
        "127.0.0.1::80",
        "-e",
        "SIGNUPS_ALLOWED=true",
        "-e",
        "I_REALLY_WANT_VOLATILE_STORAGE=true",
        "-v",
        f"{tls}:/ssl:ro",
        "-e",
        'ROCKET_TLS={certs="/ssl/cert.pem",key="/ssl/key.pem"}',
        IMAGE,
    )
    try:
        url = f"https://{_docker('port', container, '80/tcp').splitlines()[0]}"
        _wait_alive(url, cert)
        bitwarden_seed.register(url, EMAIL, PASSWORD, cert)
        appdata = str(workdir / "seed-appdata")
        bitwarden_seed.run_bw(bw, appdata, "config", "server", url, **ca_env)
        session = bitwarden_seed.run_bw(
            bw, appdata, "login", EMAIL, PASSWORD, "--raw", **ca_env
        )
        for item in SEED:
            bitwarden_seed.add_login(bw, appdata, item, BW_SESSION=session, **ca_env)

        client_id, client_secret = bitwarden_seed.api_key(url, EMAIL, PASSWORD, cert)
        credentials = workdir / "credentials.json"
        credentials.touch(mode=0o600)
        credentials.write_text(
            json.dumps(
                {
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "master_password": PASSWORD,
                }
            )
        )
        yield Server(container, url, bw, credentials, cert)
    finally:
        _docker("rm", "-f", "-v", container)


def _broker(server: Server, workdir: Path, name: str, uid: int) -> Iterator[str]:
    """A real broker process; yields its socket path."""
    path = workdir / f"{name}.sock"
    log = workdir / f"{name}.log"
    with log.open("wb") as out:
        proc = subprocess.Popen(
            [
                sys.executable,
                str(repo_root() / "bitwarden" / "scripts" / "bw_broker.py"),
                "--socket",
                str(path),
                "--allowed-uid",
                str(uid),
                "--credentials",
                str(server.credentials),
                "--bw",
                server.bw,
                "--server-url",
                server.url,
                "--appdata",
                str(workdir / f"{name}-appdata"),
                "--sync-seconds",
                "2",
                "--ca-cert",
                str(server.cert),
            ],
            stderr=out,
            # The broker imports playwright's CDP client and tab lookup.
            env={**os.environ, "PYTHONPATH": str(repo_root() / "playwright/scripts")},
        )
        try:
            deadline = time.monotonic() + 15
            while not path.is_socket():
                assert proc.poll() is None, log.read_text()
                assert time.monotonic() < deadline, "broker never listened"
                time.sleep(0.05)
            yield str(path)
        finally:
            proc.terminate()
            proc.wait(timeout=15)
    logged = log.read_text()
    assert not any(secret in logged for secret in (*SECRETS, PASSWORD))


@pytest.fixture(scope="module")
def broker(server: Server, workdir: Path) -> Iterator[str]:
    yield from _broker(server, workdir, "mine", os.getuid())


@pytest.fixture
def strangers_broker(server: Server, workdir: Path) -> Iterator[str]:
    yield from _broker(server, workdir, "theirs", os.getuid() + 1)


def _vault_list(socket_path: str) -> tuple[bool, str]:
    async def go() -> types.CallToolResult:
        relay = bw_relay.build_server(socket_path)
        async with create_connected_server_and_client_session(relay) as client:
            return await client.call_tool("vault_list", {})

    result = asyncio.run(go())
    block = result.content[0]
    assert isinstance(block, types.TextContent)
    return bool(result.isError), block.text


def _raw(socket_path: str, data: bytes) -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(30)
        sock.connect(socket_path)
        sock.sendall(data)
        reply: dict[str, Any] = json.loads(sock.makefile("rb").readline())
    return reply


def test_vault_list_returns_names_sites_and_usernames(broker: str) -> None:
    is_error, text = _vault_list(broker)
    assert not is_error, text
    items = json.loads(text)["items"]
    assert sorted(items, key=lambda i: i["name"], reverse=True) == ITEMS
    for secret in SECRETS:
        assert secret not in text


def test_another_user_is_refused(strangers_broker: str) -> None:
    is_error, text = _vault_list(strangers_broker)
    assert is_error
    assert "refused" in text
    assert "E2E" not in text


@pytest.mark.parametrize(
    "data", [b"junk\n", b"x" * 5000 + b"\n"], ids=["junk", "oversized"]
)
def test_bad_requests_are_rejected(broker: str, data: bytes) -> None:
    reply = _raw(broker, data)
    assert reply["ok"] is False
    assert reply["error"].startswith("error: bad request: ")


def test_stale_copy_is_not_served_when_the_server_is_down(
    server: Server, broker: str
) -> None:
    is_error, text = _vault_list(broker)
    assert not is_error, text
    _docker("stop", server.container)
    try:
        time.sleep(3)  # past the broker's 2 s sync window
        is_error, text = _vault_list(broker)
        assert is_error, text
        assert "unreachable" in text
        assert "E2E" not in text
    finally:
        _docker("start", server.container)
