"""The real ``root_install.sh`` on a Debian box: a systemd container where it
creates the broker's user and service, against a throwaway Vaultwarden, and
where ``root_uninstall.sh`` takes it all away again.

Needs docker and ``bw`` (which seeds the vault), and the network (the image, pip
and npm). Without docker or ``bw`` the tests skip; with
``BITWARDEN_E2E_REQUIRED=1`` they fail instead. The tests run in file order.
"""

from __future__ import annotations

import json
import os
import select
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path

import bitwarden_seed
import httpx
import pytest
from conftest import repo_root

pytestmark = pytest.mark.timeout(1200)

VAULTWARDEN = "vaultwarden/server:1.37.5"
IMAGE = "chief-bitwarden-install-e2e"
EMAIL = "install-e2e@example.com"
PASSWORD = "install-master-password-SECRET"
PIN = "install-pin-4821"
ITEM = "Install E2E"
BASE = "/opt/chief-bitwarden"
SOCKET = f"{BASE}/sock/broker.sock"
INSTALL = "/root/src/bitwarden/root_install.sh"
# What the broker answers ``vault_list`` with, asked over its socket.
ASK = """
import socket, sys
with socket.socket(socket.AF_UNIX) as sock:
    sock.settimeout(120)
    sock.connect(sys.argv[1])
    sock.sendall(b'{"op":"vault_list"}\\n')
    print(sock.makefile().readline())
"""
# The same through the relay, as an MCP client sees it.
RELAY = """
import asyncio, sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

async def main():
    server = StdioServerParameters(
        command=sys.executable,
        args=[sys.argv[1] + "/lib/scripts/bw_relay.py"],
        env={"BW_BROKER_SOCKET": sys.argv[1] + "/sock/broker.sock"},
    )
    async with stdio_client(server) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool("vault_list", {})
            assert not result.isError, result.content
            print(result.content[0].text)

asyncio.run(main())
"""
# The browser host's tab lookup, listening where install puts it.
TAB_HOST = """
import asyncio, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1] + "/lib/scripts")
import tab_lookup

async def main():
    path = Path(sys.argv[1] + "/tabs/tabs.sock")
    listener = await tab_lookup.serve(path, lambda s: "TAB-" + s, "_bwaccess")
    await asyncio.sleep(20)
    await listener.close()

asyncio.run(main())
"""


@dataclass
class Vault:
    url: str
    cert: Path
    client_id: str
    client_secret: str
    bw: str
    appdata: str
    session: str

    def add_personal_login(self, name: str) -> None:
        item = {
            "type": 1,
            "name": name,
            "login": {"username": "alice", "password": "pw-SECRET-install"},
        }
        bitwarden_seed.add_login(
            self.bw,
            self.appdata,
            item,
            BW_SESSION=self.session,
            NODE_EXTRA_CA_CERTS=str(self.cert),
        )


def _run(
    argv: list[str], stdin: str | None = None, timeout: float = 240
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv, input=stdin, capture_output=True, text=True, timeout=timeout
    )


def _docker(*args: str, timeout: float = 240) -> str:
    done = _run(["docker", *args], timeout=timeout)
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


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="module")
def workdir() -> Iterator[Path]:
    directory = tempfile.mkdtemp(prefix="bwinst", dir="/tmp")
    yield Path(directory)
    shutil.rmtree(directory)


@pytest.fixture(scope="module")
def bw() -> str:
    found = shutil.which("bw")
    if found is None or shutil.which("docker") is None:
        reason = "the bitwarden install e2e needs docker and bw on PATH"
        truthy = os.environ.get("BITWARDEN_E2E_REQUIRED", "").strip().lower()
        if truthy not in {"", "0", "false", "no"}:
            pytest.fail(reason)
        pytest.skip(reason)
    return found


@pytest.fixture(scope="module")
def vault(bw: str, workdir: Path) -> Iterator[Vault]:
    tls = workdir / "ssl"
    tls.mkdir()
    cert = bitwarden_seed.make_certificate(tls)
    container = _docker(
        "run",
        "-d",
        "-p",
        "127.0.0.1::80",
        "-e",
        "SIGNUPS_ALLOWED=true",
        "-e",
        "I_REALLY_WANT_VOLATILE_STORAGE=true",
        "-e",
        "LOGIN_RATELIMIT_MAX_BURST=1000",
        "-v",
        f"{tls}:/ssl:ro",
        "-e",
        'ROCKET_TLS={certs="/ssl/cert.pem",key="/ssl/key.pem"}',
        VAULTWARDEN,
    )
    try:
        url = f"https://{_docker('port', container, '80/tcp').splitlines()[0]}"
        _wait_alive(url, cert)
        bitwarden_seed.register(url, EMAIL, PASSWORD, cert)
        appdata = str(workdir / "seed-appdata")
        ca_env = {"NODE_EXTRA_CA_CERTS": str(cert)}
        bitwarden_seed.run_bw(bw, appdata, "config", "server", url, **ca_env)
        session = bitwarden_seed.run_bw(
            bw, appdata, "login", EMAIL, PASSWORD, "--raw", **ca_env
        )
        bitwarden_seed.run_bw(bw, appdata, "sync", BW_SESSION=session, **ca_env)
        client_id, client_secret = bitwarden_seed.api_key(url, EMAIL, PASSWORD, cert)
        seeded = Vault(url, cert, client_id, client_secret, bw, appdata, session)
        seeded.add_personal_login(ITEM)
        yield seeded
    finally:
        _docker("rm", "-f", "-v", container)


@dataclass
class Box:
    container: str

    def run(
        self, *argv: str, stdin: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        interactive = [] if stdin is None else ["-i"]
        return _run(["docker", "exec", *interactive, self.container, *argv], stdin)

    def sh(self, command: str) -> str:
        done = self.run("sh", "-c", command)
        assert done.returncode == 0, f"{command}: {done.stdout}{done.stderr}"
        return done.stdout.strip()

    def exists(self, database: str, name: str) -> bool:
        return self.run("getent", database, name).returncode == 0

    def converse(
        self, argv: list[str], dialogue: list[tuple[str, str]], timeout: float = 900
    ) -> tuple[int, str]:
        """Run ``argv`` on a terminal, answering each prompt once it shows (the
        prompts flush what was typed before them)."""
        proc = subprocess.Popen(
            ["docker", "exec", "-i", self.container]
            + ["script", "-qec", shlex.join(argv), "/dev/null"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        assert proc.stdin is not None and proc.stdout is not None
        deadline = time.monotonic() + timeout
        output, seen = b"", 0

        def read() -> bool:
            nonlocal output
            assert proc.stdout is not None
            left = deadline - time.monotonic()
            ready, _, _ = select.select([proc.stdout], [], [], max(left, 0))
            assert ready, f"timed out; so far: {output.decode(errors='replace')}"
            chunk = os.read(proc.stdout.fileno(), 65536)
            output += chunk
            return bool(chunk)

        try:
            for prompt, answer in dialogue:
                while (at := output.find(prompt.encode(), seen)) < 0:
                    assert read(), (
                        f"ended before {prompt!r}: {output.decode(errors='replace')}"
                    )
                seen = at + len(prompt)
                proc.stdin.write(answer.encode() + b"\n")
                proc.stdin.flush()
            while read():
                pass
            return proc.wait(timeout=30), output.decode(errors="replace")
        finally:
            proc.kill()
            proc.wait()


@pytest.fixture(scope="module")
def box(vault: Vault) -> Iterator[Box]:
    context = repo_root() / "tests" / "bitwarden_install"
    _docker("build", "-q", "-t", IMAGE, str(context), timeout=900)
    container = _docker(
        "run",
        "-d",
        "--privileged",
        "--cgroupns=host",
        "-v",
        "/sys/fs/cgroup:/sys/fs/cgroup:rw",
        "--tmpfs",
        "/run",
        "--tmpfs",
        "/run/lock",
        "--network",
        "host",
        IMAGE,
    )
    try:
        box = Box(container)
        box.sh("mkdir -p /root/src")
        for package in ("bitwarden", "playwright"):
            _docker("cp", str(repo_root() / package), f"{container}:/root/src/")
        _docker("cp", str(vault.cert), f"{container}:/root/ca.pem")
        deadline = time.monotonic() + 90
        while True:
            state = box.run("systemctl", "is-system-running", "--wait").stdout.strip()
            if state in ("running", "degraded"):
                break
            assert time.monotonic() < deadline, f"systemd never came up: {state}"
            time.sleep(1)
        yield box
    finally:
        _docker("rm", "-f", "-v", container)


def _install(vault: Vault, port: int) -> list[str]:
    return [
        "bash",
        INSTALL,
        "--chief-user",
        "chief",
        "--server-url",
        vault.url,
        "--ca-cert",
        "/root/ca.pem",
        "--approval-url",
        f"http://127.0.0.1:{port}",
        "--approval-port",
        str(port),
    ]


def _answers(vault: Vault) -> list[tuple[str, str]]:
    return [
        ("client_id: ", vault.client_id),
        ("client_secret: ", vault.client_secret),
        ("master password: ", PASSWORD),
        ("New PIN: ", PIN),
        ("Same PIN again: ", PIN),
    ]


def _untouched(box: Box) -> None:
    assert not box.exists("passwd", "_bwbroker")
    assert not box.exists("group", "_bwaccess")
    assert box.run("test", "-e", BASE).returncode != 0


def test_refuses_admin_chief(box: Box, vault: Vault) -> None:
    box.sh("usermod -aG sudo chief")
    try:
        done = box.run(*_install(vault, _free_port()))
        assert done.returncode != 0
        assert "refusing" in done.stdout + done.stderr
        _untouched(box)
    finally:
        box.sh("gpasswd -d chief sudo")


def test_refuses_without_terminal(box: Box, vault: Vault) -> None:
    typed = f"{vault.client_id}\n{vault.client_secret}\n{PASSWORD}\n"
    done = box.run(*_install(vault, _free_port()), stdin=typed)
    assert done.returncode != 0
    assert "terminal" in done.stdout + done.stderr
    _untouched(box)


def test_install_then_vault_list_as_chief(box: Box, vault: Vault) -> None:
    code, output = box.converse(_install(vault, _free_port()), _answers(vault))
    assert code == 0, output
    assert not any(s in output for s in (PASSWORD, vault.client_secret, PIN))

    assert box.sh("systemctl is-active chief-bitwarden") == "active"
    pid = box.sh("systemctl show -p MainPID --value chief-bitwarden")
    assert box.sh(f"stat -c %U /proc/{pid}") == "_bwbroker"

    reply = json.loads(
        box.sh(
            shlex.join(["runuser", "-u", "chief", "--", "python3", "-c", ASK, SOCKET])
        )
    )
    assert reply["ok"] is True, reply
    assert [item["name"] for item in reply["items"]] == [ITEM]
    refused = box.run("runuser", "-u", "stranger", "--", "python3", "-c", ASK, SOCKET)
    assert refused.returncode != 0
    assert "PermissionError" in refused.stderr

    # The relay, as chief would run it.
    box.sh(
        "runuser -u chief -- sh -c 'python3 -m venv /home/chief/venv && "
        f"/home/chief/venv/bin/pip install -q mcp=={version('mcp')}'"
    )
    listed = box.sh(
        shlex.join(
            ["runuser", "-u", "chief", "--", "/home/chief/venv/bin/python"]
            + ["-c", RELAY, BASE]
        )
    )
    assert [item["name"] for item in json.loads(listed)["items"]] == [ITEM]

    found = box.sh(f"grep -rl -- {shlex.quote(PASSWORD)} {BASE}")
    assert found == f"{BASE}/state/credentials.json"
    assert box.sh(f"stat -c '%U %a' {found}") == "_bwbroker 600"
    journal = box.sh("journalctl -u chief-bitwarden --no-pager")
    assert PASSWORD not in journal and vault.client_secret not in journal


def test_the_broker_reaches_the_browser_hosts_tab_socket(box: Box) -> None:
    """chief binds the lookup socket in ``tabs/`` and hands it to the group."""
    box.sh(
        "runuser -u chief -- python3 -c "
        + shlex.quote(TAB_HOST)
        + f" {BASE} >/tmp/tab-host.log 2>&1 &"
    )
    ask = (
        "import asyncio, sys; from pathlib import Path; "
        "sys.path.insert(0, sys.argv[1] + '/lib/scripts'); import tab_lookup; "
        "print(asyncio.run(tab_lookup.lookup("
        "Path(sys.argv[1] + '/tabs/tabs.sock'), 's1')))"
    )
    command = shlex.join(
        ["runuser", "-u", "_bwbroker", "--", f"{BASE}/venv/bin/python", "-c"]
        + [ask, BASE]
    )
    box.sh(f"for i in $(seq 50); do test -S {BASE}/tabs/tabs.sock && break; "
           "sleep 0.2; done")  # fmt: skip
    assert box.sh(f"cd / && {command}") == "TAB-s1"


def test_uninstall_leaves_nothing(box: Box) -> None:
    done = box.run(
        "bash", "/root/src/bitwarden/root_uninstall.sh", "--chief-user", "chief"
    )
    assert done.returncode == 0, done.stdout + done.stderr
    _untouched(box)
    assert not box.exists("group", "_bwbroker")
    unit = "/etc/systemd/system/chief-bitwarden.service"
    assert box.run("test", "-e", unit).returncode != 0
    units = box.sh("systemctl list-unit-files --no-pager")
    assert "chief-bitwarden" not in units


def test_a_main_vault_needs_a_typed_yes(box: Box, vault: Vault) -> None:
    for number in range(9):  # ten personal logins with the first
        vault.add_personal_login(f"Personal {number}")
    dialogue = [*_answers(vault), ("Type yes to continue anyway: ", "no")]
    code, output = box.converse(_install(vault, _free_port()), dialogue)
    assert code != 0, output
    assert "main vault" in output and "partial install" in output
    assert box.run("test", "-S", SOCKET).returncode != 0
    # The half-done install comes off, too.
    test_uninstall_leaves_nothing(box)
