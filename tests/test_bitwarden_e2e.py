"""The whole slice against a real Vaultwarden and the real ``bw``:
MCP client -> relay -> broker process -> ``bw`` -> server (over HTTPS), and for
fills -> tab lookup -> a headless Chrome tab on a local site, after the owner
approves on the broker's page with a virtual passkey.

Needs docker, ``bw`` (``npm i -g @bitwarden/cli``) and Google Chrome. Without
them the tests skip; with ``BITWARDEN_E2E_REQUIRED=1`` they fail instead. The
tests run in file order, and the last one stops the server.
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
import bitwarden_site
import bw_approvals
import bw_relay
import cdp_client
import httpx
import passkey_spike
import pytest
import tab_lookup
from bitwarden_passkey import Phone
from conftest import repo_root
from cryptography.hazmat.primitives.asymmetric import ec
from mcp import types
from mcp.shared.memory import create_connected_server_and_client_session

pytestmark = pytest.mark.timeout(300)

IMAGE = "vaultwarden/server:1.37.5"
EMAIL = "e2e@example.com"
PASSWORD = "e2e-master-password-SECRET"
SITE_PASSWORD = "pw-SECRET-site"
PASSKEY_KEY = ec.generate_private_key(ec.SECP256R1())
PASSKEY = passkey_spike.bw_fido2_credential(PASSKEY_KEY, "localhost", b"alice", "alice")
PASSKEY_URI = "http://localhost/"
# One that counts its uses (imported from elsewhere: Bitwarden's own keep none).
COUNTING_PASSKEY = {
    **passkey_spike.bw_fido2_credential(PASSKEY_KEY, "localhost", b"alice", "alice"),
    "counter": "5",
}
SECRETS = (
    "pw-SECRET-e2e",
    "notes-SECRET-e2e",
    "field-SECRET-e2e",
    SITE_PASSWORD,
    PASSKEY["keyValue"],
    COUNTING_PASSKEY["keyValue"],
)
SITE_URI = "http://127.0.0.1/"
LOGIN_URIS = ["https://example.com", "https://login.example.com"]
ITEMS = [  # in reverse name order
    {"name": "E2E Site", "sites": [SITE_URI], "username": "alice"},
    {"name": "E2E Passkey", "sites": [PASSKEY_URI], "username": "alice"},
    {
        "name": "E2E Login",
        "sites": LOGIN_URIS,
        "username": "alice",
    },
    {"name": "E2E Counting Passkey", "sites": [PASSKEY_URI], "username": "alice"},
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
            "uris": [{"uri": uri} for uri in LOGIN_URIS],
        },
    },
    {
        "type": 1,
        "name": "E2E Site",
        "login": {
            "username": "alice",
            "password": SITE_PASSWORD,
            "uris": [{"uri": SITE_URI}],
        },
    },
    {
        "type": 1,
        "name": "E2E Passkey",
        "login": {
            "username": "alice",
            "uris": [{"uri": PASSKEY_URI}],
            "fido2Credentials": [PASSKEY],
        },
    },
    {
        "type": 1,
        "name": "E2E Counting Passkey",
        "login": {
            "username": "alice",
            "uris": [{"uri": PASSKEY_URI}],
            "fido2Credentials": [COUNTING_PASSKEY],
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


def _broker(
    server: Server, workdir: Path, name: str, uid: int, *extra: str
) -> Iterator[str]:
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
                *extra,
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


@pytest.fixture(scope="module")
def site() -> Iterator[bitwarden_site.Site]:
    site = bitwarden_site.Site(SITE_PASSWORD, passkey=PASSKEY_KEY.public_key())
    yield site
    site.close()


@pytest.fixture(scope="module")
def chrome_port() -> Iterator[int]:
    with bitwarden_site.chrome() as port:
        yield port


@dataclass
class Approving:
    """Where the fill broker keeps approvals and serves its page."""

    directory: Path
    port: int

    @property
    def url(self) -> str:
        return f"http://localhost:{self.port}"


@pytest.fixture(scope="module")
def approving(workdir: Path) -> Approving:
    directory = workdir / "approvals"
    directory.mkdir()
    directory.chmod(0o700)
    return Approving(directory, bitwarden_site._free_port())


@pytest.fixture(scope="module")
def fill_broker(
    server: Server, workdir: Path, chrome_port: int, approving: Approving
) -> Iterator[str]:
    flags = (
        ("--tab-socket", str(workdir / "tabs.sock")),
        ("--cdp-port", str(chrome_port)),
        ("--approvals", str(approving.directory)),
        ("--approval-url", approving.url),
        ("--approval-port", str(approving.port)),
    )
    extra = [part for flag in flags for part in flag]
    yield from _broker(server, workdir, "fill", os.getuid(), *extra)


@dataclass
class Browser:
    """What a fill needs: the broker, the session's browser and the site."""

    broker: str
    tabs: Path
    port: int
    site: bitwarden_site.Site

    def url(self, page: str, host: str = "127.0.0.1") -> str:
        return f"http://{host}:{self.site.port}{page}"

    def fill(
        self,
        url: str,
        meta: dict[str, Any] | None,
        tool: str = "vault_fill_login",
        arguments: dict[str, str] | None = None,
    ) -> tuple[bool, str]:
        """Open ``url`` in session s1's tab and call ``tool``."""

        async def go() -> types.CallToolResult:
            target = await cdp_client.create_tab(self.port, url)
            listener = await tab_lookup.serve(self.tabs, {"s1": target}.get)
            try:
                relay = bw_relay.build_server(self.broker)
                async with create_connected_server_and_client_session(relay) as client:
                    return await client.call_tool(
                        tool, arguments or {"item": "E2E Site"}, meta=meta
                    )
            finally:
                await listener.close()
                await cdp_client.close_tab(self.port, target)

        result = asyncio.run(go())
        block = result.content[0]
        assert isinstance(block, types.TextContent)
        assert not any(secret in block.text for secret in (*SECRETS, PASSWORD))
        return bool(result.isError), block.text

    def posted_passwords(self) -> list[str]:
        return [
            path for path, _, form in self.site.posts if SITE_PASSWORD in form.values()
        ]


@pytest.fixture
def browser(
    fill_broker: str, workdir: Path, chrome_port: int, site: bitwarden_site.Site
) -> Browser:
    site.posts.clear()
    return Browser(fill_broker, workdir / "tabs.sock", chrome_port, site)


SESSION = {"chief/thread": "s1"}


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


def _owner_approves_always(chrome_port: int, approving: Approving, link: str) -> None:
    """Enrol a passkey on the broker's page, then approve ``link`` with it."""

    async def go() -> None:
        phone = await Phone.open(chrome_port)
        try:
            approvals = bw_approvals.Approvals(approving.directory, approving.url)
            token = approvals.new_enrollment()  # what install runs as the broker
            await phone.visit(approvals.enroll_link(token))
            await phone.run("bwEnroll()")
            await phone.visit(link)
            await phone.run("bwApprove('always')")
        finally:
            await phone.close()

    asyncio.run(go())


def test_a_fill_waits_for_the_owners_passkey(
    browser: Browser, chrome_port: int, approving: Approving
) -> None:
    url = browser.url("/login")
    is_error, text = browser.fill(url, SESSION)
    assert not is_error, text
    assert text.startswith("pending: "), text
    link = text.partition("approve at ")[2].partition(",")[0]
    request_id = text.rpartition(" ")[2]
    assert link == f"{approving.url}/approve/{request_id}"
    assert browser.site.posts == []

    _owner_approves_always(chrome_port, approving, link)
    assert browser.site.posts == []

    done = browser.fill(url, SESSION, "vault_status", {"id": request_id})
    assert done == (False, "logged_in")
    assert browser.posted_passwords() == ["/session"]

    audit = (approving.directory / "audit.jsonl").read_text()
    for expected in ("E2E Site", "s1", "always"):
        assert expected in audit
    assert not any(secret in audit for secret in (*SECRETS, PASSWORD))


def test_run_with_secret_waits_for_approval_then_scrubs(
    browser: Browser, chrome_port: int, approving: Approving
) -> None:
    url = browser.url("/login")
    ran = "exit code: 0\nstdout:\n[redacted]\n\nstderr:\n"

    def call(tool: str, arguments: dict[str, str]) -> tuple[bool, str]:
        return browser.fill(url, SESSION, tool, arguments)

    wanted = {"item": "E2E Login", "var": "TOKEN", "command": 'echo "$TOKEN"'}
    is_error, text = call("vault_run_with_secret", wanted)
    assert not is_error, text
    assert text.startswith("pending: "), text
    link = text.partition("approve at ")[2].partition(",")[0]
    request_id = text.rpartition(" ")[2]

    _owner_approves_always(chrome_port, approving, link)
    assert call("vault_status", {"id": request_id}) == (False, ran)
    # The standing approval: the hidden field runs at once.
    assert call("vault_run_with_secret", {**wanted, "field": "pin"}) == (False, ran)
    is_error, text = call("vault_run_with_secret", {**wanted, "field": "nope"})
    assert is_error and "no hidden field" in text, text

    approvals = bw_approvals.Approvals(approving.directory, approving.url)
    granted = [
        entry["action"]
        for entry in approvals.list_standing()
        if entry["item"] == "E2E Login"
    ]
    assert granted == [bw_approvals.RUN]  # running commands, not filling
    audit = (approving.directory / "audit.jsonl").read_text()
    assert not any(secret in audit for secret in (*SECRETS, PASSWORD))


@pytest.mark.parametrize(
    "page,status",
    [("/login", "logged_in"), ("/two-step", "logged_in"), ("/mfa", "needs_code")],
)
def test_a_shared_login_is_filled_into_the_sessions_tab(
    browser: Browser, page: str, status: str
) -> None:
    assert browser.fill(browser.url(page), SESSION) == (False, status)
    assert browser.posted_passwords() == ["/session"]


def test_a_fill_on_another_site_is_refused(browser: Browser) -> None:
    is_error, text = browser.fill(browser.url("/login", "localhost"), SESSION)
    assert is_error, text
    assert "not one of the item's sites" in text
    assert browser.site.posts == []


def test_a_fill_without_a_session_is_refused(browser: Browser) -> None:
    is_error, text = browser.fill(browser.url("/login"), None)
    assert is_error, text
    assert "session" in text
    assert browser.site.posts == []


def test_a_passkey_login_waits_for_approval_then_signs_in(
    browser: Browser, chrome_port: int, approving: Approving
) -> None:
    url = browser.url("/passkey", "localhost")
    item = {"item": "E2E Passkey"}
    is_error, text = browser.fill(url, SESSION, arguments=item)
    assert not is_error, text
    assert text.startswith("pending: "), text
    link = text.partition("approve at ")[2].partition(",")[0]
    request_id = text.rpartition(" ")[2]
    assert browser.site.passkey_logins == 0

    _owner_approves_always(chrome_port, approving, link)
    done = browser.fill(url, SESSION, "vault_status", {"id": request_id})
    assert done == (False, "logged_in")
    assert browser.site.passkey_logins == 1
    assert browser.posted_passwords() == []

    audit = (approving.directory / "audit.jsonl").read_text()
    assert "E2E Passkey" in audit
    assert not any(secret in audit for secret in (*SECRETS, PASSWORD))


def test_a_passkey_login_on_another_origin_is_refused(browser: Browser) -> None:
    before = browser.site.passkey_logins
    is_error, text = browser.fill(
        browser.url("/passkey"), SESSION, arguments={"item": "E2E Passkey"}
    )
    assert is_error, text
    assert "not one of the item's sites" in text
    assert browser.site.passkey_logins == before


def test_a_counting_passkeys_uses_are_saved_to_the_vault(
    browser: Browser, chrome_port: int, approving: Approving
) -> None:
    url = browser.url("/passkey", "localhost")
    item = {"item": "E2E Counting Passkey"}
    is_error, text = browser.fill(url, SESSION, arguments=item)
    assert not is_error, text
    link = text.partition("approve at ")[2].partition(",")[0]
    _owner_approves_always(chrome_port, approving, link)
    before = len(browser.site.sign_counts)
    done = browser.fill(url, SESSION, "vault_status", {"id": text.rpartition(" ")[2]})
    assert done == (False, "logged_in")
    # The site refuses a count that does not rise: the first one must be saved.
    assert browser.fill(url, SESSION, arguments=item) == (False, "logged_in")
    assert browser.site.sign_counts[before:] == [6, 7]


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
