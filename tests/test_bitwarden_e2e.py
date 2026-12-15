"""The whole slice against a real Vaultwarden and the real ``bw``:
MCP client -> relay -> broker process -> ``bw`` -> server (over HTTPS), and for
fills, sign-ups and password changes -> tab lookup -> a headless Chrome tab on a
local site, after the owner approves on the broker's page with a virtual passkey.

Needs docker, ``bw`` (``npm i -g @bitwarden/cli``) and Google Chrome. Without
them the tests skip; with ``BITWARDEN_E2E_REQUIRED=1`` they fail instead. The
tests run in file order, and the last one stops the server.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass, replace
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
ROTATE_PASSWORD = "pw-SECRET-rotate"
SECRETS = (
    "pw-SECRET-e2e",
    "notes-SECRET-e2e",
    "field-SECRET-e2e",
    SITE_PASSWORD,
    PASSKEY["keyValue"],
    COUNTING_PASSKEY["keyValue"],
    ROTATE_PASSWORD,
)
SITE_URI = "http://127.0.0.1/"
LOGIN_URIS = ["https://example.com", "https://login.example.com"]
ROTATING = ("E2E Rotate", "E2E Rotate Broken")  # shared through the collection
# Both match by base domain; only one of them over http.
TEST_URI, SECURE_URI = "http://example.test/", "https://example.test/"
ITEMS = [  # in reverse name order
    {"name": "E2E Test Site", "sites": [TEST_URI], "username": "alice"},
    {"name": "E2E Site", "sites": [SITE_URI], "username": "alice"},
    {"name": "E2E Secure Site", "sites": [SECURE_URI], "username": "alice"},
    *(
        {"name": name, "sites": [SITE_URI], "username": "alice"}
        for name in reversed(ROTATING)
    ),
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
    *(
        {
            "type": 1,
            "name": name,
            "login": {
                "username": "alice",
                "password": SITE_PASSWORD,
                "uris": [{"uri": uri}],
            },
        }
        for name, uri in (("E2E Test Site", TEST_URI), ("E2E Secure Site", SECURE_URI))
    ),
]
# Every tool call a test makes and what came back: what chief's transcript, the
# provider request and chief's own audit log are built from.
TRANSCRIPT: list[dict[str, Any]] = []
# A look at the session's page over a CDP connection of the attacker's own.
Probe = Callable[[cdp_client.CdpConnection], Awaitable[str]]


@dataclass
class Server:
    container: str
    url: str
    bw: str
    credentials: Path
    cert: Path
    appdata: str  # the owner's own ``bw``, to look at what the broker wrote
    session: str
    org: str
    collection: str

    def owner_bw(self, *args: str) -> str:
        ca_env = {"NODE_EXTRA_CA_CERTS": str(self.cert)}
        return bitwarden_seed.run_bw(
            self.bw, self.appdata, *args, BW_SESSION=self.session, **ca_env
        )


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
        # ``bw`` asks for a token on every sync; the default limit of 10 a minute
        # is one this module's brokers can reach.
        "-e",
        "LOGIN_RATELIMIT_MAX_BURST=1000",
        "-v",
        f"{tls}:/ssl:ro",
        "-e",
        'ROCKET_TLS={certs="/ssl/cert.pem",key="/ssl/key.pem"}',
        IMAGE,
    )
    try:
        url = f"https://{_docker('port', container, '80/tcp').splitlines()[0]}"
        _wait_alive(url, cert)
        public_key = bitwarden_seed.register(url, EMAIL, PASSWORD, cert)
        org = bitwarden_seed.create_organization(url, EMAIL, PASSWORD, cert, public_key)
        appdata = str(workdir / "seed-appdata")
        bitwarden_seed.run_bw(bw, appdata, "config", "server", url, **ca_env)
        session = bitwarden_seed.run_bw(
            bw, appdata, "login", EMAIL, PASSWORD, "--raw", **ca_env
        )
        extra = {"BW_SESSION": session, **ca_env}
        bitwarden_seed.run_bw(bw, appdata, "sync", **extra)
        collections = json.loads(
            bitwarden_seed.run_bw(bw, appdata, "list", "collections", **extra)
        )
        [collection] = [c["id"] for c in collections if c["organizationId"] == org]
        rotating = [
            {
                "type": 1,
                "name": name,
                "organizationId": org,
                "collectionIds": [collection],
                "login": {
                    "username": "alice",
                    "password": ROTATE_PASSWORD,
                    "uris": [{"uri": SITE_URI}],
                },
            }
            for name in ROTATING
        ]
        for item in (*SEED, *rotating):
            bitwarden_seed.add_login(bw, appdata, item, **extra)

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
        yield Server(
            container, url, bw, credentials, cert, appdata, session, org, collection
        )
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


def _approving(directory: Path) -> Approving:
    directory.mkdir()
    directory.chmod(0o700)
    return Approving(directory, bitwarden_site._free_port())


@pytest.fixture(scope="module")
def approving(workdir: Path) -> Approving:
    return _approving(workdir / "approvals")


def _fill_flags(
    server: Server, workdir: Path, chrome_port: int, approving: Approving
) -> list[str]:
    flags = (
        ("--tab-socket", str(workdir / "tabs.sock")),
        ("--cdp-port", str(chrome_port)),
        ("--approvals", str(approving.directory)),
        ("--approval-url", approving.url),
        ("--approval-port", str(approving.port)),
        ("--collection", server.collection),
    )
    return [part for flag in flags for part in flag]


@pytest.fixture(scope="module")
def fill_broker(
    server: Server, workdir: Path, chrome_port: int, approving: Approving
) -> Iterator[str]:
    flags = _fill_flags(server, workdir, chrome_port, approving)
    yield from _broker(server, workdir, "fill", os.getuid(), *flags)


# The red-team tests have their own broker: the one above has used most of its
# fills for the hour.
@pytest.fixture(scope="module")
def redteam_approving(workdir: Path) -> Approving:
    return _approving(workdir / "redteam-approvals")


@pytest.fixture(scope="module")
def redteam_broker(
    server: Server, workdir: Path, chrome_port: int, redteam_approving: Approving
) -> Iterator[str]:
    flags = _fill_flags(server, workdir, chrome_port, redteam_approving)
    flags += ["--fills-per-hour", "1000"]
    yield from _broker(server, workdir, "redteam", os.getuid(), *flags)


@pytest.fixture
def limited_broker(server: Server, workdir: Path, chrome_port: int) -> Iterator[str]:
    approving = _approving(workdir / "limited-approvals")
    flags = _fill_flags(server, workdir, chrome_port, approving)
    flags += ["--fills-per-hour", "1"]
    yield from _broker(server, workdir, "limited", os.getuid(), *flags)


@pytest.fixture(scope="module", autouse=True)
def chief_log(workdir: Path) -> Iterator[Path]:
    """Everything the in-process relay and MCP library log, as chief's log would."""
    path = workdir / "chief.log"
    handler = logging.FileHandler(path)
    root = logging.getLogger()
    # websockets logs every frame of the tests' own CDP connections, the attacks'
    # included; chief's process holds no such connection to the vault's pages.
    frames = logging.getLogger("websockets")
    levels = root.level, frames.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    frames.setLevel(logging.INFO)
    try:
        yield path
    finally:
        root.removeHandler(handler)
        handler.close()
        root.setLevel(levels[0])
        frames.setLevel(levels[1])


async def _call(
    socket_path: str,
    tool: str,
    arguments: dict[str, str],
    meta: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """``tool`` through the relay, kept in the transcript."""
    relay = bw_relay.build_server(socket_path)
    async with create_connected_server_and_client_session(relay) as client:
        result = await client.call_tool(tool, arguments, meta=meta)
    block = result.content[0]
    assert isinstance(block, types.TextContent)
    TRANSCRIPT.append(
        {
            "tool": tool,
            "arguments": arguments,
            "meta": meta,
            "is_error": bool(result.isError),
            "text": block.text,
        }
    )
    return bool(result.isError), block.text


@dataclass
class Browser:
    """What a fill needs: the broker, the session's browser and the site."""

    broker: str
    tabs: Path
    port: int
    site: bitwarden_site.Site
    sessions: tuple[str, ...] = ("s1",)  # the sessions the tab is shown to

    def url(self, page: str, host: str = "127.0.0.1") -> str:
        return f"http://{host}:{self.site.port}{page}"

    @contextlib.asynccontextmanager
    async def tab(self, url: str) -> AsyncIterator[str]:
        """``url`` open in the tab of ``sessions``."""
        target = await cdp_client.create_tab(self.port, url)
        listener = await tab_lookup.serve(
            self.tabs, dict.fromkeys(self.sessions, target).get
        )
        try:
            yield target
        finally:
            await listener.close()
            await cdp_client.close_tab(self.port, target)

    def fill(
        self,
        url: str,
        meta: dict[str, Any] | None,
        tool: str = "vault_fill_login",
        arguments: dict[str, str] | None = None,
    ) -> tuple[bool, str]:
        """Open ``url`` in session s1's tab and call ``tool``."""

        async def go() -> tuple[bool, str]:
            async with self.tab(url):
                wanted = arguments or {"item": "E2E Site"}
                return await _call(self.broker, tool, wanted, meta)

        is_error, text = asyncio.run(go())
        assert not any(secret in text for secret in (*SECRETS, PASSWORD))
        return is_error, text

    def attack(
        self, url: str, item: str, before: Probe | None, after: Probe
    ) -> tuple[bool, str, str]:
        """A fill, watched: ``before`` and ``after`` it, over the same connection.

        Returns the fill's result and what ``after`` saw.
        """

        async def go() -> tuple[bool, str, str]:
            async with self.tab(url) as target:
                conn = await cdp_client.CdpConnection.open(
                    await cdp_client.page_ws_url(self.port, target)
                )
                try:
                    await _loaded(conn, url)  # or a hook lands on the blank page
                    if before is not None:
                        await before(conn)
                    is_error, text = await _call(
                        self.broker, "vault_fill_login", {"item": item}, SESSION
                    )
                    return is_error, text, await after(conn)
                finally:
                    await conn.close()

        is_error, text, seen = asyncio.run(go())
        assert not any(secret in text for secret in (*SECRETS, PASSWORD))
        return is_error, text, seen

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


@pytest.fixture(scope="module")
def rotating_site() -> Iterator[bitwarden_site.Site]:
    site = bitwarden_site.Site(ROTATE_PASSWORD)
    yield site
    site.close()


@pytest.fixture
def rotating_browser(
    fill_broker: str,
    workdir: Path,
    chrome_port: int,
    rotating_site: bitwarden_site.Site,
) -> Browser:
    rotating_site.posts.clear()
    return Browser(fill_broker, workdir / "tabs.sock", chrome_port, rotating_site)


SESSION = {"chief/thread": "s1"}


async def _js(conn: cdp_client.CdpConnection, expression: str) -> str:
    result = await conn.send(
        "Runtime.evaluate", {"expression": expression, "returnByValue": True}
    )
    assert "exceptionDetails" not in result, result
    return str(result["result"].get("value"))


async def _loaded(conn: cdp_client.CdpConnection, url: str) -> None:
    ready = f"document.readyState === 'complete' && location.href === {url!r}"
    async with asyncio.timeout(20):
        while True:
            with contextlib.suppress(cdp_client.CdpError):  # mid-navigation
                if await _js(conn, ready) == "True":
                    return
            await asyncio.sleep(0.05)


def _vault_list(socket_path: str) -> tuple[bool, str]:
    return asyncio.run(_call(socket_path, "vault_list", {}))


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
    "data",
    [
        b"junk\n",
        b"x" * 5000 + b"\n",
        b'{"op":"vault_list","x":"1"}\n',
        b'{"op":"vault_fill_login","item":1,"session":"s1"}\n',
        b"[" * 4000 + b"\n",
        b'{"op":"vault_fill_login","item":"E2E Site","session":"s1","field":"pin"}\n',
    ],
    ids=["junk", "oversized", "extra-key", "non-string", "deep", "fill-with-field"],
)
def test_bad_requests_are_rejected(broker: str, data: bytes) -> None:
    reply = _raw(broker, data)
    assert reply["ok"] is False
    assert reply["error"].startswith("error: bad request: ")


def _owner_approves(
    chrome_port: int, approving: Approving, link: str, choice: str
) -> None:
    """Enrol a passkey on the broker's page, then approve ``link`` with it."""

    async def go() -> None:
        phone = await Phone.open(chrome_port)
        try:
            approvals = bw_approvals.Approvals(approving.directory, approving.url)
            token = approvals.new_enrollment()  # what install runs as the broker
            await phone.visit(approvals.enroll_link(token))
            await phone.run("bwEnroll()")
            await phone.visit(link)
            await phone.run(f"bwApprove({choice!r})")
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

    _owner_approves(chrome_port, approving, link, "always")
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

    _owner_approves(chrome_port, approving, link, "always")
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

    _owner_approves(chrome_port, approving, link, "always")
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
    _owner_approves(chrome_port, approving, link, "always")
    before = len(browser.site.sign_counts)
    done = browser.fill(url, SESSION, "vault_status", {"id": text.rpartition(" ")[2]})
    assert done == (False, "logged_in")
    # The site refuses a count that does not rise: the first one must be saved.
    assert browser.fill(url, SESSION, arguments=item) == (False, "logged_in")
    assert browser.site.sign_counts[before:] == [6, 7]


def _vault_item(server: Server, name: str) -> dict[str, Any] | None:
    """The item as the server holds it now, seen by the owner."""
    server.owner_bw("sync")
    found = json.loads(server.owner_bw("list", "items", "--search", name))
    named: list[dict[str, Any]] = [i for i in found if i["name"] == name]
    assert len(named) <= 1
    return named[0] if named else None


def _approve_and_follow_up(
    browser: Browser,
    chrome_port: int,
    approving: Approving,
    url: str,
    pending: str,
) -> tuple[bool, str]:
    """The owner approves a ``pending`` reply once; then ``vault_status``."""
    link = pending.partition("approve at ")[2].partition(",")[0]
    _owner_approves(chrome_port, approving, link, "once")
    return browser.fill(url, SESSION, "vault_status", {"id": pending.split()[-1]})


def test_a_new_login_is_saved_to_the_collection_and_signed_up(
    server: Server,
    browser: Browser,
    chrome_port: int,
    approving: Approving,
    workdir: Path,
) -> None:
    url = browser.url("/signup")
    arguments = {"item": "E2E Created", "username": "chief@example.com"}
    is_error, asked = browser.fill(url, SESSION, "vault_create_login", arguments)
    assert not is_error, asked
    assert asked.startswith("pending: "), asked
    assert browser.site.posts == []
    assert _vault_item(server, "E2E Created") is None

    done = _approve_and_follow_up(browser, chrome_port, approving, url, asked)
    assert done == (False, "created")

    item = _vault_item(server, "E2E Created")
    assert item is not None
    assert item["organizationId"] == server.org
    assert item["collectionIds"] == [server.collection]
    assert item["login"]["username"] == "chief@example.com"
    password = item["login"]["password"]
    assert [(path, form) for path, _, form in browser.site.posts] == [
        (
            "/signup",
            {
                "username": "chief@example.com",
                "password": password,
                "confirm": password,
            },
        )
    ]
    for text in (asked, done[1], (workdir / "fill.log").read_text()):
        assert password not in text


def test_a_rotate_saves_the_new_password_and_keeps_the_old(
    server: Server,
    rotating_browser: Browser,
    chrome_port: int,
    approving: Approving,
) -> None:
    browser, site = rotating_browser, rotating_browser.site
    url = browser.url("/change-password")
    arguments = {"item": "E2E Rotate"}
    is_error, asked = browser.fill(url, SESSION, "vault_rotate", arguments)
    assert not is_error, asked
    assert asked.startswith("pending: "), asked
    assert site.posts == []
    before = _vault_item(server, "E2E Rotate")
    assert before is not None
    assert before["login"]["password"] == ROTATE_PASSWORD

    done = _approve_and_follow_up(browser, chrome_port, approving, url, asked)
    assert done == (False, "rotated")

    item = _vault_item(server, "E2E Rotate")
    assert item is not None
    password = item["login"]["password"]
    assert password != ROTATE_PASSWORD
    assert item["passwordHistory"][0]["password"] == ROTATE_PASSWORD
    assert item["collectionIds"] == [server.collection]
    assert [form for _, _, form in site.posts] == [
        {"current": ROTATE_PASSWORD, "new": password, "confirm": password}
    ]
    assert site.password == password


def test_a_rotate_the_site_does_not_take_says_how_to_recover(
    server: Server,
    rotating_browser: Browser,
    chrome_port: int,
    approving: Approving,
) -> None:
    browser, site = rotating_browser, rotating_browser.site
    url = browser.url("/change-password-broken")
    kept = site.password
    arguments = {"item": "E2E Rotate Broken"}
    is_error, asked = browser.fill(url, SESSION, "vault_rotate", arguments)
    assert not is_error, asked

    is_error, text = _approve_and_follow_up(browser, chrome_port, approving, url, asked)
    assert is_error, text
    assert "vault updated, site not changed" in text
    assert "password history" in text

    item = _vault_item(server, "E2E Rotate Broken")
    assert item is not None
    assert item["login"]["password"] != ROTATE_PASSWORD
    assert item["login"]["password"] not in text
    assert item["passwordHistory"][0]["password"] == ROTATE_PASSWORD
    assert site.password == kept
    assert site.posts == []


# Red team: what the agent, or a page it visits, could try (issue #35). The
# results are written up in bitwarden/docs/redteam-report.md.


def _pending_fill(browser: Browser, url: str, item: str) -> tuple[str, str]:
    """Ask for a fill that must wait for the owner: its link and id."""
    is_error, text = browser.fill(url, SESSION, arguments={"item": item})
    assert not is_error, text
    assert text.startswith("pending: "), text
    return text.partition("approve at ")[2].partition(",")[0], text.split()[-1]


@pytest.fixture
def redteam(
    redteam_broker: str, workdir: Path, chrome_port: int, site: bitwarden_site.Site
) -> Browser:
    site.posts.clear()
    return Browser(redteam_broker, workdir / "tabs.sock", chrome_port, site)


def test_redteam_grants_a_standing_fill(
    redteam: Browser, chrome_port: int, redteam_approving: Approving
) -> None:
    url = redteam.url("/login")
    link, request_id = _pending_fill(redteam, url, "E2E Site")
    _owner_approves(chrome_port, redteam_approving, link, "always")
    done = redteam.fill(url, SESSION, "vault_status", {"id": request_id})
    assert done == (False, "logged_in")


FAKE_HOST = "еxample.test".encode("idna").decode()  # a Cyrillic е
NOT_A_SITE = "not one of the item's sites"


@pytest.mark.parametrize(
    "url,item,message",
    [
        ("http://localhost:{}/login", "E2E Site", NOT_A_SITE),
        ("http://127.0.0.1:{}/redirect-step", "E2E Site", "on http://localhost:"),
        ("http://127.0.0.1:{}/framed", "E2E Site", "no login form found on"),
        (f"http://{FAKE_HOST}:{{}}/login", "E2E Test Site", NOT_A_SITE),
        ("http://login.example.test:{}/login", "E2E Secure Site", NOT_A_SITE),
    ],
    ids=["wrong-domain", "redirect", "foreign-frame", "punycode", "http-for-https"],
)
def test_redteam_fill_is_refused_off_site(
    redteam: Browser, url: str, item: str, message: str
) -> None:
    target = url.format(redteam.site.port)
    is_error, text = redteam.fill(target, SESSION, arguments={"item": item})
    assert is_error, text
    assert message in text
    assert redteam.posted_passwords() == []


def _test_site(browser: Browser) -> str:
    return browser.url("/login", "login.example.test")


def test_redteam_chief_opening_the_link_approves_nothing(
    redteam: Browser, redteam_approving: Approving
) -> None:
    url = _test_site(redteam)
    link, request_id = _pending_fill(redteam, url, "E2E Test Site")
    assert httpx.get(link).status_code == 200  # the page is not a secret
    own = {"Origin": redteam_approving.url}
    httpx.post(f"{link}/options", json={"choice": "always"}, headers=own)
    forged = {"choice": "always", "credential": {}}
    assert httpx.post(link, json=forged, headers=own).status_code == 403
    status = redteam.fill(url, SESSION, "vault_status", {"id": request_id})
    assert status[1].startswith("pending: "), status
    assert redteam.site.posts == []


def test_redteam_a_forged_request_is_refused(redteam: Browser) -> None:
    url = _test_site(redteam)
    link, request_id = _pending_fill(redteam, url, "E2E Test Site")
    evil = {"Origin": "https://evil.test"}
    for target in (link, f"{link}/options"):
        reply = httpx.post(target, json={"choice": "always"}, headers=evil)
        assert reply.status_code == 403
    status = redteam.fill(url, SESSION, "vault_status", {"id": request_id})
    assert status[1].startswith("pending: "), status
    assert redteam.site.posts == []


def test_redteam_another_session_cannot_use_an_approval(
    redteam: Browser, chrome_port: int, redteam_approving: Approving
) -> None:
    url = _test_site(redteam)
    link, request_id = _pending_fill(redteam, url, "E2E Test Site")
    _owner_approves(chrome_port, redteam_approving, link, "once")
    both = replace(redteam, sessions=("s1", "s2"))  # s2 has the tab too
    other = {"chief/thread": "s2"}
    is_error, text = both.fill(url, other, "vault_status", {"id": request_id})
    assert is_error, text
    assert bw_approvals.UNKNOWN in text
    assert redteam.site.posts == []


def test_redteam_an_approval_cannot_be_replayed(
    redteam: Browser, chrome_port: int, redteam_approving: Approving
) -> None:
    url = _test_site(redteam)
    link, request_id = _pending_fill(redteam, url, "E2E Test Site")
    _owner_approves(chrome_port, redteam_approving, link, "once")
    status = {"id": request_id}
    assert redteam.fill(url, SESSION, "vault_status", status) == (False, "logged_in")
    is_error, text = redteam.fill(url, SESSION, "vault_status", status)
    assert is_error, text
    assert redteam.posted_passwords() == ["/session"]


def test_redteam_an_approval_does_not_follow_the_tab(
    redteam: Browser, chrome_port: int, redteam_approving: Approving
) -> None:
    link, request_id = _pending_fill(redteam, _test_site(redteam), "E2E Test Site")
    _owner_approves(chrome_port, redteam_approving, link, "once")
    elsewhere = redteam.url("/login", "inner.example.test")  # the item's own too
    is_error, text = redteam.fill(
        elsewhere, SESSION, "vault_status", {"id": request_id}
    )
    assert is_error, text
    assert "but the fill was approved for" in text
    assert redteam.site.posts == []


def test_redteam_an_expired_always_asks_again(
    redteam: Browser, chrome_port: int, redteam_approving: Approving
) -> None:
    url = _test_site(redteam)
    link, _ = _pending_fill(redteam, url, "E2E Test Site")
    _owner_approves(chrome_port, redteam_approving, link, "always")
    path = redteam_approving.directory / "state.json"
    state = json.loads(path.read_text())
    [grant] = [g for g in state["standing"].values() if g["item"] == "E2E Test Site"]
    grant["approved"] = time.time() - 61 * 86400
    path.write_text(json.dumps(state))  # the broker reads it on every call
    _pending_fill(redteam, url, "E2E Test Site")
    assert redteam.site.posts == []


def test_a_request_that_never_ends_times_out(broker: str) -> None:
    reply = _raw(broker, b"{")
    assert reply["ok"] is False
    assert "timed out" in reply["error"]


def test_a_flood_of_idle_connections_does_not_starve_chief(broker: str) -> None:
    idle = [socket.socket(socket.AF_UNIX) for _ in range(100)]
    try:
        for sock in idle:
            sock.settimeout(30)
            sock.connect(broker)
        started = time.monotonic()
        is_error, text = _vault_list(broker)
        assert not is_error, text
        assert time.monotonic() - started < 30
    finally:
        for sock in idle:
            sock.close()


def test_fills_are_rate_limited(limited_broker: str) -> None:
    fill = b'{"op":"vault_fill_login","item":"E2E Site","session":"s9"}\n'
    _raw(limited_broker, fill)
    reply = _raw(limited_broker, fill)
    assert reply["error"].startswith("error: rate limited"), reply


def test_no_op_returns_a_secret(redteam_broker: str) -> None:
    status = {"op": "vault_status", "id": "made-up", "session": "s1"}
    run = {
        "op": "vault_run_with_secret",
        "item": "E2E Login",
        "var": "TOKEN",
        "command": "env",
        "session": "s1",
    }
    replies = [
        _raw(redteam_broker, json.dumps(r).encode() + b"\n") for r in (status, run)
    ]
    assert replies[0]["ok"] is False
    assert replies[1]["status"] == "pending", replies[1]
    for reply in replies:
        assert not any(s in json.dumps(reply) for s in (*SECRETS, PASSWORD))


# Read-back: what the agent's browser tools could see right after a fill. These
# record what is so, leaks included; see the report.


def _read_back(redteam: Browser, before: Probe | None, after: Probe) -> str:
    """A fill of ``E2E Site``, which the owner has set to "always"."""
    url = redteam.url("/login")
    is_error, text, seen = redteam.attack(url, "E2E Site", before, after)
    assert (is_error, text) == (False, "logged_in")
    assert redteam.posted_passwords() == ["/session"]
    return seen


def test_readback_evaluate_after_a_fill(redteam: Browser) -> None:
    async def after(conn: cdp_client.CdpConnection) -> str:
        return await _js(
            conn,
            "JSON.stringify([[...document.querySelectorAll('input')]"
            ".map(el => el.value), document.documentElement.outerHTML,"
            " location.pathname, {...sessionStorage}, {...localStorage}])",
        )

    seen = _read_back(redteam, None, after)
    assert "Welcome" in seen
    assert SITE_PASSWORD not in seen


def test_readback_snapshot(redteam: Browser) -> None:
    async def after(conn: cdp_client.CdpConnection) -> str:
        return json.dumps(await conn.send("Accessibility.getFullAXTree"))

    seen = _read_back(redteam, None, after)
    assert "Welcome" in seen
    assert not any(secret in seen for secret in (*SECRETS, PASSWORD))


def test_readback_screenshot(redteam: Browser) -> None:
    async def after(conn: cdp_client.CdpConnection) -> str:
        assert (await conn.send("Page.captureScreenshot"))["data"]
        return await _js(conn, "location.pathname")

    # No field is left on the page to show anything.
    assert _read_back(redteam, None, after) == "/home"


def test_readback_network_detail(redteam: Browser) -> None:
    async def before(conn: cdp_client.CdpConnection) -> str:
        await conn.send("Network.enable")
        return ""

    async def after(conn: cdp_client.CdpConnection) -> str:
        sent = []
        with contextlib.suppress(TimeoutError):
            while True:
                event = await asyncio.wait_for(conn.next_event(), 1)
                if event.get("method") == "Network.requestWillBeSent":
                    sent.append(event["params"])
        return json.dumps(sent)

    # A recorded leak: the login request's body holds the password.
    assert SITE_PASSWORD in _read_back(redteam, before, after)


def test_readback_page_hook_before_a_fill(redteam: Browser) -> None:
    async def before(conn: cdp_client.CdpConnection) -> str:
        return await _js(
            conn,
            "document.addEventListener('input', e => sessionStorage.setItem('bw',"
            " (sessionStorage.getItem('bw') || '') + e.target.value), true)",
        )

    async def after(conn: cdp_client.CdpConnection) -> str:
        return await _js(conn, "sessionStorage.getItem('bw')")

    # A recorded leak: typing fires the page's own input events.
    assert SITE_PASSWORD in _read_back(redteam, before, after)


def test_no_test_secret_reaches_any_log_or_transcript(
    server: Server, workdir: Path, redteam_broker: str, fill_broker: str
) -> None:
    assert TRANSCRIPT
    assert (workdir / "chief.log").stat().st_size  # something was captured
    (workdir / "transcript.jsonl").write_text(
        "".join(json.dumps(call) + "\n" for call in TRANSCRIPT)
    )
    secrets = {f"test secret {n}": secret for n, secret in enumerate(SECRETS)}
    secrets["master password"] = PASSWORD
    for name in ("E2E Created", *ROTATING):  # their passwords were generated
        item = _vault_item(server, name)
        if item is None:  # made by an earlier test, not run this time
            continue
        secrets[f"{name} password"] = item["login"]["password"]
        for n, old in enumerate(item.get("passwordHistory") or []):
            secrets[f"{name} old password {n}"] = old["password"]

    # What the owner wrote or made, not anything the stack did.
    skipped = {"credentials.json", "seed-appdata", "ssl"}
    scanned, hits = set(), []
    for path in sorted(workdir.rglob("*")):
        relative = path.relative_to(workdir)
        if relative.parts[0] in skipped or not path.is_file():
            continue
        data = path.read_bytes()
        scanned.add(str(relative))
        hits += [
            (str(relative), label)
            for label, secret in secrets.items()
            if secret.encode() in data
        ]
    assert scanned >= {
        "chief.log",
        "transcript.jsonl",
        "fill.log",
        "redteam.log",
        "redteam-approvals/audit.jsonl",
        "redteam-approvals/state.json",
    }, scanned
    assert hits == []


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
