"""The approval page: a real Chrome with a virtual passkey against the real app,
and what it takes to be refused."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import bitwarden_site
import bw_approval_page
import bw_approvals
import httpx
import pytest
from bitwarden_passkey import Phone, served
from starlette.testclient import TestClient

pytestmark = pytest.mark.timeout(120)


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture(scope="module")
def chrome_port() -> Iterator[int]:
    with bitwarden_site.chrome() as port:
        yield port


@dataclass
class Page:
    """The served approval page and the phone that enrolled on it."""

    approvals: Any
    clock: Clock
    port: int
    phone: Any
    http: httpx.AsyncClient

    def request(self, item: str = "Example", item_id: str = "id-1") -> str:
        site = "https://example.com"
        return str(self.approvals.request(item_id, item, site, "s1"))

    def state(self, request_id: str) -> str:
        return str(self.approvals.get(request_id).state)

    async def open(self, request_id: str) -> None:
        await self.phone.visit(self.approvals.link(request_id))

    async def assertion(self, request_id: str, choice: str) -> Any:
        """Sign on the request's own page, without posting it."""
        await self.open(request_id)
        return await self.phone.run(f"bwAssert({choice!r})")

    async def post(
        self, path: str, body: Any, origin: str | None = "ours"
    ) -> httpx.Response:
        headers = {}
        if origin is not None:
            headers["Origin"] = self.approvals.origin if origin == "ours" else origin
        url = f"{self.approvals.origin}{path}"
        return await self.http.post(url, json=body, headers=headers)


@pytest.fixture
def approval_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "approvals"
    directory.mkdir()
    directory.chmod(0o700)
    return directory


Scenario = Callable[[Page], Awaitable[None]]
Run = Callable[[Scenario], None]


@pytest.fixture
def run(chrome_port: int, approval_dir: Path) -> Run:
    """Run a scenario with the page served and a passkey already enrolled."""

    def runner(scenario: Scenario) -> None:
        async def go() -> None:
            clock = Clock()
            port = bitwarden_site._free_port()
            approvals = bw_approvals.Approvals(
                approval_dir, f"http://localhost:{port}", clock
            )
            app = bw_approval_page.build_app(approvals)
            async with served(app, port), httpx.AsyncClient() as http:
                phone = await Phone.open(chrome_port)
                try:
                    token = approvals.new_enrollment()
                    await phone.visit(approvals.enroll_link(token))
                    await phone.run("bwEnroll()")
                    await scenario(Page(approvals, clock, port, phone, http))
                finally:
                    await phone.close()

        asyncio.run(go())

    return runner


def test_approving_once(run: Run) -> None:
    async def scenario(page: Page) -> None:
        request_id = page.request()
        await page.open(request_id)
        text = await page.phone.run("document.body.innerText")
        for shown in ("Example", "https://example.com", "s1", "fill username"):
            assert shown in text
        await page.phone.run("bwApprove('once')")
        assert page.state(request_id) == "approved"
        assert not page.approvals.standing("id-1")

    run(scenario)


def test_approving_always(run: Run) -> None:
    async def scenario(page: Page) -> None:
        request_id = page.request()
        await page.open(request_id)
        await page.phone.run("bwApprove('always')")
        assert page.state(request_id) == "approved"
        assert page.approvals.standing("id-1")

    run(scenario)


@pytest.mark.parametrize(
    "credential",
    [{}, "garbage", None, {"id": "AAAA", "rawId": "AAAA", "type": "public-key"}],
    ids=["empty", "garbage", "none", "unknown-id"],
)
def test_no_approval_without_a_valid_passkey(run: Run, credential: Any) -> None:
    async def scenario(page: Page) -> None:
        request_id = page.request()
        path = f"/approve/{request_id}"
        unasked = await page.post(path, {"choice": "once", "credential": credential})
        assert unasked.status_code == 403
        assert (
            await page.post(f"{path}/options", {"choice": "once"})
        ).status_code == 200
        reply = await page.post(path, {"choice": "once", "credential": credential})
        assert reply.status_code == 403
        assert page.state(request_id) == "pending"

    run(scenario)


def test_another_phones_passkey_cannot_approve(run: Run, chrome_port: int) -> None:
    async def scenario(page: Page) -> None:
        request_id = page.request()
        stranger = await Phone.open(chrome_port)
        try:
            await stranger.visit(page.approvals.link(request_id))
            with pytest.raises(AssertionError, match="NotAllowedError"):
                await stranger.run("bwApprove('once')")
        finally:
            await stranger.close()
        assert page.state(request_id) == "pending"

    run(scenario)


def test_an_assertion_cannot_be_replayed(run: Run) -> None:
    async def scenario(page: Page) -> None:
        request_id = page.request()
        body = {
            "choice": "once",
            "credential": await page.assertion(request_id, "once"),
        }
        path = f"/approve/{request_id}"
        assert (await page.post(path, body)).status_code == 200
        assert (await page.post(path, body)).status_code == 403

        later = page.request()
        path = f"/approve/{later}"
        await page.post(f"{path}/options", {"choice": "once"})
        assert (await page.post(path, body)).status_code == 403
        assert page.state(later) == "pending"

    run(scenario)


def test_an_assertion_for_one_item_approves_no_other(run: Run) -> None:
    async def scenario(page: Page) -> None:
        x, y = page.request("X", "id-x"), page.request("Y", "id-y")
        assert (
            await page.post(f"/approve/{x}/options", {"choice": "once"})
        ).status_code == 200
        body = {"choice": "once", "credential": await page.assertion(y, "once")}
        assert (await page.post(f"/approve/{x}", body)).status_code == 403
        assert page.state(x) == "pending"
        assert (await page.post(f"/approve/{y}", body)).status_code == 200

    run(scenario)


def test_the_choice_cannot_be_changed(run: Run) -> None:
    async def scenario(page: Page) -> None:
        request_id = page.request()
        credential = await page.assertion(request_id, "once")
        body = {"choice": "always", "credential": credential}
        assert (await page.post(f"/approve/{request_id}", body)).status_code == 403
        assert page.state(request_id) == "pending"
        assert not page.approvals.standing("id-1")

    run(scenario)


@pytest.mark.parametrize(
    "origin", [None, "https://evil.test", "null"], ids=["missing", "wrong", "null"]
)
def test_a_forged_request_is_refused(run: Run, origin: str | None) -> None:
    async def scenario(page: Page) -> None:
        request_id = page.request()
        path = f"/approve/{request_id}"
        body = {
            "choice": "once",
            "credential": await page.assertion(request_id, "once"),
        }
        for url, sent in ((f"{path}/options", {"choice": "once"}), (path, body)):
            assert (await page.post(url, sent, origin=origin)).status_code == 403
        assert page.state(request_id) == "pending"
        assert (await page.post(path, body)).status_code == 200  # untouched by them

    run(scenario)


def test_an_expired_request_cannot_be_approved(run: Run) -> None:
    async def scenario(page: Page) -> None:
        request_id = page.request()
        path = f"/approve/{request_id}"
        body = {
            "choice": "once",
            "credential": await page.assertion(request_id, "once"),
        }
        page.clock.now += bw_approvals.REQUEST_SECONDS + 1
        assert (await page.http.get(page.approvals.link(request_id))).status_code == 410
        assert (await page.post(path, body)).status_code == 403
        assert (
            await page.post(f"{path}/options", {"choice": "once"})
        ).status_code == 403

    run(scenario)


def test_a_spent_or_made_up_enrolment_link_is_refused(run: Run) -> None:
    async def scenario(page: Page) -> None:
        spent = page.approvals.new_enrollment()
        await page.phone.visit(page.approvals.enroll_link(spent))
        await page.phone.run("bwEnroll()")
        for token in (spent, "made-up"):
            url = page.approvals.enroll_link(token)
            assert (await page.http.get(url)).status_code == 410
            for path in (f"/enroll/{token}/options", f"/enroll/{token}"):
                reply = await page.post(path, {"credential": {}})
                assert reply.status_code == 410
        assert len(page.approvals.passkeys()) == 2

    run(scenario)


def test_a_bad_registration_keeps_no_passkey(run: Run) -> None:
    async def scenario(page: Page) -> None:
        token = page.approvals.new_enrollment()
        assert (await page.post(f"/enroll/{token}/options", {})).status_code == 200
        reply = await page.post(f"/enroll/{token}", {"credential": {}})
        assert reply.status_code == 403
        assert len(page.approvals.passkeys()) == 1

    run(scenario)


@pytest.fixture
def approvals(approval_dir: Path) -> Any:
    return bw_approvals.Approvals(approval_dir, "http://localhost:8132", Clock())


@pytest.fixture
def client(approvals: Any) -> TestClient:
    return TestClient(bw_approval_page.build_app(approvals))


def test_no_passkey_enrolled_yet(approvals: Any, client: TestClient) -> None:
    request_id = approvals.request("id-1", "Example", "https://example.com", "s1")
    reply = client.post(
        f"/approve/{request_id}/options",
        json={"choice": "once"},
        headers={"Origin": approvals.origin},
    )
    assert reply.status_code == 409


def test_the_page_escapes_what_it_shows_and_locks_down(
    approvals: Any, client: TestClient
) -> None:
    request_id = approvals.request("id-1", "<b>x</b>", "https://example.com", "<i>")
    for path in (f"/approve/{request_id}", f"/bitwarden/approve/{request_id}", "/no"):
        reply = client.get(path)
        assert reply.headers["Cache-Control"] == "no-store"
        assert reply.headers["Referrer-Policy"] == "no-referrer"
        assert reply.headers["X-Frame-Options"] == "DENY"
        assert reply.headers["Content-Security-Policy"] == "frame-ancestors 'none'"
        assert "<b>x</b>" not in reply.text and "<i>" not in reply.text
        assert reply.status_code == (404 if path == "/no" else 200)
    assert "&lt;b&gt;x&lt;/b&gt;" in client.get(f"/approve/{request_id}").text


def test_posts_must_be_small_json(approvals: Any, client: TestClient) -> None:
    ours = {"Origin": approvals.origin}
    url = "/approvals/revoke"
    form = client.post(url, data={"item_id": "id-1"}, headers=ours)
    assert form.status_code == 403
    big = client.post(url, json={"item_id": "x" * 20000}, headers=ours)
    assert big.status_code == 413


def test_standing_approvals_are_listed_and_revoked(
    approvals: Any, client: TestClient
) -> None:
    request_id = approvals.request("id-1", "Example", "https://example.com", "s1")
    approvals.approve(request_id, bw_approvals.ALWAYS)
    page = client.get("/approvals")
    assert page.status_code == 200
    assert "Example" in page.text and "never" in page.text
    approvals.use_standing("id-1")
    assert "2027-01-15 08:00 UTC" in client.get("/bitwarden/approvals").text

    forged = client.post("/approvals/revoke", json={"item_id": "id-1"})
    assert forged.status_code == 403 and approvals.standing("id-1")
    reply = client.post(
        "/approvals/revoke",
        json={"item_id": "id-1"},
        headers={"Origin": approvals.origin},
    )
    assert reply.status_code == 200
    assert not approvals.standing("id-1")
    assert "Example" not in client.get("/approvals").text


@pytest.mark.parametrize(
    "field,secret", [("", "password"), ("pin", "hidden field pin")]
)
def test_the_page_shows_what_a_run_will_do(
    approvals: Any, client: TestClient, field: str, secret: str
) -> None:
    request_id = approvals.request(
        "id-1",
        "Example",
        "",
        "s1",
        action=bw_approvals.RUN,
        var="TOKEN",
        command='curl -d "<x>" $TOKEN',
        field=field,
    )
    text = client.get(f"/approve/{request_id}").text
    for shown in (
        "Approve a command?",
        "Example",
        secret,
        "TOKEN",
        "curl -d &quot;&lt;x&gt;&quot; $TOKEN",
        "s1",
        "run a command with the secret",
    ):
        assert shown in text
    assert "<x>" not in text and "Site:" not in text
    assert "Always, any command (60 days)</button>" in text
    assert "any command, not only this one" in text
    assert "password or any of its hidden fields" in text


def test_the_login_page_keeps_its_plain_always(
    approvals: Any, client: TestClient
) -> None:
    request_id = approvals.request("id-1", "Example", "https://example.com", "s1")
    text = client.get(f"/approve/{request_id}").text
    assert "Always (60 days)</button>" in text and "any command" not in text


def test_a_run_grant_is_listed_as_for_commands(
    approvals: Any, client: TestClient
) -> None:
    request_id = approvals.request("id-1", "Example", "", "s1", action=bw_approvals.RUN)
    approvals.approve(request_id, bw_approvals.ALWAYS)
    assert "<b>Example</b> for commands<br>" in client.get("/approvals").text
    key = bw_approvals.standing_key("id-1", bw_approvals.RUN)
    reply = client.post(
        "/approvals/revoke",
        json={"item_id": key},
        headers={"Origin": approvals.origin},
    )
    assert reply.status_code == 200
    assert not approvals.standing("id-1", bw_approvals.RUN)
