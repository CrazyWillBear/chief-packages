"""The fill engine, against a real headless Chrome (no vault)."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
from collections.abc import Callable, Iterator
from typing import Any

import bitwarden_site
import bw_fill
import bw_match
import bw_passkey
import bw_vault
import cdp_client
import passkey_spike
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

pytestmark = pytest.mark.timeout(120)

PASSWORD = "pw-SECRET-fill"
KEY = ec.generate_private_key(ec.SECP256R1())
ADD, REMOVE = (
    "WebAuthn.addVirtualAuthenticator",
    "WebAuthn.removeVirtualAuthenticator",
)
NEW_PASSWORD = "new-SECRET-fill"


def test_frames_flattens_the_tree_with_the_top_frame_first() -> None:
    def node(name: str, *children: object) -> dict[str, object]:
        frame = {"id": name, "loaderId": f"l-{name}", "url": f"https://{name}.test/"}
        return {"frame": frame, "childFrames": list(children)}

    leaf = {"frame": {"id": "c", "loaderId": "l-c", "url": "u", "urlFragment": "#f"}}
    tree = node("top", node("a", leaf), node("b"))
    assert [(f.id, f.loader_id, f.url) for f in bw_fill.frames(tree)] == [
        ("top", "l-top", "https://top.test/"),
        ("a", "l-a", "https://a.test/"),
        ("c", "l-c", "u#f"),
        ("b", "l-b", "https://b.test/"),
    ]


class NavigatingPage:
    """A page that loads something else right after it has been looked at."""

    def __init__(self, url: str, then: str) -> None:
        self.url, self.then = url, then
        self.loader = 1
        self.looked = False
        self.sent: list[str] = []

    async def send(self, method: str, params: dict[str, Any] | None = None) -> Any:
        self.sent.append(method)
        if method == "Page.getFrameTree":
            frame = {"id": "f", "loaderId": str(self.loader), "url": self.url}
            if self.looked:  # the listing that ends a look
                self.url, self.loader = self.then, self.loader + 1
                self.looked = False
            return {"frameTree": {"frame": frame}}
        if method == "Page.createIsolatedWorld":
            return {"executionContextId": 1}
        if method == "Runtime.evaluate":
            self.looked = True
            seen = {"password": True, "username": True, "code": False, "ready": True}
            return {"result": {"value": seen}}
        return {}


@pytest.mark.parametrize(
    "then", ["https://example.com/other", "https://evil.test/"], ids=["same", "away"]
)
def test_a_page_that_changes_before_a_field_is_filled_gets_nothing(then: str) -> None:
    page = NavigatingPage("https://example.com/", then)
    with pytest.raises(bw_fill.FillError, match="the page changed"):
        asyncio.run(bw_fill.fill_login(page, _login("https://example.com")))
    assert "Input.insertText" not in page.sent


@pytest.mark.parametrize(
    "start,then,refusal",
    [
        ("https://other.test/", "https://other.test/", "approved for"),
        ("https://example.com/", "https://other.test/", "the page changed"),
    ],
    ids=["moved-before", "moved-during"],
)
def test_an_approved_fill_types_nothing_off_the_approved_site(
    start: str, then: str, refusal: str
) -> None:
    both = ("https://example.com", "https://other.test")
    login = dataclasses.replace(
        _login(both[0]),
        uris=tuple(bw_match.ItemUri(uri) for uri in both),
        approved_site="https://example.com",
    )
    page = NavigatingPage(start, then)
    with pytest.raises(bw_fill.FillError, match=refusal):
        asyncio.run(bw_fill.fill_login(page, login))
    assert "Input.insertText" not in page.sent


class DialogPage:
    """A page whose dialog opens on submit: from then on nothing answers."""

    def __init__(self) -> None:
        self.blocked = False
        self.filled = 0

    async def send(self, method: str, params: dict[str, Any] | None = None) -> Any:
        if self.blocked:
            await asyncio.Event().wait()
        if method == "Page.getFrameTree":
            frame = {"id": "f", "loaderId": "l", "url": "https://example.com/"}
            return {"frameTree": {"frame": frame}}
        if method == "Page.createIsolatedWorld":
            return {"executionContextId": 1}
        if method == "Input.insertText":
            self.filled = len((params or {})["text"])
        if method == "Runtime.evaluate":
            action = (params or {})["expression"].rpartition("(")[2].strip('")')
            if action == "submit":
                self.blocked = True
                return {"result": {"value": "form"}}
            if action.startswith("length:"):
                return {"result": {"value": self.filled}}
            seen = {"password": True, "username": False, "code": False, "ready": True}
            value = seen if action == "detect" else True
            return {"result": {"value": value}}
        return {}


def test_a_blocked_page_does_not_hold_a_cancelled_fill_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bw_fill, "CLEAR_SECONDS", 0.1, raising=False)

    async def go() -> None:
        fill = bw_fill.fill_login(DialogPage(), _login("https://example.com"))
        limited = asyncio.create_task(asyncio.wait_for(fill, 1))
        done, _ = await asyncio.wait({limited}, timeout=5)
        assert done, "the clean-up never returned"
        with pytest.raises(TimeoutError):
            limited.result()

    asyncio.run(go())


@pytest.fixture(scope="module")
def chrome_port() -> Iterator[int]:
    with bitwarden_site.chrome() as port:
        yield port


@pytest.fixture
def site() -> Iterator[bitwarden_site.Site]:
    site = bitwarden_site.Site(PASSWORD)
    yield site
    site.close()


def _login(item: str, match: int | None = None) -> bw_vault.Login:
    uris = (bw_match.ItemUri(item, match),)
    return bw_vault.Login("T", "alice", PASSWORD, uris)


def _fill(
    port: int, url: str, item: str = "http://127.0.0.1/", match: int | None = None
) -> str:
    async def go() -> str:
        target = await cdp_client.create_tab(port, url)
        try:
            login = _login(item, match)
            return str(await bw_fill.fill_in_tab(port, target, login))
        finally:
            await cdp_client.close_tab(port, target)

    return asyncio.run(go())


def _posted_password(site: bitwarden_site.Site) -> list[str]:
    return [path for path, _, form in site.posts if PASSWORD in form.values()]


def test_a_login_form_is_filled_and_submitted(
    chrome_port: int, site: bitwarden_site.Site
) -> None:
    assert _fill(chrome_port, f"http://127.0.0.1:{site.port}/login") == "logged_in"
    assert [(path, form["username"]) for path, _, form in site.posts] == [
        ("/session", "alice")
    ]
    assert _posted_password(site) == ["/session"]


def test_a_tab_that_is_still_loading_is_waited_for(
    chrome_port: int, site: bitwarden_site.Site
) -> None:
    assert _fill(chrome_port, f"http://127.0.0.1:{site.port}/slow") == "logged_in"


def test_a_username_first_login(chrome_port: int, site: bitwarden_site.Site) -> None:
    assert _fill(chrome_port, f"http://127.0.0.1:{site.port}/two-step") == "logged_in"
    assert [path for path, _, _ in site.posts] == ["/two-step/user", "/session"]
    assert _posted_password(site) == ["/session"]


def test_a_page_that_arrives_during_a_look_is_looked_at_again(
    chrome_port: int, site: bitwarden_site.Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    listed, submit = bw_fill._frames, bw_fill._submit
    stale: list[list[bw_fill.Frame]] = []

    async def submit_then_arrive(page: bw_fill.Page, scan: bw_fill.Scan) -> None:
        before = await listed(page)
        await submit(page, scan)
        if scan.seen["password"]:
            return
        async with asyncio.timeout(20):
            while True:
                with contextlib.suppress(cdp_client.CdpError):  # mid-navigation
                    if (await bw_fill._everywhere(page, "detect"))[0]["password"]:
                        break
        stale.append(before)  # the next look lists the page that just left

    async def frames(page: bw_fill.Page) -> list[bw_fill.Frame]:
        return stale.pop() if stale else await listed(page)

    monkeypatch.setattr(bw_fill, "_submit", submit_then_arrive)
    monkeypatch.setattr(bw_fill, "_frames", frames)
    assert _fill(chrome_port, f"http://127.0.0.1:{site.port}/two-step") == "logged_in"
    assert _posted_password(site) == ["/session"]


@pytest.mark.parametrize(
    "page,status", [("/mfa", "needs_code"), ("/push-login", "push_prompt")]
)
def test_a_second_factor_is_reported(
    chrome_port: int, site: bitwarden_site.Site, page: str, status: str
) -> None:
    assert _fill(chrome_port, f"http://127.0.0.1:{site.port}{page}") == status


@pytest.mark.parametrize(
    "url,item,message",
    [
        ("http://localhost:{}/login", "http://127.0.0.1/", "on http://localhost:"),
        ("http://127.0.0.1:{}/framed", "http://127.0.0.1/", "no login form found on"),
        (
            "http://127.0.0.1:{}/redirect-step",
            "http://127.0.0.1/",
            "on http://localhost:",
        ),
        ("http://127.0.0.1:{}/login", "https://127.0.0.1/", "on http://127.0.0.1:"),
        ("http://127.0.0.1:{}/nothing", "http://127.0.0.1/", "no login form found on"),
    ],
    ids=["wrong-domain", "foreign-frame", "redirect", "http-for-https", "no-form"],
)
def test_no_password_leaves_for_the_wrong_page(
    chrome_port: int, site: bitwarden_site.Site, url: str, item: str, message: str
) -> None:
    with pytest.raises(bw_fill.FillError, match=message):
        _fill(chrome_port, url.format(site.port), item)
    assert _posted_password(site) == []


def test_a_frame_is_filled_only_if_it_matches_too(
    chrome_port: int, site: bitwarden_site.Site
) -> None:
    url = f"http://www.example.test:{site.port}/framed-sibling"
    # HOST matching: the page matches, the frame's host does not.
    with pytest.raises(bw_fill.FillError, match="no login form found on"):
        _fill(chrome_port, url, url, bw_match.HOST)
    assert site.posts == []

    assert _fill(chrome_port, url, "http://example.test/") == "logged_in"
    assert [host for _, host, _ in site.posts] == [f"inner.example.test:{site.port}"]


def test_a_look_alike_host_is_not_filled(
    chrome_port: int, site: bitwarden_site.Site
) -> None:
    item = "http://example.test/"
    real = f"http://login.example.test:{site.port}/login"
    assert _fill(chrome_port, real, item) == "logged_in"
    assert _posted_password(site) == ["/session"]

    site.posts.clear()
    fake = "еxample.test".encode("idna").decode()  # a Cyrillic е
    with pytest.raises(bw_fill.FillError, match="on http://xn--"):
        _fill(chrome_port, f"http://{fake}:{site.port}/login", item)
    assert site.posts == []


async def _inputs(port: int, target: str) -> str:
    """Every input on the page, as ``name=value``."""
    conn = await cdp_client.CdpConnection.open(
        await cdp_client.page_ws_url(port, target)
    )
    try:
        script = (
            "[...document.querySelectorAll('input')]"
            ".map(el => el.name + '=' + el.value).join()"
        )
        result = await conn.send("Runtime.evaluate", {"expression": script})
        return str(result["result"]["value"])
    finally:
        await conn.close()


def test_a_failed_submit_leaves_no_password_in_the_page(
    chrome_port: int, site: bitwarden_site.Site
) -> None:
    async def go() -> str:
        url = f"http://127.0.0.1:{site.port}/stuck"
        target = await cdp_client.create_tab(chrome_port, url)
        try:
            with pytest.raises(bw_fill.FillError, match="still shows the login"):
                await bw_fill.fill_in_tab(
                    chrome_port, target, _login("http://127.0.0.1/")
                )
            return await _inputs(chrome_port, target)
        finally:
            await cdp_client.close_tab(chrome_port, target)

    assert asyncio.run(go()) == "next=,username=alice,password="


@pytest.mark.parametrize("page", ["stuck", "mfa"])
def test_a_revealed_password_box_is_empty_after_an_in_place_login(
    chrome_port: int, site: bitwarden_site.Site, page: str
) -> None:
    async def go() -> tuple[str, str]:
        url = f"http://127.0.0.1:{site.port}/reveal-{page}"
        target = await cdp_client.create_tab(chrome_port, url)
        try:
            fill = bw_fill.fill_in_tab(chrome_port, target, _login("http://127.0.0.1/"))
            if page == "stuck":
                with pytest.raises(bw_fill.FillError, match="still shows the login"):
                    await fill
            else:
                assert await fill == "needs_code"
            conn = await cdp_client.CdpConnection.open(
                await cdp_client.page_ws_url(chrome_port, target)
            )
            try:  # what the agent's browser tools could then do
                click = "document.getElementById('reveal').click()"
                await conn.send("Runtime.evaluate", {"expression": click})
                tree = await conn.send("Accessibility.getFullAXTree")
            finally:
                await conn.close()
            return await _inputs(chrome_port, target), json.dumps(tree)
        finally:
            await cdp_client.close_tab(chrome_port, target)

    inputs, tree = asyncio.run(go())
    assert "password=" in inputs.split(",")
    assert PASSWORD not in tree


def test_check_site() -> None:
    login = _login("http://127.0.0.1/")
    bw_fill.check_site(login, "http://127.0.0.1:8000/login")
    with pytest.raises(bw_fill.FillError) as caught:
        bw_fill.check_site(login, "https://evil.test/x")
    assert str(caught.value) == (
        "this tab is on https://evil.test, which is not one of the item's sites"
    )


def test_the_tabs_url_is_read(chrome_port: int, site: bitwarden_site.Site) -> None:
    url = f"http://127.0.0.1:{site.port}/login"

    async def go() -> str:
        target = await cdp_client.create_tab(chrome_port, url)
        try:
            while True:  # a new tab has no URL until its first page arrives
                try:
                    return str(await bw_fill.tab_url(chrome_port, target))
                except bw_fill.FillError:
                    await asyncio.sleep(0.1)
        finally:
            await cdp_client.close_tab(chrome_port, target)

    assert asyncio.run(go()) == url


def _passkey_login(
    item: str, rp_id: str = "localhost", password: str = ""
) -> bw_vault.Login:
    fido2 = passkey_spike.bw_fido2_credential(KEY, rp_id, b"alice", "alice")
    passkey = bw_passkey.site_passkey(fido2)
    return dataclasses.replace(_login(item), password=password, passkey=passkey)


class PasskeyPage:
    """A page with (or without) a passkey button that never asks for the key."""

    def __init__(
        self, url: str, button: bool = True, navigates_before_click: bool = False
    ) -> None:
        self.url, self.button = url, button
        self.navigates = navigates_before_click
        self.loader = 1
        self.sent: list[str] = []
        self.actions: list[str] = []

    async def send(self, method: str, params: dict[str, Any] | None = None) -> Any:
        self.sent.append(method)
        if method == "Page.getFrameTree":
            frame = {"id": "f", "loaderId": str(self.loader), "url": self.url}
            return {"frameTree": {"frame": frame}}
        if method == "Page.createIsolatedWorld":
            return {"executionContextId": 1}
        if method == "Runtime.evaluate":
            action = (params or {})["expression"].rpartition("(")[2].strip('")')
            self.actions.append(action)
            seen = dict.fromkeys(["password", "username", "code", "push"], False)
            seen |= {"ready": True, "passkey": self.button}
            return {"result": {"value": seen if action == "detect" else True}}
        if method == ADD:
            return {"authenticatorId": "a1"}
        if method == "WebAuthn.addCredential" and self.navigates:
            self.loader += 1
        return {}

    async def next_event(self) -> dict[str, Any]:
        await asyncio.Event().wait()  # the page never asks for the key
        raise AssertionError


def _refused_passkey(page: PasskeyPage, login: bw_vault.Login, message: str) -> None:
    with pytest.raises(bw_fill.FillError, match=message):
        asyncio.run(bw_fill.passkey_login(page, login, settle=0.5))


@pytest.mark.parametrize(
    "page,rp_id,message",
    [
        (PasskeyPage("https://example.com/"), "other.example", "passkey is for"),
        (
            PasskeyPage("https://example.com/", button=False),
            "example.com",
            "no passkey sign-in",
        ),
    ],
    ids=["another-rp", "no-button"],
)
def test_no_authenticator_is_added_for_the_wrong_page(
    page: PasskeyPage, rp_id: str, message: str
) -> None:
    _refused_passkey(page, _passkey_login("https://example.com", rp_id), message)
    assert ADD not in page.sent


@pytest.mark.parametrize(
    "navigates,message,clicks",
    [(False, "did not ask for the passkey", 1), (True, "the page changed", 0)],
    ids=["never-signs", "changes-before-the-click"],
)
def test_the_authenticator_is_removed_when_the_sign_in_fails(
    navigates: bool, message: str, clicks: int
) -> None:
    page = PasskeyPage("https://example.com/", navigates_before_click=navigates)
    login = _passkey_login("https://example.com", "example.com")
    _refused_passkey(page, login, message)
    assert page.sent.index(ADD) < page.sent.index(REMOVE)
    assert page.actions.count("passkey") == clicks


class SigningPage(PasskeyPage):
    """Leaves for the next page as soon as the passkey has signed."""

    signed = False

    async def send(self, method: str, params: dict[str, Any] | None = None) -> Any:
        reply = await super().send(method, params)
        if self.actions[-1:] == ["passkey"] and not self.signed:
            self.signed, self.button = True, False
            self.loader += 1
        return reply

    async def next_event(self) -> dict[str, Any]:
        if not self.signed:
            return await super().next_event()
        params = {"authenticatorId": "a1"}
        return {"method": "WebAuthn.credentialAsserted", "params": params}


def test_a_page_that_leaves_because_it_signed_in_is_not_a_failure() -> None:
    page = SigningPage("https://example.com/")
    login = _passkey_login("https://example.com", "example.com")
    assert asyncio.run(bw_fill.passkey_login(page, login)) == "logged_in"
    assert REMOVE in page.sent


class Recorder:
    """A CDP connection that keeps what was asked and answered."""

    def __init__(self, conn: cdp_client.CdpConnection) -> None:
        self.conn = conn
        self.log: list[tuple[str, Any, Any]] = []

    async def send(self, method: str, params: dict[str, Any] | None = None) -> Any:
        result = await self.conn.send(method, params)
        self.log.append((method, params, result))
        return result

    async def next_event(self) -> dict[str, Any]:
        event: dict[str, Any] = await self.conn.next_event()
        return event

    def methods(self) -> list[str]:
        return [method for method, _, _ in self.log]


def _with_tab(port: int, url: str, scenario: Callable[[Recorder], Any]) -> None:
    async def go() -> None:
        target = await cdp_client.create_tab(port, url)
        try:
            conn = await cdp_client.CdpConnection.open(
                await cdp_client.page_ws_url(port, target)
            )
            try:
                await scenario(Recorder(conn))
            finally:
                await conn.close()
        finally:
            await cdp_client.close_tab(port, target)

    asyncio.run(go())


@pytest.fixture
def passkey_site() -> Iterator[bitwarden_site.Site]:
    site = bitwarden_site.Site(PASSWORD, passkey=KEY.public_key())
    yield site
    site.close()


def test_a_passkey_login_signs_in_and_leaves_no_authenticator(
    chrome_port: int, passkey_site: bitwarden_site.Site
) -> None:
    async def scenario(page: Recorder) -> None:
        login = _passkey_login("http://localhost/")
        assert await bw_fill.passkey_login(page, login) == "logged_in"
        assert passkey_site.passkey_logins == 1
        [handle] = [result for method, _, result in page.log if method == ADD]
        with pytest.raises(
            cdp_client.CdpError, match="Could not find a Virtual Authenticator"
        ):
            await page.send("WebAuthn.getCredentials", handle)

    url = f"http://localhost:{passkey_site.port}/passkey"
    _with_tab(chrome_port, url, scenario)


@pytest.mark.parametrize(
    "item,message",
    [
        ("http://localhost/", "not one of the item's sites"),
        ("http://127.0.0.1/", "passkey is for"),
    ],
    ids=["another-site", "another-rp"],
)
def test_a_passkey_login_on_the_wrong_page_is_refused(
    chrome_port: int, passkey_site: bitwarden_site.Site, item: str, message: str
) -> None:
    async def scenario(page: Recorder) -> None:
        with pytest.raises(bw_fill.FillError, match=message):
            await bw_fill.passkey_login(page, _passkey_login(item))
        assert ADD not in page.methods()

    url = f"http://127.0.0.1:{passkey_site.port}/passkey"
    _with_tab(chrome_port, url, scenario)
    assert passkey_site.passkey_logins == 0


@pytest.mark.parametrize(
    "host,page",
    [
        ("localhost", "/login"),
        ("localhost", "/two-step"),
        ("127.0.0.1", "/login"),  # the passkey is for localhost
        ("localhost", "/dead-passkey"),
        ("localhost", "/passkey-help"),
    ],
    ids=["no-button", "username-first", "another-rp", "never-asks", "help-link"],
)
def test_the_password_is_filled_where_the_passkey_cannot_sign_in(
    chrome_port: int, passkey_site: bitwarden_site.Site, host: str, page: str
) -> None:
    async def scenario(tab: Recorder) -> None:
        login = _passkey_login(f"http://{host}/", password=PASSWORD)
        assert await bw_fill.sign_in(tab, login, settle=3) == "logged_in"

    _with_tab(chrome_port, f"http://{host}:{passkey_site.port}{page}", scenario)
    assert _posted_password(passkey_site) == ["/session"]


def test_a_key_the_browser_will_not_take_leaves_the_password(
    chrome_port: int, passkey_site: bitwarden_site.Site
) -> None:
    async def scenario(tab: Recorder) -> None:
        login = _passkey_login("http://localhost/", password=PASSWORD)
        assert login.passkey is not None
        junk = dataclasses.replace(login.passkey, key_value="anVuaw")
        login = dataclasses.replace(login, passkey=junk)
        assert await bw_fill.sign_in(tab, login, settle=3) == "logged_in"
        assert REMOVE in tab.methods()

    url = f"http://localhost:{passkey_site.port}/dead-passkey"
    _with_tab(chrome_port, url, scenario)
    assert _posted_password(passkey_site) == ["/session"]


def test_a_passkey_is_preferred_to_a_password(
    chrome_port: int, passkey_site: bitwarden_site.Site
) -> None:
    async def scenario(tab: Recorder) -> None:
        login = _passkey_login("http://localhost/", password=PASSWORD)
        assert await bw_fill.sign_in(tab, login) == "logged_in"
        assert "Input.insertText" not in tab.methods()

    url = f"http://localhost:{passkey_site.port}/passkey"
    _with_tab(chrome_port, url, scenario)
    assert passkey_site.passkey_logins == 1
    assert passkey_site.posts == []


@pytest.mark.parametrize(
    "counter,sent",
    [("0", [0, 0]), ("5", [6])],
    ids=["no-count-kept", "one-above-the-vaults"],
)
def test_the_site_accepts_the_count_each_login_sends(
    chrome_port: int,
    passkey_site: bitwarden_site.Site,
    counter: str,
    sent: list[int],
) -> None:
    fido2 = passkey_spike.bw_fido2_credential(KEY, "localhost", b"alice", "alice")
    passkey = bw_passkey.site_passkey({**fido2, "counter": counter})
    login = dataclasses.replace(
        _login("http://localhost/"), password="", passkey=passkey
    )

    async def scenario(page: Recorder) -> None:
        assert await bw_fill.passkey_login(page, login) == "logged_in"

    for _ in sent:
        url = f"http://localhost:{passkey_site.port}/passkey"
        _with_tab(chrome_port, url, scenario)
    assert passkey_site.sign_counts == sent


def _set(port: int, url: str, new: str = NEW_PASSWORD, old: str | None = None) -> None:
    async def go() -> None:
        target = await cdp_client.create_tab(port, url)
        try:
            login = dataclasses.replace(_login("http://127.0.0.1/"), password=new)
            await bw_fill.set_password_in_tab(port, target, login, old)
        finally:
            await cdp_client.close_tab(port, target)

    asyncio.run(go())


@pytest.mark.parametrize(
    "page,mode,found",
    [
        ("/change-password", "change", True),
        ("/signup", "signup", True),
        ("/login", "change", False),
        ("/home", "signup", False),
    ],
)
def test_a_form_is_looked_for_without_touching_it(
    chrome_port: int,
    site: bitwarden_site.Site,
    monkeypatch: pytest.MonkeyPatch,
    page: str,
    mode: str,
    found: bool,
) -> None:
    monkeypatch.setattr(bw_fill, "SETTLE_SECONDS", 1.0)

    async def go() -> str:
        url = f"http://127.0.0.1:{site.port}{page}"
        target = await cdp_client.create_tab(chrome_port, url)
        try:
            login = _login("http://127.0.0.1/")
            if found:
                await bw_fill.check_form_in_tab(chrome_port, target, login, mode)
            else:
                with pytest.raises(bw_fill.FillError, match="form found on"):
                    await bw_fill.check_form_in_tab(chrome_port, target, login, mode)
            return await _inputs(chrome_port, target)
        finally:
            await cdp_client.close_tab(chrome_port, target)

    typed = asyncio.run(go())
    assert all(field.endswith("=") for field in typed.split(",") if field)
    assert site.posts == []


def test_a_signup_form_gets_the_new_password_twice(
    chrome_port: int, site: bitwarden_site.Site
) -> None:
    _set(chrome_port, f"http://127.0.0.1:{site.port}/signup")
    assert [(path, form) for path, _, form in site.posts] == [
        (
            "/signup",
            {"username": "alice", "password": NEW_PASSWORD, "confirm": NEW_PASSWORD},
        )
    ]


@pytest.mark.parametrize("page", ["/change-password", "/change-password-plain"])
def test_a_password_change_form_gets_the_old_and_the_new(
    chrome_port: int, site: bitwarden_site.Site, page: str
) -> None:
    _set(chrome_port, f"http://127.0.0.1:{site.port}{page}", old=PASSWORD)
    assert [form for _, _, form in site.posts] == [
        {"current": PASSWORD, "new": NEW_PASSWORD, "confirm": NEW_PASSWORD}
    ]
    assert site.password == NEW_PASSWORD


def test_a_failed_change_leaves_no_password_in_the_page(
    chrome_port: int, site: bitwarden_site.Site
) -> None:
    async def go() -> str:
        url = f"http://127.0.0.1:{site.port}/change-password-broken"
        target = await cdp_client.create_tab(chrome_port, url)
        try:
            login = dataclasses.replace(
                _login("http://127.0.0.1/"), password=NEW_PASSWORD
            )
            with pytest.raises(
                bw_fill.FillError, match="still shows the change-password form"
            ):
                await bw_fill.set_password_in_tab(chrome_port, target, login, PASSWORD)
            return await _inputs(chrome_port, target)
        finally:
            await cdp_client.close_tab(chrome_port, target)

    assert asyncio.run(go()) == "current=,new=,confirm="
    assert site.posts == []


@pytest.mark.parametrize(
    "url,old,message",
    [
        ("http://127.0.0.1:{}/login", None, "no sign-up form found"),
        ("http://localhost:{}/change-password", PASSWORD, "on http://localhost:"),
    ],
    ids=["no-signup-form", "wrong-site"],
)
def test_no_new_password_goes_where_it_should_not(
    chrome_port: int,
    site: bitwarden_site.Site,
    url: str,
    old: str | None,
    message: str,
) -> None:
    with pytest.raises(bw_fill.FillError, match=message):
        _set(chrome_port, url.format(site.port), old=old)
    assert site.posts == []
