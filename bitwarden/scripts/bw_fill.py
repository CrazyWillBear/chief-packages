"""Fill a login or a new password, or sign in with a passkey, in a tab over CDP.

The top page and the frame holding the field must both match the item, checked
again before every field. A sign-up's fill also keeps the top page on the origin
it was started on. Secrets go in with ``Input.insertText``: never into a
script's source, a log line, an exception or a reply.

A passkey is never typed: it sits in a virtual authenticator from just before the
page's passkey button is clicked until the page has used it, and Chrome only
signs for a page on the passkey's ``rpId``. An item with a password too is filled
with it wherever the passkey cannot sign in.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any, Literal, Protocol

import cdp_client
import cdp_input
from bw_match import item_allows, origin, passkey_allows
from bw_passkey import cdp_credential
from bw_vault import Login

SETTLE_SECONDS = 10.0
POLL_SECONDS = 0.25
CLEAR_SECONDS = 5.0  # for the clean-up: an open dialog leaves CDP unanswered
WORLD = "bitwarden-fill"
PASSKEY_POLL_SECONDS = 0.05  # the key stays in the browser while we wait
AUTHENTICATOR = {
    "protocol": "ctap2",
    "transport": "internal",
    "hasResidentKey": True,
    "hasUserVerification": True,
    "isUserVerified": True,
    "automaticPresenceSimulation": True,
}
CHANGED = "the page changed during the fill; nothing more was filled"
FORMS = {"signup": "sign-up", "change": "change-password"}

# Runs in an isolated world: the page's own scripts cannot redefine what it
# calls. ``action`` is only ever one of this module's literals.
PAGE_JS = r"""(action) => {
  const visible = (el) => el.getClientRects().length > 0 && !el.disabled &&
    !el.readOnly && getComputedStyle(el).visibility !== "hidden";
  const inputs = () => Array.from(document.querySelectorAll("input")).filter(visible);
  const hint = (el) => (el.getAttribute("autocomplete") || "").toLowerCase();
  const CODE =
    /(^|[^a-z])(otp|totp|2fa|mfa|code|passcode|verification)([^a-z]|$)/i;
  const isCode = (el) => hint(el).includes("one-time-code") ||
    [el.name, el.id, el.placeholder, el.getAttribute("aria-label")]
      .some((v) => v && CODE.test(v));
  const password = () => inputs().find(
    (el) => el.type === "password" && !hint(el).includes("new-password"));
  const username = () => {
    const texts = inputs().filter(
      (el) => ["text", "email", "tel"].includes(el.type) && !isCode(el));
    const pw = password();
    return texts.find((el) => /username|email/.test(hint(el))) ||
      texts.find((el) => /user|email|login|account|ident/i.test(
        `${el.getAttribute("name")} ${el.id}`)) ||
      (pw && texts.filter((el) => el.compareDocumentPosition(pw) &
        Node.DOCUMENT_POSITION_FOLLOWING).pop());
  };
  const code = () => inputs().find(isCode);
  const passkey = () => Array.from(document.querySelectorAll(
    "button, input[type=button], input[type=submit], [role=button], a"))
    .filter(visible)
    .find((b) => {
      const text = b.innerText || b.value || b.getAttribute("aria-label") || "";
      return /passkey|security key/i.test(text) &&
        !/create|set ?up|add|register|new|manage|learn|what|about/i.test(text);
    });
  const secrets = () => inputs().filter((el) => el.type === "password");
  const marked = (el) => hint(el).includes("new-password");
  const current = () =>
    secrets().find((el) => hint(el).includes("current-password")) ||
    secrets().find((el) => !marked(el));
  const fresh = (change) => {  // the fields that take a new password
    const all = secrets();
    if (all.some(marked)) return all.filter(marked);
    if (change) return all.filter((el) => el !== current());
    return all.length === 2 ? all : [];
  };

  const [verb, kind] = action.split(":");
  const field = () => {
    if (kind === "username") return username();
    if (kind === "password") return password();
    if (kind === "current") return current();
    const [, form, i] = kind.match(/^(signup|change)([01])$/);
    return fresh(form === "change")[Number(i)];
  };
  if (verb === "detect") {
    const found = { password: !!password(), username: !!username(), code: !!code() };
    found.signup = fresh(false).length;
    found.change = current() ? fresh(true).length : 0;
    const asks = new RegExp("check your (phone|device)|approve (the |this )?" +
      "(sign[- ]?in|login|request)|push notification|sent a notification|" +
      "tap (yes|approve)", "i");
    found.push = !found.password && !found.username && !found.code &&
      asks.test(document.body ? document.body.innerText : "");
    found.ready = document.readyState === "complete";
    found.passkey = !!passkey();
    return found;
  }
  if (verb === "focus") {
    const el = field();
    if (!el) return false;
    el.focus();
    el.select();
    return document.activeElement === el;
  }
  if (verb === "length") {
    const el = field();
    return el ? el.value.length : -1;
  }
  if (verb === "passkey") {
    const el = passkey();
    if (!el) return false;
    el.click();
    return true;
  }
  if (verb === "submit") {
    const el = password() || username() || secrets()[0];
    const form = el && el.form;
    if (form) {
      const submitter = Array.from(form.querySelectorAll(
        "button[type=submit], input[type=submit], button:not([type])"))
        .find(visible);
      form.requestSubmit(submitter);
      return "form";
    }
    const button = Array.from(document.querySelectorAll(
      "button, input[type=button], input[type=submit], [role=button]"))
      .filter(visible)
      .find((b) => /log ?in|sign ?in|next|continue|submit/i.test(
        b.innerText || b.value || b.getAttribute("aria-label") || ""));
    if (!button) return "none";
    button.click();
    return "button";
  }
  if (verb === "clear") {
    // And the focused field: that is where typed text went, whatever it is.
    const typed = Array.from(document.querySelectorAll("input[type=password]"));
    const active = document.activeElement;
    if (active instanceof HTMLInputElement && !typed.includes(active)) {
      typed.push(active);
    }
    for (const el of typed) {
      el.value = "";
      // So the page's framework drops its copy too.
      el.dispatchEvent(new Event("input", {bubbles: true}));
      el.dispatchEvent(new Event("change", {bubbles: true}));
    }
    return typed.length;
  }
}"""


class FillError(Exception):
    """Why a fill did not happen; safe to show chief."""


class PasskeyUnused(FillError):
    """The passkey cannot sign in here, and has signed nothing."""


class Page(Protocol):
    async def send(self, method: str, params: dict[str, Any] | None = None) -> Any: ...

    async def next_event(self) -> dict[str, Any]: ...


@dataclass
class Frame:
    id: str
    loader_id: str
    url: str


@dataclass
class Scan:
    frame: Frame  # the first matching frame with a field to fill, else the top
    ctx: int
    seen: dict[str, Any]  # what ``detect`` found there
    ready: bool  # whether the top page has finished loading


def frames(tree: dict[str, Any]) -> list[Frame]:
    """A ``Page.getFrameTree`` node, flattened, the top frame first."""
    frame = tree["frame"]
    out = [
        Frame(
            frame["id"],
            frame["loaderId"],
            frame["url"] + frame.get("urlFragment", ""),
        )
    ]
    for child in tree.get("childFrames", []):
        out += frames(child)
    return out


async def _frames(page: Page) -> list[Frame]:
    return frames((await page.send("Page.getFrameTree"))["frameTree"])


def _still_there(frame: Frame, found: list[Frame]) -> Frame | None:
    """``frame`` as it is now; None once it holds another page."""
    return next(
        (f for f in found if (f.id, f.loader_id) == (frame.id, frame.loader_id)), None
    )


async def _eval(page: Page, ctx: int, action: str, gesture: bool = False) -> Any:
    params = {
        "expression": f"({PAGE_JS})({json.dumps(action)})",
        "contextId": ctx,
        "returnByValue": True,
    }
    if gesture:
        params["userGesture"] = True
    result = await page.send("Runtime.evaluate", params)
    if "exceptionDetails" in result:
        raise cdp_client.CdpError("the page script failed")
    return result["result"].get("value")


async def _world(page: Page, frame: Frame) -> int | None:
    """An isolated world in ``frame``; None for a frame in another process."""
    try:
        made = await page.send(
            "Page.createIsolatedWorld", {"frameId": frame.id, "worldName": WORLD}
        )
    except cdp_client.CdpError:
        return None
    return int(made["executionContextId"])


def _on_approved_site(login: Login, url: str) -> bool:
    return not login.approved_site or origin(url) == login.approved_site


def _frame_ok(login: Login, url: str) -> bool:
    return item_allows(login.uris, url) and (
        login.passkey is None or passkey_allows(login.passkey.rp_id, url)
    )


def check_site(login: Login, url: str) -> None:
    """Refuse a top page the item, or the owner's approval, does not allow."""
    if not item_allows(login.uris, url):
        raise FillError(
            f"this tab is on {origin(url)}, which is not one of the item's sites"
        )
    if not _on_approved_site(login, url):
        raise FillError(
            f"this tab is on {origin(url)}, but the fill was approved for "
            f"{login.approved_site}; ask again"
        )
    if not login.password:  # else the password can still be filled here
        _check_passkey(login, url)


def _check_passkey(login: Login, url: str) -> None:
    if login.passkey is not None and not passkey_allows(login.passkey.rp_id, url):
        raise PasskeyUnused(
            f"this tab is on {origin(url)}, but the item's passkey is for "
            f"{login.passkey.rp_id}"
        )


def _has_login_fields(seen: dict[str, Any]) -> bool:
    return bool(seen["password"] or seen["username"])


async def _scan(
    page: Page,
    login: Login,
    wants: Callable[[dict[str, Any]], object] = _has_login_fields,
) -> Scan:
    found = await _frames(page)
    top = found[0]
    if not top.url:  # a new tab, before its first page has arrived
        raise cdp_client.CdpError("the page is not ready")
    check_site(login, top.url)
    _check_passkey(login, top.url)
    scan: Scan | None = None
    for frame in found:
        if not _frame_ok(login, frame.url):
            continue
        ctx = await _world(page, frame)
        if ctx is None:
            continue
        seen = await _eval(page, ctx, "detect")
        if frame is top:
            scan = Scan(frame, ctx, seen, seen["ready"])
        if scan is not None and wants(seen):
            scan = Scan(frame, ctx, seen, scan.ready)
            break
    # A page that arrived after the listing was seen under the old page's id.
    if scan is None or not _still_there(scan.frame, await _frames(page)):
        raise cdp_client.CdpError("the page is not ready")
    return scan


async def _poll(
    page: Page,
    login: Login,
    done: Callable[[Scan], object],
    settle: float,
    wants: Callable[[dict[str, Any]], object] = _has_login_fields,
) -> Scan | None:
    """Scan until ``done`` or ``settle`` runs out; the last scan, if it worked."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + settle
    while True:
        scan = None
        with contextlib.suppress(cdp_client.CdpError):  # mid-navigation
            scan = await _scan(page, login, wants)
        if (scan is not None and done(scan)) or loop.time() >= deadline:
            return scan
        await asyncio.sleep(POLL_SECONDS)


async def _recheck(page: Page, scan: Scan, login: Login) -> None:
    found = await _frames(page)
    now = _still_there(scan.frame, found)
    if (
        now is None
        or not _frame_ok(login, found[0].url)
        or not _on_approved_site(login, found[0].url)
        or not _frame_ok(login, now.url)
    ):
        raise FillError(CHANGED)


def _js_length(value: str) -> int:
    return len(value.encode("utf-16-le")) // 2


async def _type(page: Page, scan: Scan, login: Login, kind: str, value: str) -> None:
    await _recheck(page, scan, login)
    if not await _eval(page, scan.ctx, f"focus:{kind}"):
        raise FillError(f"the {kind} field could not be focused")
    await page.send("Input.insertText", {"text": value})
    if await _eval(page, scan.ctx, f"length:{kind}") != _js_length(value):
        raise FillError(f"the {kind} field did not take the value")


async def _fill_field(
    page: Page, scan: Scan, login: Login, kind: Literal["username", "password"]
) -> None:
    value = login.password if kind == "password" else login.username or ""
    await _type(page, scan, login, kind, value)


async def _submit(page: Page, scan: Scan) -> None:
    if await _eval(page, scan.ctx, "submit") == "none":
        for method, params in cdp_input.input_commands({"t": "key", "key": "Enter"}):
            await page.send(method, params)


async def _everywhere(page: Page, action: str) -> list[Any]:
    """``action`` in every frame we can reach, whatever its site."""
    results = []
    for frame in await _frames(page):
        ctx = await _world(page, frame)
        if ctx is not None:
            results.append(await _eval(page, ctx, action))
    return results


async def _outcome(
    page: Page, settle: float, still: tuple[str, ...] = ("password",)
) -> str:
    """How the sign-in went; ``still`` names what a login form left behind shows."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + settle
    await asyncio.sleep(0.5)  # let the submit start to navigate
    quiet = 0
    seen: list[Any] = []
    while True:
        try:
            seen = await _everywhere(page, "detect")
        except cdp_client.CdpError:  # mid-navigation
            seen = []
        if any(s["code"] for s in seen):
            return "needs_code"
        if any(s["push"] for s in seen):
            return "push_prompt"
        settled = bool(seen) and seen[0]["ready"]
        left = any(s[k] for s in seen for k in still)
        quiet = quiet + 1 if settled and not left else 0
        if quiet >= 2:
            return "logged_in"
        if loop.time() >= deadline:
            break
        await asyncio.sleep(POLL_SECONDS)
    if not seen:
        raise FillError("the page did not settle after submitting")
    if any(s[k] for s in seen for k in still):
        raise FillError("the site still shows the login form after submitting")
    return "logged_in"


async def fill_login(page: Page, login: Login, settle: float = SETTLE_SECONDS) -> str:
    """Fill and submit; ``logged_in``, ``needs_code`` or ``push_prompt``."""
    await page.send("Emulation.setFocusEmulationEnabled", {"enabled": True})
    scan = await _poll(page, login, lambda s: s.ready, settle)
    if scan is None:
        raise FillError("the page did not settle")
    typed = False
    try:
        if not scan.seen["password"]:
            if not scan.seen["username"]:
                where = origin(scan.frame.url)
                raise FillError(f"no login form found on {where}")
            if login.username is None:
                raise FillError(
                    "the page asks for a username first, but the item has none"
                )
            await _fill_field(page, scan, login, "username")
            await _submit(page, scan)
            # Every poll re-checks the site, so a redirect elsewhere is refused.
            scan = await _poll(page, login, lambda s: s.seen["password"], settle)
            if scan is None or not scan.seen["password"]:
                raise FillError("no password field appeared after the username")
        elif scan.seen["username"] and login.username is not None:
            await _fill_field(page, scan, login, "username")
        typed = True
        await _fill_field(page, scan, login, "password")
        await _submit(page, scan)
        return await _outcome(page, settle)
    finally:
        # A login that stays on the page (a code asked for in place) would leave
        # the password in its box; a cancelled (timed out) fill clears up too.
        if typed:
            with contextlib.suppress(Exception):
                async with asyncio.timeout(CLEAR_SECONDS):
                    await _everywhere(page, "clear")


async def _asserted(page: Page, authenticator_id: str) -> None:
    """Return when the authenticator has signed something."""
    while True:
        event = await page.next_event()  # it holds the key: never log or raise it
        if event.get("method") == "WebAuthn.credentialAsserted":
            if event["params"]["authenticatorId"] == authenticator_id:
                return


async def _signed(
    page: Page, scan: Scan, login: Login, authenticator_id: str, settle: float
) -> None:
    """Wait until the page has had the passkey sign something."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + settle
    while True:
        # Looked at before the event: a page that signed may already be leaving.
        changed = None
        try:
            await _recheck(page, scan, login)
        except FillError as exc:
            changed = exc
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(PASSKEY_POLL_SECONDS):
                await _asserted(page, authenticator_id)
            return
        if changed is not None:
            raise PasskeyUnused(str(changed))
        if loop.time() >= deadline:
            raise PasskeyUnused("the site did not ask for the passkey")


async def passkey_login(
    page: Page, login: Login, settle: float = SETTLE_SECONDS
) -> str:
    """Sign in with the item's passkey; the outcomes of :func:`fill_login`."""
    assert login.passkey is not None
    await page.send("Emulation.setFocusEmulationEnabled", {"enabled": True})
    scan = await _poll(
        page, login, lambda s: s.ready, settle, lambda seen: seen["passkey"]
    )
    if scan is None:
        raise FillError("the page did not settle")
    if not scan.seen["passkey"]:
        raise PasskeyUnused(f"no passkey sign-in found on {origin(scan.frame.url)}")
    await page.send("WebAuthn.enable", {"enableUI": False})
    added = await page.send(
        "WebAuthn.addVirtualAuthenticator", {"options": AUTHENTICATOR}
    )
    handle = {"authenticatorId": added["authenticatorId"]}
    try:
        credential = cdp_credential(login.passkey)
        try:
            await page.send(
                "WebAuthn.addCredential", {**handle, "credential": credential}
            )
        except cdp_client.CdpError:  # its text could hold the key
            raise PasskeyUnused("the browser would not take the passkey") from None
        await _recheck(page, scan, login)
        if not await _eval(page, scan.ctx, "passkey", gesture=True):
            raise PasskeyUnused("the passkey sign-in could not be started")
        await _signed(page, scan, login, handle["authenticatorId"], settle)
    finally:
        with contextlib.suppress(Exception):
            async with asyncio.timeout(CLEAR_SECONDS):
                await page.send("WebAuthn.removeVirtualAuthenticator", handle)
    return await _outcome(page, settle, still=("password", "passkey"))


async def sign_in(page: Page, login: Login, settle: float = SETTLE_SECONDS) -> str:
    """With the item's passkey where the page takes it, else with its password."""
    if login.passkey is not None:
        try:
            return await passkey_login(page, login, settle)
        except PasskeyUnused:
            if not login.password:
                raise
        login = replace(login, passkey=None)  # frames are held to the item alone
    return await fill_login(page, login, settle)


async def _form_gone(page: Page, mode: str, settle: float) -> None:
    """Wait for the submitted form to go away."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + settle
    await asyncio.sleep(0.5)  # let the submit start to navigate
    quiet = 0
    seen: list[Any] = []
    while True:
        try:
            seen = await _everywhere(page, "detect")
        except cdp_client.CdpError:  # mid-navigation
            seen = []
        settled = bool(seen) and seen[0]["ready"]
        quiet = quiet + 1 if settled and not any(s[mode] for s in seen) else 0
        if quiet >= 2:
            return
        if loop.time() >= deadline:
            break
        await asyncio.sleep(POLL_SECONDS)
    if not seen:
        raise FillError("the page did not settle after submitting")
    if any(s[mode] for s in seen):
        form = FORMS[mode]
        raise FillError(f"the site still shows the {form} form after submitting")


async def _find_form(page: Page, login: Login, mode: str, settle: float) -> Scan:
    """The frame with a usable sign-up or change-password form; else why not."""

    def has_form(seen: dict[str, Any]) -> bool:
        return bool(seen[mode])

    scan = await _poll(
        page, login, lambda s: s.ready and has_form(s.seen), settle, has_form
    )
    if scan is None:
        raise FillError("the page did not settle")
    if not scan.seen[mode]:
        where = origin(scan.frame.url)
        raise FillError(f"no {FORMS[mode]} form found on {where}")
    if scan.seen[mode] > 2:
        raise FillError(f"the {FORMS[mode]} form has too many new password fields")
    return scan


async def fill_new_password(
    page: Page,
    login: Login,
    old_password: str | None,
    settle: float = SETTLE_SECONDS,
) -> None:
    """Fill ``login.password`` as a new password and submit: a sign-up when there
    is no ``old_password``, else a password change."""
    mode = "signup" if old_password is None else "change"
    await page.send("Emulation.setFocusEmulationEnabled", {"enabled": True})
    scan = await _find_form(page, login, mode, settle)
    typed = False
    try:
        if old_password is None:
            if scan.seen["username"]:
                await _type(page, scan, login, "username", login.username or "")
        else:
            typed = True
            await _type(page, scan, login, "current", old_password)
        typed = True
        for i in range(scan.seen[mode]):
            await _type(page, scan, login, f"{mode}{i}", login.password)
        await _submit(page, scan)
        await _form_gone(page, mode, settle)
    except BaseException:  # a cancelled (timed out) fill must clear up too
        if typed:
            with contextlib.suppress(Exception):
                async with asyncio.timeout(CLEAR_SECONDS):
                    await _everywhere(page, "clear")
        raise


async def tab_url(cdp_port: int, target_id: str) -> str:
    """The URL of the tab's top page."""
    url = await cdp_client.page_ws_url(cdp_port, target_id)
    conn = await cdp_client.CdpConnection.open(url)
    try:
        top = (await _frames(conn))[0]
    finally:
        await conn.close()
    if not top.url:
        raise FillError("the tab has no page yet; open the login page first")
    return top.url


async def fill_in_tab(cdp_port: int, target_id: str, login: Login) -> str:
    url = await cdp_client.page_ws_url(cdp_port, target_id)
    conn = await cdp_client.CdpConnection.open(url)
    try:
        return await sign_in(conn, login)
    finally:
        await conn.close()


async def check_form_in_tab(
    cdp_port: int, target_id: str, login: Login, mode: str
) -> None:
    """Raise unless the tab has a ``signup`` or ``change`` form; types nothing."""
    url = await cdp_client.page_ws_url(cdp_port, target_id)
    conn = await cdp_client.CdpConnection.open(url)
    try:
        await _find_form(conn, login, mode, SETTLE_SECONDS)
    finally:
        await conn.close()


async def set_password_in_tab(
    cdp_port: int, target_id: str, login: Login, old_password: str | None
) -> None:
    url = await cdp_client.page_ws_url(cdp_port, target_id)
    conn = await cdp_client.CdpConnection.open(url)
    try:
        await fill_new_password(conn, login, old_password)
    finally:
        await conn.close()
