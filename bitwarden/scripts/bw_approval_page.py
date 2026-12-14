"""The owner's phone page: enrol a passkey, approve a fill, revoke "always".

Served by the broker on 127.0.0.1 and reached through ``tailscale serve
--set-path /bitwarden``, so routes answer with and without that prefix. A link
alone approves nothing: it takes an assertion from an enrolled passkey over a
single-use challenge made for that request and that choice.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from html import escape
from typing import Any

from bw_approvals import (
    ALWAYS,
    FILL,
    ONCE,
    RUN,
    ApprovalError,
    Approvals,
    Passkey,
)
from starlette.applications import Starlette
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)

logger = logging.getLogger("bitwarden-broker")

MAX_BODY_BYTES = 16384
HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "frame-ancestors 'none'",
}
ACTIONS = {
    FILL: "log in: fill username and password and submit",
    RUN: "run a command with the secret in an environment variable",
}

SCRIPT = r"""
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const bytes = (s) => Uint8Array.from(
  atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const ids = (list) => (list || []).map((c) => ({ ...c, id: bytes(c.id) }));
const encoded = (credential, keys) => ({
  id: credential.id,
  rawId: b64(credential.rawId),
  type: credential.type,
  response: Object.fromEntries(
    keys.map((k) => [k, b64(credential.response[k])])),
});
async function post(url, body) {
  const reply = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!reply.ok) throw new Error((await reply.text()) || reply.status);
  return reply.json();
}
window.bwEnroll = async () => {
  const options = await post(location.pathname + "/options", {});
  options.challenge = bytes(options.challenge);
  options.user.id = bytes(options.user.id);
  options.excludeCredentials = ids(options.excludeCredentials);
  const made = await navigator.credentials.create({ publicKey: options });
  return post(location.pathname, {
    credential: encoded(made, ["clientDataJSON", "attestationObject"]),
  });
};
window.bwAssert = async (choice) => {
  const options = await post(location.pathname + "/options", { choice });
  options.challenge = bytes(options.challenge);
  options.allowCredentials = ids(options.allowCredentials);
  const signed = await navigator.credentials.get({ publicKey: options });
  return encoded(signed, ["clientDataJSON", "authenticatorData", "signature"]);
};
window.bwApprove = async (choice) =>
  post(location.pathname, { choice, credential: await window.bwAssert(choice) });
window.bwRevoke = async (button) => {
  await post(location.pathname + "/revoke", { item_id: button.dataset.item });
  location.reload();
};
async function act(run, done) {
  const status = document.getElementById("status");
  status.textContent = "...";
  try {
    await run();
    status.textContent = done;
  } catch (error) {
    status.textContent = "Not done: " + error.message;
  }
}
"""


def _html(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        "<style>body{font:16px system-ui;padding:24px}"
        "button{font:inherit;padding:12px 20px;margin:0 8px 8px 0}</style>"
        f"<title>{title}</title><h1>{title}</h1>{body}"
        f"<p id=status></p><script>{SCRIPT}</script>",
        status_code=status,
    )


def _gone(what: str) -> HTMLResponse:
    return _html("Link not valid", f"<p>{what}</p>", 410)


async def _body(request: Request, origin: str) -> dict[str, Any]:
    """A POST's JSON object, from our own page only."""
    kind = request.headers.get("content-type", "").partition(";")[0].strip()
    if request.headers.get("origin") != origin or kind != "application/json":
        raise HTTPException(403, "refused")
    raw = bytearray()
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_BODY_BYTES:
            raise HTTPException(413, "too large")
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        raise HTTPException(400, "not JSON") from None
    if not isinstance(body, dict):
        raise HTTPException(400, "not a JSON object")
    return body


class _LockedDown:
    """Put ``HEADERS`` on every reply."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def add(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).update(HEADERS)
            await send(message)

        await self.app(scope, receive, add)


def build_app(approvals: Approvals) -> Starlette:
    enrolling: dict[str, bytes] = {}  # enrolment token -> its challenge

    async def approve_page(request: Request) -> Response:
        found = approvals.get(request.path_params["id"])
        if found is None or found.state != "pending":
            return _gone("This request was already answered or has expired.")
        if found.action == RUN:
            title = "Approve a command?"
            secret = f"hidden field {found.field}" if found.field else "password"
            always = "Always, any command (60 days)"
            note = (
                "<p><b>Once</b> runs only the command above. <b>Always</b> lets chief "
                "run any command, not only this one, with this item's password or "
                "any of its hidden fields, for 60 days without asking you.</p>"
            )
            shown = [
                ("Item", found.item),
                ("Secret", secret),
                ("Variable", found.var),
                ("Command", found.command),
            ]
        else:
            title = "Approve a login?"
            always, note = "Always (60 days)", ""
            shown = [("Item", found.item), ("Site", found.site)]
        shown += [
            ("Chat session", found.session),
            ("Action", ACTIONS.get(found.action, found.action)),
        ]
        rows = "".join(
            f"<p><b>{label}:</b> <span style='white-space:pre-wrap'>"
            f"{escape(value)}</span></p>"
            for label, value in shown
        )
        buttons = "".join(
            f"<button onclick=\"act(() => bwApprove('{choice}'), 'Approved.')\">"
            f"{label}</button>"
            for choice, label in ((ONCE, "Once"), (ALWAYS, always))
        )
        return _html(title, rows + note + buttons)

    async def approve_options(request: Request) -> Response:
        body = await _body(request, approvals.origin)
        choice = body.get("choice")
        if choice not in (ONCE, ALWAYS):
            raise HTTPException(400, "unknown choice")
        passkeys = approvals.passkeys()
        if not passkeys:
            raise HTTPException(409, "no passkey is enrolled")
        options = generate_authentication_options(
            rp_id=approvals.rp_id,
            allow_credentials=[PublicKeyCredentialDescriptor(p.id) for p in passkeys],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        try:
            approvals.set_challenge(
                request.path_params["id"], choice, options.challenge
            )
        except ApprovalError as exc:
            raise HTTPException(403, str(exc)) from None
        return Response(options_to_json(options), media_type="application/json")

    async def approve(request: Request) -> Response:
        body = await _body(request, approvals.origin)
        request_id = request.path_params["id"]
        choice = body.get("choice")
        try:
            challenge = approvals.take_challenge(request_id, str(choice))
            credential = body["credential"]
            cred_id = base64url_to_bytes(credential["rawId"])
            passkey = next(p for p in approvals.passkeys() if p.id == cred_id)
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=approvals.rp_id,
                expected_origin=approvals.origin,
                credential_public_key=passkey.public_key,
                credential_current_sign_count=passkey.sign_count,
                require_user_verification=True,
            )
            approvals.set_sign_count(passkey.id, verified.new_sign_count)
            approvals.approve(request_id, str(choice))
        except Exception as exc:  # whatever is wrong with it, it approves nothing
            logger.warning("approval refused: %s", type(exc).__name__)
            raise HTTPException(403, "refused") from None
        return JSONResponse({"ok": True})

    def open_token(request: Request) -> str:
        token = str(request.path_params["token"])
        if not approvals.enrollment_open(token):
            raise HTTPException(410, "this enrolment link was used or has expired")
        return token

    async def enroll_page(request: Request) -> Response:
        if not approvals.enrollment_open(request.path_params["token"]):
            return _gone("This enrolment link was already used or has expired.")
        button = (
            "<p>Add a passkey on this phone to approve chief's logins.</p>"
            "<button onclick=\"act(() => bwEnroll(), 'Passkey added.')\">"
            "Add passkey</button>"
        )
        return _html("Add a passkey", button)

    async def enroll_options(request: Request) -> Response:
        await _body(request, approvals.origin)
        token = open_token(request)
        options = generate_registration_options(
            rp_id=approvals.rp_id,
            rp_name="chief bitwarden",
            user_name="owner",
            authenticator_selection=AuthenticatorSelectionCriteria(
                user_verification=UserVerificationRequirement.REQUIRED
            ),
        )
        enrolling[token] = options.challenge
        return Response(options_to_json(options), media_type="application/json")

    async def enroll(request: Request) -> Response:
        body = await _body(request, approvals.origin)
        token = open_token(request)
        try:
            verified = verify_registration_response(
                credential=body["credential"],
                expected_challenge=enrolling.pop(token),
                expected_rp_id=approvals.rp_id,
                expected_origin=approvals.origin,
                require_user_verification=True,
            )
            approvals.add_passkey(
                token,
                Passkey(
                    verified.credential_id,
                    verified.credential_public_key,
                    verified.sign_count,
                ),
            )
        except Exception as exc:
            logger.warning("enrolment refused: %s", type(exc).__name__)
            raise HTTPException(403, "refused") from None
        return JSONResponse({"ok": True})

    async def standing_page(request: Request) -> Response:
        def when(stamp: float | None) -> str:
            if stamp is None:
                return "never"
            return datetime.fromtimestamp(stamp, UTC).strftime("%Y-%m-%d %H:%M UTC")

        def where(entry: dict[str, Any]) -> str:
            if entry.get("action") == RUN:
                return "for commands"
            return f"on {escape(entry['site'])}"

        rows = "".join(
            f"<p><b>{escape(e['item'])}</b> {where(e)}<br>"
            f"approved {when(e['approved'])}, last used {when(e['last_used'])}<br>"
            f'<button data-item="{escape(e["item_id"])}" '
            "onclick=\"act(() => bwRevoke(this), 'Revoked.')\">Revoke</button></p>"
            for e in approvals.list_standing()
        )
        return _html("Always approved", rows or "<p>Nothing is always approved.</p>")

    async def revoke(request: Request) -> Response:
        body = await _body(request, approvals.origin)
        if not approvals.revoke(str(body.get("item_id"))):
            raise HTTPException(404, "not approved")
        return JSONResponse({"ok": True})

    handlers: list[tuple[str, str, Callable[[Request], Awaitable[Response]]]] = [
        ("GET", "/approve/{id}", approve_page),
        ("POST", "/approve/{id}/options", approve_options),
        ("POST", "/approve/{id}", approve),
        ("GET", "/enroll/{token}", enroll_page),
        ("POST", "/enroll/{token}/options", enroll_options),
        ("POST", "/enroll/{token}", enroll),
        ("GET", "/approvals", standing_page),
        ("POST", "/approvals/revoke", revoke),
    ]
    routes = [
        Route(prefix + path, handler, methods=[method])
        for prefix in ("", "/bitwarden")
        for method, path, handler in handlers
    ]
    return Starlette(routes=routes, middleware=[Middleware(_LockedDown)])
