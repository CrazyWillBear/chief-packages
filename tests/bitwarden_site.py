"""A local website to log in to, and a headless Chrome to open it in."""

from __future__ import annotations

import asyncio
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import chrome_launch
import pytest

USERNAME = "alice"


def _login_form(next_page: str = "", extra: str = "") -> str:
    return (
        f'<form method="post" action="/session" {extra}>'
        f'<input type="hidden" name="next" value="{next_page}">'
        '<input type="text" name="username" autocomplete="username">'
        '<input type="password" name="password">'
        '<button type="submit">Sign in</button></form>'
    )


_SIGNUP = (
    '<form method="post" action="/signup">'
    '<input type="text" name="username" autocomplete="username">'
    '<input type="password" name="password" autocomplete="new-password">'
    '<input type="password" name="confirm" autocomplete="new-password">'
    '<button type="submit">Create account</button></form>'
)


def _change_form(extra: str = "", marked: bool = True) -> str:
    def box(name: str, kind: str) -> str:
        hint = f' autocomplete="{kind}-password"' if marked else ""
        return f'<input type="password" name="{name}"{hint}>'

    return (
        f'<form method="post" action="/change-password" {extra}>'
        f"{box('current', 'current')}{box('new', 'new')}{box('confirm', 'new')}"
        '<button type="submit">Change password</button></form>'
    )


def _username_form(action: str) -> str:
    return (
        f'<form method="post" action="{action}" novalidate>'
        '<input type="email" name="email">'
        '<button type="submit">Next</button></form>'
    )


class Site:
    """Serves the pages on ``127.0.0.1`` and records every form posted."""

    def __init__(self, password: str) -> None:
        self.password = password
        self.posts: list[tuple[str, str, dict[str, str]]] = []  # path, Host, form
        site = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                pass

            def _page(self, body: str) -> None:
                data = f"<!doctype html><meta charset=utf-8>{body}".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _go(self, location: str) -> None:
                self.send_response(303)
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self) -> None:
                path = urlsplit(self.path).path
                if path == "/slow":  # still loading when the fill starts
                    time.sleep(1.5)
                    path = "/login"
                page = site.pages().get(path)
                if page is None:
                    self.send_error(404)
                else:
                    self._page(page)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = parse_qs(self.rfile.read(length).decode())
                form = {name: values[0] for name, values in body.items()}
                site.posts.append((self.path, self.headers.get("Host", ""), form))
                if self.path == "/signup":
                    if form.get("password") and form["password"] == form.get("confirm"):
                        self._go("/home")
                    else:
                        self._page(_SIGNUP)
                elif self.path == "/change-password":
                    new = form.get("new")
                    if (
                        form.get("current") == site.password
                        and new
                        and new == form.get("confirm")
                    ):
                        site.password = new
                        self._go("/home")
                    else:
                        self._page(_change_form())
                elif self.path == "/two-step/user":
                    self._go("/two-step/password")
                elif self.path == "/redirect-step/user":
                    self._go(f"http://localhost:{site.port}/two-step/password")
                elif (
                    form.get("username", USERNAME) == USERNAME
                    and form.get("password") == site.password
                ):
                    self._go(form.get("next") or "/home")
                else:
                    self._page(_login_form())

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def pages(self) -> dict[str, str]:
        other = f"http://localhost:{self.port}"
        return {
            "/login": _login_form(),
            "/home": "<p>Welcome</p>",
            "/mfa": _login_form("/code"),
            "/code": '<form><input autocomplete="one-time-code"></form>',
            "/push-login": _login_form("/push"),
            "/push": "<p>Check your phone to approve the sign-in</p>",
            "/two-step": _username_form("/two-step/user"),
            "/two-step/password": (
                '<form method="post" action="/session">'
                '<input type="password" name="password">'
                '<button type="submit">Sign in</button></form>'
            ),
            "/redirect-step": _username_form("/redirect-step/user"),
            "/framed": f'<iframe src="{other}/login"></iframe>',
            # Same site, so the same process: only the URI check keeps it out.
            "/framed-sibling": (
                f'<iframe src="http://inner.example.test:{self.port}/login"></iframe>'
            ),
            "/stuck": _login_form(extra='onsubmit="event.preventDefault()"'),
            "/nothing": "<p>Nothing to log in to</p>",
            "/signup": _SIGNUP,
            "/change-password": _change_form(),
            "/change-password-plain": _change_form(marked=False),
            "/change-password-broken": _change_form(
                extra='onsubmit="event.preventDefault()"'
            ),
        }

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _unavailable(reason: str) -> None:
    truthy = os.environ.get("BITWARDEN_E2E_REQUIRED", "").strip().lower()
    if truthy not in {"", "0", "false", "no"}:
        pytest.fail(reason)
    pytest.skip(reason)


@contextmanager
def chrome() -> Iterator[int]:
    """A headless Chrome with a fresh profile; yields its CDP port."""
    try:
        binary = str(chrome_launch.chrome_binary())
    except RuntimeError:
        binary = ""
    if not binary or shutil.which(binary) is None:
        _unavailable("the bitwarden fill tests need Google Chrome")
    port = _free_port()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        proc = subprocess.Popen(
            [
                binary,
                "--headless=new",
                "--host-resolver-rules=MAP *.test 127.0.0.1",
                "--disable-features=HttpsUpgrades",
                *chrome_launch.chrome_args(Path(profile), port),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 20
            while not asyncio.run(chrome_launch.cdp_up(port)):
                assert proc.poll() is None, "Chrome exited"
                assert time.monotonic() < deadline, "Chrome never opened CDP"
                time.sleep(0.1)
            yield port
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
