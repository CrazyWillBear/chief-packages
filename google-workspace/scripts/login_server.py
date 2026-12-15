#!/usr/bin/env python3
"""Daemon-side Google login: a tiny stdio MCP server over ``oauth_consent``.

chief's shell runs in an OS sandbox that cannot read ``secrets/``, so the consent
flow can no longer run there. The daemon spawns this server itself, outside the
sandbox: it reads the OAuth client file and writes the per-account token, and the
model only ever sees status text. Where things live comes from the server's own
env (``WORKSPACE_MCP_CREDENTIALS_DIR`` / ``GOOGLE_CLIENT_SECRET_PATH``, the same
keys the workspace-mcp server reads), so tokens land exactly where it looks. The
tools take only the account and the pasted redirect — never a path or endpoint.

Run with the pinned upstream's venv, which already carries ``mcp``:
``uv run --frozen --project data/google-workspace/server python login_server.py``.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import oauth_consent as oc

_DIR_KEYS = ("WORKSPACE_MCP_CREDENTIALS_DIR", "GOOGLE_MCP_CREDENTIALS_DIR")
_CLIENT_KEYS = ("GOOGLE_CLIENT_SECRET_PATH", "GOOGLE_CLIENT_SECRETS")


class LoginError(Exception):
    """A login step failed; the message is safe to show the model."""


class LoginConfigError(LoginError):
    """The server's env does not say where tokens or the client live."""


@dataclass(frozen=True)
class Settings:
    credentials_dir: Path
    client_path: Path


def _first(env: Mapping[str, str], keys: tuple[str, ...]) -> str | None:
    return next((env[k] for k in keys if env.get(k)), None)


def settings_from_env(env: Mapping[str, str]) -> Settings:
    """Read the two paths; no defaults, so a token can never land off the
    server's own directory."""
    cred_dir = _first(env, _DIR_KEYS)
    client = _first(env, _CLIENT_KEYS)
    if cred_dir is None:
        raise LoginConfigError(f"{_DIR_KEYS[0]} is not set in this server's env")
    if client is None:
        raise LoginConfigError(f"{_CLIENT_KEYS[0]} is not set in this server's env")
    return Settings(Path(cred_dir).expanduser(), Path(client).expanduser())


def login_start(account: str, settings: Settings) -> str:
    """The consent URL for ``account``; the session state stays on disk."""
    try:
        client = oc.OAuthClient.from_secret_file(settings.client_path)
        return oc.build_consent_url(
            client, account, credentials_dir=settings.credentials_dir
        )
    except (oc.OAuthError, ValueError) as exc:
        raise LoginError(str(exc)) from exc


def login_complete(
    account: str,
    redirect: str,
    settings: Settings,
    *,
    token_endpoint: str | None = None,  # tests only; no tool parameter feeds this
) -> str:
    """Exchange the pasted redirect and store the token; report status only."""
    try:
        client = oc.OAuthClient.from_secret_file(settings.client_path)
        oc.exchange_and_store(
            client,
            account,
            redirect,
            credentials_dir=settings.credentials_dir,
            token_endpoint=token_endpoint,
        )
    except (oc.OAuthError, ValueError) as exc:
        raise LoginError(str(exc)) from exc
    return f"Google login stored for {account.strip().lower()}."


def build_server(env: Mapping[str, str] | None = None):  # type: ignore[no-untyped-def]
    """The FastMCP server; settings are read at call time so a bad env reports
    through the tool, not as a dead server."""
    # Standalone fastmcp first: the pinned upstream depends on it, and from
    # mcp 2.x on mcp.server.fastmcp no longer exists. The old path is the
    # fallback for a venv that only has mcp 1.x.
    try:
        from fastmcp import FastMCP
    except ImportError:
        from mcp.server.fastmcp import FastMCP

    source = os.environ if env is None else env
    server = FastMCP("google-workspace-login")

    @server.tool()
    def google_login_start(account: str) -> str:
        """Start a Google login for ``account`` (a full email address). Returns
        the consent URL to give the owner; they approve it in a browser and send
        back the http://localhost/?code=... address the browser lands on."""
        return login_start(account, settings_from_env(source))

    @server.tool()
    def google_login_complete(account: str, redirect: str) -> str:
        """Finish the login with the address the owner sent back, exactly as
        sent. Stores the token; never returns it."""
        return login_complete(account, redirect, settings_from_env(source))

    return server


if __name__ == "__main__":
    build_server().run()
