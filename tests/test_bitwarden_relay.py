"""The MCP relay: what chief sees, driven by a real client against a real
broker socket (only the vault behind it is fake)."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import bw_broker
import bw_fill
import bw_match
import bw_relay
import bw_vault
import pytest
from mcp import types
from mcp.shared.memory import create_connected_server_and_client_session

ITEMS = [{"name": "Example", "sites": ["https://example.com"], "username": "alice"}]


LOGIN = bw_vault.Login(
    "Example",
    "alice",
    "pw-SECRET",
    (bw_match.ItemUri("https://example.com"),),
    "id-1",
)


class FakeVault:
    def __init__(self) -> None:
        self.secrets_asked: list[tuple[str, str | None]] = []

    async def secret(self, name: str, field_name: str | None) -> Any:
        self.secrets_asked.append((name, field_name))
        return bw_vault.Secret(name, "id-1", "pw-SECRET")

    async def list_items(self) -> list[dict[str, Any]]:
        return ITEMS

    async def login(self, name: str) -> Any:
        return LOGIN

    async def set_password(self, item_id: str, password: str) -> str:
        return "pw-SECRET"

    async def create_login(
        self, name: str, username: str, uri: str, password: str
    ) -> Any:
        return dataclasses.replace(LOGIN, name=name, password=password)


class FailingWrite:
    async def check(self, session: str, login: Any, mode: str) -> None:
        pass

    async def __call__(self, session: str, login: Any, old: str | None) -> None:
        raise bw_fill.FillError("x")


class FakeFill:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    async def __call__(self, session: str, login: Any) -> str:
        self.calls.append((session, login))
        return "logged_in"


@pytest.fixture
def socket_path() -> Iterator[str]:
    directory = tempfile.mkdtemp(prefix="bw", dir="/tmp")
    yield f"{directory}/s"
    shutil.rmtree(directory)


def _text(result: types.CallToolResult) -> str:
    block = result.content[0]
    assert isinstance(block, types.TextContent)
    return block.text


def _call(
    path: str | None, name: str = "vault_list", uid: int | None = None
) -> types.CallToolResult:
    """One tool call; with ``uid``, a broker allowing it listens on ``path``."""

    async def go() -> types.CallToolResult:
        broker = None
        if uid is not None:
            assert path is not None
            broker = await bw_broker.serve(path, uid, FakeVault())
        try:
            server = bw_relay.build_server(path)
            async with create_connected_server_and_client_session(server) as client:
                return await client.call_tool(name, {"ignored": True})
        finally:
            if broker is not None:
                broker.close()

    return asyncio.run(go())


def test_only_five_tools_are_listed() -> None:
    async def go() -> list[str]:
        server = bw_relay.build_server("/nowhere")
        async with create_connected_server_and_client_session(server) as client:
            return [t.name for t in (await client.list_tools()).tools]

    assert asyncio.run(go()) == [
        "vault_list",
        "vault_fill_login",
        "vault_create_login",
        "vault_rotate",
        "vault_run_with_secret",
    ]


def test_vault_list_round_trips(socket_path: str) -> None:
    result = _call(socket_path, uid=os.getuid())
    assert not result.isError
    assert json.loads(_text(result)) == {"items": ITEMS}


def test_a_refusal_is_an_error(socket_path: str) -> None:
    result = _call(socket_path, uid=os.getuid() + 1)
    assert result.isError
    assert _text(result) == bw_broker.REFUSED


def test_no_broker(socket_path: str) -> None:
    result = _call(socket_path)
    assert result.isError
    assert "not running" in _text(result)


def test_a_socket_nobody_listens_on(socket_path: str) -> None:
    import socket

    with socket.socket(socket.AF_UNIX) as dead:
        dead.bind(socket_path)
    result = _call(socket_path)
    assert result.isError
    assert "not running" in _text(result)


def test_no_socket_configured() -> None:
    result = _call(None)
    assert result.isError
    assert "BW_BROKER_SOCKET" in _text(result)


def test_unknown_tool() -> None:
    result = _call("/nowhere", name="vault_get_password")
    assert result.isError


async def _site(session: str) -> str:
    return "https://example.com/login"


def _tool(
    path: str,
    fill: FakeFill,
    meta: dict[str, Any] | None,
    name: str = "vault_fill_login",
    arguments: dict[str, Any] | None = None,
    vault: FakeVault | None = None,
    write: Any = None,
) -> types.CallToolResult:
    async def go() -> types.CallToolResult:
        broker = await bw_broker.serve(
            path,
            os.getuid(),
            vault or FakeVault(),
            fill,
            site=_site,
            write=write,
        )
        try:
            server = bw_relay.build_server(path)
            async with create_connected_server_and_client_session(server) as client:
                return await client.call_tool(
                    name, arguments or {"item": "Example"}, meta=meta
                )
        finally:
            broker.close()

    return asyncio.run(go())


def test_a_fill_goes_to_the_calling_session(socket_path: str) -> None:
    fill = FakeFill()
    result = _tool(socket_path, fill, {"chief/thread": "s1"})
    assert not result.isError, _text(result)
    assert _text(result) == "logged_in"
    assert fill.calls == [("s1", LOGIN)]


@pytest.mark.parametrize("meta", [None, {"chief/thread": ""}])
@pytest.mark.parametrize(
    "name",
    [
        "vault_fill_login",
        "vault_create_login",
        "vault_rotate",
        "vault_run_with_secret",
    ],
)
def test_a_call_without_a_session_is_refused(
    socket_path: str, meta: dict[str, Any] | None, name: str
) -> None:
    fill = FakeFill()
    result = _tool(socket_path, fill, meta, name, {"item": "Example"})
    assert result.isError
    assert "session" in _text(result)
    assert fill.calls == []


RUN_ARGUMENTS = {"item": "Example", "var": "X", "command": 'echo "$X"'}
RAN = "exit code: 0\nstdout:\n[redacted]\n\nstderr:\n"


def _run_tool(
    path: str, arguments: dict[str, Any], vault: FakeVault | None = None
) -> types.CallToolResult:
    meta = {"chief/thread": "s1"}
    return _tool(path, FakeFill(), meta, "vault_run_with_secret", arguments, vault)


@pytest.mark.parametrize("field", [None, "", "pin"])
def test_a_run_returns_scrubbed_output(
    instance: Path,
    socket_path: str,
    capfd: pytest.CaptureFixture[str],
    field: str | None,
) -> None:
    vault = FakeVault()
    arguments = dict(RUN_ARGUMENTS)
    if field is not None:
        arguments["field"] = field
    result = _run_tool(socket_path, arguments, vault)
    assert (result.isError, _text(result)) == (False, RAN)
    assert vault.secrets_asked == [("Example", field or None)]
    assert "SECRET" not in capfd.readouterr().err


# What an approved command tries: ask the broker for another item's secret.
ASK = (
    "import os, socket; print(os.environ.get('BW_BROKER_SOCKET'));"
    "s = socket.socket(socket.AF_UNIX); s.connect({path!r}); print('CONNECTED')"
)


def test_a_runs_command_cannot_reach_the_broker(
    instance: Path, socket_path: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BW_BROKER_SOCKET", socket_path)  # the relay's own env
    command = f'python3 -c "{ASK.format(path=socket_path)}"'
    result = _run_tool(socket_path, {**RUN_ARGUMENTS, "command": command})
    text = _text(result)
    assert "stdout:\nNone\n\nstderr:" in text, text  # never CONNECTED
    assert "FileNotFoundError" in text, text


def test_a_runs_command_has_chiefs_shell_walls(
    instance: Path, socket_path: str
) -> None:
    """It can no more rewrite its approvals, or read secrets/, than the shell."""
    (instance / "secrets").mkdir()
    (instance / "secrets" / "key").write_text("chiefs-own")
    command = "cat secrets/key; echo pwned >> config.yaml"
    text = _text(_run_tool(socket_path, {**RUN_ARGUMENTS, "command": command}))
    assert "chiefs-own" not in text and not text.startswith("exit code: 0"), text
    assert (instance / "config.yaml").read_text() == "{}\n"


@pytest.mark.parametrize(
    "broken", ["no owner socket", "no root", "an override", "a moved data dir"]
)
def test_a_run_with_mismatched_walls_does_not_run(
    instance: Path,
    socket_path: str,
    monkeypatch: pytest.MonkeyPatch,
    broken: str,
) -> None:
    """The daemon is not where the relay resolved it: the broker is not asked."""
    if broken == "no owner socket":
        (instance / "data" / "chief.sock").unlink()
    elif broken == "no root":
        monkeypatch.delenv("BW_CHIEF_ROOT")
    elif broken == "a moved data dir":  # the old one's lock file is left, unheld
        lock = instance / "data" / "chief.lock"
        lock.unlink()
        lock.touch()
    else:  # set since install, as far as the relay knows
        monkeypatch.setenv("CHIEF_DB_PATH", str(instance / "other" / "chief.db"))
    vault = FakeVault()
    command = f"touch {instance}/ran"
    result = _run_tool(socket_path, {**RUN_ARGUMENTS, "command": command}, vault)
    assert (result.isError, _text(result)) == (True, bw_relay.NOT_BOXED)
    assert vault.secrets_asked == []
    assert not (instance / "ran").exists()
    assert not (instance / "other").exists()


@pytest.mark.parametrize("broken", ["no config.yaml", "no sandbox tool"])
def test_a_run_that_cannot_be_walled_off_does_not_run(
    instance: Path,
    socket_path: str,
    monkeypatch: pytest.MonkeyPatch,
    broken: str,
) -> None:
    if broken == "no config.yaml":
        (instance / "config.yaml").unlink()
    else:
        from chief.tools.shell import sandbox

        monkeypatch.setattr(sandbox, "sandbox_prefix", lambda *a, **k: ())
    command = f"touch {instance}/ran"
    result = _run_tool(socket_path, {**RUN_ARGUMENTS, "command": command})
    assert (result.isError, _text(result)) == (True, bw_relay.NOT_BOXED)
    assert not (instance / "ran").exists()


def test_a_command_that_cannot_start_is_an_error(
    instance: Path, socket_path: str
) -> None:
    arguments = {**RUN_ARGUMENTS, "command": "echo \0"}
    result = _run_tool(socket_path, arguments)
    assert result.isError
    assert _text(result) == "error: the command could not start"


def test_a_create_sends_the_username(socket_path: str) -> None:
    sent: list[str] = []

    class Write:
        async def check(self, session: str, login: Any, mode: str) -> None:
            pass

        async def __call__(self, session: str, login: Any, old: str | None) -> None:
            sent.append(login.username)

    class Vault(FakeVault):
        async def create_login(
            self, name: str, username: str, uri: str, password: str
        ) -> Any:
            return dataclasses.replace(LOGIN, name=name, username=username)

    result = _tool(
        socket_path,
        FakeFill(),
        {"chief/thread": "s1"},
        "vault_create_login",
        {
            "item": "New",
            "username": "bob@example.com",
            "site": "https://example.com",
        },
        vault=Vault(),
        write=Write(),
    )
    assert (result.isError, _text(result)) == (False, "created")
    assert sent == ["bob@example.com"]


def test_a_half_done_rotate_is_an_error(socket_path: str) -> None:
    result = _tool(
        socket_path,
        FakeFill(),
        {"chief/thread": "s1"},
        "vault_rotate",
        write=FailingWrite(),
    )
    assert result.isError
    assert _text(result).startswith("error: vault updated, site not changed")
