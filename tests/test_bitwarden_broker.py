"""The broker socket: who it answers, what it accepts, what it says."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import os
import shutil
import socket
import stat
import tempfile
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

import bw_broker
import bw_fill
import bw_match
import bw_passkey
import bw_vault
import pytest
import tab_lookup

ITEMS = [{"name": "Example", "sites": ["https://example.com"], "username": "alice"}]
GOOD = b'{"op":"vault_list"}\n'
FILL = b'{"op":"vault_fill_login","item":"Example","session":"s1"}\n'
LOGIN = bw_vault.Login(
    "Example",
    "alice",
    "pw-SECRET",
    (bw_match.ItemUri("https://example.com"),),
    "id-1",
)


class FakeVault:
    def __init__(
        self, unavailable: bool = False, problem: Exception | None = None
    ) -> None:
        self.unavailable = unavailable
        self.problem = problem
        self.calls = 0
        self.found = LOGIN
        self.hidden = {"pin": "field-SECRET"}
        self.secrets_asked: list[tuple[str, str | None]] = []
        self.counted: list[Any] = []
        self.read_only = False
        self.save_error: Exception | None = None
        self.events: list[str] = []  # shared with FakeWrite
        self.passwords: list[str] = []  # every one it was given to save

    async def secret(self, name: str, field_name: str | None) -> Any:
        self.secrets_asked.append((name, field_name))
        if field_name is not None and field_name not in self.hidden:
            raise bw_vault.ItemProblem(f"no hidden field {field_name!r}")
        value = "pw-SECRET" if field_name is None else self.hidden[field_name]
        return bw_vault.Secret(name, self.found.item_id, value)

    async def count_passkey_use(self, login: Any) -> Any:
        if self.read_only:
            raise bw_vault.VaultUnavailable("bw edit failed (exit 1)")
        self.counted.append(login)
        passkey = dataclasses.replace(login.passkey, counter=8)
        return dataclasses.replace(login, passkey=passkey)

    def _save(self, password: str) -> None:
        if self.save_error is not None:
            raise self.save_error
        self.events.append("save")
        self.passwords.append(password)

    async def create_login(
        self, name: str, username: str, uri: str, password: str
    ) -> Any:
        self._save(password)
        return dataclasses.replace(
            LOGIN,
            name=name,
            username=username,
            password=password,
            uris=(bw_match.ItemUri(uri),),
            item_id="id-new",
        )

    async def set_password(self, item_id: str, password: str) -> str:
        self._save(password)
        return "pw-SECRET"

    async def login(self, name: str) -> Any:
        self.calls += 1
        if self.problem is not None:
            raise self.problem
        return self.found

    async def list_items(self) -> list[dict[str, Any]]:
        self.calls += 1
        if self.unavailable:
            raise bw_vault.VaultUnavailable("bw sync failed (exit 1)")
        return ITEMS


@pytest.fixture
def socket_path() -> Iterator[str]:
    # AF_UNIX paths max out near 108 bytes; pytest's tmp_path can exceed it.
    directory = tempfile.mkdtemp(prefix="bw", dir="/tmp")
    yield f"{directory}/s"
    shutil.rmtree(directory)


def _ask(path: str, data: bytes) -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect(path)
        try:
            sock.sendall(data)
        except BrokenPipeError:
            pass  # refused before we finished writing; the answer is waiting
        reply = sock.makefile("rb").readline()
    result = json.loads(reply)
    assert isinstance(result, dict)
    return result


class FakeFill:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls: list[tuple[str, Any]] = []

    async def __call__(self, session: str, login: Any) -> str:
        self.calls.append((session, login))
        if self.error is not None:
            raise self.error
        return "logged_in"


class FakeSite:
    """The session's tab is on ``url``."""

    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.url = "https://example.com/login"
        self.calls: list[str] = []

    async def __call__(self, session: str) -> str:
        self.calls.append(session)
        if self.error is not None:
            raise self.error
        return self.url


class FakeWrite:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.error: Exception | None = None
        self.calls: list[tuple[str, Any, str | None]] = []
        self.no_form: Exception | None = None
        self.checked: list[tuple[str, Any, str]] = []

    async def check(self, session: str, login: Any, mode: str) -> None:
        self.checked.append((session, login, mode))
        if self.no_form is not None:
            raise self.no_form

    async def __call__(self, session: str, login: Any, old: str | None) -> None:
        self.events.append("write")
        self.calls.append((session, login, old))
        if self.error is not None:
            raise self.error


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


def _serve(
    path: str,
    uid: int,
    vault: FakeVault,
    scenario: Callable[[], Awaitable[None]],
    fill: Any = None,
    limit: Any = None,
    site: Any = None,
    audit: Any = None,
    write: Any = None,
) -> None:
    async def go() -> None:
        async with await bw_broker.serve(
            path, uid, vault, fill, limit, site, audit, write
        ):
            await scenario()

    asyncio.run(go())


def test_the_allowed_user_gets_the_items(socket_path: str) -> None:
    async def scenario() -> None:
        reply = await asyncio.to_thread(_ask, socket_path, GOOD)
        assert reply == {"ok": True, "items": ITEMS}

    _serve(socket_path, os.getuid(), FakeVault(), scenario)


def test_another_user_is_refused_before_the_vault_is_touched(
    socket_path: str, caplog: pytest.LogCaptureFixture
) -> None:
    vault = FakeVault()

    async def scenario() -> None:
        for data in (GOOD, b"junk\n", b""):
            reply = await asyncio.to_thread(_ask, socket_path, data)
            assert reply == {"ok": False, "error": bw_broker.REFUSED}

    with caplog.at_level(logging.WARNING):
        _serve(socket_path, os.getuid() + 1, vault, scenario)
    assert vault.calls == 0
    assert str(os.getuid()) in caplog.text


@pytest.mark.parametrize(
    "data",
    [
        b"junk\n",
        b"[]\n",
        b'{"op":"nope"}\n',
        b'{"op":"vault_list","extra":1}\n',
        b"x" * 5000 + b"\n",
    ],
)
def test_bad_request_is_rejected_and_the_broker_keeps_serving(
    socket_path: str, data: bytes
) -> None:
    vault = FakeVault()

    async def scenario() -> None:
        reply = await asyncio.to_thread(_ask, socket_path, data)
        assert reply["ok"] is False
        assert reply["error"].startswith("error: bad request: ")
        assert vault.calls == 0
        assert (await asyncio.to_thread(_ask, socket_path, GOOD))["ok"] is True

    _serve(socket_path, os.getuid(), vault, scenario)


def test_unavailable_vault_reads_as_unreachable(socket_path: str) -> None:
    async def scenario() -> None:
        reply = await asyncio.to_thread(_ask, socket_path, GOOD)
        assert reply == {"ok": False, "error": bw_broker.UNREACHABLE}

    _serve(socket_path, os.getuid(), FakeVault(unavailable=True), scenario)


class CachedBw:
    """A ``bw`` whose server can go away while its local cache stays."""

    def __init__(self) -> None:
        self.server_up = True

    async def __call__(self, args: list[str], env: dict[str, str]) -> str:
        if args[1] == "status":
            return '{"status":"locked"}' if "BW_SESSION" not in env else "{}"
        if args[1] == "sync" and not self.server_up:
            raise bw_vault.VaultUnavailable("bw sync failed (exit 1)")
        if args[1] == "list":
            return json.dumps([{"type": 1, "name": "Example", "login": {}}])
        return "session"


def test_stale_cache_is_not_served_when_bitwarden_is_down(
    socket_path: str, tmp_path: Path
) -> None:
    bw, now = CachedBw(), [0.0]
    creds = bw_vault.Credentials("i", "s", "m")
    vault = bw_vault.BwVault(
        "bw", tmp_path, "u", creds, 300, runner=bw, clock=lambda: now[0]
    )

    async def go() -> None:
        async with await bw_broker.serve(socket_path, os.getuid(), vault):
            assert (await asyncio.to_thread(_ask, socket_path, GOOD))["ok"]
            bw.server_up = False
            assert (await asyncio.to_thread(_ask, socket_path, GOOD))["ok"]
            now[0] = 301
            reply = await asyncio.to_thread(_ask, socket_path, GOOD)
            assert reply == {"ok": False, "error": bw_broker.UNREACHABLE}

    asyncio.run(go())


def test_socket_mode(socket_path: str) -> None:
    async def scenario() -> None:
        assert stat.S_IMODE(os.stat(socket_path).st_mode) == 0o660

    _serve(socket_path, os.getuid(), FakeVault(), scenario)


def test_sync_forever_keeps_going_and_says_little(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class Flaky:
        calls = 0

        async def sync(self) -> None:
            self.calls += 1
            raise RuntimeError("DETAIL-SECRET")

    vault = Flaky()

    async def go() -> None:
        task = asyncio.create_task(bw_broker.sync_forever(vault, 0.01))
        while vault.calls < 2:
            await asyncio.sleep(0.01)
        task.cancel()

    asyncio.run(go())
    assert "sync failed" in caplog.text
    assert "SECRET" not in caplog.text


def _fill_replies(
    path: str,
    vault: FakeVault,
    fill: Any,
    count: int = 1,
    limit: Any = None,
    uid: int | None = None,
    site: FakeSite | None = None,
) -> list[dict[str, Any]]:
    replies: list[dict[str, Any]] = []

    async def scenario() -> None:
        for _ in range(count):
            replies.append(await asyncio.to_thread(_ask, path, FILL))

    uid = os.getuid() if uid is None else uid
    _serve(path, uid, vault, scenario, fill, limit, site or FakeSite())
    return replies


def test_a_fill_gets_the_login_and_replies_only_a_status(socket_path: str) -> None:
    fill = FakeFill()
    [reply] = _fill_replies(socket_path, FakeVault(), fill)
    assert reply == {"ok": True, "status": "logged_in"}
    assert fill.calls == [("s1", LOGIN)]
    assert "SECRET" not in json.dumps(reply)


@pytest.mark.parametrize("missing", ["fill", "site"])
def test_no_filling_without_all_of_it(socket_path: str, missing: str) -> None:
    vault = FakeVault()
    parts: dict[str, Any] = {"fill": FakeFill(), "site": FakeSite()}
    parts[missing] = None
    replies: list[dict[str, Any]] = []

    async def scenario() -> None:
        for data in (FILL, _run_of()):
            replies.append(await asyncio.to_thread(_ask, socket_path, data))

    _serve(socket_path, os.getuid(), vault, scenario, **parts)
    assert replies == [{"ok": False, "error": bw_broker.NO_FILL}] * 2
    assert vault.calls == 0 and vault.secrets_asked == []


def test_fills_are_rate_limited_before_the_vault(socket_path: str) -> None:
    now = [1000.0]
    limit = bw_broker.FillLimit(2, clock=lambda: now[0])
    vault, fill = FakeVault(), FakeFill()
    replies = _fill_replies(socket_path, vault, fill, count=3, limit=limit)
    assert [r["ok"] for r in replies] == [True, True, False]
    assert replies[2]["error"] == bw_broker.RATE_LIMITED.format(n=2)
    assert vault.calls == 2
    assert len(fill.calls) == 2
    now[0] += 3601
    assert limit.take() and limit.take() and not limit.take()


@pytest.mark.parametrize(
    "problem,fill_error,expected",
    [
        (bw_vault.ItemProblem("no such login"), None, "error: no such login"),
        (bw_vault.VaultUnavailable("x"), None, bw_broker.UNREACHABLE),
        (None, bw_fill.FillError("wrong site"), "error: wrong site"),
        (None, TimeoutError(), "error: the fill timed out"),
        (None, RuntimeError("pw-SECRET"), bw_broker.FILL_FAILED),
    ],
)
def test_fill_failures_say_only_what_is_safe(
    socket_path: str,
    caplog: pytest.LogCaptureFixture,
    problem: Exception | None,
    fill_error: Exception | None,
    expected: str,
) -> None:
    [reply] = _fill_replies(
        socket_path, FakeVault(problem=problem), FakeFill(fill_error)
    )
    assert reply == {"ok": False, "error": expected}
    assert "pw-SECRET" not in caplog.text


@pytest.mark.parametrize(
    "error,expected",
    [
        (LookupError("no browser tab for session s1"), bw_broker.NO_TAB),
        (bw_fill.FillError("no tab there"), "error: no tab there"),
        (RuntimeError("pw-SECRET"), bw_broker.FILL_FAILED),
    ],
)
def test_a_tab_that_cannot_be_read(
    socket_path: str, error: Exception, expected: str
) -> None:
    fill, site = FakeFill(), FakeSite(error)
    [reply] = _fill_replies(socket_path, FakeVault(), fill, site=site)
    assert reply == {"ok": False, "error": expected}
    assert fill.calls == []


def test_a_slow_fill_times_out(
    socket_path: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def forever(session: str, login: Any) -> str:
        await asyncio.sleep(30)
        return "logged_in"

    monkeypatch.setattr(bw_broker, "FILL_TIMEOUT_SECONDS", 0.05)
    [reply] = _fill_replies(socket_path, FakeVault(), forever)
    assert reply == {"ok": False, "error": "error: the fill timed out"}


def test_another_user_cannot_fill(socket_path: str) -> None:
    vault, fill = FakeVault(), FakeFill()
    [reply] = _fill_replies(socket_path, vault, fill, uid=os.getuid() + 1)
    assert reply == {"ok": False, "error": bw_broker.REFUSED}
    assert vault.calls == 0 and fill.calls == []


@pytest.mark.parametrize("with_host", [False, True])
def test_tab_filler_without_a_reachable_tab(tmp_path: Path, with_host: bool) -> None:
    directory = tempfile.mkdtemp(prefix="bw", dir="/tmp")
    tabs = Path(directory) / "t"

    async def go() -> None:
        fill = bw_broker.tab_filler(tabs, 1)  # nothing listens on port 1
        if not with_host:
            with pytest.raises(bw_fill.FillError, match="could not be reached"):
                await fill("s1", LOGIN)
            return
        listener = await tab_lookup.serve(tabs, {"s1": "T"}.get)
        try:
            with pytest.raises(bw_fill.FillError, match="could not be reached"):
                await fill("s1", LOGIN)
            with pytest.raises(LookupError):
                await fill("s2", LOGIN)
        finally:
            await listener.close()

    try:
        asyncio.run(go())
    finally:
        shutil.rmtree(directory)


class Broker:
    """A served broker that writes an audit log."""

    def __init__(self, path: str, directory: Path) -> None:
        self.path = path
        self.log = directory / "audit.jsonl"
        self.vault, self.fill, self.site = FakeVault(), FakeFill(), FakeSite()
        self.write: Any = FakeWrite(self.vault.events)
        self.limit: Any = None

    def run(self, scenario: Callable[[], Awaitable[None]]) -> None:
        _serve(
            self.path,
            os.getuid(),
            self.vault,
            scenario,
            self.fill,
            self.limit,
            self.site,
            bw_broker.Audit(self.log),
            self.write,
        )

    async def ask(self, data: bytes) -> dict[str, Any]:
        return await asyncio.to_thread(_ask, self.path, data)

    def audit(self) -> list[dict[str, Any]]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]


@pytest.fixture
def broker(socket_path: str, tmp_path: Path) -> Broker:
    return Broker(socket_path, tmp_path)


def test_a_fill_on_another_site_is_refused(broker: Broker) -> None:
    broker.site.url = "https://evil.test/login"

    async def scenario() -> None:
        reply = await broker.ask(FILL)
        assert reply["ok"] is False
        assert "not one of the item's sites" in reply["error"]

    broker.run(scenario)
    assert broker.audit() == []
    assert broker.fill.calls == []


def _with_passkey(rp_id: str, password: str = "") -> Any:
    passkey = bw_passkey.SitePasskey("cred", rp_id, "", 0, "key-SECRET")
    return dataclasses.replace(LOGIN, password=password, passkey=passkey)


def test_a_passkey_for_another_site_is_refused(broker: Broker) -> None:
    broker.vault.found = _with_passkey("other.example")

    async def scenario() -> None:
        reply = await broker.ask(FILL)
        assert reply["ok"] is False
        assert "passkey is for" in reply["error"]

    broker.run(scenario)
    assert broker.audit() == []
    assert broker.fill.calls == []


@pytest.mark.parametrize(
    "rp_id,password",
    [("example.com", ""), ("other.example", "pw-SECRET")],
    ids=["passkey-for-the-site", "password-besides-another-sites-passkey"],
)
def test_a_login_the_tabs_site_can_take_is_filled(
    broker: Broker, rp_id: str, password: str
) -> None:
    broker.vault.found = _with_passkey(rp_id, password)

    async def scenario() -> None:
        assert await broker.ask(FILL) == {"ok": True, "status": "logged_in"}

    broker.run(scenario)
    assert len(broker.fill.calls) == 1


def test_a_login_without_an_id_is_refused(broker: Broker) -> None:
    broker.vault.found = dataclasses.replace(LOGIN, item_id="")

    async def scenario() -> None:
        assert await broker.ask(FILL) == {"ok": False, "error": bw_broker.NO_ID}

    broker.run(scenario)
    assert broker.audit() == [] and broker.fill.calls == []


def test_each_use_is_audited(broker: Broker, caplog: pytest.LogCaptureFixture) -> None:
    async def scenario() -> None:
        for data in (FILL, _run_of(), CREATE, ROTATE):
            assert (await broker.ask(data))["ok"]

    with caplog.at_level(logging.DEBUG):
        broker.run(scenario)
    lines = broker.audit()
    assert [
        (line["event"], line["item"], line["item_id"], line["site"]) for line in lines
    ] == [
        ("fill", "Example", "id-1", "https://example.com"),
        ("run", "Example", "id-1", ""),
        ("create", "New", "", "https://example.com"),
        ("rotate", "Example", "id-1", "https://example.com"),
    ]
    assert all(line["session"] == "s1" and line["time"] for line in lines)
    assert stat.S_IMODE(broker.log.stat().st_mode) == 0o600
    text = broker.log.read_text()
    for secret in ("pw-SECRET", *broker.vault.passwords):
        assert secret not in text
        assert secret not in caplog.text


def _run_of(**change: str) -> bytes:
    request = {
        "op": "vault_run_with_secret",
        "item": "Example",
        "var": "TOKEN",
        "command": "echo hi",
        "session": "s1",
        **change,
    }
    return json.dumps(request).encode() + b"\n"


def _ran(value: str = "pw-SECRET") -> dict[str, Any]:
    return {
        "ok": True,
        "status": "run",
        "var": "TOKEN",
        "command": "echo hi",
        "value": value,
    }


def test_a_run_is_handed_the_secret_each_time(
    broker: Broker, caplog: pytest.LogCaptureFixture
) -> None:
    async def scenario() -> None:
        assert await broker.ask(_run_of()) == _ran()
        assert await broker.ask(_run_of(field="pin")) == _ran("field-SECRET")

    with caplog.at_level(logging.DEBUG):
        broker.run(scenario)
    assert broker.fill.calls == []
    assert "SECRET" not in broker.log.read_text()
    assert "SECRET" not in caplog.text


def test_a_missing_field_is_an_error(broker: Broker) -> None:
    async def scenario() -> None:
        reply = await broker.ask(_run_of(field="nope"))
        assert reply == {"ok": False, "error": "error: no hidden field 'nope'"}

    broker.run(scenario)
    assert broker.audit() == []


def test_runs_are_rate_limited_before_the_vault(broker: Broker) -> None:
    broker.limit = bw_broker.FillLimit(1)

    async def scenario() -> None:
        assert (await broker.ask(_run_of()))["ok"]
        assert await broker.ask(_run_of()) == {
            "ok": False,
            "error": bw_broker.RATE_LIMITED.format(n=1),
        }

    broker.run(scenario)
    assert len(broker.vault.secrets_asked) == 1


def _passkey_fill(broker: Broker, counter: int, password: str) -> dict[str, Any]:
    """The reply to filling a login with a passkey at ``counter``."""
    passkey = bw_passkey.SitePasskey("cred", "example.com", "", counter, "key-SECRET")
    broker.vault.found = dataclasses.replace(LOGIN, password=password, passkey=passkey)
    replies: list[dict[str, Any]] = []

    async def scenario() -> None:
        replies.append(await broker.ask(FILL))

    broker.run(scenario)
    return replies[0]


@pytest.mark.parametrize(
    "counter,counted,sent", [(5, 1, 8), (0, 0, 0)], ids=["counting", "no-count"]
)
def test_a_passkeys_use_is_saved_before_it_signs(
    broker: Broker, counter: int, counted: int, sent: int
) -> None:
    assert _passkey_fill(broker, counter, "") == {"ok": True, "status": "logged_in"}
    assert len(broker.vault.counted) == counted
    [(_, login)] = broker.fill.calls
    assert login.passkey.counter == sent  # as the vault had it just now


def test_an_unsaved_count_signs_nothing(broker: Broker) -> None:
    broker.vault.read_only = True
    reply = _passkey_fill(broker, 5, "")
    assert reply["ok"] is False
    assert "edit access" in reply["error"]
    assert broker.fill.calls == []


def test_an_unsaved_count_leaves_the_password(broker: Broker) -> None:
    broker.vault.read_only = True
    assert _passkey_fill(broker, 5, "pw-SECRET")["status"] == "logged_in"
    [(_, login)] = broker.fill.calls
    assert (login.password, login.passkey) == ("pw-SECRET", None)


CREATE = (
    b'{"op":"vault_create_login","item":"New","username":"bob@example.com",'
    b'"site":"https://example.com","session":"s1"}\n'
)
ROTATE = b'{"op":"vault_rotate","item":"Example","session":"s1"}\n'


def test_a_create_saves_and_then_fills(broker: Broker) -> None:
    replies: list[dict[str, Any]] = []

    async def scenario() -> None:
        replies.append(await broker.ask(CREATE))

    broker.run(scenario)
    assert replies == [{"ok": True, "status": "created"}]
    assert broker.vault.events == ["save", "write"]
    [(session, login, old)] = broker.write.calls
    assert (session, old) == ("s1", None)
    assert (login.name, login.username, login.approved_site) == (
        "New",
        "bob@example.com",
        "https://example.com",
    )
    assert login.uris == (bw_match.ItemUri("https://example.com"),)
    assert [login.password] == broker.vault.passwords
    assert len(login.password) == 24
    assert login.password not in json.dumps(replies)


def test_a_create_with_a_taken_name_is_refused(broker: Broker) -> None:
    async def scenario() -> None:
        reply = await broker.ask(CREATE.replace(b'"New"', b'"Example"'))
        assert reply == {"ok": False, "error": bw_broker.EXISTS.format(name="Example")}
        assert "already exists" in reply["error"]

    broker.run(scenario)
    assert broker.audit() == [] and broker.vault.events == []


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test/signup",
        "http://example.com/signup",
        "https://www.example.com/signup",
        "https://example.com:8443/signup",
    ],
)
def test_a_create_is_refused_off_the_site_on_its_card(broker: Broker, url: str) -> None:
    broker.site.url = url  # the tab moved while the card waited
    origin = bw_match.origin(url)

    async def scenario() -> None:
        assert await broker.ask(CREATE) == {
            "ok": False,
            "error": bw_broker.WRONG_SITE.format(
                tab=origin, site="https://example.com"
            ),
        }

    broker.run(scenario)
    assert broker.audit() == [] and broker.vault.events == []
    assert broker.write.checked == []


def test_a_create_needs_a_web_page(broker: Broker) -> None:
    broker.site.url = "about:blank"

    async def scenario() -> None:
        assert await broker.ask(CREATE) == {
            "ok": False,
            "error": "error: this tab is not on a web page",
        }

    broker.run(scenario)
    assert broker.audit() == []


def test_a_create_that_cannot_be_saved_touches_no_form(broker: Broker) -> None:
    broker.vault.save_error = bw_vault.VaultUnavailable("bw create failed (exit 1)")

    async def scenario() -> None:
        assert await broker.ask(CREATE) == {
            "ok": False,
            "error": bw_broker.CREATE_SAVE_FAILED.format(item="New"),
        }

    broker.run(scenario)
    assert broker.write.calls == []


@pytest.mark.parametrize(
    "error,reason",
    [
        (bw_fill.FillError("x"), "x"),
        (TimeoutError(), "it timed out"),
        (RuntimeError("pw-SECRET"), "it failed"),
    ],
)
def test_a_sign_up_that_fails_says_the_login_is_saved(
    broker: Broker,
    caplog: pytest.LogCaptureFixture,
    error: Exception,
    reason: str,
) -> None:
    broker.write.error = error

    async def scenario() -> None:
        assert await broker.ask(CREATE) == {
            "ok": False,
            "error": bw_broker.CREATE_SITE_FAILED.format(
                item="New", site="https://example.com", reason=reason
            ),
        }

    broker.run(scenario)
    assert "pw-SECRET" not in caplog.text


def test_a_rotate_saves_and_then_changes_the_site(broker: Broker) -> None:
    async def scenario() -> None:
        assert await broker.ask(ROTATE) == {"ok": True, "status": "rotated"}

    broker.run(scenario)
    assert broker.vault.events == ["save", "write"]
    [(session, login, old)] = broker.write.calls
    assert (session, old) == ("s1", "pw-SECRET")
    assert [login.password] == broker.vault.passwords
    assert len(login.password) == 24


def test_a_rotate_whose_site_change_fails_says_how_to_recover(broker: Broker) -> None:
    broker.write.error = bw_fill.FillError("x")

    async def scenario() -> None:
        assert await broker.ask(ROTATE) == {
            "ok": False,
            "error": bw_broker.ROTATE_SITE_FAILED.format(
                item="Example", site="https://example.com", reason="x"
            ),
        }

    broker.run(scenario)
    assert broker.vault.events == ["save", "write"]


def test_a_rotate_that_cannot_be_saved_leaves_the_site_alone(broker: Broker) -> None:
    broker.vault.save_error = bw_vault.VaultUnavailable("bw edit failed (exit 1)")

    async def scenario() -> None:
        assert await broker.ask(ROTATE) == {
            "ok": False,
            "error": bw_broker.ROTATE_SAVE_FAILED.format(item="Example"),
        }

    broker.run(scenario)
    assert broker.write.calls == []


def test_a_second_rotate_of_an_item_under_way_is_refused(broker: Broker) -> None:
    started, release = asyncio.Event(), asyncio.Event()
    inner = broker.write

    class Held:
        async def check(self, session: str, login: Any, mode: str) -> None:
            await inner.check(session, login, mode)

        async def __call__(self, session: str, login: Any, old: str | None) -> None:
            started.set()
            await release.wait()
            await inner(session, login, old)

    broker.write = Held()

    async def scenario() -> None:
        first = asyncio.create_task(broker.ask(ROTATE))
        await started.wait()
        assert await broker.ask(ROTATE) == {
            "ok": False,
            "error": f"error: {bw_broker.ROTATE_BUSY}",
        }
        release.set()
        assert await first == {"ok": True, "status": "rotated"}
        assert (await broker.ask(ROTATE))["status"] == "rotated"  # free again

    broker.run(scenario)
    assert len(broker.vault.passwords) == 2


@pytest.mark.parametrize(
    "error",
    [bw_vault.EditUnconfirmed("bw edit failed (exit 1)"), RuntimeError("pw-SECRET")],
    ids=["edit-unconfirmed", "unknown"],
)
def test_a_rotate_that_failed_frees_the_item(broker: Broker, error: Exception) -> None:
    broker.vault.save_error = error

    async def scenario() -> None:
        assert (await broker.ask(ROTATE))["ok"] is False
        broker.vault.save_error = None
        assert (await broker.ask(ROTATE))["status"] == "rotated"

    broker.run(scenario)


def test_writes_count_against_the_rate_limit(broker: Broker) -> None:
    broker.limit = bw_broker.FillLimit(2)

    async def scenario() -> None:
        assert (await broker.ask(CREATE))["ok"]
        assert (await broker.ask(ROTATE))["ok"]
        for data in (CREATE, ROTATE):
            reply = await broker.ask(data)
            assert reply["error"] == bw_broker.RATE_LIMITED.format(n=2)

    broker.run(scenario)


def test_no_writing_without_a_writer(broker: Broker) -> None:
    broker.write = None

    async def scenario() -> None:
        for data in (CREATE, ROTATE):
            reply = await broker.ask(data)
            assert reply == {"ok": False, "error": bw_broker.NO_WRITE}

    broker.run(scenario)
    assert broker.vault.calls == 0


@pytest.mark.parametrize(
    "data,mode", [(CREATE, "signup"), (ROTATE, "change")], ids=["create", "rotate"]
)
def test_a_page_without_the_form_leaves_the_vault_alone(
    broker: Broker, data: bytes, mode: str
) -> None:
    broker.write.no_form = bw_fill.FillError("no form here")

    async def scenario() -> None:
        reply = await broker.ask(data)
        assert reply == {"ok": False, "error": "error: no form here"}
        assert await broker.ask(data) == reply  # nothing is left marked under way

    broker.run(scenario)
    assert broker.vault.events == [] and broker.write.calls == []
    assert [checked for _, _, checked in broker.write.checked] == [mode, mode]


def test_a_rotate_leaves_the_items_passkey_out(broker: Broker) -> None:
    passkey = bw_passkey.SitePasskey("cred", "other.example", "", 5, "key-SECRET")
    broker.vault.found = dataclasses.replace(LOGIN, passkey=passkey)

    async def scenario() -> None:
        assert (await broker.ask(ROTATE))["status"] == "rotated"

    broker.run(scenario)
    [(_, checked, _)] = broker.write.checked
    [(_, login, _)] = broker.write.calls
    assert checked.passkey is None and login.passkey is None
    assert broker.vault.counted == []


def test_the_relay_outlasts_the_slowest_password_change(
    socket_path: str, tmp_path: Path
) -> None:
    """The relay is still waiting when a password change that ran every ``bw``
    call and browser step to its timeout says how to recover."""
    import bw_protocol
    import bw_relay
    from test_bitwarden_vault import CREDS, LOGIN_ITEM, FakeBw

    bw = FakeBw()
    bw.items = [{**LOGIN_ITEM, "id": "id-1"}]
    ran: list[str] = []

    async def longest_way(
        args: list[str], env: dict[str, str], stdin: bytes | None = None
    ) -> str:
        ran.append(args[1])
        if args[1] == "status":  # logged out again each time
            bw.status = "unauthenticated"
        if args[1:3] == ["list", "items"] and ran.count("list") % 2:
            return "[]"  # not shared until another sync
        return await bw(args, env, stdin)

    vault = bw_vault.BwVault("bw", tmp_path, "u", CREDS, 300, runner=longest_way)
    site, write = FakeSite(), FakeWrite([])
    write.error = bw_fill.FillError("x")
    steps: list[int] = []

    async def scenario() -> None:
        before = len(ran), len(site.calls) + len(write.checked) + len(write.calls)
        done = await asyncio.to_thread(_ask, socket_path, ROTATE)
        assert done["error"].startswith("error: vault updated, site not changed")
        after = len(ran), len(site.calls) + len(write.checked) + len(write.calls)
        steps.extend(a - b for a, b in zip(after, before, strict=True))

    async def go() -> None:
        async with await bw_broker.serve(
            socket_path, os.getuid(), vault, FakeFill(), None, site, None, write
        ):
            await scenario()

    asyncio.run(go())
    bw_calls, browser_steps = steps
    slowest = (
        bw_protocol.READ_TIMEOUT_SECONDS
        + bw_calls * bw_vault.BW_TIMEOUT_SECONDS
        + browser_steps * bw_broker.FILL_TIMEOUT_SECONDS
    )
    assert (bw_calls, browser_steps) == (15, 3)
    assert bw_relay.TIMEOUT_SECONDS > slowest
