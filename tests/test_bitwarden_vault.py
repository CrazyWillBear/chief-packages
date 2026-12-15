"""The broker's ``bw`` wrapper, against a fake ``bw``."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
from pathlib import Path
from typing import Any

import bw_match
import bw_vault
import passkey_spike
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

CREDS = bw_vault.Credentials("user.ID-SECRET", "CLIENT-SECRET", "MASTER-SECRET")
SESSION = "SESSION-SECRET"
SECRETS = (CREDS.client_id, CREDS.client_secret, CREDS.master_password, SESSION)

LOGIN_ITEM: dict[str, Any] = {
    "type": 1,
    "name": "Example",
    "notes": "notes-SECRET",
    "fields": [{"type": 1, "name": "pin", "value": "field-SECRET"}],
    "passwordHistory": [{"password": "old-SECRET"}],
    "login": {
        "username": "alice",
        "password": "pw-SECRET",
        "totp": "totp-SECRET",
        "uris": [{"uri": "https://example.com"}, {"uri": None}, {"uri": ""}],
    },
}
CARD_ITEM: dict[str, Any] = {
    "type": 3,
    "name": "Card",
    "card": {"number": "card-SECRET"},
}


def test_summarize_keeps_only_name_sites_username() -> None:
    bare = {"type": 1, "name": "Bare", "login": {"uris": None, "username": ""}}
    out = bw_vault.summarize([LOGIN_ITEM, CARD_ITEM, bare])
    assert out == [
        {"name": "Example", "sites": ["https://example.com"], "username": "alice"},
        {"name": "Bare", "sites": [], "username": None},
    ]
    assert "SECRET" not in json.dumps(out)


class FakeBw:
    def __init__(self, status: str = "unauthenticated") -> None:
        self.status = status
        self.fail: set[str] = set()
        self.items = [LOGIN_ITEM, CARD_ITEM]
        self.calls: list[tuple[list[str], dict[str, str]]] = []
        self.stdins: list[bytes | None] = []
        self.collections = [{"id": "col-1", "organizationId": "org-1"}]
        self.keep_history = True

    async def __call__(
        self, args: list[str], env: dict[str, str], stdin: bytes | None = None
    ) -> str:
        self.calls.append((args, env))
        self.stdins.append(stdin)
        command = args[1]
        if command in self.fail:
            raise bw_vault.VaultUnavailable(f"bw {command} failed (exit 1)")
        if command == "status":
            return json.dumps({"status": self.status})
        if command == "login":
            self.status = "locked"
        if command == "unlock":
            self.status = "unlocked"
            return SESSION + "\n"
        if command == "list":
            kinds = {"items": self.items, "collections": self.collections}
            return json.dumps(kinds[args[2]])
        if command == "get":
            return json.dumps(next(i for i in self.items if i.get("id") == args[3]))
        if command == "edit":
            item = self._decode(stdin)
            old = next(i for i in self.items if i.get("id") == args[3])
            if self.keep_history:
                previous = {"password": old["login"]["password"]}
                item["passwordHistory"] = [previous, *item.get("passwordHistory", [])]
            self.items = [item if i is old else i for i in self.items]
            return json.dumps(item)
        if command == "create":
            item = {**self._decode(stdin), "id": "new-id"}
            self.items = [*self.items, item]
            return json.dumps(item)
        return ""

    @staticmethod
    def _decode(stdin: bytes | None) -> dict[str, Any]:
        assert stdin is not None
        item: dict[str, Any] = json.loads(base64.b64decode(stdin))
        return item

    def commands(self) -> list[str]:
        return [args[1] for args, _ in self.calls]


class Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


def _vault(bw: FakeBw, clock: Clock, tmp_path: Path) -> bw_vault.BwVault:
    return bw_vault.BwVault(
        "bw", tmp_path, "http://vault.test", CREDS, 300, runner=bw, clock=clock
    )


def test_unauthenticated_start_logs_in_unlocks_syncs_lists(tmp_path: Path) -> None:
    bw = FakeBw()
    items = asyncio.run(_vault(bw, Clock(), tmp_path).list_items())
    assert [i["name"] for i in items] == ["Example"]
    assert bw.commands() == ["status", "config", "login", "unlock", "sync", "list"]
    by_command = {args[1]: (args, env) for args, env in bw.calls}
    assert by_command["config"][0][2:] == ["server", "http://vault.test"]
    assert by_command["login"][1]["BW_CLIENTID"] == CREDS.client_id
    assert by_command["login"][1]["BW_CLIENTSECRET"] == CREDS.client_secret
    assert by_command["unlock"][1]["BW_PASSWORD"] == CREDS.master_password
    assert by_command["list"][1]["BW_SESSION"] == SESSION
    for args, env in bw.calls:
        assert not any(secret in arg for arg in args for secret in SECRETS)
        assert env["HOME"] == env["BITWARDENCLI_APPDATA_DIR"] == str(tmp_path)


@pytest.mark.parametrize("name", ["ca.pem", None])
def test_ca_cert_reaches_bw_only_when_given(tmp_path: Path, name: str | None) -> None:
    ca_cert = tmp_path / name if name else None
    bw = FakeBw()
    vault = bw_vault.BwVault(
        "bw", tmp_path, "u", CREDS, 300, runner=bw, ca_cert=ca_cert
    )
    asyncio.run(vault.list_items())
    expected = str(ca_cert) if ca_cert else None
    assert {env.get("NODE_EXTRA_CA_CERTS") for _, env in bw.calls} == {expected}


def test_sync_window(tmp_path: Path) -> None:
    bw, clock = FakeBw(), Clock()
    vault = _vault(bw, clock, tmp_path)

    async def go() -> None:
        await vault.list_items()
        bw.calls.clear()
        clock.now += 299
        await vault.list_items()
        assert bw.commands() == ["status", "list"]

        bw.calls.clear()
        clock.now += 2
        await vault.list_items()
        assert bw.commands() == ["status", "sync", "list"]

        bw.calls.clear()
        clock.now += 301
        bw.fail.add("sync")
        with pytest.raises(bw_vault.VaultUnavailable):
            await vault.list_items()
        assert "list" not in bw.commands()

        # Stale stays stale: the next call tries again rather than serving.
        with pytest.raises(bw_vault.VaultUnavailable):
            await vault.list_items()
        assert "list" not in bw.commands()

    asyncio.run(go())


def test_a_locked_vault_is_unlocked_again(tmp_path: Path) -> None:
    bw, clock = FakeBw(), Clock()
    vault = _vault(bw, clock, tmp_path)

    async def go() -> None:
        await vault.list_items()
        bw.status = "locked"  # the session stopped working
        bw.calls.clear()
        await vault.list_items()
        assert bw.commands() == ["status", "unlock", "list"]

    asyncio.run(go())


def test_items_for_check_gives_only_type_and_organization(tmp_path: Path) -> None:
    bw = FakeBw()
    bw.items = [{**LOGIN_ITEM, "organizationId": "org-1"}, CARD_ITEM]
    items = asyncio.run(_vault(bw, Clock(), tmp_path).items_for_check())
    assert items == [
        {"type": 1, "organizationId": "org-1"},
        {"type": 3, "organizationId": None},
    ]
    assert bw.commands() == ["status", "config", "login", "unlock", "sync", "list"]


def test_login_returns_the_named_login_and_hides_its_password(
    tmp_path: Path,
) -> None:
    bw = FakeBw()
    login = asyncio.run(_vault(bw, Clock(), tmp_path).login("Example"))
    assert (login.name, login.username) == ("Example", "alice")
    assert login.password == "pw-SECRET"
    assert login.uris == (bw_match.ItemUri("https://example.com"),)
    assert "pw-SECRET" not in repr(login)
    assert bw.commands() == ["status", "config", "login", "unlock", "sync", "list"]
    for args, _ in bw.calls:
        assert not any("SECRET" in arg for arg in args)


@pytest.mark.parametrize("name", ["Nope", "Card", "example"])
def test_a_missing_login_is_synced_for_once_then_refused(
    tmp_path: Path, name: str
) -> None:
    bw = FakeBw()
    with pytest.raises(bw_vault.ItemProblem, match="no login named"):
        asyncio.run(_vault(bw, Clock(), tmp_path).login(name))
    assert bw.commands()[-4:] == ["sync", "list", "sync", "list"]


def test_a_login_added_since_the_last_sync_is_found(tmp_path: Path) -> None:
    bw = FakeBw()
    vault = _vault(bw, Clock(), tmp_path)

    async def go() -> str:
        await vault.list_items()
        bw.items = [{**LOGIN_ITEM, "name": "New"}]
        login = await vault.login("New")
        return str(login.name)

    assert asyncio.run(go()) == "New"


def test_two_logins_with_one_name_are_refused(tmp_path: Path) -> None:
    bw = FakeBw()
    bw.items = [LOGIN_ITEM, LOGIN_ITEM]
    with pytest.raises(bw_vault.ItemProblem, match="several logins"):
        asyncio.run(_vault(bw, Clock(), tmp_path).login("Example"))


def test_a_login_keeps_its_match_types() -> None:
    uris = [{"uri": "https://a.test", "match": 2}, {"uri": "b.test", "match": None}]
    item = {**LOGIN_ITEM, "login": {"password": "p", "uris": uris}}
    login = bw_vault.login_from_item(item)
    assert login.username is None
    assert [(u.uri, u.match) for u in login.uris] == [
        ("https://a.test", 2),
        ("b.test", None),
    ]


@pytest.mark.parametrize("password", [None, ""])
def test_a_login_without_a_password_is_refused(password: str | None) -> None:
    item = {**LOGIN_ITEM, "login": {"username": "a", "password": password}}
    with pytest.raises(bw_vault.ItemProblem, match="has no password"):
        bw_vault.login_from_item(item)


def _fido2() -> dict[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    made: dict[str, str] = passkey_spike.bw_fido2_credential(
        key, "localhost", b"alice", "alice"
    )
    return made


def _passkey_item(*fido2: dict[str, str], password: str | None = None) -> Any:
    login = {"username": "a", "password": password, "fido2Credentials": list(fido2)}
    return {**LOGIN_ITEM, "login": login}


def test_a_login_with_only_a_passkey_is_usable() -> None:
    fido2 = _fido2()
    login = bw_vault.login_from_item(_passkey_item(fido2))
    assert login.passkey.rp_id == "localhost"
    assert login.password == ""
    assert fido2["keyValue"] not in repr(login)


def test_a_login_keeps_its_password_and_passkey() -> None:
    login = bw_vault.login_from_item(_passkey_item(_fido2(), password="pw-SECRET"))
    assert login.password == "pw-SECRET"
    assert login.passkey.rp_id == "localhost"


def test_several_passkeys_and_no_password_are_refused() -> None:
    with pytest.raises(bw_vault.ItemProblem, match="several passkeys"):
        bw_vault.login_from_item(_passkey_item(_fido2(), _fido2()))


def test_an_unusable_passkey_is_refused_without_quoting_it() -> None:
    fido2 = {**_fido2(), "keyCurve": "P-384"}
    with pytest.raises(bw_vault.ItemProblem, match="passkey") as caught:
        bw_vault.login_from_item(_passkey_item(fido2))
    assert fido2["keyValue"] not in str(caught.value)


@pytest.mark.parametrize(
    "fido2",
    [[_fido2(), _fido2()], [{**_fido2(), "keyCurve": "P-384"}]],
    ids=["several", "unusable"],
)
def test_passkeys_chief_cannot_use_leave_the_password(
    fido2: list[dict[str, str]],
) -> None:
    login = bw_vault.login_from_item(_passkey_item(*fido2, password="pw-SECRET"))
    assert (login.password, login.passkey) == ("pw-SECRET", None)


def test_unreadable_bw_output_is_unavailable(tmp_path: Path) -> None:
    async def garbage(args: list[str], env: dict[str, str]) -> str:
        return "not json"

    vault = bw_vault.BwVault("bw", tmp_path, "u", CREDS, 300, runner=garbage)
    with pytest.raises(bw_vault.VaultUnavailable):
        asyncio.run(vault.list_items())


def test_run_bw_reports_failure_without_output() -> None:
    script = "import sys; print('OUT-SECRET'); print('ERR-SECRET', file=sys.stderr)"
    argv = [sys.executable, "-c", script + "; sys.exit(3)"]
    with pytest.raises(bw_vault.VaultUnavailable) as err:
        asyncio.run(bw_vault.run_bw(argv, {}))
    assert str(err.value) == "bw -c failed (exit 3)"


def test_run_bw_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bw_vault, "BW_TIMEOUT_SECONDS", 0.1)
    argv = [sys.executable, "-c", "import time; time.sleep(20)"]
    with pytest.raises(bw_vault.VaultUnavailable):
        asyncio.run(bw_vault.run_bw(argv, {}))


def _credentials_file(tmp_path: Path, mode: int) -> Path:
    path = tmp_path / "credentials.json"
    path.write_text(
        json.dumps({"client_id": "i", "client_secret": "s", "master_password": "m"})
    )
    os.chmod(path, mode)
    return path


def test_load_credentials(tmp_path: Path) -> None:
    path = _credentials_file(tmp_path, 0o600)
    assert bw_vault.load_credentials(path) == bw_vault.Credentials("i", "s", "m")


def test_load_credentials_refuses_a_shared_file(tmp_path: Path) -> None:
    with pytest.raises(PermissionError):
        bw_vault.load_credentials(_credentials_file(tmp_path, 0o644))


def test_load_credentials_refuses_another_users_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _credentials_file(tmp_path, 0o600)
    uid = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: uid + 1)
    with pytest.raises(PermissionError):
        bw_vault.load_credentials(path)


def test_credentials_do_not_print() -> None:
    assert "SECRET" not in repr(CREDS)


def test_a_login_carries_the_items_id() -> None:
    assert bw_vault.login_from_item({**LOGIN_ITEM, "id": "abc"}).item_id == "abc"
    assert bw_vault.login_from_item(LOGIN_ITEM).item_id == ""


def test_a_secret_is_the_password_unless_a_field_is_named() -> None:
    item = {**LOGIN_ITEM, "id": "abc"}
    secret = bw_vault.secret_from_item(item, None)
    assert (secret.name, secret.item_id, secret.value) == (
        "Example",
        "abc",
        "pw-SECRET",
    )
    assert "SECRET" not in repr(secret)
    assert bw_vault.secret_from_item(item, "pin").value == "field-SECRET"


@pytest.mark.parametrize(
    "fields",
    [
        None,
        [{"type": 0, "name": "pin", "value": "text-SECRET"}],
        [{"type": 1, "name": "pin", "value": ""}],
        [{"type": 1, "name": "other", "value": "x"}],
    ],
    ids=["none", "not-hidden", "empty", "another-name"],
)
def test_only_a_hidden_field_with_a_value_is_a_secret(fields: Any) -> None:
    with pytest.raises(bw_vault.ItemProblem, match="has no hidden field 'pin'"):
        bw_vault.secret_from_item({**LOGIN_ITEM, "fields": fields}, "pin")


def test_a_login_without_a_password_has_no_secret() -> None:
    with pytest.raises(bw_vault.ItemProblem, match="has no password"):
        bw_vault.secret_from_item({**LOGIN_ITEM, "login": {}}, None)


def test_a_secret_is_found_by_name_as_a_login_is(tmp_path: Path) -> None:
    bw = FakeBw()
    vault = _vault(bw, Clock(), tmp_path)
    assert asyncio.run(vault.secret("Example", "pin")).value == "field-SECRET"
    assert bw.commands() == ["status", "config", "login", "unlock", "sync", "list"]
    with pytest.raises(bw_vault.ItemProblem, match="no login named"):
        asyncio.run(vault.secret("Card", None))


class EditingBw(FakeBw):
    """A ``bw`` holding one item with a passkey, which it lets be edited."""

    def __init__(self, fido2: dict[str, str]) -> None:
        super().__init__()
        self.item = {**_passkey_item(fido2, password="pw-SECRET"), "id": "id-1"}
        self.items = [self.item]
        self.edits: list[Any] = []

    async def __call__(
        self, args: list[str], env: dict[str, str], stdin: bytes | None = None
    ) -> str:
        out = await super().__call__(args, env, stdin)
        if args[1] == "get":
            return json.dumps(self.item)
        if args[1] == "edit":
            assert stdin is not None
            self.edits.append((args[2:], json.loads(base64.b64decode(stdin))))
        return out


def test_a_passkeys_use_is_counted_in_the_vault(tmp_path: Path) -> None:
    fido2 = {**_fido2(), "counter": "5"}
    bw = EditingBw(fido2)
    vault = _vault(bw, Clock(), tmp_path)

    async def go() -> tuple[bw_vault.Login, bw_vault.Login]:
        login = await vault.login("Example")
        # The owner signs in with it too, since the broker last synced.
        bw.item["login"]["fido2Credentials"][0]["counter"] = "8"
        bw.calls.clear()
        return login, await vault.count_passkey_use(login)

    login, counted = asyncio.run(go())
    assert bw.commands() == ["status", "sync", "get", "edit"]
    [(args, saved)] = bw.edits
    assert args == ["item", "id-1"]  # the item itself is never in argv
    assert saved["login"]["fido2Credentials"] == [{**fido2, "counter": "9"}]
    assert {**saved, "login": None} == {**bw.item, "login": None}
    assert saved["login"]["password"] == "pw-SECRET"
    assert login.passkey is not None and counted.passkey is not None
    assert counted.passkey.counter == 8  # the browser signs one above


def test_a_passkey_that_was_replaced_is_not_counted(tmp_path: Path) -> None:
    bw = EditingBw({**_fido2(), "counter": "5"})
    vault = _vault(bw, Clock(), tmp_path)

    async def go() -> None:
        login = await vault.login("Example")
        bw.item["login"]["fido2Credentials"] = [_fido2()]
        await vault.count_passkey_use(login)

    with pytest.raises(bw_vault.ItemProblem, match="changed"):
        asyncio.run(go())
    assert bw.edits == []


def test_run_bw_passes_stdin() -> None:
    script = "import sys; print(sys.stdin.read())"
    argv = [sys.executable, "-c", script]
    assert asyncio.run(bw_vault.run_bw(argv, {}, b"typed")) == "typed\n"


def _writing_vault(bw: FakeBw, tmp_path: Path) -> bw_vault.BwVault:
    return bw_vault.BwVault(
        "bw", tmp_path, "u", CREDS, 300, runner=bw, collection="col-1"
    )


def _no_secret_in_argv(bw: FakeBw, *more: str) -> None:
    for args, env in bw.calls:
        assert not any(s in arg for arg in args for s in (*SECRETS, *more))
        assert not any(s in value for value in env.values() for s in more)


def test_set_password_saves_on_stdin_and_reads_back_both(tmp_path: Path) -> None:
    bw = FakeBw()
    bw.items = [{**LOGIN_ITEM, "id": "id-1"}]
    vault = _writing_vault(bw, tmp_path)
    old = asyncio.run(vault.set_password("id-1", "new-SECRET"))
    assert old == "pw-SECRET"
    assert bw.commands()[-3:] == ["get", "edit", "get"]
    [saved] = bw.items
    assert saved["login"]["password"] == "new-SECRET"
    assert saved["passwordHistory"][0]["password"] == "pw-SECRET"
    assert saved["notes"] == "notes-SECRET"  # nothing else is lost
    [sent] = [s for s in bw.stdins if s is not None]
    assert b"new-SECRET" in base64.b64decode(sent)
    _no_secret_in_argv(bw, "new-SECRET", "pw-SECRET", sent.decode())


def test_set_password_refuses_an_edit_that_lost_the_old_one(tmp_path: Path) -> None:
    bw = FakeBw()
    bw.items = [{**LOGIN_ITEM, "id": "id-1", "passwordHistory": []}]
    bw.keep_history = False
    with pytest.raises(bw_vault.EditUnconfirmed, match="did not keep"):
        asyncio.run(_writing_vault(bw, tmp_path).set_password("id-1", "new-SECRET"))


@pytest.mark.parametrize("fails", ["get", "edit"])
def test_set_password_says_whether_the_edit_was_sent(
    tmp_path: Path, fails: str
) -> None:
    bw = FakeBw()
    bw.items = [{**LOGIN_ITEM, "id": "id-1"}]

    async def failing(
        args: list[str], env: dict[str, str], stdin: bytes | None = None
    ) -> str:
        if args[1] == fails:
            raise bw_vault.VaultUnavailable(f"bw {fails} failed (exit 1)")
        return await bw(args, env, stdin)

    vault = _writing_vault(bw, tmp_path)
    vault._runner = failing
    with pytest.raises(bw_vault.VaultUnavailable) as caught:
        asyncio.run(vault.set_password("id-1", "new-SECRET"))
    assert isinstance(caught.value, bw_vault.EditUnconfirmed) == (fails == "edit")


@pytest.mark.parametrize(
    "item",
    [
        {**CARD_ITEM, "id": "id-1"},
        {"type": 1, "id": "id-1", "login": {}},
        {**_passkey_item(_fido2()), "id": "id-1"},
    ],
    ids=["not-a-login", "no-password", "only-a-passkey"],
)
def test_set_password_refuses_what_has_no_password(
    tmp_path: Path, item: dict[str, Any]
) -> None:
    bw = FakeBw()
    bw.items = [item]
    with pytest.raises(bw_vault.ItemProblem):
        asyncio.run(_writing_vault(bw, tmp_path).set_password("id-1", "new-SECRET"))
    assert "edit" not in bw.commands()


def test_create_login_saves_into_the_collection_on_stdin(tmp_path: Path) -> None:
    bw = FakeBw()
    vault = _writing_vault(bw, tmp_path)
    login = asyncio.run(
        vault.create_login("New", "bob", "https://new.test", "new-SECRET")
    )
    assert (login.name, login.username, login.password, login.item_id) == (
        "New",
        "bob",
        "new-SECRET",
        "new-id",
    )
    assert login.uris == (bw_match.ItemUri("https://new.test"),)
    saved = bw.items[-1]
    assert saved["organizationId"] == "org-1"
    assert saved["collectionIds"] == ["col-1"]
    [sent] = [s for s in bw.stdins if s is not None]
    _no_secret_in_argv(bw, "new-SECRET", sent.decode())


@pytest.mark.parametrize(
    "name,collection,message",
    [
        ("Example", "col-1", "already exists"),
        ("New", "col-2", "collection"),
        ("New", None, "collection"),
    ],
    ids=["taken", "unknown-collection", "no-collection"],
)
def test_create_login_refuses(
    tmp_path: Path, name: str, collection: str | None, message: str
) -> None:
    bw = FakeBw()
    vault = bw_vault.BwVault(
        "bw", tmp_path, "u", CREDS, 300, runner=bw, collection=collection
    )
    with pytest.raises(bw_vault.ItemProblem, match=message):
        asyncio.run(vault.create_login(name, "bob", "https://new.test", "p"))
    assert "create" not in bw.commands()


def test_generated_passwords() -> None:
    first, second = bw_vault.generate_password(), bw_vault.generate_password()
    assert first != second
    for password in (first, second):
        assert len(password) == 24
        for kind in (str.islower, str.isupper, str.isdigit):
            assert any(map(kind, password))
        assert any(c in bw_vault.PASSWORD_SYMBOLS for c in password)


def test_run_bw_sends_stdin() -> None:
    argv = [sys.executable, "-c", "import sys; print(sys.stdin.read())"]
    out = asyncio.run(bw_vault.run_bw(argv, {}, stdin=b"abc"))
    assert out.strip() == "abc"
