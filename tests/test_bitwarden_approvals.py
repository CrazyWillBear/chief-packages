"""The broker's approval store: what is asked, granted, spent and written down."""

from __future__ import annotations

import json
import os
import stat
from datetime import datetime
from pathlib import Path

import bw_approvals
import pytest

URL = "https://box.example.ts.net/bitwarden"
AUDIT_KEYS = {"time", "event", "item", "item_id", "site", "session", "approval"}


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def directory(tmp_path: Path) -> Path:
    path = tmp_path / "approvals"
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


@pytest.fixture
def approvals(directory: Path, clock: Clock) -> bw_approvals.Approvals:
    return bw_approvals.Approvals(directory, URL, clock)


def _request(approvals: bw_approvals.Approvals, session: str = "s1") -> str:
    return str(approvals.request("id-1", "Example", "https://example.com", session))


def _audit(directory: Path) -> list[dict[str, object]]:
    lines = (directory / "audit.jsonl").read_text().splitlines()
    return [json.loads(line) for line in lines]


def test_the_links_and_the_relying_party(approvals: bw_approvals.Approvals) -> None:
    assert approvals.origin == "https://box.example.ts.net"
    assert approvals.rp_id == "box.example.ts.net"
    assert approvals.link("abc") == f"{URL}/approve/abc"
    assert approvals.enroll_link("tok") == f"{URL}/enroll/tok"
    assert approvals.revoke_link() == f"{URL}/approvals"


def test_a_request_is_pending_until_it_expires(
    approvals: bw_approvals.Approvals, clock: Clock
) -> None:
    request_id = _request(approvals)
    request = approvals.get(request_id)
    assert request is not None
    assert (request.state, request.item_id, request.site, request.session) == (
        "pending",
        "id-1",
        "https://example.com",
        "s1",
    )
    assert approvals.status(request_id, "s1") == "pending"
    clock.now += bw_approvals.REQUEST_SECONDS + 1
    assert approvals.get(request_id) is None
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.status(request_id, "s1")
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.approve(request_id, bw_approvals.ONCE)


def test_once_is_claimed_once_by_the_same_session(
    approvals: bw_approvals.Approvals,
) -> None:
    request_id = _request(approvals)
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.claim(request_id, "s1")  # still pending
    approvals.approve(request_id, bw_approvals.ONCE)
    assert not approvals.standing("id-1")
    assert approvals.status(request_id, "s1") == "approved"
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.approve(request_id, bw_approvals.ALWAYS)
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.status(request_id, "s2")
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.claim(request_id, "s2")
    assert approvals.claim(request_id, "s1").choice == bw_approvals.ONCE
    with pytest.raises(bw_approvals.ApprovalError, match="already used"):
        approvals.claim(request_id, "s1")


def test_an_approval_can_be_claimed_for_ten_minutes(
    approvals: bw_approvals.Approvals, clock: Clock
) -> None:
    request_id = _request(approvals)
    clock.now += 500
    approvals.approve(request_id, bw_approvals.ONCE)
    clock.now += bw_approvals.REQUEST_SECONDS - 1
    assert approvals.status(request_id, "s1") == "approved"
    clock.now += 2
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.claim(request_id, "s1")


def test_an_unknown_choice_is_refused(approvals: bw_approvals.Approvals) -> None:
    request_id = _request(approvals)
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.approve(request_id, "forever")
    assert approvals.status(request_id, "s1") == "pending"


def test_always_stands_for_sixty_days(
    approvals: bw_approvals.Approvals, clock: Clock
) -> None:
    approvals.approve(_request(approvals), bw_approvals.ALWAYS)
    assert not approvals.standing("id-2")
    clock.now += bw_approvals.ALWAYS_SECONDS - 1
    assert approvals.standing("id-1")
    assert [e["item_id"] for e in approvals.list_standing()] == ["id-1"]
    clock.now += 2
    assert not approvals.standing("id-1")
    assert approvals.list_standing() == []


def test_use_and_revoke_a_standing_approval(
    approvals: bw_approvals.Approvals, clock: Clock
) -> None:
    request_id = _request(approvals)
    approvals.approve(request_id, bw_approvals.ALWAYS)
    assert approvals.list_standing()[0]["last_used"] is None
    clock.now += 100
    approvals.use_standing("id-1")
    [entry] = approvals.list_standing()
    assert (entry["item"], entry["site"], entry["last_used"]) == (
        "Example",
        "https://example.com",
        clock.now,
    )
    assert approvals.revoke("id-1")
    assert not approvals.standing("id-1")
    assert not approvals.revoke("id-1")
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.claim(request_id, "s1")  # revoked before it was used


def test_a_challenge_is_taken_once_and_only_for_its_choice(
    approvals: bw_approvals.Approvals,
) -> None:
    request_id = _request(approvals)
    approvals.set_challenge(request_id, bw_approvals.ONCE, b"one")
    assert approvals.take_challenge(request_id, bw_approvals.ONCE) == b"one"
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.take_challenge(request_id, bw_approvals.ONCE)
    approvals.set_challenge(request_id, bw_approvals.ONCE, b"two")
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.take_challenge(request_id, bw_approvals.ALWAYS)
    with pytest.raises(bw_approvals.ApprovalError):  # the wrong choice spent it
        approvals.take_challenge(request_id, bw_approvals.ONCE)


def test_an_enrolment_link_adds_one_passkey(
    approvals: bw_approvals.Approvals, directory: Path, clock: Clock
) -> None:
    passkey = bw_approvals.Passkey(b"cred", b"public", 0)
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.add_passkey("made-up", passkey)
    token = approvals.new_enrollment()
    assert token not in (directory / "enroll.json").read_text()
    assert approvals.enrollment_open(token)
    assert not approvals.enrollment_open("made-up")
    approvals.add_passkey(token, passkey)
    assert approvals.passkeys() == [passkey]
    assert not approvals.enrollment_open(token)
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.add_passkey(token, passkey)
    approvals.set_sign_count(b"cred", 7)
    assert approvals.passkeys() == [bw_approvals.Passkey(b"cred", b"public", 7)]

    late = approvals.new_enrollment()
    clock.now += bw_approvals.ENROLL_SECONDS + 1
    assert not approvals.enrollment_open(late)


def test_state_survives_a_restart_and_is_private(
    approvals: bw_approvals.Approvals, directory: Path, clock: Clock
) -> None:
    approvals.approve(_request(approvals), bw_approvals.ALWAYS)
    assert bw_approvals.Approvals(directory, URL, clock).standing("id-1")
    for name in ("state.json", "audit.jsonl"):
        assert stat.S_IMODE(os.stat(directory / name).st_mode) == 0o600
    assert sorted(p.name for p in directory.iterdir()) == ["audit.jsonl", "state.json"]


def test_old_requests_are_pruned(
    approvals: bw_approvals.Approvals, directory: Path, clock: Clock
) -> None:
    old = _request(approvals)
    clock.now += bw_approvals.PRUNE_SECONDS + 1
    _request(approvals)
    assert old not in (directory / "state.json").read_text()


@pytest.mark.parametrize("mode", [0o750, 0o705, 0o770])
def test_a_directory_others_can_reach_is_refused(directory: Path, mode: int) -> None:
    directory.chmod(mode)
    with pytest.raises(PermissionError):
        bw_approvals.Approvals(directory, URL)


def test_the_audit_log(
    approvals: bw_approvals.Approvals, directory: Path, clock: Clock
) -> None:
    request_id = _request(approvals)
    approvals.approve(request_id, bw_approvals.ALWAYS)
    approvals.audit(
        "fill",
        item="Example",
        item_id="id-1",
        site="https://example.com",
        session="s1",
        approval=bw_approvals.ALWAYS,
    )
    approvals.revoke("id-1")
    lines = _audit(directory)
    assert [(line["event"], line["approval"]) for line in lines] == [
        ("requested", None),
        ("approved", "always"),
        ("fill", "always"),
        ("revoked", "always"),
    ]
    for line in lines:
        assert set(line) == AUDIT_KEYS
        assert (line["item"], line["item_id"], line["site"]) == (
            "Example",
            "id-1",
            "https://example.com",
        )
        when = datetime.fromisoformat(str(line["time"]))
        assert when.timestamp() == clock.now
    assert [line["session"] for line in lines] == ["s1", "s1", "s1", None]


def test_the_enrol_command_prints_a_link(
    directory: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert bw_approvals.main(["enroll", "--dir", str(directory), "--url", URL]) == 0
    link = capsys.readouterr().out.strip()
    assert link.startswith(f"{URL}/enroll/")
    token = link.rpartition("/")[2]
    assert bw_approvals.Approvals(directory, URL).enrollment_open(token)


def _quick_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bw_approvals, "PIN_ITERATIONS", 1000)


def test_the_pin_is_kept_only_as_a_slow_hash(
    approvals: bw_approvals.Approvals, directory: Path
) -> None:
    assert not approvals.pin_set()
    approvals.set_pin("123456")
    assert approvals.pin_set()
    path = directory / "pin.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "123456" not in path.read_text()
    assert json.loads(path.read_text())["iterations"] >= 600_000


def test_a_pin_is_right_or_costs_a_try(
    approvals: bw_approvals.Approvals, monkeypatch: pytest.MonkeyPatch
) -> None:
    _quick_pin(monkeypatch)
    approvals.set_pin("123456")
    approvals.check_pin("123456")
    with pytest.raises(bw_approvals.WrongPin, match="4 tries left"):
        approvals.check_pin("000000")


def test_five_wrong_pins_lock_until_a_new_one_is_set(
    approvals: bw_approvals.Approvals, monkeypatch: pytest.MonkeyPatch
) -> None:
    _quick_pin(monkeypatch)
    approvals.set_pin("123456")
    for _ in range(4):
        with pytest.raises(bw_approvals.WrongPin):
            approvals.check_pin("000000")
    with pytest.raises(bw_approvals.WrongPin, match="now locked"):
        approvals.check_pin("000000")
    assert approvals.pin_locked()
    with pytest.raises(bw_approvals.PinLocked):
        approvals.check_pin("123456")
    approvals.set_pin("654321")
    assert not approvals.pin_locked()
    with pytest.raises(bw_approvals.WrongPin):
        approvals.check_pin("123456")
    approvals.check_pin("654321")


def test_a_right_pin_forgets_the_misses(
    approvals: bw_approvals.Approvals, monkeypatch: pytest.MonkeyPatch
) -> None:
    _quick_pin(monkeypatch)
    approvals.set_pin("123456")
    for _ in range(2):
        for _ in range(4):
            with pytest.raises(bw_approvals.WrongPin):
                approvals.check_pin("000000")
        approvals.check_pin("123456")
    assert not approvals.pin_locked()


def test_a_pin_must_be_set_and_of_a_sane_length(
    approvals: bw_approvals.Approvals,
) -> None:
    with pytest.raises(bw_approvals.ApprovalError):
        approvals.check_pin("123456")
    for pin in ("12345", "1" * 65):
        with pytest.raises(bw_approvals.ApprovalError, match="6 to 64"):
            approvals.set_pin(pin)
    assert not approvals.pin_set()


def test_the_url_picks_the_mode(
    approvals: bw_approvals.Approvals,
    directory: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _quick_pin(monkeypatch)
    lan = "http://192.168.1.5:8132"
    with pytest.raises(ValueError, match="--approval-url"):
        bw_approvals.approval_mode(lan, directory)
    approvals.set_pin("123456")
    assert bw_approvals.approval_mode(lan, directory) == bw_approvals.PIN
    for url in (URL, "http://localhost:8132"):
        assert bw_approvals.approval_mode(url, directory) == bw_approvals.PASSKEY
    with pytest.raises(ValueError, match="--approval-url"):
        bw_approvals.approval_mode("box.example.ts.net", directory)


@pytest.mark.parametrize("second", ["123456", "123457"])
def test_set_pin_asks_twice_and_prints_no_pin(
    directory: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    second: str,
) -> None:
    _quick_pin(monkeypatch)
    typed = iter(["123456", second])
    monkeypatch.setattr("getpass.getpass", lambda prompt: next(typed))
    code = bw_approvals.main(["set-pin", "--dir", str(directory)])
    matched = second == "123456"
    assert code == (0 if matched else 1)
    assert (directory / "pin.json").exists() == matched
    out = capsys.readouterr()
    assert "12345" not in out.out + out.err


@pytest.mark.parametrize(
    "granted,other",
    [
        (bw_approvals.RUN, bw_approvals.FILL),
        (bw_approvals.FILL, bw_approvals.RUN),
        (bw_approvals.FILL, bw_approvals.ROTATE),
        (bw_approvals.ROTATE, bw_approvals.FILL),
    ],
)
def test_a_standing_approval_covers_only_its_action(
    approvals: bw_approvals.Approvals, granted: str, other: str
) -> None:
    request_id = approvals.request("id-1", "Example", "", "s1", action=granted)
    approvals.approve(request_id, bw_approvals.ALWAYS)
    assert approvals.standing("id-1", granted)
    assert not approvals.standing("id-1", other)


def test_revoking_a_run_grant_leaves_the_fill_grant(
    approvals: bw_approvals.Approvals,
) -> None:
    def run_request() -> str:
        return str(
            approvals.request("id-1", "Example", "", "s1", action=bw_approvals.RUN)
        )

    fill = _request(approvals)
    approvals.approve(fill, bw_approvals.ALWAYS)
    run = run_request()
    approvals.approve(run, bw_approvals.ALWAYS)
    once = run_request()
    approvals.approve(once, bw_approvals.ONCE)

    assert approvals.revoke(bw_approvals.standing_key("id-1", bw_approvals.RUN))
    assert not approvals.standing("id-1", bw_approvals.RUN)
    assert approvals.standing("id-1")
    assert approvals.get(run) is None
    assert approvals.get(fill) is not None and approvals.get(once) is not None


def test_a_run_request_keeps_what_will_run(
    approvals: bw_approvals.Approvals, directory: Path
) -> None:
    request_id = approvals.request(
        "id-1",
        "Example",
        "",
        "s1",
        action=bw_approvals.RUN,
        var="TOKEN",
        command="true",
        field="pin",
    )
    found = approvals.get(request_id)
    assert found is not None
    assert (found.var, found.command, found.field) == ("TOKEN", "true", "pin")

    state = json.loads((directory / "state.json").read_text())
    for key in ("var", "command", "field"):
        del state["requests"][request_id][key]
    (directory / "state.json").write_text(json.dumps(state))
    found = approvals.get(request_id)
    assert found is not None
    assert (found.var, found.command, found.field) == ("", "", "")


def test_standing_approvals_are_listed_and_revoked_per_action(
    approvals: bw_approvals.Approvals,
) -> None:
    approvals.approve(_request(approvals), bw_approvals.ALWAYS)
    rotate = approvals.request(
        "id-1", "Example", "https://example.com", "s1", bw_approvals.ROTATE
    )
    approvals.approve(rotate, bw_approvals.ALWAYS)
    assert [(e["item_id"], e["action"]) for e in approvals.list_standing()] == [
        ("id-1", bw_approvals.FILL),
        ("rotate:id-1", bw_approvals.ROTATE),
    ]
    assert approvals.revoke("rotate:id-1")
    assert approvals.standing("id-1")
    assert not approvals.standing("id-1", bw_approvals.ROTATE)
    assert approvals.get(rotate) is None  # its unused "always" went too


def test_a_create_request_keeps_the_username(
    approvals: bw_approvals.Approvals,
) -> None:
    request_id = approvals.request(
        "https://example.com",
        "Example",
        "https://example.com",
        "s1",
        bw_approvals.CREATE,
        username="bob@example.com",
    )
    request = approvals.get(request_id)
    assert request is not None
    assert request.username == "bob@example.com"


def test_an_unfinished_rotation_blocks_all_but_an_approved_retry(
    approvals: bw_approvals.Approvals, directory: Path, clock: Clock
) -> None:
    assert approvals.begin_rotation("id-1", retry=False) is False
    assert approvals.unfinished("id-1") and not approvals.unfinished("id-2")
    with pytest.raises(bw_approvals.ApprovalError, match="under way"):
        approvals.begin_rotation("id-1", retry=True)
    waiting = [
        approvals.request("id-1", "Example", "https://example.com", "s1", action)
        for action in (bw_approvals.ROTATE, bw_approvals.RETRY)
    ]
    fill = approvals.request("id-1", "Example", "https://example.com", "s1")
    approvals.end_rotation("id-1", unfinished=True)
    assert [approvals.get(r) for r in waiting] == [None, None]
    assert approvals.get(fill) is not None
    restarted = bw_approvals.Approvals(
        directory, URL, clock
    )  # the mark outlives the broker
    with pytest.raises(bw_approvals.ApprovalError, match="did not finish"):
        restarted.begin_rotation("id-1", retry=False)
    assert restarted.begin_rotation("id-1", retry=True) is True
    restarted.end_rotation("id-1", unfinished=False)
    assert not restarted.unfinished("id-1")


def test_a_retry_cannot_be_approved_always(
    approvals: bw_approvals.Approvals,
) -> None:
    request_id = approvals.request(
        "id-1", "Example", "https://example.com", "s1", bw_approvals.RETRY
    )
    with pytest.raises(bw_approvals.ApprovalError, match="only once"):
        approvals.approve(request_id, bw_approvals.ALWAYS)
    assert approvals.list_standing() == []
    approvals.approve(request_id, bw_approvals.ONCE)
