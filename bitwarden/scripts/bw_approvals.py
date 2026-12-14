#!/usr/bin/env python3
"""The broker's approvals: fill requests, standing grants, passkeys, PIN, audit log.

Everything lives in one directory only the broker user can reach: ``state.json``
(written by the broker), ``enroll.json`` and ``pin.json`` (written by ``enroll``
and ``set-pin``, which install runs as the broker user) and ``audit.jsonl``.
Every method is synchronous, so the socket and the approval page, on one event
loop, never interleave.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

ONCE, ALWAYS = "once", "always"
REQUEST_SECONDS = 600  # to approve, and again from approval to use
ALWAYS_SECONDS = 60 * 86400
ENROLL_SECONDS = 900
PRUNE_SECONDS = 1800  # after creation, a request record is dropped
PASSKEY, PIN = "passkey", "pin"
# what an approval is for
FILL, RUN = "fill_login", "run_with_secret"
CREATE, ROTATE = "create_login", "rotate"
RETRY = "rotate_again"  # a rotate after one that did not finish; only ever once
ROTATIONS = (ROTATE, RETRY)
PIN_FILE = "pin.json"
PIN_ITERATIONS = 600_000
PIN_MAX_MISSES = 5  # in a row; then locked until a new PIN is set

UNKNOWN = "no such approval request, or it has expired; ask again"
USED = "this approval was already used; ask again"
BUSY = "a password change for this item is already under way"
UNFINISHED = (
    "the last password change for this item did not finish; ask again, so the "
    "owner can approve another try"
)
ONCE_ONLY = "this can be approved only once"
LOCKED = "approvals are locked after too many wrong PINs; the owner must set a new PIN"


class ApprovalError(Exception):
    """Why an approval cannot be used; safe to show."""


class WrongPin(ApprovalError):
    pass


class PinLocked(ApprovalError):
    pass


def approval_mode(url: str, directory: Path) -> str:
    """How the page at ``url`` approves; an https URL never takes a PIN."""
    parts = urlsplit(url)
    if parts.hostname == "localhost" or (parts.scheme == "https" and parts.hostname):
        return PASSKEY
    if parts.scheme == "http" and parts.hostname:
        if (directory / PIN_FILE).is_file():
            return PIN
        raise ValueError(
            "--approval-url is plain http, which needs a PIN; set one or use https://"
        )
    raise ValueError("--approval-url must be an https:// URL")


def _pin_hash(pin: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, iterations)


@dataclass(frozen=True)
class Request:
    id: str
    item_id: str
    item: str
    site: str
    session: str
    action: str
    created: float
    state: str  # pending, approved or used
    choice: str | None
    approved_at: float | None
    var: str = ""  # a run's variable, command and hidden field ("" = password)
    command: str = ""
    field: str = ""
    username: str | None = None  # a sign-up's username


@dataclass(frozen=True)
class Passkey:
    id: bytes
    public_key: bytes
    sign_count: int


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def standing_key(item_id: str, action: str) -> str:
    """Where an "always" is kept: it covers one action on one item."""
    return item_id if action == FILL else f"{action}:{item_id}"


class Approvals:
    def __init__(
        self, directory: Path, url: str, clock: Callable[[], float] = time.time
    ) -> None:
        st = directory.stat()
        if st.st_mode & 0o077 or st.st_uid != os.geteuid():
            raise PermissionError(f"{directory} must be owned by the broker, mode 0700")
        self._directory = directory
        self._url = url.rstrip("/")
        self._clock = clock
        self._rotating: set[str] = set()  # item ids, while the broker is at it

    @property
    def origin(self) -> str:
        """What a browser on the approval page sends as ``Origin``."""
        parts = urlsplit(self._url)
        netloc = parts.netloc.lower()
        if parts.port == {"https": 443, "http": 80}.get(parts.scheme):
            netloc = netloc.rpartition(":")[0]
        return f"{parts.scheme}://{netloc}"

    @property
    def rp_id(self) -> str:
        return str(urlsplit(self._url).hostname)

    def link(self, request_id: str) -> str:
        return f"{self._url}/approve/{request_id}"

    def enroll_link(self, token: str) -> str:
        return f"{self._url}/enroll/{token}"

    def revoke_link(self) -> str:
        return f"{self._url}/approvals"

    def _write(self, name: str, data: dict[str, Any]) -> None:
        fd, tmp = tempfile.mkstemp(dir=self._directory, prefix=".tmp-")  # 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self._directory / name)
        finally:
            Path(tmp).unlink(missing_ok=True)

    def _read(self, name: str) -> dict[str, Any] | None:
        try:
            text = (self._directory / name).read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        data: dict[str, Any] = json.loads(text)
        return data

    def _load(self) -> dict[str, Any]:
        return self._read("state.json") or {
            "passkeys": {},
            "requests": {},
            "standing": {},
        }

    def _save(self, state: dict[str, Any]) -> None:
        oldest = self._clock() - PRUNE_SECONDS
        state["requests"] = {
            key: r for key, r in state["requests"].items() if r["created"] >= oldest
        }
        self._write("state.json", state)

    def _live(self, state: dict[str, Any], request_id: str) -> dict[str, Any] | None:
        record: dict[str, Any] | None = state["requests"].get(request_id)
        if record is None:
            return None
        since = record["approved_at"] or record["created"]
        if record["state"] != "used" and self._clock() - since > REQUEST_SECONDS:
            return None
        return record

    def _need(
        self, state: dict[str, Any], request_id: str, wanted: str
    ) -> dict[str, Any]:
        """The live record in state ``wanted``."""
        record = self._live(state, request_id)
        if record is None:
            raise ApprovalError(UNKNOWN)
        if record["state"] != wanted:
            if record["state"] == "used":
                raise ApprovalError(USED)
            raise ApprovalError(f"this approval request is {record['state']}")
        return record

    @staticmethod
    def _as_request(request_id: str, record: dict[str, Any]) -> Request:
        fields = {k: v for k, v in record.items() if k != "challenge"}
        return Request(id=request_id, **fields)

    def request(
        self,
        item_id: str,
        item: str,
        site: str,
        session: str,
        action: str = FILL,
        var: str = "",
        command: str = "",
        field: str = "",
        username: str | None = None,
    ) -> str:
        state = self._load()
        request_id = secrets.token_urlsafe(18)
        state["requests"][request_id] = {
            "item_id": item_id,
            "item": item,
            "site": site,
            "session": session,
            "action": action,
            "created": self._clock(),
            "state": "pending",
            "choice": None,
            "approved_at": None,
            "var": var,
            "command": command,
            "field": field,
            "username": username,
        }
        self._save(state)
        self.audit(
            "requested",
            item=item,
            item_id=item_id,
            site=site,
            session=session,
            approval=None,
        )
        return request_id

    def get(self, request_id: str) -> Request | None:
        record = self._live(self._load(), request_id)
        return None if record is None else self._as_request(request_id, record)

    def status(self, request_id: str, session: str) -> Literal["pending", "approved"]:
        request = self.get(request_id)
        if request is None or request.session != session:
            raise ApprovalError(UNKNOWN)
        if request.state == "used":
            raise ApprovalError(USED)
        return "pending" if request.state == "pending" else "approved"

    def claim(self, request_id: str, session: str) -> Request:
        """Spend an approved request; it cannot be claimed again."""
        state = self._load()
        record = self._live(state, request_id)
        if record is None or record["session"] != session:
            raise ApprovalError(UNKNOWN)
        record = self._need(state, request_id, "approved")
        record["state"] = "used"
        self._save(state)
        return self._as_request(request_id, record)

    def set_challenge(self, request_id: str, choice: str, challenge: bytes) -> None:
        state = self._load()
        record = self._need(state, request_id, "pending")
        record["challenge"] = {"choice": choice, "bytes": _b64(challenge)}
        self._save(state)

    def take_challenge(self, request_id: str, choice: str) -> bytes:
        """The challenge made for ``choice``; any attempt spends it."""
        state = self._load()
        record = self._need(state, request_id, "pending")
        challenge = record.pop("challenge", None)
        self._save(state)
        if challenge is None or challenge["choice"] != choice:
            raise ApprovalError("no challenge was issued for this choice")
        return base64.b64decode(challenge["bytes"])

    def approve(self, request_id: str, choice: str) -> None:
        if choice not in (ONCE, ALWAYS):
            raise ApprovalError("unknown choice")
        state = self._load()
        record = self._need(state, request_id, "pending")
        if choice == ALWAYS and record["action"] == RETRY:
            raise ApprovalError(ONCE_ONLY)
        now = self._clock()
        record.update(state="approved", choice=choice, approved_at=now)
        if choice == ALWAYS:
            action = record["action"]
            state["standing"][standing_key(record["item_id"], action)] = {
                "action": action,
                "item": record["item"],
                "site": record["site"],
                "approved": now,
                "last_used": None,
            }
        self._save(state)
        self.audit(
            "approved",
            item=record["item"],
            item_id=record["item_id"],
            site=record["site"],
            session=record["session"],
            approval=choice,
        )

    def _standing(self, entry: dict[str, Any]) -> bool:
        return bool(self._clock() - entry["approved"] < ALWAYS_SECONDS)

    def standing(self, item_id: str, action: str = FILL) -> bool:
        entry = self._load()["standing"].get(standing_key(item_id, action))
        return entry is not None and self._standing(entry)

    def use_standing(self, item_id: str, action: str = FILL) -> None:
        state = self._load()
        state["standing"][standing_key(item_id, action)]["last_used"] = self._clock()
        self._save(state)

    def list_standing(self) -> list[dict[str, Any]]:
        """Live grants; ``item_id`` is the grant's key, which revokes it."""
        return [
            {"item_id": key, "action": FILL, **entry}
            for key, entry in self._load()["standing"].items()
            if self._standing(entry)
        ]

    def revoke(self, key: str) -> bool:
        """Drop the grant kept at ``key`` (see :func:`standing_key`)."""
        state = self._load()
        entry = state["standing"].pop(key, None)
        if entry is None:
            return False
        state["requests"] = {  # an "always" not yet used goes with the grant
            request_id: r
            for request_id, r in state["requests"].items()
            if r["choice"] != ALWAYS
            or standing_key(r["item_id"], r.get("action", FILL)) != key
        }
        self._save(state)
        self.audit(
            "revoked",
            item=entry["item"],
            item_id=key.removeprefix(f"{entry.get('action', FILL)}:"),
            site=entry["site"],
            session=None,
            approval=ALWAYS,
        )
        return True

    # A rotate writes the vault before the site, and ``bw`` keeps only the last 5
    # passwords: repeating one that failed would push the site's real password out
    # of the history. So an item is marked before its vault write, and while the
    # mark stays only an approval of a ``RETRY`` changes it again.

    def unfinished(self, item_id: str) -> bool:
        return item_id in self._load().get("unfinished", [])

    def begin_rotation(self, item_id: str, retry: bool) -> bool:
        """Mark the item before its vault write; returns the mark it had."""
        if item_id in self._rotating:
            raise ApprovalError(BUSY)
        state = self._load()
        marks = state.get("unfinished", [])
        was = item_id in marks
        if was and not retry:
            raise ApprovalError(UNFINISHED)
        state["unfinished"] = sorted({*marks, item_id})
        self._save(state)
        self._rotating.add(item_id)
        return was

    def end_rotation(self, item_id: str, unfinished: bool) -> None:
        """Keep or lift the mark. Keeping it drops every rotate still waiting:
        those were asked for, or approved, before this one ended."""
        self._rotating.discard(item_id)
        state = self._load()
        marks = set(state.get("unfinished", [])) - {item_id}
        if unfinished:
            marks.add(item_id)
            state["requests"] = {
                request_id: r
                for request_id, r in state["requests"].items()
                if r["state"] == "used"
                or r["item_id"] != item_id
                or r["action"] not in ROTATIONS
            }
        state["unfinished"] = sorted(marks)
        self._save(state)

    def set_pin(self, pin: str) -> None:
        """Keep a slow hash of ``pin``; a new ``id`` lifts any lockout."""
        if not 6 <= len(pin) <= 64:
            raise ApprovalError("a PIN needs 6 to 64 characters")
        salt = secrets.token_bytes(16)
        self._write(
            PIN_FILE,
            {
                "id": secrets.token_urlsafe(9),
                "salt": _b64(salt),
                "hash": _b64(_pin_hash(pin, salt, PIN_ITERATIONS)),
                "iterations": PIN_ITERATIONS,
            },
        )

    def pin_set(self) -> bool:
        return self._read(PIN_FILE) is not None

    @staticmethod
    def _misses(state: dict[str, Any], pin_id: str) -> int:
        entry = state.get("pin_misses")
        return int(entry["count"]) if entry and entry["id"] == pin_id else 0

    def pin_locked(self) -> bool:
        entry = self._read(PIN_FILE)
        return (
            entry is not None
            and self._misses(self._load(), entry["id"]) >= PIN_MAX_MISSES
        )

    def check_pin(self, pin: str) -> None:
        """Raise unless ``pin`` is the owner's; each miss counts towards lockout."""
        entry = self._read(PIN_FILE)
        if entry is None:
            raise ApprovalError("no PIN is set")
        state = self._load()
        misses = self._misses(state, entry["id"])
        if misses >= PIN_MAX_MISSES:
            raise PinLocked(LOCKED)
        right = hmac.compare_digest(
            _pin_hash(pin, base64.b64decode(entry["salt"]), entry["iterations"]),
            base64.b64decode(entry["hash"]),
        )
        misses = 0 if right else misses + 1
        state["pin_misses"] = {"id": entry["id"], "count": misses}
        self._save(state)
        if not right:
            left = PIN_MAX_MISSES - misses
            then = f"{left} tries left" if left else "approvals are now locked"
            raise WrongPin(f"wrong PIN; {then}")

    def audit(
        self,
        event: str,
        *,
        item: str,
        item_id: str,
        site: str,
        session: str | None,
        approval: str | None,
    ) -> None:
        line = json.dumps(
            {
                "time": datetime.fromtimestamp(self._clock(), UTC).isoformat(),
                "event": event,
                "item": item,
                "item_id": item_id,
                "site": site,
                "session": session,
                "approval": approval,
            }
        )
        fd = os.open(
            self._directory / "audit.jsonl",
            os.O_WRONLY | os.O_APPEND | os.O_CREAT,
            0o600,
        )
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def passkeys(self) -> list[Passkey]:
        return [
            Passkey(
                base64.b64decode(cred_id),
                base64.b64decode(entry["public_key"]),
                entry["sign_count"],
            )
            for cred_id, entry in self._load()["passkeys"].items()
        ]

    def new_enrollment(self) -> str:
        """A token that adds one passkey; only its hash is stored."""
        token = secrets.token_urlsafe(24)
        self._write(
            "enroll.json",
            {"sha256": _digest(token), "expires": self._clock() + ENROLL_SECONDS},
        )
        return token

    def enrollment_open(self, token: str) -> bool:
        entry = self._read("enroll.json")
        return (
            entry is not None
            and hmac.compare_digest(entry["sha256"], _digest(token))
            and self._clock() <= entry["expires"]
        )

    def add_passkey(self, token: str, passkey: Passkey) -> None:
        if not self.enrollment_open(token):
            raise ApprovalError("this enrolment link was already used or has expired")
        (self._directory / "enroll.json").unlink()  # spent before anything is kept
        state = self._load()
        state["passkeys"][_b64(passkey.id)] = {
            "public_key": _b64(passkey.public_key),
            "sign_count": passkey.sign_count,
        }
        self._save(state)

    def set_sign_count(self, cred_id: bytes, count: int) -> None:
        state = self._load()
        state["passkeys"][_b64(cred_id)]["sign_count"] = count
        self._save(state)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="bitwarden approvals")
    commands = parser.add_subparsers(dest="command", required=True)
    enroll = commands.add_parser(
        "enroll", help="print a one-time link that adds a passkey"
    )
    enroll.add_argument("--dir", required=True, type=Path)
    enroll.add_argument("--url", required=True)
    set_pin = commands.add_parser(
        "set-pin", help="set the approval PIN, which also lifts a lockout"
    )
    set_pin.add_argument("--dir", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.command == "enroll":
        approvals = Approvals(args.dir, args.url)
        print(approvals.enroll_link(approvals.new_enrollment()))
        return 0
    pin = getpass.getpass("New PIN: ")
    if getpass.getpass("Same PIN again: ") != pin:
        print("the two entries differ; nothing changed", file=sys.stderr)
        return 1
    try:
        Approvals(args.dir, "").set_pin(pin)
    except ApprovalError as exc:
        print(exc, file=sys.stderr)
        return 1
    print("PIN set; PIN approvals are unlocked.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
