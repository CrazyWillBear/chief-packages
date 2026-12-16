"""The broker's wire protocol: one bounded JSON line in, one line out."""

from __future__ import annotations

import asyncio
import json

import bw_protocol
import pytest


def _read(data: bytes, eof: bool = True) -> dict[str, str]:
    async def go() -> dict[str, str]:
        reader = asyncio.StreamReader(limit=bw_protocol.MAX_REQUEST_BYTES + 1)
        reader.feed_data(data)
        if eof:
            reader.feed_eof()
        request: dict[str, str] = await bw_protocol.read_request(reader)
        return request

    return asyncio.run(go())


def test_valid_request_parses() -> None:
    assert _read(b'{"op":"vault_list"}\n') == {"op": "vault_list"}


def test_a_fill_request_parses() -> None:
    data = b'{"op":"vault_fill_login","item":"X","session":"s"}\n'
    assert _read(data) == {"op": "vault_fill_login", "item": "X", "session": "s"}


@pytest.mark.parametrize(
    "request_",
    [
        {
            "op": "vault_create_login",
            "item": "X",
            "username": "u",
            "site": "https://example.com",
            "session": "s",
        },
        {"op": "vault_rotate", "item": "X", "session": "s"},
    ],
    ids=["create", "rotate"],
)
def test_a_write_request_parses(request_: dict[str, str]) -> None:
    assert _read(bw_protocol.encode(request_)) == request_


def test_vault_status_is_gone() -> None:
    with pytest.raises(bw_protocol.BadRequest, match="unknown op"):
        _read(b'{"op":"vault_status","id":"r","session":"s"}\n')


@pytest.mark.parametrize(
    "data",
    [
        b'{"op":"vault_fill_login","item":"X"}\n',
        b'{"op":"vault_fill_login","item":"","session":"s"}\n',
        b'{"op":"vault_fill_login","item":5,"session":"s"}\n',
        b'{"op":"vault_list","item":"X"}\n',
        b'{"op":"vault_create_login","item":"X","session":"s"}\n',
        b'{"op":"vault_create_login","item":"X","username":"u","session":"s"}\n',
        b'{"op":"vault_rotate","item":"X","session":"s","password":"p"}\n',
        b'{"op":"vault_rotate","item":"X"}\n',
        b"junk\n",
        b"\xff\xfe\n",
        b"[]\n",
        b'{"op":"nope"}\n',
        b'{"op":["vault_list"]}\n',
        b'{"op":"vault_list","extra":1}\n',
        b"{}\n",
        b'{"op":"vault_list"}',
        b"",
        b"x" * 5000 + b"\n",
        b'{"op":"vault_list"}' + b" " * 5000 + b"\n",
        b"[" * 4000 + b"\n",
    ],
)
def test_malformed_request_is_rejected(data: bytes) -> None:
    with pytest.raises(bw_protocol.BadRequest):
        _read(data)


def test_silent_client_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bw_protocol, "READ_TIMEOUT_SECONDS", 0.05)
    with pytest.raises(bw_protocol.BadRequest):
        _read(b"", eof=False)


def test_encode_is_one_compact_line() -> None:
    assert bw_protocol.encode({"a": 1, "b": "x\ny"}) == b'{"a":1,"b":"x\\ny"}\n'


def _run_request(**change: str | None) -> bytes:
    request: dict[str, str | None] = {
        "op": "vault_run_with_secret",
        "item": "X",
        "var": "TOKEN",
        "command": "true",
        "session": "s",
        **change,
    }
    return json.dumps({k: v for k, v in request.items() if v is not None}).encode()


@pytest.mark.parametrize("field", [None, "pin"])
def test_a_run_request_parses_with_or_without_a_field(field: str | None) -> None:
    data = _run_request(field=field)
    assert _read(data + b"\n") == json.loads(data)


@pytest.mark.parametrize(
    "change",
    [
        {"extra": "x"},
        {"command": None},
        {"field": ""},
        {"var": "1X"},
        {"var": "A-B"},
        {"var": "A B"},
        {"var": "x" * 129},
    ],
)
def test_a_bad_run_request_is_rejected(change: dict[str, str | None]) -> None:
    with pytest.raises(bw_protocol.BadRequest):
        _read(_run_request(**change) + b"\n")
