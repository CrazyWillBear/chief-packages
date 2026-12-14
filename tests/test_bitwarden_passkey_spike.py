"""Unit tests for the #26 passkey spike's pure helpers."""

from __future__ import annotations

import base64
import uuid

import pytest
from passkey_spike import b64url_decode, b64url_encode, bw_credential_id_bytes


def test_b64url_round_trip_is_unpadded() -> None:
    for data in (b"", b"a", b"ab", b"abc", b"\xfb\xff\xfe\x00"):
        encoded = b64url_encode(data)
        assert "=" not in encoded
        assert b64url_decode(encoded) == data
    assert b64url_decode("-_8") == b"\xfb\xff"


def test_credential_id_from_uuid() -> None:
    cid = str(uuid.uuid4())
    assert bw_credential_id_bytes(cid) == uuid.UUID(cid).bytes


def test_credential_id_from_b64_prefix() -> None:
    encoded = base64.urlsafe_b64encode(b"raw-credential-id").decode().rstrip("=")
    assert bw_credential_id_bytes(f"b64.{encoded}") == b"raw-credential-id"


@pytest.mark.parametrize("bad", ["", "not-a-uuid", "b64.!!!!", "b64."])
def test_credential_id_rejects_anything_else(bad: str) -> None:
    with pytest.raises(ValueError):
        bw_credential_id_bytes(bad)
