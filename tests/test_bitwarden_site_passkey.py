"""A vault item's site passkey, read and handed to CDP."""

from __future__ import annotations

from typing import Any

import bw_passkey
import passkey_spike
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

KEY = ec.generate_private_key(ec.SECP256R1())


def _fido2(**changes: str) -> dict[str, str]:
    made = passkey_spike.bw_fido2_credential(KEY, "localhost", b"alice", "alice")
    return {**made, **changes}


def test_an_entry_is_read() -> None:
    fido2 = _fido2()
    passkey = bw_passkey.site_passkey(fido2)
    assert passkey.rp_id == "localhost"
    assert passkey.credential_id == fido2["credentialId"]
    assert passkey.user_handle == fido2["userHandle"]
    assert passkey.counter == 0


def test_the_cdp_credential_matches_the_spikes() -> None:
    fido2 = _fido2(counter="5")
    made = bw_passkey.cdp_credential(bw_passkey.site_passkey(fido2))
    assert made == {**passkey_spike.cdp_credential(fido2), "signCount": 5}


def test_a_passkey_that_keeps_no_count_is_loaded_without_one() -> None:
    made = bw_passkey.cdp_credential(bw_passkey.site_passkey(_fido2(counter="0")))
    assert made["signCount"] == -1  # Chrome then always signs with 0


def test_the_key_does_not_print() -> None:
    fido2 = _fido2()
    assert fido2["keyValue"] not in repr(bw_passkey.site_passkey(fido2))


@pytest.mark.parametrize(
    "changes",
    [
        {"keyType": "password"},
        {"keyAlgorithm": "RSA"},
        {"keyCurve": "P-384"},
        {"rpId": ""},
        {"keyValue": ""},
        {"keyValue": "!!!!"},
        {"credentialId": "not-a-uuid"},
        {"userHandle": "!!!!"},
        {"counter": "many"},
    ],
)
def test_an_unusable_entry_is_refused(changes: dict[str, str]) -> None:
    fido2 = _fido2(**changes)
    with pytest.raises(ValueError) as caught:
        bw_passkey.site_passkey(fido2)
    assert not fido2["keyValue"] or fido2["keyValue"] not in str(caught.value)


@pytest.mark.parametrize("handle", ["", None])
def test_no_user_handle_is_left_out(handle: str | None) -> None:
    fido2: dict[str, Any] = _fido2()
    if handle is None:
        del fido2["userHandle"]
    else:
        fido2["userHandle"] = handle
    made = bw_passkey.cdp_credential(bw_passkey.site_passkey(fido2))
    assert "userHandle" not in made
