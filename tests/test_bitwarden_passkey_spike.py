"""Unit tests for the #26 passkey spike's pure helpers."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import uuid
from datetime import datetime
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from passkey_spike import (
    _dec_enc_string,
    _master_key,
    _stretch,
    b64url_decode,
    b64url_encode,
    bw_credential_id_bytes,
    bw_fido2_credential,
    cdp_credential,
    make_register_payload,
    self_signed_cert,
    verify_assertion,
)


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


def _pkcs8(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def test_bw_fido2_credential_shape() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    cred = bw_fido2_credential(key, "localhost", b"user-1", "spike@example.test")
    assert set(cred) == {
        "credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue", "rpId",
        "userHandle", "userName", "counter", "rpName", "userDisplayName",
        "discoverable", "creationDate",
    }  # fmt: skip
    assert uuid.UUID(cred["credentialId"]).version == 4
    assert cred["keyType"] == "public-key"
    assert cred["keyAlgorithm"] == "ECDSA"
    assert cred["keyCurve"] == "P-256"
    loaded = serialization.load_der_private_key(
        b64url_decode(cred["keyValue"]), password=None
    )
    assert isinstance(loaded, ec.EllipticCurvePrivateKey)
    assert loaded.private_numbers() == key.private_numbers()
    assert cred["rpId"] == "localhost"
    assert b64url_decode(cred["userHandle"]) == b"user-1"
    assert cred["userName"] == "spike@example.test"
    assert cred["counter"] == "0"
    assert cred["discoverable"] == "true"
    assert cred["creationDate"].endswith("Z")
    datetime.fromisoformat(cred["creationDate"])


def test_cdp_credential() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    cred = bw_fido2_credential(key, "localhost", b"user-1", "spike@example.test")
    assert cdp_credential(cred) == {
        "credentialId": base64.b64encode(
            uuid.UUID(cred["credentialId"]).bytes
        ).decode(),
        "isResidentCredential": True,
        "rpId": "localhost",
        "privateKey": base64.b64encode(_pkcs8(key)).decode(),
        "userHandle": base64.b64encode(b"user-1").decode(),
        "signCount": 0,
    }


_CHALLENGE = b"challenge-bytes"
_ORIGIN = "http://localhost:1234"


def _assertion(
    key: ec.EllipticCurvePrivateKey,
    *,
    challenge: bytes = _CHALLENGE,
    origin: str = _ORIGIN,
    rp_id: str = "localhost",
    flags: int = 0x05,
) -> tuple[bytes, bytes, bytes]:
    auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + bytes(4)
    client_data = json.dumps(
        {
            "type": "webauthn.get",
            "challenge": b64url_encode(challenge),
            "origin": origin,
        }
    ).encode()
    signature = key.sign(
        auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
    )
    return auth_data, client_data, signature


def _verify(key: ec.EllipticCurvePrivateKey, parts: tuple[bytes, bytes, bytes]) -> None:
    verify_assertion(
        key.public_key(),
        *parts,
        challenge=_CHALLENGE,
        origin=_ORIGIN,
        rp_id="localhost",
    )


def test_verify_assertion_accepts_a_good_assertion() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    _verify(key, _assertion(key))


@pytest.mark.parametrize(
    "tamper",
    [
        {"challenge": b"other"},
        {"origin": "http://evil.test"},
        {"rp_id": "evil.test"},
        {"flags": 0x04},
    ],
)
def test_verify_assertion_rejects(tamper: dict[str, Any]) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(AssertionError):
        _verify(key, _assertion(key, **tamper))


def test_verify_assertion_rejects_a_flipped_signature_byte() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    auth_data, client_data, signature = _assertion(key)
    bad = signature[:-1] + bytes([signature[-1] ^ 1])
    with pytest.raises(AssertionError):
        _verify(key, (auth_data, client_data, bad))


def test_register_payload() -> None:
    payload = make_register_payload("a@b.test", "pw", iterations=1000)
    assert payload["email"] == "a@b.test"
    assert payload["kdf"] == 0
    assert payload["kdfIterations"] == 1000
    master = _master_key("pw", "a@b.test", 1000)
    assert master == hashlib.pbkdf2_hmac("sha256", b"pw", b"a@b.test", 1000, 32)
    assert (
        payload["masterPasswordHash"]
        == base64.b64encode(
            hashlib.pbkdf2_hmac("sha256", master, b"pw", 1, 32)
        ).decode()
    )
    assert payload["key"].startswith("2.")
    assert payload["key"].count("|") == 2
    user_key = _dec_enc_string(_stretch(master), payload["key"])
    assert len(user_key) == 64
    der = _dec_enc_string(user_key, payload["keys"]["encryptedPrivateKey"])
    private = serialization.load_der_private_key(der, password=None)
    assert isinstance(private, rsa.RSAPrivateKey)
    public = serialization.load_der_public_key(
        base64.b64decode(payload["keys"]["publicKey"])
    )
    assert isinstance(public, rsa.RSAPublicKey)
    assert public.public_numbers() == private.public_key().public_numbers()


def test_master_key_salts_with_the_lowercased_email() -> None:
    assert _master_key("pw", "A@B.test", 10) == _master_key("pw", "a@b.test", 10)


def test_enc_string_rejects_a_bad_mac() -> None:
    payload = make_register_payload("a@b.test", "pw", iterations=1000)
    with pytest.raises(ValueError):
        _dec_enc_string(bytes(64), payload["key"])


def test_register_payload_verification_token() -> None:
    plain = make_register_payload("a@b.test", "pw", iterations=1000)
    assert "emailVerificationToken" not in plain
    payload = make_register_payload(
        "a@b.test", "pw", iterations=1000, email_verification_token="tok"
    )
    assert payload["emailVerificationToken"] == "tok"
    assert set(payload) == set(plain) | {"emailVerificationToken"}
    for field in ("email", "masterPasswordHash", "kdf", "kdfIterations"):
        assert payload[field] == plain[field]


def test_self_signed_cert() -> None:
    cert_pem, key_pem = self_signed_cert("localhost")
    cert = x509.load_pem_x509_certificate(cert_pem)
    ext = cert.extensions

    san = ext.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["localhost"]
    assert ipaddress.ip_address("127.0.0.1") in san.get_values_for_type(x509.IPAddress)
    key = serialization.load_pem_private_key(key_pem, password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    public = cert.public_key()
    assert isinstance(public, ec.EllipticCurvePublicKey)
    assert key.public_key().public_numbers() == public.public_numbers()
    assert ext.get_extension_for_class(x509.BasicConstraints).value.ca is True
    usage = ext.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert x509.oid.ExtendedKeyUsageOID.SERVER_AUTH in usage
    ext.get_extension_for_class(x509.SubjectKeyIdentifier)
    ext.get_extension_for_class(x509.AuthorityKeyIdentifier)
    assert cert.issuer == cert.subject
    cert.verify_directly_issued_by(cert)
