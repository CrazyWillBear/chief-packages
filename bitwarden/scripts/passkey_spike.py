"""Spike (#26): can a vault passkey sign through a temporary virtual authenticator?

Everything runs against throwaway state: a local Vaultwarden container, a temp
``bw`` profile and a generated key. See ``bitwarden/docs/spike-passkeys.md``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64url_decode(s: str) -> bytes:
    return base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)


def b64_std(data: bytes) -> str:
    """Standard base64, the form CDP's binary fields take."""
    return base64.b64encode(data).decode()


def bw_credential_id_bytes(cid: str) -> bytes:
    """The raw bytes of a Bitwarden fido2 ``credentialId``."""
    if cid.startswith("b64."):
        try:
            raw = b64url_decode(cid.removeprefix("b64."))
        except binascii.Error as exc:
            raise ValueError(f"bad credential id: {cid!r}") from exc
        if not raw:
            raise ValueError(f"empty credential id: {cid!r}")
        return raw
    return uuid.UUID(cid).bytes


def _pkcs8(key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def bw_fido2_credential(
    private_key: ec.EllipticCurvePrivateKey,
    rp_id: str,
    user_handle: bytes,
    username: str,
) -> dict[str, str]:
    """A ``login.fido2Credentials`` entry as Bitwarden stores it."""
    created = datetime.now(UTC).isoformat(timespec="milliseconds")
    return {
        "credentialId": str(uuid.uuid4()),
        "keyType": "public-key",
        "keyAlgorithm": "ECDSA",
        "keyCurve": "P-256",
        "keyValue": b64url_encode(_pkcs8(private_key)),
        "rpId": rp_id,
        "userHandle": b64url_encode(user_handle),
        "userName": username,
        "counter": "0",
        "rpName": rp_id,
        "userDisplayName": username,
        "discoverable": "true",
        "creationDate": created.replace("+00:00", "Z"),
    }


def cdp_credential(fido2: Mapping[str, str]) -> dict[str, Any]:
    """The same credential as CDP ``WebAuthn.addCredential`` wants it."""
    return {
        "credentialId": b64_std(bw_credential_id_bytes(fido2["credentialId"])),
        "isResidentCredential": True,
        "rpId": fido2["rpId"],
        "privateKey": b64_std(b64url_decode(fido2["keyValue"])),
        "userHandle": b64_std(b64url_decode(fido2["userHandle"])),
        "signCount": 0,
    }


def verify_assertion(
    public_key: ec.EllipticCurvePublicKey,
    authenticator_data: bytes,
    client_data_json: bytes,
    signature: bytes,
    *,
    challenge: bytes,
    origin: str,
    rp_id: str,
) -> None:
    """Check a WebAuthn assertion as a relying party would; raise on any miss."""

    def check(ok: bool, what: str) -> None:
        # Not a bare ``assert``: ``python -O`` would strip the verification.
        if not ok:
            raise AssertionError(what)

    rp_hash = hashlib.sha256(rp_id.encode()).digest()
    check(authenticator_data[:32] == rp_hash, "rpIdHash mismatch")
    check(
        len(authenticator_data) > 32 and bool(authenticator_data[32] & 1),
        "user-present flag not set",
    )
    client_data = json.loads(client_data_json)
    check(client_data.get("type") == "webauthn.get", "wrong client data type")
    check(client_data.get("challenge") == b64url_encode(challenge), "wrong challenge")
    check(client_data.get("origin") == origin, "wrong origin")
    signed = authenticator_data + hashlib.sha256(client_data_json).digest()
    try:
        public_key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise AssertionError("bad signature") from exc


def _master_key(password: str, email: str, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), email.lower().encode(), iterations, 32
    )


def _stretch(master_key: bytes) -> bytes:
    return b"".join(
        HKDFExpand(algorithm=hashes.SHA256(), length=32, info=info).derive(master_key)
        for info in (b"enc", b"mac")
    )


def _enc_string(key64: bytes, plaintext: bytes) -> str:
    """A Bitwarden type-2 EncString: AES-256-CBC, then HMAC-SHA256 over iv+ct."""
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key64[:32]), modes.CBC(iv)).encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()
    mac = hmac.digest(key64[32:], iv + ct, "sha256")
    return f"2.{b64_std(iv)}|{b64_std(ct)}|{b64_std(mac)}"


def _dec_enc_string(key64: bytes, s: str) -> bytes:
    if not s.startswith("2."):
        raise ValueError("not a type-2 EncString")
    iv, ct, mac = (base64.b64decode(p) for p in s.removeprefix("2.").split("|"))
    if not hmac.compare_digest(mac, hmac.digest(key64[32:], iv + ct, "sha256")):
        raise ValueError("EncString MAC mismatch")
    decryptor = Cipher(algorithms.AES(key64[:32]), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def make_register_payload(
    email: str, password: str, iterations: int = 600_000
) -> dict[str, Any]:
    """The body of Vaultwarden's ``POST /identity/accounts/register``."""
    master = _master_key(password, email, iterations)
    password_hash = hashlib.pbkdf2_hmac("sha256", master, password.encode(), 1, 32)
    user_key = os.urandom(64)
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_der = rsa_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return {
        "email": email,
        "masterPasswordHash": b64_std(password_hash),
        "key": _enc_string(_stretch(master), user_key),
        "kdf": 0,
        "kdfIterations": iterations,
        "keys": {
            "publicKey": b64_std(public_der),
            "encryptedPrivateKey": _enc_string(user_key, _pkcs8(rsa_key)),
        },
    }
