"""A vault item's site passkey (``login.fido2Credentials``), ready for CDP.

The private key stays in :attr:`SitePasskey.key_value`, which never prints, and no
error here quotes the key.
"""

from __future__ import annotations

import base64
import binascii
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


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


@dataclass(frozen=True)
class SitePasskey:
    credential_id: str
    rp_id: str
    user_handle: str
    counter: int
    key_value: str = field(repr=False)


def site_passkey(fido2: Mapping[str, Any]) -> SitePasskey:
    """A ``fido2Credentials`` entry; ``ValueError`` unless it is one we can use."""
    for name, wanted in (
        ("keyType", "public-key"),
        ("keyAlgorithm", "ECDSA"),
        ("keyCurve", "P-256"),
    ):
        if fido2.get(name) != wanted:
            raise ValueError(f"the passkey's {name} is not {wanted}")
    passkey = SitePasskey(
        credential_id=str(fido2.get("credentialId") or ""),
        rp_id=str(fido2.get("rpId") or ""),
        user_handle=str(fido2.get("userHandle") or ""),
        counter=int(fido2.get("counter") or 0),
        key_value=str(fido2.get("keyValue") or ""),
    )
    if not passkey.rp_id:
        raise ValueError("the passkey has no rpId")
    if not b64url_decode(passkey.key_value):
        raise ValueError("the passkey has no key")
    bw_credential_id_bytes(passkey.credential_id)
    b64url_decode(passkey.user_handle)
    return passkey


def cdp_credential(passkey: SitePasskey) -> dict[str, Any]:
    """The credential as CDP ``WebAuthn.addCredential`` wants it.

    Chrome signs one above ``signCount``. A passkey at zero keeps no count (as in
    Bitwarden's own clients, it must go on signing zero): Chrome's -1 does that.
    """
    credential: dict[str, Any] = {
        "credentialId": b64_std(bw_credential_id_bytes(passkey.credential_id)),
        "isResidentCredential": True,
        "rpId": passkey.rp_id,
        "privateKey": b64_std(b64url_decode(passkey.key_value)),
        "signCount": passkey.counter if passkey.counter > 0 else -1,
    }
    if passkey.user_handle:
        credential["userHandle"] = b64_std(b64url_decode(passkey.user_handle))
    return credential
