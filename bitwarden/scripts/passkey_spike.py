"""Spike (#26): can a vault passkey sign through a temporary virtual authenticator?

Everything runs against throwaway state: a local Vaultwarden container, a temp
``bw`` profile and a generated key. See ``bitwarden/docs/spike-passkeys.md``.
"""

from __future__ import annotations

import base64
import binascii
import uuid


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
