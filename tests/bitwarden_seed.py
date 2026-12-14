"""Put an account and some logins into a throwaway Vaultwarden.

``bw`` cannot sign up, so registration is done by hand with the client-side
crypto Bitwarden expects (PBKDF2, HKDF-Expand, AES-CBC + HMAC EncStrings).
``bw`` also refuses plain HTTP, hence the throwaway certificate.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import ssl
import subprocess
import uuid
from pathlib import Path
from typing import Any

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ITERATIONS = 600_000


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def make_certificate(directory: Path) -> Path:
    """Write ``cert.pem`` and ``key.pem``, a self-signed leaf for 127.0.0.1;
    returns the certificate, which is also what a client trusts."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    subject_key = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(subject_key, False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
                subject_key
            ),
            False,
        )
        .sign(key, hashes.SHA256())
    )
    (directory / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    path = directory / "cert.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def trust(cert: Path) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=str(cert))


def _master_key(email: str, password: str) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), email.lower().encode(), ITERATIONS
    )


def _password_hash(email: str, password: str) -> str:
    key = _master_key(email, password)
    return _b64(hashlib.pbkdf2_hmac("sha256", key, password.encode(), 1))


def _expand(key: bytes, info: bytes) -> bytes:
    """HKDF-Expand for one SHA-256 block."""
    return hmac.digest(key, info + b"\x01", "sha256")


def _encrypt(data: bytes, enc_key: bytes, mac_key: bytes) -> str:
    """A type-2 EncString: AES-256-CBC, then HMAC-SHA256 over iv and ciphertext."""
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ct = cipher.update(padder.update(data) + padder.finalize()) + cipher.finalize()
    mac = hmac.digest(mac_key, iv + ct, "sha256")
    return f"2.{_b64(iv)}|{_b64(ct)}|{_b64(mac)}"


def register(base: str, email: str, password: str, cert: Path) -> None:
    master = _master_key(email, password)
    user_key = os.urandom(64)
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_der = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    private_der = private.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    # With no mail server, the "verification email" token comes straight back.
    signup = f"{base}/identity/accounts/register"
    verify = trust(cert)
    token = httpx.post(
        f"{signup}/send-verification-email",
        json={"email": email, "name": "E2E"},
        verify=verify,
    )
    token.raise_for_status()
    httpx.post(
        f"{signup}/finish",
        verify=verify,
        json={
            "emailVerificationToken": token.text,
            "email": email,
            "name": "E2E",
            "masterPasswordHash": _password_hash(email, password),
            "key": _encrypt(user_key, _expand(master, b"enc"), _expand(master, b"mac")),
            "keys": {
                "publicKey": _b64(public_der),
                "encryptedPrivateKey": _encrypt(
                    private_der, user_key[:32], user_key[32:]
                ),
            },
            "kdf": 0,
            "kdfIterations": ITERATIONS,
        },
    ).raise_for_status()


def api_key(base: str, email: str, password: str, cert: Path) -> tuple[str, str]:
    """The account's personal API key, as ``(client_id, client_secret)``."""
    password_hash = _password_hash(email, password)
    verify = trust(cert)
    token = httpx.post(
        f"{base}/identity/connect/token",
        data={
            "grant_type": "password",
            "username": email,
            "password": password_hash,
            "client_id": "cli",
            "scope": "api offline_access",
            "deviceType": "8",
            "deviceIdentifier": str(uuid.uuid4()),
            "deviceName": "e2e-seed",
        },
        verify=verify,
    )
    token.raise_for_status()
    auth = {"Authorization": f"Bearer {token.json()['access_token']}"}
    profile = httpx.get(f"{base}/api/accounts/profile", headers=auth, verify=verify)
    profile.raise_for_status()
    secret = httpx.post(
        f"{base}/api/accounts/api-key",
        headers=auth,
        json={"masterPasswordHash": password_hash},
        verify=verify,
    )
    secret.raise_for_status()
    return f"user.{profile.json()['id']}", secret.json()["apiKey"]


def bw_env(appdata: str, **extra: str) -> dict[str, str]:
    return {
        "PATH": os.environ["PATH"],
        "HOME": appdata,
        "BITWARDENCLI_APPDATA_DIR": appdata,
        **extra,
    }


def run_bw(bw: str, appdata: str, *args: str, **extra: str) -> str:
    done = subprocess.run(
        [bw, *args, "--nointeraction"],
        env=bw_env(appdata, **extra),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, f"bw {args[0]} failed: {done.stderr}"
    return done.stdout.strip()


def add_login(
    bw: str, appdata: str, item: dict[str, Any], **extra: str
) -> None:
    payload = _b64(json.dumps(item).encode())
    run_bw(bw, appdata, "create", "item", payload, **extra)
