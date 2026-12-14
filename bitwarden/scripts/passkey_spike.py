"""Spike (#26): can a vault passkey sign through a temporary virtual authenticator?

Everything runs against throwaway state: a local Vaultwarden container, a temp
``bw`` profile and a generated key. See ``bitwarden/docs/spike-passkeys.md``.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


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
    email: str,
    password: str,
    iterations: int = 600_000,
    *,
    email_verification_token: str | None = None,
) -> dict[str, Any]:
    """The body of Vaultwarden's ``POST /identity/accounts/register/finish``."""
    master = _master_key(password, email, iterations)
    password_hash = hashlib.pbkdf2_hmac("sha256", master, password.encode(), 1, 32)
    user_key = os.urandom(64)
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_der = rsa_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    payload: dict[str, Any] = {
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
    if email_verification_token is not None:
        payload["emailVerificationToken"] = email_verification_token
    return payload


def self_signed_cert(host: str) -> tuple[bytes, bytes]:
    """A one-day ``(cert_pem, key_pem)`` for the throwaway server: ``bw`` needs TLS."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.now(UTC)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName(host),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


_VAULTWARDEN = "vaultwarden/server:latest"

_PAGE = b"""<!doctype html><meta charset="utf-8"><title>passkey spike</title>
<script>
const dec = s => Uint8Array.from(
  atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const enc = b => btoa(String.fromCharCode(...new Uint8Array(b)))
  .replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
window.spikeLogin = async (challenge, credId) => {
  const cred = await navigator.credentials.get({publicKey: {
    challenge: dec(challenge), rpId: "localhost",
    allowCredentials: [{type: "public-key", id: dec(credId)}],
    userVerification: "preferred"}});
  const r = cred.response;
  return JSON.stringify({authenticatorData: enc(r.authenticatorData),
    clientDataJSON: enc(r.clientDataJSON), signature: enc(r.signature)});
};
</script>
"""


class _PageHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(_PAGE)))
        self.end_headers()
        self.wfile.write(_PAGE)

    def log_message(self, format: str, *args: Any) -> None:
        pass


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _run(cmd: list[str], label: str, env: dict[str, str] | None = None) -> str:
    """Run ``cmd``; name failures by ``label``, keeping argv (secrets) out."""
    done = subprocess.run(
        cmd, env=env, capture_output=True, text=True, timeout=300, check=False
    )
    if done.returncode != 0:
        detail = (done.stderr or done.stdout).strip()[-800:]
        raise RuntimeError(f"{label} exited {done.returncode}: {detail}")
    return done.stdout.strip()


async def _wait_for_http(
    url: str, timeout: float, *, verify: str | bool = True
) -> None:
    import httpx

    deadline = time.monotonic() + timeout
    async with httpx.AsyncClient(timeout=2, verify=verify) as client:
        while True:
            try:
                (await client.get(url)).raise_for_status()
                return
            except httpx.HTTPError:
                if time.monotonic() > deadline:
                    raise
                await asyncio.sleep(0.5)


async def _register(vault_url: str, email: str, password: str, *, verify: str) -> None:
    """Create the throwaway account via Vaultwarden's two-step registration."""
    import httpx

    base = f"{vault_url}/identity/accounts/register"
    async with httpx.AsyncClient(timeout=30, verify=verify) as client:
        response = await client.post(
            f"{base}/send-verification-email",
            json={"email": email, "name": "spike", "receiveMarketingEmails": False},
        )
        if not response.is_success:
            raise RuntimeError(f"{response.status_code} {response.text[:500]}")
        try:
            token = response.json()
        except ValueError:
            token = None
        if not isinstance(token, str):
            token = response.text.strip('"')

        payload = make_register_payload(email, password, email_verification_token=token)
        response = await client.post(f"{base}/finish", json=payload)
        if response.is_client_error and "key" in response.text.lower():
            payload["userSymmetricKey"] = payload.pop("key")
            payload["userAsymmetricKeys"] = payload.pop("keys")
            response = await client.post(f"{base}/finish", json=payload)
        if not response.is_success:
            raise RuntimeError(f"{response.status_code} {response.text[:500]}")


async def _one_login(
    conn: Any,
    fido2: Mapping[str, str],
    public_key: ec.EllipticCurvePublicKey,
    origin: str,
) -> dict[str, Any]:
    """Add the credential, sign one login, remove it; time the key's exposure."""
    from cdp_client import CdpError

    challenge = os.urandom(32)
    credential = cdp_credential(fido2)
    cred_id = b64url_encode(bw_credential_id_bytes(fido2["credentialId"]))
    expression = f"spikeLogin({b64url_encode(challenge)!r}, {cred_id!r})"
    result: dict[str, Any] = {"asserted": False}

    start = time.perf_counter()
    added = await conn.send(
        "WebAuthn.addVirtualAuthenticator",
        {
            "options": {
                "protocol": "ctap2",
                "transport": "internal",
                "hasResidentKey": True,
                "hasUserVerification": True,
                "isUserVerified": True,
                "automaticPresenceSimulation": True,
            }
        },
    )
    handle = {"authenticatorId": added["authenticatorId"]}
    try:
        await conn.send("WebAuthn.addCredential", {**handle, "credential": credential})
        held = await conn.send("WebAuthn.getCredentials", handle)
        result["key_readable_during"] = any(
            c.get("privateKey") == credential["privateKey"] for c in held["credentials"]
        )
        try:
            evaluated = await asyncio.wait_for(
                conn.send(
                    "Runtime.evaluate",
                    {
                        "expression": expression,
                        "awaitPromise": True,
                        "userGesture": True,
                        "returnByValue": True,
                    },
                ),
                30,
            )
            if "exceptionDetails" in evaluated:
                thrown = evaluated["exceptionDetails"].get("exception", {})
                raise AssertionError(thrown.get("description", "page threw"))
            reply = json.loads(evaluated["result"]["value"])
            verify_assertion(
                public_key,
                b64url_decode(reply["authenticatorData"]),
                b64url_decode(reply["clientDataJSON"]),
                b64url_decode(reply["signature"]),
                challenge=challenge,
                origin=origin,
                rp_id=fido2["rpId"],
            )
            result["asserted"] = True
        except (AssertionError, TimeoutError) as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        await conn.send("WebAuthn.removeVirtualAuthenticator", handle)
    result["window_ms"] = round((time.perf_counter() - start) * 1000, 2)

    try:
        await conn.send("WebAuthn.getCredentials", handle)
        result["reachable_after_remove"] = True
    except CdpError as exc:
        result["reachable_after_remove"] = False
        result["after_remove_error"] = str(exc)
    return result


def _judge(report: dict[str, Any], iterations: int) -> str:
    """The first failed check, or ``""`` when the mechanism held every time."""
    runs = report["iterations"]
    if not report.get("bw_exposes_key"):
        return "bw_exposes_key: `bw get item` did not return the private key"
    if len(runs) < iterations or not runs:
        return "assertion: not every iteration ran"
    for n, run in enumerate(runs, 1):
        if not run["asserted"]:
            return f"assertion: iteration {n}: {run.get('error', 'failed')}"
    for n, run in enumerate(runs, 1):
        if run["reachable_after_remove"]:
            return f"removal: iteration {n}: still reachable after remove"
    return ""


async def run_spike(chrome: str, bw: list[str], iterations: int) -> dict[str, Any]:
    """Run the whole spike against throwaway state and return the report."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "playwright/scripts"))
    from cdp_client import CdpConnection, _json, page_ws_url

    report: dict[str, Any] = {"iterations": []}
    suffix = secrets.token_hex(4)
    container = f"bw-spike-{suffix}"
    step = "setup"
    browser: subprocess.Popen[bytes] | None = None
    server: ThreadingHTTPServer | None = None
    conn: CdpConnection | None = None
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        try:
            step = "vaultwarden"
            port = _free_port()
            vault_url = f"https://localhost:{port}"
            tls = Path(tmp) / "tls"
            tls.mkdir()
            cert_path = tls / "cert.pem"
            cert_pem, key_pem = self_signed_cert("localhost")
            cert_path.write_bytes(cert_pem)
            (tls / "key.pem").write_bytes(key_pem)
            _run(
                ["docker", "run", "-d", "--rm", "--name", container,
                 "-p", f"127.0.0.1:{port}:80", "-e", "SIGNUPS_ALLOWED=true",
                 "-e", f"DOMAIN={vault_url}", "-v", f"{tls}:/tls:ro",
                 "-e", 'ROCKET_TLS={certs="/tls/cert.pem",key="/tls/key.pem"}',
                 "-e", "I_REALLY_WANT_VOLATILE_STORAGE=true", _VAULTWARDEN],
                "docker run",
            )  # fmt: skip
            report["vaultwarden_image_digest"] = _run(
                ["docker", "image", "inspect", _VAULTWARDEN,
                 "--format", "{{index .RepoDigests 0}}"],
                "docker image inspect",
            )  # fmt: skip
            await _wait_for_http(f"{vault_url}/alive", 60, verify=str(cert_path))

            step = "register"
            email = f"spike-{suffix}@example.test"
            password = secrets.token_urlsafe(24)
            await _register(vault_url, email, password, verify=str(cert_path))

            step = "bw login"
            env = {k: v for k, v in os.environ.items() if not k.startswith("BW_")}
            env["BITWARDENCLI_APPDATA_DIR"] = str(Path(tmp) / "bw")
            env["NODE_EXTRA_CA_CERTS"] = str(cert_path)

            def bw_run(label: str, *args: str) -> str:
                return _run([*bw, *args, "--nointeraction"], f"bw {label}", env)

            report["bw_version"] = bw_run("--version", "--version")
            bw_run("config server", "config", "server", vault_url)
            session = bw_run("login", "login", email, password, "--raw")

            step = "bw item"
            page_port = _free_port()
            origin = f"http://localhost:{page_port}"
            key = ec.generate_private_key(ec.SECP256R1())
            item = {
                "type": 1,
                "name": "passkey spike",
                "login": {
                    "username": email,
                    "uris": [{"uri": origin}],
                    "fido2Credentials": [
                        bw_fido2_credential(key, "localhost", b"user-1", email)
                    ],
                },
            }
            encoded = b64_std(json.dumps(item).encode())
            created = json.loads(
                bw_run("create item", "create", "item", encoded, "--session", session)
            )
            got = json.loads(
                bw_run("get item", "get", "item", created["id"], "--session", session)
            )
            report["bw_get_item"] = got
            stored = (got.get("login") or {}).get("fido2Credentials") or []
            report["bw_exposes_key"] = False
            if not stored:
                raise RuntimeError("`bw get item` returned no fido2Credentials")
            fido2 = stored[0]
            loaded = serialization.load_der_private_key(
                b64url_decode(fido2["keyValue"]), password=None
            )
            report["bw_exposes_key"] = (
                isinstance(loaded, ec.EllipticCurvePrivateKey)
                and loaded.private_numbers() == key.private_numbers()
            )
            assert isinstance(loaded, ec.EllipticCurvePrivateKey)

            step = "chrome"
            server = ThreadingHTTPServer(("127.0.0.1", page_port), _PageHandler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            debug_port = _free_port()
            page_url = f"{origin}/"
            browser = subprocess.Popen(
                [chrome, "--headless=new", f"--remote-debugging-port={debug_port}",
                 "--remote-debugging-address=127.0.0.1",
                 f"--user-data-dir={Path(tmp) / 'chrome'}", "--no-first-run",
                 page_url],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )  # fmt: skip
            await _wait_for_http(f"http://127.0.0.1:{debug_port}/json/version", 30)
            report["chrome_version"] = (await _json(debug_port, "/json/version"))[
                "Browser"
            ]
            targets: list[str] = []
            for _ in range(100):
                targets = [
                    str(t["id"])
                    for t in await _json(debug_port, "/json/list")
                    if t.get("url") == page_url
                ]
                if targets:
                    break
                await asyncio.sleep(0.1)
            if not targets:
                raise RuntimeError("the spike page never opened")
            conn = await CdpConnection.open(await page_ws_url(debug_port, targets[0]))
            for _ in range(100):
                ready = await conn.send(
                    "Runtime.evaluate",
                    {"expression": "typeof spikeLogin", "returnByValue": True},
                )
                if ready["result"].get("value") == "function":
                    break
                await asyncio.sleep(0.1)
            await conn.send("Page.bringToFront")
            await conn.send("Emulation.setFocusEmulationEnabled", {"enabled": True})
            await conn.send("WebAuthn.enable")

            step = "login iteration"
            for _ in range(iterations):
                report["iterations"].append(
                    await _one_login(conn, fido2, loaded.public_key(), origin)
                )
            red = _judge(report, iterations)
        except Exception as exc:  # every failure is a finding, not a crash
            kind = "" if step == "register" else f"{type(exc).__name__}: "
            red = f"{step}: {kind}{exc}"
        finally:
            if conn is not None:
                await conn.close()
            if browser is not None:
                browser.terminate()
                try:
                    browser.wait(10)
                except subprocess.TimeoutExpired:
                    browser.kill()
                    browser.wait()
            if server is not None:
                server.shutdown()
                server.server_close()
            subprocess.run(
                ["docker", "rm", "-f", container], capture_output=True, check=False
            )

    windows = [r["window_ms"] for r in report["iterations"]]
    if windows:
        report["window_ms_min"] = min(windows)
        report["window_ms_median"] = round(statistics.median(windows), 2)
        report["window_ms_max"] = max(windows)
    report["verdict"] = "red" if red else "green"
    if red:
        report["red_reason"] = red
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chrome", required=True, help="Chrome/Chromium binary")
    parser.add_argument("--bw", default="npx -y @bitwarden/cli", help="bw command")
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--out", help="also write the JSON report here")
    args = parser.parse_args()
    report = asyncio.run(run_spike(args.chrome, args.bw.split(), args.iterations))
    text = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
