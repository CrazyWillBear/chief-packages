**GREEN**: a passkey held in a Bitwarden vault can sign a WebAuthn login through a temporary virtual authenticator.

# Spike #26: site passkeys via `bw` and a temporary virtual authenticator

## What it means

#33 proceeds. `bw get item` returns the passkey's private key, Chromium signs with it
after CDP `WebAuthn.addCredential`, the signature verifies in Python against the vault
key, and the credential is gone once the authenticator is removed.

## Environment

- `bw` 2026.11.2 (`npx -y @bitwarden/cli`)
- `vaultwarden/server@sha256:4fe17f415f90087377d37c755e0ea3cf189dcc6794e49cdd2a9adbb4937d9e1f` (Vaultwarden 1.37.5)
- Chromium: `~/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome`, Chrome/156.0.8078.4, headless
- The vault was served over HTTPS with a per-run self-signed cert, trusted only through
  `NODE_EXTRA_CA_CERTS` (and `verify=` in the Python client). The WebAuthn page stayed
  on plain `http://localhost`.
- `bw` 2026.11.2 is HTTPS-only: against an `http://` server, `login` fails with
  "Insecure URL not allowed. All URLs must use HTTPS." and there is no override.
- The container ran with `I_REALLY_WANT_VOLATILE_STORAGE=true`; 1.37.5 will not start
  without a volume otherwise.
- Vaultwarden 1.37.5 has no `POST /identity/accounts/register` (404). The account is
  created with `register/send-verification-email`, which returns a token when SMTP is
  off, then `register/finish`.

## Command

```sh
uv run python bitwarden/scripts/passkey_spike.py --chrome "$(ls -d ~/.cache/ms-playwright/chromium-*/chrome-linux*/chrome | sort -V | tail -1)" --iterations 5 --out /tmp/spike.json
```

## Exposure evidence: `bw get item`

The key below is a throwaway, generated for this run.

```json
{
  "login": {
    "fido2Credentials": [
      {
        "credentialId": "c48cf96c-5704-4ded-988d-5e309f24b11d",
        "keyType": "public-key",
        "keyAlgorithm": "ECDSA",
        "keyCurve": "P-256",
        "keyValue": "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgj_XigKGGNzo-km9Fd6xLGMNB4N0UiCH6RSFxSylNLBmhRANCAAS2EYzwu_O7hucMOCsIs72cJe3qoW4xQdNtnzcIYpjlqIkxB901BOmW_D5qLhfc9i9-ZBSvxXLAi4V4nOCBWSl4",
        "rpId": "localhost",
        "counter": "0",
        "discoverable": "true",
        "creationDate": "2026-12-14T07:23:44.220Z",
        "userHandle": "dXNlci0x",
        "userName": "spike-7b309e22@example.test",
        "rpName": "localhost",
        "userDisplayName": "spike-7b309e22@example.test"
      }
    ]
  }
}
```

## Timing

`window_ms` runs from `addVirtualAuthenticator` to `removeVirtualAuthenticator`, and
includes reading the credential back and signing the login.

| Iteration | Asserted | Key readable during | window_ms | Reachable after remove |
|---|---|---|---|---|
| 1 | yes | yes | 15.27 | no |
| 2 | yes | yes | 1.83 | no |
| 3 | yes | yes | 1.58 | no |
| 4 | yes | yes | 1.67 | no |
| 5 | yes | yes | 1.41 | no |

Min 1.41 ms, median 1.67 ms, max 15.27 ms.

## Exposure note

During the window, any CDP client on the browser can read the private key with
`WebAuthn.getCredentials`. After `removeVirtualAuthenticator` the call fails with
"Could not find a Virtual Authenticator matching the ID".

## Caveats

- The item was created with the CLI, not saved by the browser extension, so this does
  not show that the extension stores passkeys in the same shape. That is left to #33.
- Chromium was headless.
- Timings are CDP round trips on an idle local machine; the real broker on the mini may
  differ.
- The current `bw` (not an older pinned one) was used, because #33 will run a current
  `bw`. That is why the throwaway server needed TLS.

## No real vault data

The run used a throwaway container, a temporary `BITWARDENCLI_APPDATA_DIR`, a random
test account and generated keys. The container is removed on exit.

## Full JSON report

```json
{
  "iterations": [
    {
      "asserted": true,
      "key_readable_during": true,
      "window_ms": 15.27,
      "reachable_after_remove": false,
      "after_remove_error": "{'code': -32602, 'message': 'Could not find a Virtual Authenticator matching the ID'}"
    },
    {
      "asserted": true,
      "key_readable_during": true,
      "window_ms": 1.83,
      "reachable_after_remove": false,
      "after_remove_error": "{'code': -32602, 'message': 'Could not find a Virtual Authenticator matching the ID'}"
    },
    {
      "asserted": true,
      "key_readable_during": true,
      "window_ms": 1.58,
      "reachable_after_remove": false,
      "after_remove_error": "{'code': -32602, 'message': 'Could not find a Virtual Authenticator matching the ID'}"
    },
    {
      "asserted": true,
      "key_readable_during": true,
      "window_ms": 1.67,
      "reachable_after_remove": false,
      "after_remove_error": "{'code': -32602, 'message': 'Could not find a Virtual Authenticator matching the ID'}"
    },
    {
      "asserted": true,
      "key_readable_during": true,
      "window_ms": 1.41,
      "reachable_after_remove": false,
      "after_remove_error": "{'code': -32602, 'message': 'Could not find a Virtual Authenticator matching the ID'}"
    }
  ],
  "vaultwarden_image_digest": "vaultwarden/server@sha256:4fe17f415f90087377d37c755e0ea3cf189dcc6794e49cdd2a9adbb4937d9e1f",
  "bw_version": "2026.11.2",
  "bw_get_item": {
    "type": 1,
    "favorite": false,
    "reprompt": 0,
    "id": "f9464795-9179-43d0-90c8-57f357dd9fc6",
    "collectionIds": [],
    "object": "item",
    "name": "passkey spike",
    "fields": [],
    "login": {
      "uris": [
        {
          "uri": "http://localhost:56459"
        }
      ],
      "fido2Credentials": [
        {
          "credentialId": "c48cf96c-5704-4ded-988d-5e309f24b11d",
          "keyType": "public-key",
          "keyAlgorithm": "ECDSA",
          "keyCurve": "P-256",
          "keyValue": "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgj_XigKGGNzo-km9Fd6xLGMNB4N0UiCH6RSFxSylNLBmhRANCAAS2EYzwu_O7hucMOCsIs72cJe3qoW4xQdNtnzcIYpjlqIkxB901BOmW_D5qLhfc9i9-ZBSvxXLAi4V4nOCBWSl4",
          "rpId": "localhost",
          "counter": "0",
          "discoverable": "true",
          "creationDate": "2026-12-14T07:23:44.220Z",
          "userHandle": "dXNlci0x",
          "userName": "spike-7b309e22@example.test",
          "rpName": "localhost",
          "userDisplayName": "spike-7b309e22@example.test"
        }
      ],
      "username": "spike-7b309e22@example.test",
      "passwordRevisionDate": null
    },
    "passwordHistory": [],
    "creationDate": "2026-12-14T07:23:44.864Z",
    "revisionDate": "2026-12-14T07:23:44.864Z",
    "attachments": []
  },
  "bw_exposes_key": true,
  "chrome_version": "Chrome/156.0.8078.4",
  "window_ms_min": 1.41,
  "window_ms_median": 1.67,
  "window_ms_max": 15.27,
  "verdict": "green"
}
```
