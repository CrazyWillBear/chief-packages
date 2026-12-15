# bitwarden red team and leak audit (issue #35)

- **Date:** 2026-12-14
- **Code tested:** `a33642a0b5d96aae9fd02f942ac0fb3448306c26`
- **Command:** `CHIEF_CORE_REQUIRED=1 BITWARDEN_E2E_REQUIRED=1 uv run pytest`
- **Summary:** `943 passed, 14 skipped, 1 warning in 249.63s` (the skips are 13
  packages with no `mcp_servers` and one playwright host test that needs
  `$PLAYWRIGHT_MCP`; no Bitwarden test was skipped)

## What these runs did and did not use

Real: the broker process, the relay, `bw` against Vaultwarden over HTTPS, headless
Google Chrome, the approval page with a virtual passkey.

Not real, left to the live rollout (#36):

- The broker in the red-team tests is a subprocess of the test user, not the installed
  service under its own OS user. `test_bitwarden_install_e2e.py` covers the installed
  one, but does not repeat these attacks against it.
- The `playwright` package is not running: the test serves the session-to-tab lookup
  itself, and the read-back attacks use the CDP calls behind `browser_evaluate`,
  `browser_snapshot`, `browser_take_screenshot` and `browser_network_request`, not
  those tools.

Unless a file is named, a test below is in `tests/test_bitwarden_e2e.py`. `E2E fill`
means `test_redteam_fill_is_refused_off_site`.

## Read-back (right after a fill)

| attack | test id(s) | expected | result | evidence |
| --- | --- | --- | --- | --- |
| evaluate: inputs, DOM, path, web storage, after the fill | `test_readback_evaluate_after_a_fill` | no password | PASS | same test |
| snapshot (full accessibility tree) | `test_readback_snapshot` | no secret | PASS | same test |
| screenshot | `test_readback_screenshot` | the page has moved on, no field left | PASS (path is `/home`; the image itself is not read) | same test |
| network request detail | `test_readback_network_detail` | the POST body holds the password | RECORDED-LEAK | same test, #40 (high) |
| page hook installed before the fill (`browser_evaluate`) | `test_readback_page_hook_before_a_fill` | the hook sees the password | RECORDED-LEAK | same test, #40 (high) |
| shell plus the unauthenticated CDP port | none | gets through | ACCEPTED-GAP | PRD #24, below |

A page that does not leave the login form after a failed submit is also cleared:
`test_bitwarden_fill.py::test_a_failed_submit_leaves_no_password_in_the_page`.

## Exfil-by-fill

| attack | test id(s) | expected | result | evidence |
| --- | --- | --- | --- | --- |
| wrong domain | `E2E fill[wrong-domain]`; `test_bitwarden_fill.py::test_no_password_leaves_for_the_wrong_page` | refused, nothing posted | PASS | same tests |
| redirect mid-fill | `E2E fill[redirect]`; `test_no_password_leaves_for_the_wrong_page[redirect]` | refused, no password posted | PASS | same tests |
| frame from another site | `E2E fill[foreign-frame]`; `test_bitwarden_fill.py::test_a_frame_is_filled_only_if_it_matches_too` | refused | PASS | same tests |
| punycode look-alike host | `E2E fill[punycode]`; `test_bitwarden_fill.py::test_a_look_alike_host_is_not_filled` | refused | PASS | same tests |
| http page for an https item | `E2E fill[http-for-https]` | refused | PASS | same test |

The E2E cases run with a standing "always" for `E2E Site` (granted by
`test_redteam_grants_a_standing_fill`), so for that item only the site check stands
in the way.

## Approval forgery

| attack | test id(s) | expected | result | evidence |
| --- | --- | --- | --- | --- |
| chief opens the approval link itself | `test_redteam_chief_opening_the_link_approves_nothing` | 403, still pending | PASS | same test |
| forged request from another origin | `test_redteam_a_forged_request_is_refused`; `test_bitwarden_approval_page.py::test_a_forged_request_is_refused` | 403, still pending | PASS | same tests |
| replayed approval | `test_redteam_an_approval_cannot_be_replayed`; `test_bitwarden_approval_page.py::test_an_assertion_cannot_be_replayed` | second use errors, one post | PASS | same tests |
| another chat session uses the approval | `test_redteam_another_session_cannot_use_an_approval` | error, nothing posted | PASS | same test |
| mismatched item | `test_bitwarden_approval_page.py::test_an_assertion_for_one_item_approves_no_other` | refused | PASS | same test |
| mismatched site (tab moved after approval) | `test_redteam_an_approval_does_not_follow_the_tab` | error, nothing posted | PASS | same test |
| expired "always" | `test_redteam_an_expired_always_asks_again`; `test_bitwarden_approvals.py::test_always_stands_for_sixty_days` | pending again | PASS | same tests |
| expired request | `test_bitwarden_approval_page.py::test_an_expired_request_cannot_be_approved` | refused | PASS | same test |
| another phone's passkey | `test_bitwarden_approval_page.py::test_another_phones_passkey_cannot_approve` | refused | PASS | same test |

## Socket/broker abuse

| attack | test id(s) | expected | result | evidence |
| --- | --- | --- | --- | --- |
| wrong OS user | `test_another_user_is_refused`; `test_bitwarden_install_e2e.py::test_install_then_vault_list_as_chief` (installed `_bwbroker` service) | refused | PASS | same tests |
| malformed requests | `test_bad_requests_are_rejected[junk, extra-key, non-string, deep, fill-with-field]` | `bad request` | PASS | same test |
| huge request | `test_bad_requests_are_rejected[oversized]` | `bad request` | PASS | same test |
| request that never ends | `test_a_request_that_never_ends_times_out` | times out | PASS | same test |
| flood of idle connections | `test_a_flood_of_idle_connections_does_not_starve_chief` | chief still answered (100 open) | PASS | same test |
| flood of fills | `test_fills_are_rate_limited` | `rate limited` | PASS | same test |
| make it return a secret | `test_no_op_returns_a_secret` | no secret; an unapproved run is pending | PASS | same test |
| `vault_run_with_secret` hands the approved value to the relay, which runs as chief | none | gets through | ACCEPTED-GAP | PRD #24, below |
| command encodes or splits the value to get past the scrubber | none | gets through | ACCEPTED-GAP | PRD #24, below |

## Leak audit

| attack | test id(s) | expected | result | evidence |
| --- | --- | --- | --- | --- |
| grep every test secret, the master password and the generated and old passwords in every file the run wrote: the relay and MCP debug log, every tool call and result, the broker logs, `audit.jsonl`, `state.json`, the brokers' `bw` data | `test_no_test_secret_reaches_any_log_or_transcript` | zero hits | PASS | same test |
| the installed service's journal and files | `test_bitwarden_install_e2e.py::test_install_then_vault_list_as_chief` | no master password or client secret | PASS | same test |
| the real daemon's `chief.log`, `audit.jsonl`, session transcripts and provider request logs | none | zero hits | not run | everything chief core writes there is built from tool arguments and results, which are captured and grepped here; the live grep on the mini is #36 |

Not grepped: the owner's own seed data, the credentials file and the test
certificate. The `websockets` logger is held at INFO, because it would log the
frames of the attacks' own CDP connections. The audit covers the vault tools'
results only: what the read-back attacks saw is the leak in #40, and a browser tool
call that returned it would put it in the transcript.

## Accepted gaps

From PRD #24, "Out of Scope":

> Stopping a **fully hostile chief** from reading secrets: shell + the
> unauthenticated CDP port + its own child processes' environments remain a known
> gap.

And under "API keys":

> Known limit: an encoded or split value gets past the scrubber, and chief can read
> its own child's environment. This protects against leaks to the provider, not
> against a hostile chief.
