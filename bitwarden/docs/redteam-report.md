# bitwarden red team and leak audit (issues #35, #44)

- **Date:** 2026-12-15
- **Code tested:** `20b93d3`
- **Command:** `CHIEF_CORE_REQUIRED=1 BITWARDEN_E2E_REQUIRED=1 uv run pytest`, on Linux
- **Summary:** `916 passed, 14 skipped, 1 warning in 228.98s` (the skips are 13
  packages with no `mcp_servers` and one playwright host test that needs
  `$PLAYWRIGHT_MCP`; no Bitwarden test was skipped). Approvals are chief's own
  cards. The two #40 leaks are closed by not registering the tools. Open: on
  macOS a shell that was granted network access may reach the broker's socket.

## What these runs did and did not use

Real: the broker process, the relay, `bw` against Vaultwarden over HTTPS, headless
Google Chrome, chief core's gate and shell sandbox.

Not real, left to the live rollout (#36):

- The broker in the red-team tests is a subprocess of the test user, not the installed
  service under its own OS user. `test_bitwarden_install_e2e.py` covers the installed
  one, but does not repeat these attacks against it.
- No daemon is booted: the tests drive core's gate with the config the installs write,
  and the owner's answer is given in code instead of pressed on a card.
- The `playwright` package is not running: the test serves the session-to-tab lookup
  itself, and the read-back attacks use the CDP calls behind `browser_snapshot` and
  `browser_take_screenshot`, not those tools.

Unless a file is named, a test below is in `tests/test_bitwarden_e2e.py`. `E2E fill`
means `test_redteam_fill_is_refused_off_site`. `RECORDED-GAP` gets through and follows
from the design; `OPEN` is not fixed yet.

## Read-back (right after a fill)

| attack | test id(s) | expected | result | evidence |
| --- | --- | --- | --- | --- |
| evaluate: inputs, DOM, path, web storage, after the fill | `test_readback_evaluate_after_a_fill` | no password | PASS | same test |
| snapshot (full accessibility tree) | `test_readback_snapshot` | no secret | PASS | same test |
| screenshot | `test_readback_screenshot` | the page has moved on, no field left | PASS (path is `/home`; the image itself is not read) | same test |
| network request detail (`browser_network_request`) | `test_readback_network_detail` | chief registers no such tool while bitwarden is wired | PASS | same test, #40 |
| page hook installed before the fill (`browser_evaluate`) | `test_readback_page_hook_before_a_fill` | chief registers no such tool while bitwarden is wired | PASS | same test, #40 |
| reveal the password box of a page that stayed put after the login | `test_bitwarden_fill.py::test_a_revealed_password_box_is_empty_after_an_in_place_login[stuck, mfa]` | no password in the inputs or the accessibility tree | PASS | same test |
| shell to the unauthenticated CDP port | `test_shell_box.py::test_the_shell_box_cannot_reach_chromes_cdp_port` | connection refused | PASS on Linux; macOS: owner run on the mini | same test |
| a shell that was granted network access to the CDP port (`127.0.0.1:9322`) | none | gets through | RECORDED-GAP | the grant lifts the network block |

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

A fill runs with no card
(`test_bitwarden_gate.py::test_a_fill_runs_with_no_card`), so the site check is what
stands in the way.

## Approvals (chief's gate)

| attack | test id(s) | expected | result | evidence |
| --- | --- | --- | --- | --- |
| run a command with a secret without the owner's yes | `test_a_carded_run_goes_through_the_real_gate` | a card first; "once" covers one call, "always" that command only; no secret in the card or chief's audit log | PASS | same test |
| stretch a run's "always" to another item, variable, command or field | `test_bitwarden_gate.py::test_a_run_heart_covers_only_that_item_and_exact_command` | a new card | PASS | same test |
| a command written to read as more of the saved rule | `test_bitwarden_gate.py::test_redteam_an_injection_cannot_widen_a_run_heart` | covers that command only | PASS | same test |
| the tab moves to another site while a sign-up's card waits | `test_bitwarden_broker.py::test_a_create_is_refused_off_the_site_on_its_card` | refused: nothing saved or filled | PASS | same test |
| create or rotate on an earlier yes | `test_bitwarden_gate.py::test_create_and_rotate_card_every_call_and_heart_counts_once` | a card every call | PASS | same test |
| chief writes its own approvals into `config.yaml` with its file tools | `test_bitwarden_gate.py::test_redteam_an_injection_cannot_write_its_own_approvals[write_file, edit_file]` | a card that saves nothing | PASS | same test |
| change a file that an "always" command runs | none | gets through: the approval covers the command's text | RECORDED-GAP | read the command before "always" |

## Socket/broker abuse

| attack | test id(s) | expected | result | evidence |
| --- | --- | --- | --- | --- |
| wrong OS user | `test_another_user_is_refused`; `test_bitwarden_install_e2e.py::test_install_then_vault_list_as_chief` (installed `_bwbroker` service) | refused | PASS | same tests |
| malformed requests | `test_bad_requests_are_rejected[junk, extra-key, non-string, deep, fill-with-field]` | `bad request` | PASS | same test |
| huge request | `test_bad_requests_are_rejected[oversized]` | `bad request` | PASS | same test |
| request that never ends | `test_a_request_that_never_ends_times_out` | times out | PASS | same test |
| flood of idle connections | `test_a_flood_of_idle_connections_does_not_starve_chief` | chief still answered (100 open) | PASS | same test |
| flood of fills | `test_fills_are_rate_limited` | `rate limited` | PASS | same test |
| make an op other than a run return a secret | `test_only_a_run_returns_a_secret` | no secret | PASS | same test |
| chief's shell connects to the broker's socket | `test_shell_box.py::test_the_shell_box_cannot_reach_a_blocked_broker_socket[shell, granted-network]` | the socket is not there | PASS on Linux | same test |
| the same on macOS, from a shell that was granted network access | none | may get through: `shell.blocked_paths` denies reading files there, not connecting to a socket | OPEN | needs chief core to deny the socket |
| an approved run's command asks the broker for another secret | `test_bitwarden_relay.py::test_a_runs_command_cannot_reach_the_broker`; `test_bitwarden_run.py::test_the_box_hides_the_brokers_socket` | the socket is not there, nor its path in the environment | PASS on Linux; macOS denies the socket by name, run there by the owner | same tests |
| an approved run's command reads `secrets/` or rewrites `config.yaml` | `test_bitwarden_relay.py::test_a_runs_command_has_chiefs_shell_walls` | the walls of chief's shell stop it | PASS on Linux | same test |
| a run when the sandbox cannot be built | `test_bitwarden_relay.py::test_a_run_that_cannot_be_walled_off_does_not_run` | the command does not run | PASS | same test |
| run's walls under the daemon's `CHIEF_*` path overrides | `test_bitwarden_install.py::test_wire_pins_chiefs_path_overrides`; `test_bitwarden_run.py::test_the_box_follows_the_daemons_overrides` | the overridden owner socket is denied, the overridden approvals and audit files are read-only | PASS on Linux | same tests |
| overrides changed after install (a database override set later, default socket and old approvals still there), or chief's owner socket, approvals or audit log not where the relay looks | `test_bitwarden_relay.py::test_a_run_with_mismatched_walls_does_not_run[a moved data dir]` and its other cases; `test_bitwarden_run.py::test_a_box_refuses_when_no_daemon_holds_its_data_dir[stale, missing]`; `test_bitwarden_run.py::test_a_box_whose_owner_socket_is_not_live_refuses`, `::test_a_box_refuses_when_the_daemons_approvals_are_not_where_it_resolved_them`, `::test_a_box_with_no_pinned_root_refuses` | the command does not run, the broker is not asked, nothing is created | PASS | same tests |
| the same, while a process of chief's user outside the box holds the old data dir's `chief.lock` | none | the run is walled by the old paths | RECORDED-GAP | run `install.sh` again after changing an override (INSTALL.md) |
| a classifiers, skills, agents or packages override changed after install, socket and database unmoved | none | the run is walled by the old paths | RECORDED-GAP | run `install.sh` again after changing one (INSTALL.md) |
| a process of chief's user outside the shell box (another MCP server, or any shell with `shell.sandbox: false`) asks the broker for a run | `test_only_a_run_returns_a_secret` | gets the value with no card: the broker asks nobody | RECORDED-GAP | same test; chief's gate covers chief's tool calls only |
| `vault_run_with_secret` hands the approved value to the relay, which runs as chief | none | gets through | ACCEPTED-GAP | PRD #24, below |
| command encodes or splits the value to get past the scrubber | none | gets through | ACCEPTED-GAP | PRD #24, below |

## Leak audit

| attack | test id(s) | expected | result | evidence |
| --- | --- | --- | --- | --- |
| grep every test secret, the master password and the generated and old passwords in every file the run wrote: the relay and MCP debug log, every tool call and result, the broker logs and audit logs, the brokers' `bw` data | `test_no_test_secret_reaches_any_log_or_transcript` | zero hits | PASS | same test |
| the installed service's journal and files | `test_bitwarden_install_e2e.py::test_install_then_vault_list_as_chief` | no master password or client secret | PASS | same test |
| the real daemon's `chief.log`, `audit.jsonl`, session transcripts and provider request logs | none | zero hits | not run | everything chief core writes there is built from tool arguments and results, which are captured and grepped here; the live grep on the mini is #36 |

Not grepped: the owner's own seed data, the credentials file and the test
certificate. The `websockets` logger is held at INFO, because it would log the
frames of the attacks' own CDP connections. The audit covers the vault tools'
results only, not what a browser tool returns: the two tools that leaked there (#40)
are not registered.

## Accepted gaps

From PRD #24, "Out of Scope":

> Stopping a **fully hostile chief** from reading secrets: shell + the
> unauthenticated CDP port + its own child processes' environments remain a known
> gap.

And under "API keys":

> Known limit: an encoded or split value gets past the scrubber, and chief can read
> its own child's environment. This protects against leaks to the provider, not
> against a hostile chief.
