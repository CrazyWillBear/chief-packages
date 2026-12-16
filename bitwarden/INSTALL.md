# bitwarden

Logins the owner shares from Bitwarden, used by chief without ever seeing them. A broker
running as its own user (`_bwbroker`) holds chief's vault credentials, fills logins into
chief's browser tab, hands a secret to a command chief runs, and creates and rotates logins.
The owner approves on chief's own approval cards.

## Read before installing: tell the owner, get a yes

- **Give chief its own Bitwarden account** and share only what it needs into a shared
  collection. Do not use your main vault: chief can list everything the account holds.
- That account needs **"can edit"** on the shared collection, for new logins and password
  changes.
- **You** type chief's API key and master password, into a root script in your own
  terminal. chief never sees them; only the broker's user can read them.
- What raises a card (see [Approvals](#approvals)): **logging in to a site does not**.
  Running a command with a secret, signing up and changing a password do.
- While bitwarden is installed, chief has **no `browser_evaluate` or
  `browser_network_request`**: either one can read a password just typed into a page.
  Putting them back reopens that leak (chief-packages #40).
- Install hides the broker's socket from chief's sandboxed shell (`shell.blocked_paths`),
  and an approved run's command starts in that same sandbox, so neither can ask the broker
  for a secret without a card. **On macOS** that does not stop a shell you have granted
  network access from reaching the socket. Other programs running as chief's user (another
  MCP server, say) are not walled off: the broker asks nobody.
- chief's OS user must have **no admin or sudo rights**, nor a group as good as root
  (`docker`, `disk` and the others below), or it could read the broker's files. On a
  single-user Mac that means your own account is not an admin, and you install from a
  separate admin account.

## Prerequisites (chief checks)

- `playwright` is installed (`skills/playwright` exists).
- chief's core has per-tool approvals: `gate.always_scope` and `gate.always_ask`
  (chief #355). **Do not install on an older core**: it would read an "always" on one
  command as "always" for every command.
- chief's shell sandbox works: `shell.sandbox` is not `false`, and on Linux `bwrap` is
  installed. Without it chief's shell reaches the broker with no card, and on a box with no
  sandbox tool `vault_run_with_secret` runs nothing.
- `id -Gn` shows no `root`, `sudo`, `wheel`, `admin`, `disk`, `docker`, `lxd`, `incus`,
  `incus-admin` or `libvirt` (each is as good as root), and `sudo -n true` fails.
- macOS, or Debian-family Linux with systemd. `python3` is 3.12 or later (so Debian 13 or
  later, not 12) and, like `node` and `npm`, not writable by chief. On Debian the script
  installs `python3-venv`, `nodejs` and `npm` if missing; on macOS install them first.
  Debian 13's Node 20 runs `bw` with an `EBADENGINE` warning, which is expected.

## Install

1. Text the owner this command, with chief's user name (`id -un`) filled in. They run it
   in their own terminal, from an admin account. It uses a fresh clone that chief cannot
   write, because what the script copies runs with the vault's secrets (chief's copy of
   this repo will not do):

   ```sh
   d="$(mktemp -d)" &&
   git clone --depth 1 https://github.com/CrazyWillBear/chief-packages "$d/chief-packages" &&
   sudo bash "$d/chief-packages/bitwarden/root_install.sh" --chief-user <user>
   ```

   Options: `--collection ID` (where new logins go), `--server-url URL` (self-hosted or
   `https://vault.bitwarden.eu`), `--ca-cert PATH` (a private CA).
2. The owner **reboots**, which puts chief's user in the `_bwaccess` group. Restarting
   only chief's service is enough when it is a system service; a user-level service keeps
   the old groups, and so does chief's `restart` tool.
3. chief checks that `id -Gn` now shows `_bwaccess`, runs
   `bash data/packages/bitwarden/install.sh` from its repo root, then `restart`.
4. Verify: `mcp_bitwarden_vault_list` returns the shared items.

If the root script stops partway, run `root_uninstall.sh --chief-user <user>` from the
same clone, then install again.

## Approvals

chief's approval gate decides every call before it reaches the broker:

| Tool | Card |
| --- | --- |
| `vault_list` | none |
| `vault_fill_login` | none: the broker fills only a page on one of the item's sites |
| `vault_run_with_secret` | yes; "always" covers that item with that exact command, `var` and `field`, nothing else |
| `vault_create_login` | every call; "always" counts as once |
| `vault_rotate` | every call; "always" counts as once |

A run's "always" is a line in `config.yaml`'s `gate.approved`; removing the line takes it
back. The broker records each use of a secret (item, site, chief session, never a value)
in `<base>/state/audit.jsonl`, where `<base>` is `/opt/chief-bitwarden` on Linux and
`/usr/local/chief-bitwarden` on macOS.

## vault_run_with_secret

`vault_run_with_secret(item, var, command[, field])` runs a command with a shared login's
secret in the environment variable `var`.

- The value is the item's password, or with `field` a custom field of type *hidden*.
- The command runs as chief, through `/bin/sh -c`, in the relay's working directory,
  inside chief's shell sandbox with a network: it cannot read `secrets/` or
  `shell.blocked_paths` (`~/.ssh` among them), change what the shell cannot, or reach the
  broker's socket. If the sandbox cannot be built, the command does not run. It can still
  send the secret anywhere on the network: read the command on the card.
- Those walls are chief's paths as `install.sh` copied them into the server's `env`: the
  instance root (`BW_CHIEF_ROOT`) and any `CHIEF_*` path override. **After changing a
  `CHIEF_*` path override or moving the instance, run `install.sh` again** from chief's
  shell, then `restart`. A run is refused when chief's owner socket, approvals or audit
  log are not where those paths say, or the running chief does not hold the data
  directory they name, but a moved classifiers, skills, agents or packages directory
  alone is not noticed.
- The command is killed, with its process group, after 120 s. Output is capped at 32 KiB per
  stream. The whole request, command included, must fit in 4 KiB.

Known limits:

- Only the literal value is scrubbed from stdout and stderr. Encoded, transformed or split
  output (including split across the two streams) gets through.
- chief can read its child's environment.

So this protects against the value leaking to the model provider and into logs, not against
a hostile chief.

`data/public_suffix_list.dat` is the Public Suffix List (MPL-2.0), copied verbatim from
https://publicsuffix.org/list/public_suffix_list.dat on 2026-12-14; URI matching reads it.

## New logins and password changes

`vault_create_login(item, username, site)` names the origin of the sign-up page, so the
card shows where the new account and item go; the broker refuses if the tab is on any other
origin when the call runs.

The broker saves new logins into one shared collection: pass its id as `--collection`.
Without it `vault_create_login` is refused. The Bitwarden account the broker logs in as
needs "can edit" on that collection, for new logins and for password changes.

The vault is written before the site, but only once the tab is seen to have the sign-up or
change-password form. A password change keeps the old password in the item's password
history, so a site that did not take the new one can be fixed by hand.

That history holds only 5 passwords, and every change is carded: after one that did not
finish, approve another of the same item only once the password in Bitwarden logs in to
the site.
