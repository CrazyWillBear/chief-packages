# bitwarden

> **Not ready to install.** Approvals are moving from the broker's own page to
> chief's approval gate in #44, which needs chief's #355. Do not install this
> package until #44 lands.

Logins the owner shares from Bitwarden, used by chief without ever seeing them. A broker
running as its own user (`_bwbroker`) holds chief's vault credentials, fills logins into
chief's browser tab, runs approved commands with a secret, and creates and rotates logins.
The owner approves each use with a passkey or, without HTTPS, a PIN.

## Read before installing: tell the owner, get a yes

- **Give chief its own Bitwarden account** and share only what it needs into a shared
  collection. Do not use your main vault: chief can list everything the account holds.
- That account needs **"can edit"** on the shared collection, for new logins and password
  changes.
- **You** type chief's API key and master password, into a root script in your own
  terminal. chief never sees them; only the broker's user can read them.
- The six `mcp_bitwarden_*` tools go on `gate.approved`, so they raise no chat card: the
  approval is the one on the broker's page. `vault_list` needs none.
- chief's OS user must have **no admin or sudo rights**, nor a group as good as root
  (`docker`, `disk` and the others below), or it could read the broker's files. On a
  single-user Mac that means your own account is not an admin, and you install from a
  separate admin account.

## Prerequisites (chief checks)

- `playwright` is installed (`skills/playwright` exists).
- `id -Gn` shows no `root`, `sudo`, `wheel`, `admin`, `disk`, `docker`, `lxd`, `incus`,
  `incus-admin` or `libvirt` (each is as good as root), and `sudo -n true` fails.
- macOS, or Debian-family Linux with systemd. `python3` is 3.12 or later (so Debian 13 or
  later, not 12) and, like `node` and `npm`, not writable by chief. On Debian the script
  installs `python3-venv`, `nodejs` and `npm` if missing; on macOS install them first.
  Debian 13's Node 20 runs `bw` with an `EBADENGINE` warning, which is expected.
- For `--tailscale-serve`: tailscale is up and Funnel is off. Without it, `--approval-url`
  is the address the owner's phone reaches the approval page at: `https://…` for a
  passkey, `http://…` for a PIN (see below).

## Install

1. Text the owner this command, with chief's user name (`id -un`) filled in. They run it
   in their own terminal, from an admin account. It uses a fresh clone that chief cannot
   write, because what the script copies runs with the vault's secrets (chief's copy of
   this repo will not do):

   ```sh
   d="$(mktemp -d)" &&
   git clone --depth 1 https://github.com/CrazyWillBear/chief-packages "$d/chief-packages" &&
   sudo bash "$d/chief-packages/bitwarden/root_install.sh" --chief-user <user> \
     --tailscale-serve
   ```

   Instead of `--tailscale-serve`: `--approval-url URL`, and for a PIN also
   `--approval-host <LAN address>`. Other options: `--collection ID` (where new logins go),
   `--server-url URL` (self-hosted or `https://vault.bitwarden.eu`), `--approval-port`
   (default 8132), `--ca-cert PATH` (a private CA).
2. The owner registers a passkey from the link the script prints (15 minutes), or has set
   the PIN at its prompt.
3. The owner **reboots**, which puts chief's user in the `_bwaccess` group. Restarting
   only chief's service is enough when it is a system service; a user-level service keeps
   the old groups, and so does chief's `restart` tool.
4. chief checks that `id -Gn` now shows `_bwaccess`, runs
   `bash data/packages/bitwarden/install.sh` from its repo root, then `restart`.
5. Verify: `mcp_bitwarden_vault_list` returns the shared items.

If the root script stops partway, run `root_uninstall.sh --chief-user <user>` from the
same clone, then install again.

## vault_run_with_secret

`vault_run_with_secret(item, var, command[, field])` runs a command with a shared login's
secret in the environment variable `var`.

- The value is the item's password, or with `field` a custom field of type *hidden*.
- The command runs as chief, through `/bin/sh -c`, in the relay's working directory.
- A "once" approval covers that exact command. "Always" (60 days) covers **any** command with
  that item's password or hidden fields, and is separate from "always" for filling the login: neither grants the other.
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

The broker saves new logins into one shared collection: pass its id as `--collection`.
Without it `vault_create_login` is refused. The Bitwarden account the broker logs in as
needs "can edit" on that collection, for new logins and for password changes.

The vault is written before the site, but only once the tab is seen to have the sign-up or
change-password form. A password change keeps the old password in the item's password
history, so a site that did not take the new one can be fixed by hand.

That history holds only 5 passwords. So when a password change does not finish, the broker
will not change that item again, "always" or not, until the owner approves another try.
The approval page says so. Approve only once the password in Bitwarden logs in to the site.

## Approvals without HTTPS: PIN (weaker)

A passkey needs HTTPS. With no HTTPS hostname, approvals can use a PIN instead. The
broker's `--approval-url` picks the mode: an `https://` URL always means passkey, even
when a PIN is set, and a plain `http://` LAN URL means PIN. For PIN mode, also pass
`--approval-host` with the LAN address the page should listen on (default `127.0.0.1`).
The broker refuses to start on an http URL with no PIN set.

It is weaker than a passkey: the PIN crosses the LAN in plain http, so anyone who can
sniff the network can read it, and anyone who has the link can guess at it.

The "always approved" page (`/approvals`) needs the PIN too, to list and to revoke.

Five wrong PINs in a row lock approvals, even for the right PIN. Anyone who can reach
the page can cause this on purpose.

**Set or recover:** the owner runs, from an admin account,

```sh
sudo -u _bwbroker <base>/venv/bin/python <base>/lib/scripts/bw_approvals.py \
  set-pin --dir <base>/state/approvals
```

`<base>` is `/opt/chief-bitwarden` on Linux and `/usr/local/chief-bitwarden` on macOS. A new
PIN (6 to 64 characters) also unlocks.
The PIN is kept only as a PBKDF2 hash (`pin.json`, mode 0600) and is never logged.
