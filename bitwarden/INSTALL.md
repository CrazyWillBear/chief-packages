# bitwarden

Not installable yet. This is the broker with `vault_list`, `vault_fill_login` and
`vault_run_with_secret` (#27, #28, #29, #31), each fill or run approved with the owner's
passkey; install lands in #34. Do not install.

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
