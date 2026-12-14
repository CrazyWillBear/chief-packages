# bitwarden

Not installable yet. This is the broker with `vault_list` and `vault_fill_login` (#27, #28),
and `vault_create_login` and `vault_rotate` (#32). Each fill, new login and password change is
approved with the owner's passkey (#29) or, without HTTPS, a PIN (#30); install lands in #34.
Do not install.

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

**Set or recover:** as the broker user, run

```sh
bw_approvals.py set-pin --dir <approvals dir>
```

A new PIN (6 to 64 characters) also unlocks. The exact paths land with install (#34).
The PIN is kept only as a PBKDF2 hash (`pin.json`, mode 0600) and is never logged.
