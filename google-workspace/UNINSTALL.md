# Uninstalling google-workspace

This stops the Google Workspace MCP server from launching, unwires its
write-gate posture and hooks, and deletes the package's local data **including
the owner's Google credentials**. Google access is only fully revoked when the
owner also revokes the grant on Google's side (step 6) — this uninstall cannot
do that for them, and a half-completed revoke is worse than a clear instruction,
so it deletes the local tokens and tells the owner exactly how to finish.

0. **Record where the credentials really live, before anything is unwired.** Run
   `uv run python data/packages/google-workspace/scripts/config_entry.py show` from
   the repo root and note the token dir and client file it prints (an install may
   keep them somewhere other than `secrets/google_tokens/`). Step 2 removes the
   config entries `show` reads, so do this first.
1. Delete the installed skill dir `skills/google-workspace/` (this also removes
   the copied helper scripts `gw_aliases.py`, `tool_gate.py`, `oauth_consent.py`,
   `login_server.py`, and `version_check.py`).
2. Unwire the MCP servers + their gate/hook posture:
   - Remove the `google-workspace` and `google-workspace-login` entries from
     `config.yaml`'s `mcp_servers` (they are what launch the servers; the
     manifest only declares them).
   - Remove the read tool names this package added to `config.yaml`'s
     `gate.approved` list (the block `tool_gate.py approved-yaml` printed at
     install — the `mcp_google-workspace_*` read names). Leave any unrelated
     entries. With the server gone these names resolve to nothing, but leaving
     them is stale config.
   - Remove the `mcp_google-workspace_send_gmail_message` entry from
     `gate.always_scope`, and any saved `gate.approved` rule that starts with
     `mcp_google-workspace_` (an owner's "always" on a send is one).
   - Deregister the package: `uv run python -m chief.registry_apply
     google-workspace --remove`. This drops the `google-workspace` entry from
     `data/installed.yaml`, so the boot loader stops loading its `post_tool`
     hooks — the inbound-Gmail screen **and** the broken-auth amplifier — and the
     manifest's MCP server stops launching.
   - The inbound-Gmail screening classifier def
     `classifiers/gmail-inbound-screen.md` is owner-tunable content; leave it
     unless the owner wants it gone (deleting it affects only this now-removed
     screen).
3. Delete the cloned upstream server checkout `data/google-workspace/server`
   (the pinned + patched `workspace-mcp` tree install landed) and the package's
   local data dir `data/google-workspace/` (the `aliases.txt` account aliases
   live here — owner data, but tied to this package; delete with the rest unless
   the owner asks to keep the alias list).
4. **Delete the local Google credentials — an OWNER action.** These tokens can
   send mail as the owner, so removing the package must not leave them lying in
   the secret store. chief's shell is sandboxed away from `secrets/` (on Linux an
   `rm` there "succeeds" on an empty overlay while the real files stay), so do
   **not** run these yourself. Give the owner the exact command, with the paths
   recorded in step 0, to run in their own terminal, and wait for them to confirm:
   ```
   rm -rf <token dir>          # every <address>.json and any .<address>.pending.json
   rm -f <client file>         # the OAuth client JSON (desktop-app id/secret)
   ```
   (Defaults: `secrets/google_tokens/` and `secrets/google_workspace_credentials`
   under the repo root.)
5. Remove the `google_workspace` config block from `config.yaml` if present
   (e.g. `trusted_authserv_id`, `auth_failure_mode`) — nothing reads it once the
   package is gone.
6. **Revoke the grant on Google's side (owner action — do this, deleting the
   local tokens is not enough).** Deleting `secrets/google_tokens/` stops *this*
   host from using the credentials, but the OAuth grant still exists at Google
   until the owner revokes it. For each authorized account, sign in and remove
   the app's access at <https://myaccount.google.com/permissions> (or revoke a
   specific token via Google's token-revocation endpoint). Until the owner does
   this, the grant remains revocable but live at Google — so state it plainly and
   confirm they have done it. This uninstall deliberately does **not** revoke
   automatically: a partial/failed programmatic revoke would leave the owner
   unsure of the real state, and a clear instruction they complete is safer.
7. Remove the `## Google accounts` section from the host's `Instructions.md`
   (added by INSTALL step 11), or the host will keep running a deleted script.
8. `restart` to bring the change live (the server no longer launches; the hooks
   no longer load).
9. Delete this `UNINSTALL.md` from the cloned package
   (`data/packages/google-workspace/UNINSTALL.md`) — its absence signals the
   uninstall completed.
