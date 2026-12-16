# Uninstalling bitwarden

1. From chief's repo root, unwire `config.yaml`:
   `uv run python skills/bitwarden/scripts/bw_install.py unwire .`
   That removes the server, its gate entries (the owner's saved "always" rules included)
   and the shell block on the broker's socket, gives chief back the `browser_evaluate` and
   `browser_network_request` it took away, and returns the browser host's tab socket to
   `data/playwright/`.
2. Drop any "always allow" answers for these tools that an older core kept in
   `data/gate_approved.json`:
   `uv run python -c "import json,pathlib; p=pathlib.Path('data/gate_approved.json'); p.exists() and p.write_text(json.dumps(sorted(n for n in json.loads(p.read_text()) if not n.startswith('mcp_bitwarden_'))))"`.
3. Delete the installed skill dir: `rm -rf skills/bitwarden`.
4. Deregister: `uv run python -m chief.registry_apply bitwarden --remove`.
5. `restart`.
6. Text the owner this command, with chief's user name (`id -un`) filled in, to run from
   an admin account. It removes the broker's service, user, groups and files, the stored
   credentials and audit log included:

   ```sh
   d="$(mktemp -d)" &&
   git clone --depth 1 https://github.com/CrazyWillBear/chief-packages "$d/chief-packages" &&
   sudo bash "$d/chief-packages/bitwarden/root_uninstall.sh" --chief-user <user>
   ```

   It fails, naming what is left, unless everything is gone. The owner may also rotate
   chief's API key in Bitwarden, or delete chief's account.
7. Delete this `UNINSTALL.md` (`data/packages/bitwarden/UNINSTALL.md`) — its absence
   signals the uninstall completed.
