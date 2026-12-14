# Uninstalling exa-search

1. Remove any thread hides added at install (chief v0.19.0+). For each thread
   that hid Exa: read its list with `session action=mcp_hide thread_key=<thread>`
   (no `mcp`), then set it to that list minus `"mcp_exa_*"` (`mcp=[]` if
   nothing else is left). Each change raises an owner approval card.
2. Unwire config: `uv run python skills/exa-search/scripts/exa_wire.py unwire .`
   removes `mcp_servers.exa`, the `mcp_exa_*` tools from `gate.approved`, and
   `mcp_exa_*` from `typesafe.screen_tools`, and drops `mcp_servers`/`gate`
   if that leaves them empty. Every other entry stays.
3. Drop any persisted "always allow" answers for these tools (usually a no-op:
   only approvals given in chat land in this file):
   `uv run python -c "import json,pathlib; p=pathlib.Path('data/gate_approved.json'); p.exists() and p.write_text(json.dumps(sorted(n for n in json.loads(p.read_text()) if not n.startswith('mcp_exa_'))))"`.
4. Ask the owner whether to delete `secrets/exa_api_key`. Your shell cannot touch
   `secrets/`, so if they want it gone it is theirs to do in their own terminal
   (`rm secrets/exa_api_key`). Leave it if unsure.
5. Delete the installed skill dir `skills/exa-search/`.
6. Deregister: `uv run python -m chief.registry_apply exa-search --remove`.
7. Delete this `UNINSTALL.md` (`data/packages/exa-search/UNINSTALL.md`). Its
   absence signals the uninstall completed.
8. `restart` to bring the change live.
