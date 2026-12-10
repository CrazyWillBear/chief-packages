# Uninstalling exa-search

1. Unwire config: `uv run python skills/exa-search/scripts/exa_wire.py unwire .`
   removes `mcp_servers.exa`, the `mcp_exa_*` tools from `gate.approved`, and
   `mcp_exa_*` from `typesafe.screen_tools`. Every other entry stays.
2. Drop any persisted "always allow" answers for these tools:
   `uv run python -c "import json,pathlib; p=pathlib.Path('data/gate_approved.json'); p.exists() and p.write_text(json.dumps(sorted(n for n in json.loads(p.read_text()) if not n.startswith('mcp_exa_'))))"`.
3. Ask the owner whether to delete `secrets/exa_api_key`. Leave it if unsure.
4. Delete the installed skill dir `skills/exa-search/`.
5. Deregister: `uv run python -m chief.registry_apply exa-search --remove`.
6. Delete this `UNINSTALL.md` (`data/packages/exa-search/UNINSTALL.md`). Its
   absence signals the uninstall completed.
7. `restart` to bring the change live.
