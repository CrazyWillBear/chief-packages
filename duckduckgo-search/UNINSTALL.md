# Uninstalling duckduckgo-search

1. Remove the package's Python environment:
   `uv run --project "$CHIEF_CODE" python -m chief.pkg.env remove duckduckgo-search`.
2. Delete the installed skill dir `skills/duckduckgo-search/`.
3. Deregister: `uv run python -m chief.registry_apply duckduckgo-search --remove`.
   Then drop `uv run --project packages/duckduckgo-search` from `shell.network_commands` in
   `config.yaml` (leave any other entries).
4. Delete this `UNINSTALL.md` (`data/packages/duckduckgo-search/UNINSTALL.md`) —
   its absence signals the uninstall completed.
5. No restart: the skill is gone within about five seconds, and the
   `shell.network_commands` entry still in memory only names a command that is gone.
