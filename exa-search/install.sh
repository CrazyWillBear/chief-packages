#!/usr/bin/env bash
# Deterministic install for exa-search: land the skill + wiring script, merge
# the hosted Exa MCP server, gate approvals, and screening into config.yaml
# (exa_wire.py unions lists), and register the package.
#
# EXA_KEY=1 adds the x-api-key header (`${secret:exa_api_key}`, expanded by the
# daemon). This shell is sandboxed away from secrets/, so it never checks the key
# exists: set EXA_KEY=1 only once the owner has written secrets/exa_api_key.
# Re-run with or without it to add or drop the header.
# Run from the repo root, then `restart`. Sources come from this script's own
# dir; destination paths are repo-root-relative.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dst="skills/exa-search"
mkdir -p "$dst/scripts"
cp "$here/skills/exa-search/SKILL.md" "$dst/SKILL.md"
cp "$here/scripts/exa_wire.py" "$dst/scripts/exa_wire.py"

uv run python "$dst/scripts/exa_wire.py" wire . ${EXA_KEY:+--key}

uv run python -m chief.registry_apply exa-search --source cloned
