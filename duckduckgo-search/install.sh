#!/usr/bin/env bash
# Deterministic install for duckduckgo-search: copy the skill verbatim and
# build the package's Python env (ddgs).
#
# Sources come from this script's own dir (wherever the package is
# cloned); destination paths are relative to the repo root.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="$here/skills/duckduckgo-search"
dst="skills/duckduckgo-search"
mkdir -p "$dst"
cp "$src/SKILL.md" "$dst/SKILL.md"

# Its Python deps live in the package's own environment (under the instance
# dir's packages/), never core's.
uv run python -m chief.pkg.env sync duckduckgo-search "$here"

# Record the install in the registry so discovery and the hooks loader see
# it — the one bookkeeping step that must never be left to hand-editing.
uv run python -m chief.registry_apply duckduckgo-search --source cloned
