#!/usr/bin/env bash
# Deterministic install for ocr-and-documents: copy the skill verbatim and
# build the package's Python env (pymupdf, pymupdf4llm, python-docx).
#
# Sources come from this script's own dir (wherever the package is
# cloned); destination paths are relative to the repo root.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="$here/skills/ocr-and-documents"
dst="skills/ocr-and-documents"
mkdir -p "$dst"
cp "$src/SKILL.md" "$dst/SKILL.md"

# Its Python deps live in the package's own environment (under the instance
# dir's packages/), never core's.
uv run python -m chief.pkg.env sync ocr-and-documents "$here"

# Record the install in the registry so discovery and the hooks loader see
# it — the one bookkeeping step that must never be left to hand-editing.
uv run python -m chief.registry_apply ocr-and-documents --source cloned
