# Uninstalling ocr-and-documents

1. Remove the package's Python environment:
   `uv run --project "$CHIEF_CODE" python -m chief.pkg.env remove ocr-and-documents`.
2. Delete the installed skill dir `skills/ocr-and-documents/`.
3. Deregister: `uv run python -m chief.registry_apply ocr-and-documents --remove`.
4. Delete this `UNINSTALL.md` (`data/packages/ocr-and-documents/UNINSTALL.md`) —
   its absence signals the uninstall completed.
5. No restart: the skill is gone within about five seconds.
