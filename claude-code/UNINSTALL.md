# Uninstalling claude-code

1. Delete the installed skill dir `skills/claude-code/`.
2. Deregister: `uv run python -m chief.registry_apply claude-code --remove`.
3. Delete this `UNINSTALL.md` (`data/packages/claude-code/UNINSTALL.md`) — its
   absence signals the uninstall completed.
4. No restart: the skill is gone within about five seconds. The CLI itself is
   the owner's (`npm uninstall -g @anthropic-ai/claude-code` if they want it gone).
