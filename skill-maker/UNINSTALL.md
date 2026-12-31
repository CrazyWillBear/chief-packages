# Uninstalling skill-maker

1. Delete the installed skill dir `skills/skill-maker/`.
2. Deregister: `uv run python -m chief.registry_apply skill-maker --remove`.
3. Delete this `UNINSTALL.md` (`data/packages/skill-maker/UNINSTALL.md`) — its
   absence signals the uninstall completed.
4. No restart: the skill is gone within about five seconds.
