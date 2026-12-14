#!/usr/bin/env bash
# chief's half of installing bitwarden, after the owner has run root_install.sh:
# land the skill and the relay, wire config.yaml (the server, the gate list,
# playwright's tab socket) through bw_install.py, and register the package. It
# touches no secret.
#
# Run it from your repo root, after chief's service has restarted so it is in
# the broker's access group, then `restart`. It copies from its own dir, so it
# works wherever the package is cloned; destination paths are repo-root-relative.
# Run it again after any reinstall of playwright, which resets the tab socket.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tool="$here/scripts/bw_install.py"

[ -d skills/playwright ] || {
  echo "install: playwright is not installed; install it first" >&2
  exit 1
}
uv run python -c "import mcp" 2>/dev/null || {
  echo "install: mcp not importable in chief's venv" >&2
  exit 1
}
layout="$(python3 "$tool" layout)"
eval "$layout"
# Not the socket: chief cannot reach its directory until it has restarted.
[ -f "$INSTALL_ENV" ] || {
  echo "install: no $INSTALL_ENV; the owner must run root_install.sh first" >&2
  exit 1
}

dst="skills/bitwarden"
mkdir -p "$dst/scripts"
cp "$here/skills/bitwarden/SKILL.md" "$dst/SKILL.md"
for f in bw_relay.py bw_run.py bw_protocol.py bw_install.py; do
  cp "$here/scripts/$f" "$dst/scripts/$f"
done

uv run python "$tool" wire .

uv run python -m chief.registry_apply bitwarden --source cloned
echo "bitwarden wired; restart to bring it live."
