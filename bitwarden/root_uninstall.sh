#!/usr/bin/env bash
# Undo root_install.sh, whole or partial: the service, the broker's user, the
# groups and everything under the install directory, the vault credentials
# included. Run as root from an admin account:
#
#   sudo bash root_uninstall.sh --chief-user USER
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fail() { echo "uninstall: $*" >&2; exit 1; }

[ "${1:-}" = "--chief-user" ] && [ -n "${2:-}" ] && [ $# = 2 ] ||
  fail "usage: root_uninstall.sh --chief-user USER"
user="$2"
[ "$(id -u)" = 0 ] || fail "run this with sudo, from an admin account"
cd /
layout="$(python3 -B "$here/scripts/bw_install.py" layout)"
eval "$layout"

TAILSCALE=0
if [ -f "$INSTALL_ENV" ]; then
  # shellcheck source=/dev/null
  . "$INSTALL_ENV" || true
fi
if [ "$TAILSCALE" = 1 ]; then
  tailscale serve --set-path /bitwarden off || true
fi

if [ "$(uname)" = Darwin ]; then
  launchctl bootout "system/$LAUNCHD_LABEL" || true
  rm -f "$SERVICE_FILE" || true
  dseditgroup -o edit -d "$user" -t user "$ACCESS_GROUP" 2>/dev/null || true
  dscl . -delete "/Users/$BROKER_USER" 2>/dev/null || true
  dscl . -delete "/Groups/$BROKER_USER" 2>/dev/null || true
  dseditgroup -o delete "$ACCESS_GROUP" 2>/dev/null || true
else
  systemctl disable --now "$SYSTEMD_UNIT" 2>/dev/null || true
  rm -f "$SERVICE_FILE" || true
  systemctl daemon-reload || true
  systemctl reset-failed "$SYSTEMD_UNIT" 2>/dev/null || true
  gpasswd -d "$user" "$ACCESS_GROUP" >/dev/null 2>&1 || true
  userdel "$BROKER_USER" 2>/dev/null || true
  groupdel "$BROKER_USER" 2>/dev/null || true
  groupdel "$ACCESS_GROUP" 2>/dev/null || true
fi
rm -rf "$BASE" || true

exists() { # user|group NAME
  if [ "$(uname)" = Darwin ]; then
    local kind=/Users
    [ "$1" = user ] || kind=/Groups
    dscl . -read "$kind/$2" >/dev/null 2>&1
  else
    local db=passwd
    [ "$1" = user ] || db=group
    getent "$db" "$2" >/dev/null
  fi
}
left=()
if exists user "$BROKER_USER"; then left+=("user $BROKER_USER"); fi
for group in "$BROKER_USER" "$ACCESS_GROUP"; do
  if exists group "$group"; then left+=("group $group"); fi
done
for path in "$SERVICE_FILE" "$BASE"; do
  if [ -e "$path" ]; then left+=("$path"); fi
done
if [ ${#left[@]} -gt 0 ]; then
  printf 'uninstall: still there: %s\n' "${left[@]}" >&2
  exit 1
fi
echo "bitwarden broker removed."
