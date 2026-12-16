#!/usr/bin/env bash
# The owner's half of installing bitwarden, run as root from an admin account:
#
#   sudo bash root_install.sh --chief-user USER \
#     [--server-url URL] [--collection ID] [--ca-cert PATH]
#
# It creates the broker's user and the group that may reach its sockets, copies
# the broker and its dependencies under one root-owned directory, asks you for
# chief's Bitwarden credentials on your terminal, and starts the service.
#
# Run it from a copy of this repo that chief cannot write (a fresh clone): what
# it copies runs with the vault's secrets. root_uninstall.sh undoes it.
set -euo pipefail
umask 022  # the broker must be able to read what root installs

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tool="$here/scripts/bw_install.py"

fail() { echo "install: $*" >&2; exit 1; }
py() { python3 -B "$tool" "$@"; }

user="" server_url="https://vault.bitwarden.com" collection="" ca_cert=""
while [ $# -gt 0 ]; do
  case "$1" in
    --chief-user | --server-url | --collection | --ca-cert) ;;
    *) fail "unknown option $1" ;;
  esac
  [ $# -ge 2 ] || fail "$1 needs a value"
  case "$1" in
    --chief-user) user="$2" ;;
    --server-url) server_url="$2" ;;
    --collection) collection="$2" ;;
    --ca-cert) ca_cert="$2" ;;
  esac
  shift 2
done
[ -n "$user" ] || fail "--chief-user is required"
# 1. Where this runs.
[ "$(id -u)" = 0 ] || fail "run this with sudo, from an admin account"
case "$(uname)" in
  Linux)
    { [ -f /etc/debian_version ] && command -v systemctl >/dev/null; } ||
      fail "Linux needs a Debian-family system with systemd"
    platform=linux root_group=root
    ;;
  Darwin) platform=darwin root_group=wheel ;;
  *) fail "only Debian-family Linux and macOS are supported" ;;
esac
id -u "$user" >/dev/null 2>&1 || fail "there is no user $user"
chief_uid="$(id -u "$user")"
command -v python3 >/dev/null || fail "python3 (3.12 or later) is needed"
command -v sudo >/dev/null || fail "sudo is needed"
if [ -n "$ca_cert" ]; then
  [ -f "$ca_cert" ] || fail "no such file: $ca_cert"
  ca_cert="$(cd "$(dirname "$ca_cert")" && pwd)/$(basename "$ca_cert")"
fi
cd /  # the broker's user may not be able to stand where you do
layout="$(py layout)"
eval "$layout"

# 2-3. Refusals, before anything is created.
reason="$(py admin-check "$user")" || fail "refusing: ${reason:-the admin check failed}.
An admin can read the vault credentials, so the broker would protect nothing.
Run chief as a user with no admin or sudo rights. Nothing was changed."
if id -u "$BROKER_USER" >/dev/null 2>&1 || [ -e "$BASE" ]; then
  fail "already installed; run root_uninstall.sh first"
fi

# 4-5. Runtimes. What root and the broker run must be out of chief's reach.
python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))' ||
  fail "python3 is older than 3.12"
if [ "$platform" = linux ]; then
  missing=()
  python3 -c 'import ensurepip' 2>/dev/null || missing+=(python3-venv)
  command -v node >/dev/null || missing+=(nodejs)
  command -v npm >/dev/null || missing+=(npm)
  if [ ${#missing[@]} -gt 0 ]; then
    apt-get install -y "${missing[@]}"
  fi
fi
node_path="$(command -v node)" || fail "node not found; install Node.js first"
npm_path="$(command -v npm)" || fail "npm not found; install it first"
for binary in "$(command -v python3)" "$node_path" "$npm_path" "$(dirname "$BASE")"; do
  py trusted-binary "$binary" "$user" ||
    fail "refusing: chief could replace $binary; use a root-owned one"
done

# 6. The credentials, from your terminal, before anything is changed.
tmp="" changed=0
cleanup() {
  status=$?
  [ -z "$tmp" ] || rm -rf "$tmp"
  if [ "$status" -ne 0 ] && [ "$changed" = 1 ]; then
    echo "partial install: run root_uninstall.sh, then try again" >&2
  fi
}
trap cleanup EXIT
tmp="$(mktemp -d)"
py write-credentials "$tmp/credentials.json"

# 7. The broker's user, and the group that may reach the sockets.
free_id() { # the first id from $1 that no macOS user or group has
  local used id
  used="$({
    dscl . -list /Users UniqueID
    dscl . -list /Groups PrimaryGroupID
  } | awk '{print $2}')"
  for id in $(seq "$1" 400); do
    grep -qx "$id" <<<"$used" || { echo "$id"; return 0; }
  done
  return 1
}
changed=1
if [ "$platform" = linux ]; then
  groupadd --system "$ACCESS_GROUP"
  useradd --system --user-group --no-create-home --home-dir /nonexistent \
    --shell /usr/sbin/nologin "$BROKER_USER"
  usermod -aG "$ACCESS_GROUP" "$BROKER_USER"
  usermod -aG "$ACCESS_GROUP" "$user"
else
  id="$(free_id 200)" || fail "no free user id between 200 and 400"
  dscl . -create "/Groups/$BROKER_USER"
  dscl . -create "/Groups/$BROKER_USER" PrimaryGroupID "$id"
  dscl . -create "/Groups/$BROKER_USER" Password '*'
  dscl . -create "/Users/$BROKER_USER"
  dscl . -create "/Users/$BROKER_USER" UniqueID "$id"
  dscl . -create "/Users/$BROKER_USER" PrimaryGroupID "$id"
  dscl . -create "/Users/$BROKER_USER" UserShell /usr/bin/false
  dscl . -create "/Users/$BROKER_USER" NFSHomeDirectory /var/empty
  dscl . -create "/Users/$BROKER_USER" IsHidden 1
  dscl . -create "/Users/$BROKER_USER" Password '*'
  id="$(free_id 200)" || fail "no free group id between 200 and 400"
  dseditgroup -o create -i "$id" "$ACCESS_GROUP"
  dseditgroup -o edit -a "$BROKER_USER" -t user "$ACCESS_GROUP"
  dseditgroup -o edit -a "$user" -t user "$ACCESS_GROUP"
fi

# 8. Directories.
own() { # owner:group mode directory...
  local owner="$1" mode="$2"
  shift 2
  mkdir -p "$@"
  chown "$owner" "$@"
  chmod "$mode" "$@" # after chown, which can clear setgid
}
own "root:$root_group" 0755 "$BASE" "$BASE/lib" "$SCRIPTS" "$DATA" "$VENV" "$BW"
own "$BROKER_USER:$BROKER_USER" 0700 "$STATE" "$APPDATA"
own "$BROKER_USER:$ACCESS_GROUP" 2750 "$(dirname "$BROKER_SOCKET")"
own "$user:$ACCESS_GROUP" 2750 "$(dirname "$TAB_SOCKET")"

# 9. The broker's code.
install -m 0644 "$here"/scripts/*.py "$SCRIPTS/"
for name in cdp_client cdp_input tab_lookup; do
  install -m 0644 "$here/../playwright/scripts/$name.py" "$SCRIPTS/$name.py"
done
install -m 0644 "$here/data/public_suffix_list.dat" "$DATA/public_suffix_list.dat"
ca_args=()
if [ -n "$ca_cert" ]; then
  install -m 0644 "$ca_cert" "$BASE/lib/ca.pem"
  ca_args=(--ca-cert "$BASE/lib/ca.pem")
fi

# 10. Its dependencies, which will run beside the master password: the whole of
# both trees is locked by hash, and nothing in them runs while root installs it.
python3 -m venv "$VENV"
"$VENV/bin/pip" install --no-cache-dir --require-hashes --only-binary :all: \
  -r "$here/broker-requirements.txt"
install -m 0644 "$here/bw-cli/package.json" "$here/bw-cli/package-lock.json" "$BW/"
npm ci --prefix "$BW" --ignore-scripts --no-audit --no-fund

# 11. The credentials, where only the broker reads them.
install -o "$BROKER_USER" -g "$BROKER_USER" -m 0600 "$tmp/credentials.json" \
  "$CREDENTIALS"
rm -rf "$tmp"

service_path="$(dirname "$node_path"):/usr/bin:/bin"
as_broker() { # a broker script, as the broker
  local script="$1"
  shift
  sudo -u "$BROKER_USER" env PATH="$service_path" HOME="$APPDATA" \
    "$VENV/bin/python" -B "$SCRIPTS/$script" "$@"
}

# 12. Log in once, and look at what chief would be handed.
checked=0
as_broker bw_install.py check-vault --credentials "$CREDENTIALS" --bw "$BW_BIN" \
  --server-url "$server_url" --appdata "$APPDATA" \
  ${ca_args[@]+"${ca_args[@]}"} || checked=$?
case "$checked" in
  0) ;;
  3)
    printf 'Type yes to continue anyway: ' >/dev/tty
    read -r answer </dev/tty
    [ "$answer" = yes ] || fail "stopped"
    ;;
  *) fail "the vault check failed" ;;
esac

# 13. The service.
extra=(${ca_args[@]+"${ca_args[@]}"})
if [ -n "$collection" ]; then
  extra+=(--collection "$collection")
fi
py service --platform "$platform" --chief-uid "$chief_uid" \
  --server-url "$server_url" \
  --path "$service_path" ${extra[@]+"${extra[@]}"} >"$SERVICE_FILE"
chmod 0644 "$SERVICE_FILE"
if [ "$platform" = linux ]; then
  systemctl daemon-reload
  systemctl enable --now "$SYSTEMD_UNIT"
  logs="journalctl -u ${SYSTEMD_UNIT%.service}"
else
  logs="$STATE/broker.log"
  : >"$logs"
  chown "$BROKER_USER:$BROKER_USER" "$logs"
  chmod 0600 "$logs"
  launchctl bootstrap system "$SERVICE_FILE"
fi

# 14. It listens, or says why not.
for _ in $(seq 30); do
  [ -S "$BROKER_SOCKET" ] && break
  sleep 1
done
[ -S "$BROKER_SOCKET" ] || fail "the broker did not start; see: $logs"

# 15. What chief's installer reads.
printf 'CHIEF_USER=%q\n' "$user" >"$INSTALL_ENV"
chmod 0644 "$INSTALL_ENV"

# 16.
cat <<EOF

The broker is running. Next:
  1. Restart chief's service (or reboot) so $user joins the $ACCESS_GROUP group.
  2. Then tell chief to run its install.sh.
EOF
