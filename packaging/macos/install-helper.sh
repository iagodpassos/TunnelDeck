#!/bin/bash
# Installs or updates the TunnelDeck service, for the user at the console.
# It is run as root by the app, or by hand:
#   sudo /Applications/TunnelDeck.app/Contents/Resources/install-helper.sh
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022

LABEL=io.github.iagodpassos.tunneldeck.daemon
HELPER="/Library/PrivilegedHelperTools/$LABEL"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
CONFIG_DIR="/Library/Application Support/TunnelDeck"
LOG_DIR=/Library/Logs/TunnelDeck

fail() {
  echo "install-helper: $*" >&2
  exit 1
}

[ "$(id -u)" -eq 0 ] || fail "must run as root"
RESOURCES="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
CONTENTS="$(dirname "$RESOURCES")"
APP="$(dirname "$CONTENTS")"

USER_ID="$(stat -f %u /dev/console)"
[ "$USER_ID" -ge 500 ] || fail "nobody is logged in at the console"

codesign --verify --strict "$APP" || fail "the app's signature is broken: $APP"

# The code directory hash of each architecture in a program; the service
# only answers processes running exactly these.
cdhashes() {
  local arch
  for arch in arm64 x86_64; do
    { codesign -d -vvv -a "$arch" "$1" 2>&1 || true; } | sed -n 's/^CDHash=\([0-9a-f]\{40\}\)$/\1/p'
  done
}

# Puts a file in place in one step, so that it is never half written, and
# without the extended attributes `install` copies: the files of an app
# dragged from a downloaded dmg carry the quarantine mark, and launchd
# refuses a plist that has it.
place() { # source destination mode
  local temp="$2.new"
  rm -f "$temp"
  install -o root -g wheel -m "$3" "$1" "$temp"
  xattr -c "$temp"
  mv -f "$temp" "$2"
}

clients=""
for program in TunnelDeck tunneldeckctl; do
  hashes="$(cdhashes "$CONTENTS/MacOS/$program" | sort -u)"
  [ -n "$hashes" ] || fail "$program is not signed"
  for hash in $hashes; do
    clients="${clients:+$clients, }\"$hash\""
  done
done

install -d -o root -g wheel -m 755 "$CONFIG_DIR" "$LOG_DIR"
[ -d /Library/PrivilegedHelperTools ] ||
  install -d -o root -g wheel -m 1755 /Library/PrivilegedHelperTools

place "$CONTENTS/MacOS/tunneldeckd" "$HELPER" 755

# The programs the service will run, copied with every library they load
# into a folder only root can write, and the hash of each file: what
# Homebrew changes later stays out until the next installation (see
# docs/security.md). Run from the service's copy only root can write.
tools="$("$HELPER" --install-tools)" || fail "could not copy the tools"

config="$(mktemp /var/root/tunneldeck.XXXXXX)"
trap 'rm -f "$config"' EXIT
printf '{"allowed_uid": %s, "clients": [%s], "tools": %s}\n' "$USER_ID" "$clients" "$tools" > "$config"

place "$config" "$CONFIG_DIR/service.json" 644
place "$RESOURCES/$LABEL.plist" "$PLIST" 644

if launchctl print "system/$LABEL" > /dev/null 2>&1; then
  launchctl bootout "system/$LABEL" || true
  # it returns before the service is gone, and loading it again would fail
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    launchctl print "system/$LABEL" > /dev/null 2>&1 || break
    sleep 0.5
  done
fi
launchctl enable "system/$LABEL"
launchctl bootstrap system "$PLIST"
echo "TunnelDeck service installed for user $USER_ID"
