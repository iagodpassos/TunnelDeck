#!/bin/bash
# Removes the TunnelDeck service. Profiles, which belong to the user, stay.
#   sudo /Applications/TunnelDeck.app/Contents/Resources/uninstall-helper.sh
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

LABEL=io.github.iagodpassos.tunneldeck.daemon

[ "$(id -u)" -eq 0 ] || {
  echo "uninstall-helper: must run as root" >&2
  exit 1
}

launchctl bootout "system/$LABEL" 2> /dev/null || true
rm -f "/Library/LaunchDaemons/$LABEL.plist"
rm -f "/Library/PrivilegedHelperTools/$LABEL"
rm -f "/Library/Application Support/TunnelDeck/service.json"
rm -f /Library/Logs/TunnelDeck/service.log
rm -f /var/run/tunneldeck/tunneldeckd.sock
# only if nothing else is in them
rmdir "/Library/Application Support/TunnelDeck" /Library/Logs/TunnelDeck /var/run/tunneldeck 2> /dev/null || true
echo "TunnelDeck service removed"
