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
# the tunnels outlive the service: end them and undo their routes and DNS
if [ -x "/Library/PrivilegedHelperTools/$LABEL" ]; then
  "/Library/PrivilegedHelperTools/$LABEL" --stop-all || true
fi
rm -rf /var/run/tunneldeck/state
rm -f "/Library/LaunchDaemons/$LABEL.plist"
rm -f "/Library/PrivilegedHelperTools/$LABEL"
rm -f "/Library/Application Support/TunnelDeck/service.json"
# the service's copies of openvpn and the others
rm -rf "/Library/Application Support/TunnelDeck/tools" "/Library/Application Support/TunnelDeck/tools.new" \
  "/Library/Application Support/TunnelDeck/tools.old"
rm -f /Library/Logs/TunnelDeck/*.log /Library/Logs/TunnelDeck/*.log.1
rm -f /var/run/tunneldeck/tunneldeckd.sock
# only if nothing else is in them: the history of the connections stays
rmdir "/Library/Application Support/TunnelDeck" /Library/Logs/TunnelDeck /var/run/tunneldeck 2> /dev/null || true
echo "TunnelDeck service removed"
