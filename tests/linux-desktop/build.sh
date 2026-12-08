#!/bin/sh
# builds td-input and lets KWin give it the fake input
set -e
cd "$(dirname "$0")"
xml=/usr/share/plasma-wayland-protocols/fake-input.xml
wayland-scanner client-header "$xml" fake-input-client-protocol.h
wayland-scanner private-code "$xml" fake-input-protocol.c
cc -O2 -Wall -o td-input td-input.c fake-input-protocol.c $(pkg-config --cflags --libs wayland-client)
mkdir -p ~/.local/share/applications
cat > ~/.local/share/applications/td-input.desktop <<DESKTOP
[Desktop Entry]
Type=Application
Name=TunnelDeck test input
Exec=$PWD/td-input
NoDisplay=true
X-KDE-Wayland-Interfaces=org_kde_kwin_fake_input
DESKTOP
kbuildsycoca6 --noincremental > /dev/null 2>&1 || true
echo built
