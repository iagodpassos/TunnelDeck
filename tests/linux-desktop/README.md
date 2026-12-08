# Desktop tests on Linux (Plasma)

The app driven end to end on a real Plasma 6 session on Wayland, as a person
would: real clicks and keys through KWin's fake input, the widgets found
through accessibility (AT-SPI), the windows through KWin's scripting, and
what shows checked on screenshots. Nothing connects: the scenarios cover the
tray icon, the quick panel, the window, the settings, the passwords file, the
session's keyring, the color scheme and the notifications.

The app runs with its own configuration (synthetic connections, a passwords
file with a test master password) and in Brazilian Portuguese, the words the
scenarios look for. What the run changes in the session it puts back: a
TunnelDeck already running is stopped and started again at the end, the tray
clicks in `preferences.ini` are restored, accessibility is turned off again if
it was off, and the color scheme goes dark for a moment. In the keyring it
only writes, and then deletes, the test connection's item.

## What it needs

Debian 13 package names:

```sh
sudo apt install python3-gi gir1.2-atspi-2.0 gir1.2-secret-1 gir1.2-gdkpixbuf-2.0 \
  kde-spectacle libkf6config-bin libwayland-dev libwayland-bin plasma-wayland-protocols pkg-config
```

- the app built in `build/` at the top of this checkout (`TUNNELDECK_BUILD`
  points elsewhere), with the tests (`tst_app` shows the notifications);
- a Plasma 6 session on Wayland with a tray, a light color scheme and a
  notification server, with the screen unlocked: a locked screen shows
  nothing, and the run stops at the start.

## Running

```sh
tests/linux-desktop/build.sh          # once: td-input, and KWin's leave for it
tests/linux-desktop/run.sh            # every scenario
tests/linux-desktop/run.sh keyring    # or some of them, by name
```

`run.sh` works from a terminal in the session and from an ssh login to the
same user. Each scenario prints its checks; the screenshots and the app's
output go to `tests/linux-desktop/run/`.

`td-input` gets KWin's fake input because its `.desktop` file, which
`build.sh` writes to `~/.local/share/applications/`, asks for it
(`X-KDE-Wayland-Interfaces=org_kde_kwin_fake_input`).
