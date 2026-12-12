# TunnelDeck

A tray app that brings VPN connections of different kinds together: it
connects, disconnects and shows the state of each one, driving the command
line clients you already have installed (`openvpn`, `openfortivpn`,
`openconnect` and strongSwan) instead of implementing any VPN protocol.

![The window: the connections on the left, the routes and DNS of the one
chosen on the right](docs/images/readme-window.png)

<img align="right" width="300" src="docs/images/readme-panel.png"
alt="The quick panel, opened from the icon in the menu bar">

It is meant for people who need several VPNs, often at the same time:

- **Split tunneling**: each connection only gets its own networks, and is
  refused if they collide with another one's. Addresses that must stay on
  the local network (the DNS server at home, a printer) stay there.
- **Split DNS**: each connection's name servers only answer for its own
  domains, and never become the system's.
- **Credentials stay out of the profiles**: each connection reads them from
  a 1Password item, once per connection, or keeps them on the computer, with
  the passwords in the macOS keychain (on Linux, GNOME Keyring, KWallet or a
  file encrypted with a master password).
- **Sign-ins that need you**: one-time codes are typed in the window, and
  Cisco Secure Access signs in through its identity provider's page, filled
  in by the app.
- **Kept connected**: in the hours you choose, a connection that drops is
  connected again.
- **Nothing left behind**: routes and DNS settings are recorded before each
  change and undone on disconnection, also after a crash; leftovers of dead
  sessions are reported, and those that are TunnelDeck's own are cleaned.

The app speaks English and Brazilian Portuguese, by the system's language,
and follows its light or dark appearance.

<br clear="right">

![A one-time code asked for in the window, in dark
mode](docs/images/readme-window-code-dark.png)

## Status

On macOS (14.4 or later; built for Apple silicon and Intel) it connects OpenVPN
(WatchGuard included), FortiGate SSL VPN, IPsec (IKEv1 with a pre-shared key
and XAuth) and Cisco Secure Access (SAML) through its service, and is used
every day with real gateways of all four kinds. It also shows the VPNs
started by other means.

On Linux the app runs on GNOME and Plasma, and the service, installed as a
systemd unit, connects the same four, tried with real gateways on Debian 13:
routes and interfaces over netlink, split DNS through systemd-resolved, an
XFRM interface of its own for IPsec, and the Cisco sign-in page on Qt
WebEngine. It is packaged for Arch Linux and, as a `.deb`, for Debian 13 and
Ubuntu 24.04 ([Packages for Linux](#packages-for-linux)).

## How it works

| Part | Language | Runs as | What it does |
| --- | --- | --- | --- |
| `app/` | C++/Qt 6 | user | the window, the tray icon and its quick panel, the sign-in page |
| `crates/tunneldeck-client` | Rust | user | profiles, credentials, connection to the service; linked into the app |
| `crates/tunneldeckctl` | Rust | user | command line companion |
| `crates/tunneldeckd` | Rust | root | the service: runs the VPN clients and manages routes and DNS |
| `crates/tunneldeck-sys` | Rust | both | what depends on the operating system |
| `crates/tunneldeck-core` | Rust | both | models, validation, parsers and decisions, without side effects |

The app and the service talk over a Unix socket ([docs/ipc.md](docs/ipc.md)).

## Security, in short

Changing routes and DNS takes root, so the service runs as root. The full
model, with what it does not protect against, is in
[docs/security.md](docs/security.md). In short:

- **Only the user it was installed for**, through the app or
  `tunneldeckctl` (on macOS, checked by the hash of their code signature; on
  Linux, by their paths, which only root can change),
  can talk to the service, and it takes only typed requests, every field
  checked again: never configuration text, command lines or paths.
- **The service is not a way to root.** It writes each VPN client's
  configuration itself, from an allowlist (no `up` scripts, plugins or
  files named by the client), runs root-owned copies of the clients and of
  the libraries they load, checked against their hashes (on Linux, the
  distribution's, which only root can change), and never runs a script from
  the user's folders.
- **Secrets stay in memory**: they go from 1Password or the keychain to the
  service over the socket, and from there to the VPN client through its
  standard input or its management socket, never a file or a command line.
  They are not printed in logs or error messages.
- **What it cannot stop**: a malicious program running as the same user can
  ask the service for what the app can (connect and disconnect VPNs), but
  not run anything as root. Official builds for macOS are signed with a
  Developer ID and notarized by Apple, and macOS keeps other programs from
  changing them in /Applications. A copy built from source is signed ad hoc:
  whoever can write to its bundle can change it, and its installer, which
  asks for an administrator's password, runs from it.

Please report vulnerabilities privately, through GitHub's private
vulnerability reporting on the repository.

## Building

You need Rust 1.88+, CMake 3.22+, Ninja and Qt 6.4+ with Qt SVG (on macOS,
Qt 6.12 and macOS 14.4+).

```sh
cargo test --workspace

cmake -S . -B build -G Ninja -DCMAKE_PREFIX_PATH=/path/to/Qt
cmake --build build
ctest --test-dir build --output-on-failure
```

On macOS, `QT_PREFIX=/path/to/Qt packaging/macos/make_app.sh` builds a
self-contained, universal `dist/TunnelDeck.app` (`ARCHS=arm64` for Apple
silicon only; Intel needs `rustup target add x86_64-apple-darwin`). The app
offers to install the service; `Contents/Resources/uninstall-helper.sh`, run
with `sudo`, removes it. The release, `packaging/macos/make_dmg.sh`, signs the
app with the Developer ID in the keychain and builds the dmg; with
`TUNNELDECK_NOTARY_ITEM` naming a 1Password item with the Apple ID and an
app-specific password, Apple notarizes both.

On Linux, `sudo cmake --install build` puts the app (`tunneldeck`),
`tunneldeckctl`, the service with its installer (in `libexec/tunneldeck`), the
systemd unit, the desktop file and the icon in place, under `/usr/local` by
default. The installed app offers to install the service, asking for the
password through polkit; `libexec/tunneldeck/uninstall-service`, run with
`sudo`, removes it. Split DNS needs systemd-resolved: without it the routes
still go in, and the app warns that the client's names do not resolve.

The VPN clients come from the distribution. On Debian and Ubuntu: `openvpn`,
`openfortivpn`, `openconnect` and, for IPsec, `strongswan-charon` with
`strongswan-swanctl` (its VICI plugin), `libcharon-extauth-plugins` (XAuth)
and `libcharon-extra-plugins` (Unity). The service runs a charon of its own
and refuses IPsec while another runs: `strongswan-starter` and
`strongswan.service` are not needed and should stay stopped
(`sudo systemctl mask strongswan-starter`). The Cisco
sign-in page needs Qt WebEngine (`qt6-webengine-dev` to build); without it
the app builds without Cisco. A gateway that asks for a one-time code over
IPsec needs a patched strongSwan, for now on macOS only: on Linux such a
connection fails, saying so. Arch's and Fedora's strongSwan come without
the XAuth plugin the IPsec connections need (`xauth-generic`): there it has
to be rebuilt with `--enable-xauth-generic`.

### Packages for Linux

- **Debian and Ubuntu**: a `.deb` made by CPack, on the system it is for:
  `cmake -S . -B build-deb -G Ninja -DCMAKE_BUILD_TYPE=Release
  -DCMAKE_INSTALL_PREFIX=/usr -DBUILD_TESTING=OFF`, `cmake --build build-deb`,
  then `cpack -G DEB` in `build-deb`. It recommends openvpn, openfortivpn,
  openconnect and Qt's translations, and only suggests the IPsec packages
  (which bring `strongswan-starter`) and systemd-resolved (installing it while
  the system runs may leave it without DNS until a restart).
- **Arch**: `packaging/linux/arch/PKGBUILD`, for the AUR.

Once the app has installed the service, the packages keep it current: an
update of TunnelDeck, or a VPN client installed, updated or removed later,
has the service find the clients again and restart, for the same user and
with the tunnels up (`install-service --refresh`). Removing the package
stops the service and its connections.

To work on the service without installing it, run `tunneldeckd --dev` and
point the tools at its socket: `tunneldeckctl status --socket PATH`, or
`TUNNELDECK_SOCKET=PATH` for a debug build of the app.

### The license check

Official builds open new connections during a 60-day evaluation, then with a
license; a license never takes a connection down. `-DTUNNELDECK_LICENSING=OFF`
(`LICENSING=OFF` for `make_app.sh`) builds without the check. How it works,
and how licenses are issued: [docs/licensing.md](docs/licensing.md).

## Command line

```sh
tunneldeckctl doctor                 # are the VPN clients installed?
tunneldeckctl import ~/bin/vpn       # profiles from shell wrappers (add --write to save)
tunneldeckctl status                 # service, profiles and what is connected
tunneldeckctl connect acme           # connect, typing a one-time code if asked
                                     # (Cisco: through the app, opened if needed)
tunneldeckctl sessions               # the service's connections in detail
tunneldeckctl disconnect acme
tunneldeckctl fetch acme             # which credential fields are filled (never their values)
tunneldeckctl secret acme            # save the password of a profile kept on this computer
tunneldeckctl audit                  # leftovers of dead sessions
tunneldeckctl clean                  # remove those that are TunnelDeck's own
tunneldeckctl snapshot save before   # then connect and disconnect something...
tunneldeckctl snapshot diff before   # ...and see whether anything was left behind
tunneldeckctl license status         # evaluation or license, and until when
tunneldeckctl license install FILE   # add a license (- reads it from the standard input)
```

## License

Source available, not open source: under the [TunnelDeck License](LICENSE),
a person may build TunnelDeck and use it for free, also for their work, and an
organization pays a seat for each person who uses it; official builds need a
license after a 60-day evaluation. A license for a person is
[bought on Buy Me a Coffee](https://buymeacoffee.com/iagodpassos/e/609620) and
arrives by e-mail. Contributions come in under 0BSD, each commit signed off
([CONTRIBUTING.md](CONTRIBUTING.md)). The VPN clients are separate programs
under their own licenses. The third-party code in the builds, with its licenses,
is listed in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
