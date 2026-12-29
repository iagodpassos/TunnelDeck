# Building TunnelDeck

You need Rust 1.88+, CMake 3.22+, Ninja and Qt 6.4+ with Qt SVG (on macOS,
Qt 6.12 and macOS 14.4+). The Cisco sign-in page needs Qt WebEngine on Linux
(`qt6-webengine-dev` on Debian and Ubuntu); without it the app builds
without Cisco.

```sh
cargo test --workspace

cmake -S . -B build -G Ninja -DCMAKE_PREFIX_PATH=/path/to/Qt
cmake --build build
ctest --test-dir build --output-on-failure
```

## How the source is laid out

| Part | Language | Runs as | What it does |
| --- | --- | --- | --- |
| `app/` | C++/Qt 6 | user | the window, the tray icon and its quick panel, the sign-in page |
| `crates/tunneldeck-client` | Rust | user | profiles, credentials, connection to the service; linked into the app |
| `crates/tunneldeckctl` | Rust | user | command line companion |
| `crates/tunneldeckd` | Rust | root | the service: runs the VPN clients and manages routes and DNS |
| `crates/tunneldeck-sys` | Rust | both | what depends on the operating system |
| `crates/tunneldeck-core` | Rust | both | models, validation, parsers and decisions, without side effects |

The app and the service talk over a Unix socket ([ipc.md](ipc.md)); what
the service trusts and why is in [security.md](security.md).

## macOS

`QT_PREFIX=/path/to/Qt packaging/macos/make_app.sh` builds a
self-contained, universal `dist/TunnelDeck.app` (`ARCHS=arm64` for Apple
silicon only; Intel needs `rustup target add x86_64-apple-darwin`). The app
offers to install the service; `Contents/Resources/uninstall-helper.sh`, run
with `sudo`, removes it.

The release, `packaging/macos/make_dmg.sh`, signs the app with the Developer
ID in the keychain and builds the dmg; with `TUNNELDECK_NOTARY_ITEM` naming a
1Password item with the Apple ID and an app-specific password, Apple
notarizes both.

The VPN clients come from Homebrew: `brew install openvpn openfortivpn
openconnect strongswan`, only those your connections use. The service runs
copies of its own of them, made when it is installed: after `brew upgrade`,
Install Again (in Diagnostics) has it use the new ones. A gateway that asks
for a one-time code over IPsec needs a strongSwan patched to pass it on.

## Linux

`sudo cmake --install build` puts the app (`tunneldeck`), `tunneldeckctl`,
the service with its installer (in `libexec/tunneldeck`), the systemd unit,
the desktop file and the icon in place, under `/usr/local` by default. The
installed app offers to install the service, asking for the password through
polkit; `libexec/tunneldeck/uninstall-service`, run with `sudo`, removes it.
Split DNS needs systemd-resolved: without it the routes still go in, and the
app warns that the client's names do not resolve.

### VPN clients on Linux

They come from the distribution. On Debian and Ubuntu: `openvpn`,
`openfortivpn`, `openconnect` and, for IPsec, `strongswan-charon` with
`strongswan-swanctl` (its VICI plugin), `libcharon-extauth-plugins` (XAuth and
EAP-MSCHAPv2) and `libcharon-extra-plugins` (Unity and EAP identities). The service runs a charon of its own
and refuses IPsec while another runs: `strongswan-starter` and
`strongswan.service` are not needed and should stay stopped
(`sudo systemctl mask strongswan-starter`).

A gateway that asks for a one-time code over IPsec needs a patched
strongSwan, for now on macOS only: on Linux such a connection fails, saying
so. Arch's and Fedora's strongSwan come without the XAuth plugin the IPsec
connections need (`xauth-generic`): there it has to be rebuilt with
`--enable-xauth-generic`.

### Packages for Linux

- **Debian and Ubuntu**: a `.deb` made by CPack, on the system it is for:
  `cmake -S . -B build-deb -G Ninja -DCMAKE_BUILD_TYPE=Release
  -DCMAKE_INSTALL_PREFIX=/usr -DBUILD_TESTING=OFF`, `cmake --build build-deb`,
  then `cpack -G DEB` in `build-deb`. It recommends openvpn, openfortivpn,
  openconnect, ppp and Qt's translations, and only suggests the IPsec packages
  (which bring `strongswan-starter`) and systemd-resolved (installing it while
  the system runs may leave it without DNS until a restart).
- **Arch**: `packaging/linux/arch/PKGBUILD`, for the AUR.

Once the app has installed the service, the packages keep it current: an
update of TunnelDeck, or a VPN client installed, updated or removed later,
has the service find the clients again and restart, for the same user and
with the tunnels up (`install-service --refresh`). Removing the package
stops the service and its connections.

## Working on the service

To work on the service without installing it, run `tunneldeckd --dev` and
point the tools at its socket: `tunneldeckctl status --socket PATH`, or
`TUNNELDECK_SOCKET=PATH` for a debug build of the app.

## The license check

Official builds open new connections during a 60-day evaluation, then with a
license; a license never takes a connection down. `-DTUNNELDECK_LICENSING=OFF`
(`LICENSING=OFF` for `make_app.sh`) builds without the check. How it works,
and how licenses are issued: [licensing.md](licensing.md).

## The pictures in the README

They are drawn by the app's own tests, from the synthetic connections in
`app/tests/showcase.json`:
`TD_SHOTS=/some/folder build/app/tests/tst_app readmeShots`, then the
`readme-*.png` files go to `docs/images`. The same run draws
`social-preview.png`, the picture GitHub shows for links to the repository
(uploaded by hand in its settings).
