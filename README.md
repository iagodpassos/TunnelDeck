# TunnelDeck

A tray app that brings VPN connections of different kinds together: it
connects, disconnects and shows the state of each one, driving the command
line clients you already have installed (`openvpn`, `openfortivpn`,
`openconnect` and strongSwan) instead of implementing any VPN protocol.

It is meant for people who need several VPNs, often at the same time:

- **Split tunneling**: each connection only gets its own networks, and is
  refused if they collide with another one's.
- **Split DNS**: each connection's name servers only answer for its own
  domains, and never become the system's.
- **Credentials stay where they are**: they are read from 1Password, once per
  connection, and never written to the profiles.
- **Nothing left behind**: routes and DNS settings are tracked, and leftovers
  of dead sessions are reported.

## Status

Early development: **it does not connect anything yet**. So far it imports
profiles, shows the VPNs started by other means, looks for leftovers, and
installs and talks to its service. On macOS it can also sign in to a Cisco
Secure Access profile in its own window and save the session for
`openconnect --cookie-on-stdin`. Coming next, in this order: OpenVPN,
FortiGate SSL VPN, IPsec (IKEv1 with XAuth) and Cisco Secure Access (SAML).
macOS comes first. Linux will follow: CI builds and tests the code there, but
most of what depends on the operating system is still missing.

## How it works

| Part | Language | Runs as | What it does |
| --- | --- | --- | --- |
| `app/` | C++/Qt 6 | user | tray menu and windows |
| `crates/tunneldeck-client` | Rust | user | profiles, credentials, connection to the service; linked into the app |
| `crates/tunneldeckctl` | Rust | user | command line companion |
| `crates/tunneldeckd` | Rust | root | the service: will run the VPN clients and manage routes and DNS |
| `crates/tunneldeck-sys` | Rust | both | what depends on the operating system |
| `crates/tunneldeck-core` | Rust | both | models, validation, parsers and decisions, without side effects |

The app and the service talk over a Unix socket ([docs/ipc.md](docs/ipc.md)).
What the service accepts, from whom, and what that does not protect against
is in [docs/security.md](docs/security.md).

## Building

You need Rust 1.88+, CMake 3.22+, Ninja and Qt 6.4+ (on macOS, Qt 6.12 and
macOS 14.4+).

```sh
cargo test --workspace

cmake -S . -B build -G Ninja -DCMAKE_PREFIX_PATH=/path/to/Qt
cmake --build build
ctest --test-dir build --output-on-failure
```

On macOS, `QT_PREFIX=/path/to/Qt packaging/macos/make_app.sh` builds a
self-contained `dist/TunnelDeck.app`. The app offers to install the service;
`Contents/Resources/uninstall-helper.sh`, run with `sudo`, removes it.

To work on the service without installing it, run `tunneldeckd --dev` and
point the tools at its socket: `tunneldeckctl status --socket PATH`, or
`TUNNELDECK_SOCKET=PATH` for a debug build of the app.

## Command line

```sh
tunneldeckctl doctor                 # are the VPN clients installed?
tunneldeckctl import ~/bin/vpn       # profiles from shell wrappers (add --write to save)
tunneldeckctl status                 # service, profiles and what is connected
tunneldeckctl audit                  # leftovers of dead sessions
tunneldeckctl snapshot save before   # then connect and disconnect something...
tunneldeckctl snapshot diff before   # ...and see whether anything was left behind
```

## License

[MIT](LICENSE). The VPN clients are separate programs under their own licenses.
