<p align="center">
  <img src="packaging/icon/tunneldeck.svg" width="128" alt="TunnelDeck's icon">
</p>

<h1 align="center">TunnelDeck</h1>

<p align="center">
  <b>Your VPNs, side by side.</b><br>
  A menu bar and tray app for macOS and Linux that connects OpenVPN,
  FortiGate SSL VPN, IPsec, Cisco Secure Access and SonicWall SSL VPN at
  the same time, each with only its own networks and domains.
</p>

<p align="center">
  <a href="https://github.com/iagodpassos/TunnelDeck/actions/workflows/ci.yml"><img
    alt="CI" src="https://github.com/iagodpassos/TunnelDeck/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/iagodpassos/TunnelDeck/releases/latest"><img
    alt="Latest release" src="https://img.shields.io/github/v/release/iagodpassos/TunnelDeck"></a>
  <img alt="macOS 14.4 or later, and Linux"
    src="https://img.shields.io/badge/platform-macOS%2014.4%2B%20%7C%20Linux-lightgrey">
  <a href="LICENSE"><img alt="License: source available"
    src="https://img.shields.io/badge/license-source%20available-blue"></a>
  <a href="https://github.com/iagodpassos/TunnelDeck/stargazers"><img alt="GitHub stars"
    src="https://img.shields.io/github/stars/iagodpassos/TunnelDeck?style=flat"></a>
</p>

<p align="center">
  <a href="https://github.com/iagodpassos/TunnelDeck/releases/latest"><img
    alt="Download for macOS"
    src="https://img.shields.io/badge/Download-macOS-1f1f22?style=for-the-badge&logo=apple&logoColor=white"></a>
  <a href="#linux"><img alt="Get it for Linux"
    src="https://img.shields.io/badge/Get%20it-Linux-1f1f22?style=for-the-badge&logo=linux&logoColor=white"></a>
  <a href="https://buymeacoffee.com/iagodpassos"><img alt="Buy me a coffee"
    src="https://img.shields.io/badge/Buy%20me%20a%20coffee-ffdd00?style=for-the-badge&logo=buymeacoffee&logoColor=black"></a>
</p>

<p align="center">
  <sub>TunnelDeck is made by one person. If it saves you time,
  <a href="https://buymeacoffee.com/iagodpassos">a coffee</a>, a
  <a href="https://github.com/iagodpassos/TunnelDeck/stargazers">star</a>
  or a <a href="#license">license</a> keeps it going.</sub>
</p>

![TunnelDeck's window, with a Cisco Secure Access connection chosen, and its
quick panel opened from the menu bar](docs/images/readme-hero.png)

## What it does

<img align="right" width="300" src="docs/images/readme-connect.png"
alt="The quick panel: a connection is switched on, connects and shows how
long it has been up">

It is for people who need several VPNs, often at the same time: one for
each client, office or lab.

- **Several at once**: each connection gets only its own networks, and a
  network that two of them have stays with the one that was up first.
  Addresses that must stay on the local network (the DNS server at home, a
  printer) stay there.
- **Split DNS**: each connection's name servers only answer for its own
  domains, and never become the system's.
- **One click, or none**: from the menu bar, the window or the command line;
  in the hours you choose, a connection that drops is connected again.
- **Sign-ins that need you**: one-time codes are typed in the window, with
  the time left; Cisco Secure Access signs in through your identity
  provider's page, filled in for you, and shows the number to approve on
  your phone.
- **Credentials out of the profiles**: read from a 1Password item, once per
  connection, or kept on the computer, in the macOS keychain or, on Linux,
  in GNOME Keyring, KWallet or a file locked with a master password.
- **Nothing left behind**: routes and DNS settings are recorded before each
  change and undone on disconnection, also after a crash; leftovers are
  reported, and those that are TunnelDeck's own are cleaned.
- **Tunnels outlive the app**: a service runs them, so quitting or updating
  the app leaves them up.
- **A history you can show**: when each connection came up, for how long and
  how it ended, month by month, kept by the service for as long as you
  choose (or not at all).

In English and Brazilian Portuguese, by the system's language, and in its
light or dark appearance.

<br clear="right">

## Supported VPNs

| VPN | Runs | Signs in with |
| --- | --- | --- |
| OpenVPN (WatchGuard's too) | `openvpn` | username and password |
| FortiGate SSL VPN | `openconnect` | username and password, realm, a one-time code typed in (no FortiToken push yet); the gateway's certificate can be pinned |
| IPsec with a pre-shared key: IKEv1 aggressive mode with XAuth, or IKEv2 with EAP-MSCHAPv2 | strongSwan | username and password; a one-time code (IKEv1) on macOS, with a patched strongSwan |
| Cisco Secure Access (SAML) | `openconnect` | the identity provider's page (tried with Microsoft Entra ID), filled in from the credentials, with push approval |
| SonicWall SSL VPN (what NetExtender and Mobile Connect connect to) | TunnelDeck itself, with the system's `pppd` | username, password and domain, and the code of an authenticator app (typed, or read from 1Password); the gateway's certificate can be pinned |

For the first four, TunnelDeck implements no VPN protocol: it drives these
open source clients, installed from Homebrew or your distribution, the way
you would by hand, and takes care of what they would otherwise change on
their own (routes, DNS, scripts). It also shows the VPNs started by other
means.

A FortiGate's SSL VPN goes through openconnect's support for it. Of what
openconnect leaves out: the DNS domains the gateway names for the tunnel
are not passed on (name them in the connection, or follow the gateway's
default domain), a FortiToken push cannot be asked for (the code is typed),
and, going by its source, the 9.12 that Debian 13 has may not pass a realm
on to FortiOS 7.4 or later.

SonicWall's SSL VPN has no open source client to drive, so the service
carries that tunnel itself. Its protocol is not documented: what TunnelDeck
speaks was learned from open source clients and tried with one real gateway
(a firewall's SSL VPN, with an authenticator app, on macOS), and may stop
working with a new firmware. SMA 1000 appliances (Connect Tunnel) and the
Global VPN Client's IPsec are other protocols, which it does not speak.

It is used every day on macOS with real gateways of the first four kinds,
which were also tried with real gateways on Debian 13, on GNOME and Plasma.

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/images/readme-routes.png"
      alt="The Routes tab of an OpenVPN connection"><br>
      <sub>Only the networks the profile lists go through the tunnel; what
      else the server offered is shown, and left out.</sub></td>
    <td width="50%"><img src="docs/images/readme-code-dark.png"
      alt="A FortiGate connection asking for a one-time code, in dark mode"><br>
      <sub>A one-time code, typed in the window, with the time left.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/readme-new.png"
      alt="A new connection: drop a file, or pick the program you were told to install"><br>
      <sub>A new connection, one question at a time: drop the file you
      were sent, or pick the program.</sub></td>
    <td><img src="docs/images/readme-settings.png"
      alt="Settings: 1Password, the passwords on this computer, the menu bar icon"><br>
      <sub>Settings: 1Password, or the passwords kept on this computer.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/readme-keep-up.png"
      alt="A connection that dropped, being connected again"><br>
      <sub>Kept connected: in its hours, a connection that drops comes back
      on its own.</sub></td>
    <td><img src="docs/images/readme-diagnostics-pt-dark.png"
      alt="Diagnostics in Brazilian Portuguese, in dark mode"><br>
      <sub>Diagnostics: the service, the VPN clients and what was left
      behind (here in Brazilian Portuguese).</sub></td>
  </tr>
</table>

## Install

### macOS

macOS 14.4 or later, on Apple silicon or Intel.

1. Download the dmg from the
   [latest release](https://github.com/iagodpassos/TunnelDeck/releases/latest),
   or use Homebrew: `brew install --cask iagodpassos/tap/tunneldeck`.
2. Install the VPN clients your connections use, for instance with
   `brew install openvpn openconnect strongswan`, and the
   [1Password CLI](https://developer.1password.com/docs/cli/) if your
   credentials are there.
3. Open TunnelDeck and choose **Install…**: its service asks for an
   administrator's password, and again, with **Update…**, after each update.

### Linux

- **Debian 13 and Ubuntu 24.04**: download the `.deb` for your architecture
  from the
  [latest release](https://github.com/iagodpassos/TunnelDeck/releases/latest),
  then `sudo apt install ./tunneldeck_*.deb`.
- **Arch Linux**: from the AUR, `yay -S tunneldeck`.

Then open TunnelDeck from the applications menu and choose **Install…**; the
password is asked through polkit. Split DNS needs systemd-resolved. On GNOME
the icon needs the AppIndicator extension (Ubuntu has it); without it,
TunnelDeck opens its window instead. The packages for the IPsec connections
are in [docs/building.md](docs/building.md#vpn-clients-on-linux).

### From source

See [docs/building.md](docs/building.md). A person may build TunnelDeck and
use it for free ([License](#license)).

## Why TunnelDeck

VPN vendors' clients each speak one protocol, and many expect to be the only
VPN on the computer: they may take over the system's DNS, route more than
their networks, or leave settings behind when they quit. If your work takes
a VPN for each client or site, that becomes a drawer of apps and shell
scripts, and a careful order to start them in.

TunnelDeck puts them in one place, keeps each connection to its own networks
and domains, and checks that nothing is left behind.

## How it works

```mermaid
flowchart LR
    app["TunnelDeck<br/>menu bar and window"]
    ctl["tunneldeckctl"]
    svc["tunneldeckd<br/>the service, as root"]
    clients["openvpn · openconnect<br/>strongSwan"]
    net["routes and split DNS"]
    app -- "typed requests" --> svc
    ctl -- "typed requests" --> svc
    svc --> clients
    svc --> net
```

Changing routes and DNS takes root, so a small service does it, and runs the
VPN clients; the app and `tunneldeckctl` ask it over a Unix socket that only
the user it was installed for can use. Passwords are read by the app, as
you, and reach the clients without being written to disk.

## Privacy

- No account and no telemetry: TunnelDeck never calls home.
- Its only network traffic is the VPN clients (for SonicWall, the service
  itself) talking to your gateways and, for Cisco Secure Access, the
  sign-in page of your identity provider. The 1Password CLI, if you use
  it, talks to 1Password.
- Looking for a new version is off until you turn it on in the settings.
  Then, once a day, the app asks GitHub for the latest release, with nothing
  about you or your connections in the question, and shows a strip when
  there is one. Nothing is downloaded or installed by itself.
- Licenses are checked offline, on the computer.
- Profiles hold no passwords, and logs never show them.
- The history of your connections stays on the computer, and can be
  switched off or erased.

## Security, in short

The full model, with what it does not protect against, is in
[docs/security.md](docs/security.md). In short:

- **Only the user it was installed for**, through the app or
  `tunneldeckctl` (on macOS, checked by the hash of their code signature; on
  Linux, by their paths, which only root can change), can talk to the
  service, and it takes only typed requests, every field checked again:
  never configuration text, command lines or paths.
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

## FAQ

<details>
<summary><b>I was only given a file, or an address and a password. Is
that enough?</b></summary>

Yes. **New Connection** asks one question at a time: drop the `.ovpn` you
were sent (or open it from the Finder), or pick the program you were told
to install and type the address, the user name and the password. The
password goes to the keychain; with 1Password turned on, the connection
can read them from an item of a vault instead. If the VPN program is not
on the computer yet, TunnelDeck says which one and opens the Terminal with
the command that installs it. **Set Up Manually…** is the form with every field.
</details>

<details>
<summary><b>Which networks go through the VPN, if I list none?</b></summary>

A connection made by **New Connection** is automatic: it takes the
networks, and the DNS for its domains, that the server offers. When the
server asks for all the traffic, all of it goes through the tunnel, but the
local network; IPv6 is not carried, so what your network reaches over IPv6
stays outside. A connection can also be set to send everything, or only the
networks you list, whatever the server says. See
[what a server may ask for](docs/security.md#what-a-server-may-ask-for).
</details>

<details>
<summary><b>Is it free?</b></summary>

Built from source, by a person, yes, also for their work. Official builds
open connections for 60 days, then with a license: US$ 10 for a person,
[on Buy Me a Coffee](https://buymeacoffee.com/iagodpassos/e/609620), with a
year of new versions, and the versions that came out in that year licensed
for good. Organizations pay a seat for each person who uses it. A license
never takes a tunnel down.
</details>

<details>
<summary><b>How many connections can be up at once?</b></summary>

Up to 16, of any kinds. The IPsec ones share one strongSwan, which needs the
system's IKE ports to itself: they log in one after the other, and two that
use the same user name with different passwords (or the same identity with
different pre-shared keys) cannot be up together.
</details>

<details>
<summary><b>What if two connections have the same network?</b></summary>

Both connect. A network that is exactly the same in the two (192.168.0.0/24
in both, say) stays with the one that was up first; the other one works for
the rest of its networks and shows a warning that names the connection the
network stayed with. To reach it through the other one, disconnect the first
and connect the other one again. A network inside a broader one (a /24
inside another connection's /16) is no clash: the narrower one wins for its
own addresses.
</details>

<details>
<summary><b>What happens to the tunnels when I quit or update the app?</b></summary>

They stay up: the service runs them, and the app shows them again when it
opens. An update of the service takes over the running tunnels without
dropping them.
</details>

<details>
<summary><b>Will my <code>.ovpn</code> file work?</b></summary>

Most will. It is checked against the directives TunnelDeck knows and written
again before `openvpn` sees it: what TunnelDeck does itself (routes, DNS,
credentials, logging) is left out and shown, and a directive it does not
know, or one that would run a program, is refused, with its line.
Certificates and keys go inline in the file (`<ca>`…`</ca>`), since no other
file is read; encrypted private keys are not supported yet.

With 1Password, the configuration lives in the item too, as a file attached
to it: **Store in 1Password…**, in the connection's settings, puts it there
(with the certificates and keys beside it inline), and each connection reads
it from the item. No copy stays on the computer, and the file it came from
can be deleted. The item must have exactly one `.ovpn` attached.
</details>

<details>
<summary><b>Where are my passwords kept?</b></summary>

In 1Password, read when a connection starts, or on the computer: in the
macOS keychain, the session's keyring on Linux (GNOME Keyring, KWallet), or
a file encrypted with a master password. Never in the profiles.
</details>

<details>
<summary><b>Does it work with VPNs I start some other way?</b></summary>

It shows them, under Outside TunnelDeck, and leaves them alone. It will not
start strongSwan or openconnect while a copy started elsewhere runs.
</details>

<details>
<summary><b>Windows?</b></summary>

Not for now: TunnelDeck runs on macOS and Linux.
</details>

## Command line

```sh
tunneldeckctl status                 # service, profiles and what is connected
tunneldeckctl connect acme           # connect, typing a one-time code if asked
                                     # (Cisco: through the app, opened if needed)
tunneldeckctl disconnect acme
tunneldeckctl doctor                 # are the VPN clients installed?
tunneldeckctl update                 # is there a newer TunnelDeck? (asks GitHub)
tunneldeckctl fetch acme             # which credential fields are filled (never their values)
tunneldeckctl secret acme            # save the password of a profile kept on this computer
tunneldeckctl audit                  # leftovers of dead sessions
tunneldeckctl clean                  # remove those that are TunnelDeck's own
tunneldeckctl history --days 30      # when each connection was up, and how it ended
tunneldeckctl snapshot save before   # then connect and disconnect something...
tunneldeckctl snapshot diff before   # ...and see whether anything was left behind
tunneldeckctl license status         # evaluation or license, and until when
```

`tunneldeckctl --help` lists the rest.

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
