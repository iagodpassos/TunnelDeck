# The license check

Official builds of TunnelDeck open new connections during a 60-day
evaluation, and after it with a license that covers them. Past both, they
still disconnect, clean up and keep whatever is up: a license never takes a
tunnel down. The service checks nothing; the check is in the library the app
and `tunneldeckctl` share (`crates/tunneldeck-client/src/license`), before a
connection is asked for and before the Cisco sign-in page opens.

## Building without it

The check is a build option, on by default:

- CMake: `-DTUNNELDECK_LICENSING=OFF`;
- the macOS package: `LICENSING=OFF packaging/macos/make_app.sh`;
- the Arch recipe: `TUNNELDECK_LICENSING=OFF makepkg`;
- Cargo: `--no-default-features` for `tunneldeck-client` and `tunneldeckctl`.

Off, none of it is compiled in: the app says the copy was compiled with
licensing turned off, and `tunneldeckctl license status` says none is
needed. Who may use such a copy is up to the [license](../LICENSE)
(sections 3 and 5.3): a person for their own use, their work included, and an
organization that pays a seat for everyone who uses it on its behalf.
Package recipes that others install from keep it on (section 2.3).

## What a copy goes through

| State | When | New connections |
| --- | --- | --- |
| `trial` | the first 60 days on this computer, for this user, counted from the first time the app or the CLI looked | yes |
| `licensed` | a license covers this version | yes |
| `grace` | the license's updates ended before this version's line came out: 30 days, with a notice | yes |
| `required` | the evaluation is over and no license covers it (`reason`: `trial_over`), or the 30 days are (`not_covered`) | no |
| `self_built` | compiled without the check | yes |

A license covers, for good, every version whose line (x.y) came out by the
day its updates end (`updates_until`): renewing is for newer versions, never
to keep using one already covered. The day the line came out is built in
(`LINE` and `LINE_RELEASED` in `license/mod.rs`); a fix release (x.y.z)
keeps its line's day. When the evaluation and the 30 days overlap, the one
that ends later counts.

The first day of use and the start of the 30 days are kept in
`license-state.json`, in the user's data folder.

## The license

A license is one line of text:

```
TD1-<payload>.<signature>
```

Both parts are base64url without padding. Spaces and line breaks are
ignored, so a license that an e-mail wrapped still works. The payload is
JSON:

```json
{"v": 1, "kid": "k1", "id": "TD-20270110-AB12CD", "kind": "individual",
 "name": "Ana Example", "email": "ana@example.com", "org": null, "seats": 1,
 "issued": "2027-01-10", "updates_until": "2028-01-10"}
```

`kind` is `individual` (one seat, no organization) or `organization` (`org`
required, any number of seats). The signature is Ed25519, over
`TunnelDeck license 1\n` followed by the payload's bytes, with the private
key that `kid` names. The public keys are built in (`KEYS` in
`license/key.rs`): a new key is added there, and the old one stays for the
licenses it signed. Seats are not counted by the app; they are a matter of
the terms.

## Where it is kept

- this user's: `~/Library/Application Support/TunnelDeck/license` on macOS,
  `~/.config/tunneldeck/license` on Linux. Settings > License and
  `tunneldeckctl license install FILE` (or `-` for the standard input) check
  it and save it there, readable by the user only; `remove` takes it away;
- one for everyone on the computer, put there by an organization, for
  example through its device management:
  `/Library/Application Support/TunnelDeck/license` on macOS,
  `/etc/tunneldeck/license` on Linux. The app shows it but does not remove
  it, and removing the service leaves it in place.

When both are there, the one that covers this version wins, then the one
whose updates last longer. A file that cannot be read or does not check out
shows as a problem, unless the other one counts.

`td_state_json()` has it all under `license` (see [ipc.md](ipc.md)).

## Issuing licenses

`crates/tunneldeck-signer` is the author's tool, never shipped. The private
key lives in 1Password only: it is written to a file once, stored, and the
file deleted.

```sh
# a key pair: the private half to a new file (mode 0600), the line for KEYS to the output
cargo run -p tunneldeck-signer -- keygen --kid k1 --out k1.key
op document create k1.key --title "TunnelDeck license key k1" --vault VAULT && rm k1.key

# a license, the private key read from 1Password through a pipe
op document get "TunnelDeck license key k1" --vault VAULT \
  | cargo run -p tunneldeck-signer -- sign --key - --kind individual \
      --name "Ana Example" --email ana@example.com > ana.lic

cargo run -p tunneldeck-signer -- show ana.lic
```

`sign` makes up the license's number and gives a year of updates unless
told otherwise (`--id`, `--issued`, `--updates-until`; `--kind organization
--org NAME --seats N` for an organization). It checks what it signed with
the key's public half and, when `kid` is one of `KEYS`, against the built-in
one.

Sales are issued by a separate program of the author's, with a key of its
own, `k2`. It runs `tunneldeck-signer sign --kid k2`, so the format has a
single implementation, and its private key is kept only where it runs and in
1Password. A key of its own keeps a breach of that machine to the licenses
it signed: a later build can drop `k2` and leave every other key alone.

## On each release

A new line (x.y.0) updates `LINE` and `LINE_RELEASED` to its version and the
day it comes out; a test fails until `LINE` matches the crate's version. A
fix release (x.y.z) changes neither.
