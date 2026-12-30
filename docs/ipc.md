# Messages

## Between the clients and the service

The service listens on a Unix stream socket:

- macOS: `/var/run/tunneldeck/tunneldeckd.sock`
- Linux: `/run/tunneldeck/tunneldeckd.sock`

A frame is a 4-byte big-endian length (1 byte to 1 MiB) followed by that many
bytes of JSON. The client sends requests and the service answers each one, in
order, with the same `id`. The types are in `tunneldeck-core/src/ipc.rs`.

```json
{"id": 1, "request": {"op": "hello", "protocol": 8, "client": "tunneldeck-client 0.1.0"}}
{"id": 1, "response": {"result": "hello", "protocol": 8, "version": "0.1.0", "authorized": true}}

{"id": 2, "request": {"op": "status"}}
{"id": 2, "response": {"result": "status", "version": "0.1.0", "pid": 123, "uptime_secs": 60, "dev": false}}
```

Protocol 2 adds the connections. `connect` answers at once, with `accepted`
or an error; how the connection goes is in `sessions`, which clients ask for
as often as they show it. The client reads the credentials and the `.ovpn`
and sends their contents: the service opens no file and runs no command on a
client's behalf, and checks everything again (see `docs/security.md`).

```json
{"id": 3, "request": {"op": "connect", "profile": "acme", "name": "Acme",
  "routing": {"routes": ["10.50.0.0/16"], "exclude": [], "dns_servers": [],
              "dns_domains": ["corp.example"], "always_local": ["192.168.1.10"]},
  "stack": {"kind": "openvpn", "config": "client\ndev tun\n...", "username": "ana", "password": "..."}}}
{"id": 3, "response": {"result": "accepted"}}

{"id": 4, "request": {"op": "sessions"}}
{"id": 4, "response": {"result": "sessions", "sessions": [{"id": "acme", "name": "Acme", "stack": "openvpn",
  "state": "connected", "since": 1764700000, "iface": "utun9",
  "routes": ["10.50.0.0/16", "10.60.0.53/32"], "dns_domains": ["corp.example"], "discovery": false,
  "pushed": {"routes": ["10.50.0.0/16"], "dns": ["10.60.0.53"], "domains": ["corp.example"], "redirect_gateway": false},
  "warnings": [], "dropped": [{"line": 12, "directive": "route", "reason": "routing"}]}]}}

{"id": 5, "request": {"op": "disconnect", "profile": "acme"}}
{"id": 5, "response": {"result": "accepted"}}
```

Protocol 3 adds FortiGate SSL and one-time codes. The client sends the
gateway and the credentials; the service makes openconnect's command line
from them (it wrote openfortivpn's configuration from the same request,
while it ran that program). When the gateway asks for a code, the session
waits in `needs_code` until `until`, and `answer` gives it:

```json
{"id": 6, "request": {"op": "connect", "profile": "beta", "name": "Beta", "routing": {"routes": ["10.70.0.0/16"]},
  "stack": {"kind": "forti", "gateway": {"host": "vpn.example.com", "port": 10443, "realm": "staff",
            "trusted_certs": ["0123...cdef"]}, "username": "ana", "password": "..."}}}
{"id": 7, "request": {"op": "answer", "profile": "beta", "code": "123456"}}
{"id": 7, "response": {"result": "accepted"}}
```

Protocol 4 adds IPsec: IKEv1 in aggressive mode with a pre-shared key and
XAuth, as FortiGate does it. The service runs a charon of its own and loads
the connection and the secrets into it over VICI; nothing reaches charon as
text. `subnets` are the remote traffic selectors; the routes still decide
what goes in. `host_backup` is tried when `host` does not answer. Proposals
end in `!` to keep to them; without it charon's defaults follow. A one-time
code, when the gateway asks for one, is answered as in protocol 3.

```json
{"id": 8, "request": {"op": "connect", "profile": "gamma", "name": "Gamma", "routing": {"routes": ["10.80.0.0/16"]},
  "stack": {"kind": "ipsec", "gateway": {"host": "vpn.example.com", "host_backup": "192.0.2.10", "local_id": "BRANCH",
            "subnets": ["10.80.0.0/16"], "ike": "aes256-sha256-modp2048", "esp": "aes256-sha1-modp2048!"},
            "username": "ana", "password": "...", "psk": "..."}}}
```

Protocol 5 adds Cisco Secure Access through openconnect, with the session a
SAML login got: the client does the login (as the user) and sends the
gateway's URL, its certificate's pin, the client it was told to be and the
cookie. The service runs no login. A session the gateway stops taking after
it was up ends in `expired`, which a new login brings back, as does one the
gateway ends at the time limit of its login ("Max time exceeded"); one it
refuses from the start ends in `failed`.

```json
{"id": 9, "request": {"op": "connect", "profile": "delta", "name": "Delta", "routing": {"routes": ["10.90.0.0/16"]},
  "stack": {"kind": "cisco", "gateway": {"url": "https://vpn.example.com/corp",
            "fingerprint": "pin-sha256:...", "user_agent": "AnyConnect Darwin_i386 4.7.00136", "version": "4.7.00136"},
            "cookie": "..."}}}
```

Protocol 6 adds `clean`, which removes what dead sessions of the service
left behind, as far as it finds it itself: the DNS entries of its own
(`tunneldeck-<id>`) that no session and no journal holds. What other
programs left is never touched. `uptime_secs` counts by the wall clock from
then on, so the time the Mac sleeps is in it.

```json
{"id": 10, "request": {"op": "clean"}}
{"id": 10, "response": {"result": "cleaned", "removed": ["DNS entry tunneldeck-ghost"]}}
```

Protocol 7 adds `watch`, so that a client hears of a change as it happens,
also one it did not ask for (a connection made by another client, one that
dropped). The service counts the changes clients can see in `sessions`: a
session coming or going, or its state, interface, routes, DNS domains,
warnings or what the server offered changing. It answers `watch` once the
count is not `since` (at once, if it is not already), or after 25 seconds
without a change, with the count then. The client reads `sessions` and
watches again from that count, on a connection of its own, as the wait
holds it up. The count starts at 0 with the service.

```json
{"id": 11, "request": {"op": "watch", "since": 0}}
{"id": 11, "response": {"result": "changed", "changes": 4}}
```

Protocol 8 adds IKEv2 to IPsec: `"ike_version": 2` in its `gateway` (1 when
it is not there). The gateway proves itself with the pre-shared key, before
anything of the user's is sent, and the user logs in with EAP-MSCHAPv2
instead of XAuth. The profile has the same `ike_version`, beside `ike` and
`esp`.

Protocol 11 adds SonicWall's SSL VPN, whose tunnel the service carries
itself (see [security.md](security.md#the-sonicwall-tunnel)):

```json
{"id": 15, "request": {"type": "connect", "profile": "gama", "name": "Gama",
  "routing": {"follow": true},
  "stack": {"type": "sonicwall", "gateway": {"host": "vpn.example.com",
    "port": 4433, "domain": "LocalDomain", "trusted_certs": []},
    "username": "ana", "password": "...", "code": "123456"}}}
```

- `trusted_certs` are SHA-256 digests of certificates to accept besides the
  ones the system trusts, as for FortiGate; a certificate that is neither
  fails with the same words, and its digest.
- `code` is optional: the authenticator's code of the moment, when the
  client has it already (an item of 1Password with a one-time password
  field). It answers the gateway's first request; if the gateway turns it
  down, or there is none, the session waits in `needs_code`.
- `needs_code` gains two optional members: `kind` (`totp` when the code is
  an authenticator app's; not there for any other) and `prompt`, the
  gateway's own request, on one line. A code the gateway turns down is
  asked for again, with what the gateway said of it as the `prompt`, three
  codes at most.

Protocol 9 adds the history of the connections, which the service writes
down (see [security.md](security.md#the-history-of-the-connections)):

```json
{"id": 12, "request": {"type": "history", "from": 1798761600, "to": 1801439999}}
{"id": 12, "response": {"result": "history", "records": [{
  "session": "acme-1798800000-3", "profile": "acme", "name": "Acme",
  "stack": "openvpn", "began": 1798800000, "connected": 1798800012,
  "ended": 1798810000, "end": "user", "gateway": "vpn.example.com",
  "address": "10.8.0.2", "iface": "utun9", "routes": 2,
  "drops": [{"at": 1798803000, "back": 1798803040, "reason": "connection lost"}],
  "connected_secs": 9948}],
  "marks": [{"mark": "recording", "at": 1798790000, "enabled": true}]}}
{"id": 13, "request": {"type": "history_settings", "keep_months": 6}}
{"id": 13, "response": {"result": "history_settings", "enabled": true, "keep_months": 6}}
{"id": 14, "request": {"type": "history_clear"}}
```

- `history` answers with the connections that were up, or tried, at some
  point of `from`..=`to` (seconds since the epoch), the newest 1500 at most
  (`truncated` says when some were left out). `connected` is not there for
  an attempt that never came up, `ended` and `end` for a connection that
  still lasts. `end` is `user`, `dropped`, `expired`, `failed`, `refused`
  or `stopped` (the service or the computer stopped with it up), with the
  reason in `detail` when there is one. `connected_secs` leaves the drops
  out.
- `marks` are what happened to the history itself: `recording` (switched on
  or off) and `cleared`.
- `history_settings` changes what it is given (`enabled`, `keep_months`: 0
  keeps for ever, 120 at most) and answers how it stands; with neither it
  only reads. A connection that was being written down goes on to its end
  after the history is switched off.
- `history_clear` erases it, but for the connections still up.

- `routes` empty is discovery: the tunnel comes up and nothing is applied,
  so that `pushed` shows what the server offers.
- `follow` (protocol 10, default false) takes the server's word instead:
  the networks applied are the ones it offers, and so are the DNS servers
  and domains the request does not give. `routes` must be empty. The offer
  is held to what a request may ask: a network broader than /8 is left
  out, as are those past the 256th, and DNS servers with no domain are
  not used. Each of those is a warning of the session. A server that asks
  for all the traffic gets it, as with `all_traffic`. A profile asks for
  it with `"routing": "automatic"`, and then the `routes` of its
  credentials are not read.
- `all_traffic` (protocol 10, default false) sends everything through the
  tunnel: the routes 0.0.0.0/1 and 128.0.0.0/1, which leave the default
  route as it is and lose to the local network and to the networks of
  other connections; a route of its own through the physical gateway for
  the server, when it is reached by the default route; and the tunnel's
  DNS servers for every name (the entry has `"all": true`). Only one
  connection has it at a time: the second keeps its networks and gets a
  warning. When the server's address cannot be told, nothing of it is
  applied, with a warning. IPv6 is not carried: what the physical network
  reaches over IPv6 still goes outside the tunnel. A profile asks for it
  with `"routing": "all"`.
- `dns_servers` empty takes the ones the server pushes; for Cisco,
  `dns_domains` empty takes its domains too.
- `dns_match_only` (default false) keeps the domains out of the system's
  search list: only names in them go to the tunnel's DNS, a short name
  never does. The app sets it for Cisco profiles.
- `state` is `starting`, `connecting` (with `step`, openvpn's name for it,
  or the closest one for other stacks; `QUEUE` while an IPsec session waits
  for another's login to finish), `connected`, `reconnecting` (with
  `reason`), `needs_code` (with `until`, in seconds since the epoch, and
  from protocol 11 `kind` and `prompt` when they are known),
  `disconnecting`, `failed` or `expired` (both with `reason`). A failed or
  expired session stays listed until `disconnect` dismisses it or a new
  `connect` replaces it. The app dismisses one 12 hours after it failed,
  unless it keeps trying it in its hours.
- `refused` (only when true) marks a failure that is the gateway refusing
  the username, password or code: trying again as it is would only be
  refused again, and some gateways lock the account or the address after a
  few.
- `warnings` are what could not be put in place (an exact network another
  interface has, no gateway to keep a local host on, a step the system
  refused); the rest still is.

| Error | When |
| --- | --- |
| `unauthorized` | the program is not registered with the service; it may only say `hello` |
| `protocol_mismatch` | no `hello` yet, or one with another protocol version |
| `bad_request` | the frame is malformed; it is sent with `id` 0 and the connection is closed |
| `busy` | the profile is already connected or disconnecting, or 16 already are |
| `not_found` | nothing to disconnect or answer |
| `refused` | the configuration or routing would not be safe or valid, credentials are missing, or no code is awaited |
| `unavailable` | the tunnel's program is not trusted, or changed since it was, or another of its kind runs (charon, openconnect) |

Unknown requests and unknown fields are malformed. A connection must say
`hello` within 5 seconds, and is closed after 5 idle minutes.

## Between the Rust library and the app

`td_state_json()` (`tunneldeck-client/include/tunneldeck.h`) returns
everything the app shows. [app/tests/state.json](../app/tests/state.json) is
a complete example: it is checked by the tests of both sides, and
`UPDATE_FIXTURES=1 cargo test -p tunneldeck-client` regenerates it.

- `service.state`: `running`, `not_running`, `outdated`, `unauthorized` or
  `failed`; the last two, and `not_running`, may carry a `reason` or `version`.
- `profiles`: the primary first, then by name. `state` is `disconnected`,
  `external` (connected by something other than TunnelDeck) or `managed` (a
  connection of the service, in any state: `session` has it as `sessions`
  returns it, and `warnings` its warnings written for people, with the name
  of the connection behind an interface when a network stayed with it).
- `unmatched`: running VPNs that no profile accounts for.
- `dirt`: leftovers of dead sessions. Connecting on top of the `blocking`
  ones is likely to misbehave. Those with a `remedy` are TunnelDeck's to
  remove: `service` (a DNS entry of its own) or `remove_file` (a temporary
  configuration with a password, the user's). `td_clean()` looks again and
  removes them, and answers `{"ok": true, "removed": [...], "failed": [...]}`,
  written for people.
- `tools` (from `td_tools_json()`): each program the connections run, where
  Homebrew or the system has it and its version, and `service`: what the
  installed service runs in its place (`copy`, its `version`, and `current`,
  false when Homebrew has another one now).
- `problems`: what could not be read. The rest is valid, but a list that is
  empty may only be so because of them.
- `license`: where this copy stands with its license (see
  [licensing.md](licensing.md)). `state` is `self_built`, `trial`,
  `licensed`, `grace` or `required`; `until` is the last day of the
  evaluation or of the 30 days, with `days_left`; `reason`, for `required`,
  is `trial_over` or `not_covered`. `license`, when there is one: `id`,
  `kind`, `name`, `email`, `org`, `seats`, `updates_until`,
  `updates_ended`, `covers` (this version) and `system` (installed for the
  whole computer). `problem` is a license file that could not be used, for
  people; `line_released` and `buy_url` come with it.

`td_connect(id)` reads the profile's credentials (one call to 1Password,
which may ask for approval, or the keychain) and, for OpenVPN, its
configuration (the file attached to the item, which is one more call to
1Password, or the `.ovpn` a profile kept on this computer names), and hands
them to the service (a Cisco profile connects through its SAML login,
below); `td_disconnect(id)` ends a connection or dismisses a
failed one; `td_answer(id, code)` gives a connection in `needs_code` its
one-time code. All block, `td_connect` for minutes if 1Password waits for the
user, and answer `{"ok": true}` or `{"ok": false, "error": "..."}`. How the
connection goes then shows in `td_state_json()`.

A connection the license does not allow fails before anything is read,
the reason for people in `error`. `td_license_install(text)` checks a
license and saves it as this user's; `td_license_remove()` takes this
user's away. Both answer the new `license` object with `"ok": true` in it,
or `{"ok": false, "error": "..."}`.

`td_watch(since)` is `watch`: it blocks until the service's connections
change from `since` (0 the first time), or for about half a minute, and
answers `{"ok": true, "changes": n}`. The app calls it in a loop on a
thread of its own and reads the state each time `n` is new; it still reads
it every 10 seconds, for what the service does not see (VPNs of other
programs, leftovers).

The fields a profile's credentials may have, by stack (in a 1Password item,
matched by label, then by id; a profile's `aliases` may name them otherwise):

| Stack | Fields |
| --- | --- |
| OpenVPN | `username`, `password`; the configuration is not a field: it is the one `.ovpn` (or `.conf`) file attached to the item, and a profile kept on this computer names a file in its `ovpn_file` instead |
| FortiGate SSL | `host`, `port` (443 when empty), `username`, `password`, `trusted_cert` (SHA-256 digests of certificates to accept when the system does not trust the gateway's), `realm` |
| IPsec | `host`, `host_backup` (tried when `host` does not answer), `username`, `password`, `psk`, `local_id` (the identity to show first, when it is not the username), `subnet` (the networks behind the gateway); the proposals are the profile's `ike` and `esp`, and the IKE version its `ike_version` |
| Cisco | `username`, `password` (to fill in the login page) |
| All | `routes`, `routes_exclude`, `dns_servers`, `dns_domain`: lists, separated by spaces or commas; no `routes` is discovery, unless the profile's `routing` is `automatic`; for Cisco, no `dns_domain` takes the gateway's domains |

### Where the credentials are

A profile's `credential` is a 1Password item or, kept on this computer, the
fields above but the secrets:

```json
"credential": {"source": "1password", "vault": "Work", "item": "VPN Acme", "account": "acme"}
"credential": {"source": "local", "fields": {"host": "vpn.example.com", "username": "alice"}}
```

`password` and `psk` are never among the `fields`: the library refuses them.
They go to the macOS keychain, to the Secret Service on Linux (GNOME
Keyring, KWallet) or, when the settings say `"secrets": "file"`, to a file
encrypted with a master password (see `docs/security.md`), one entry per
profile and field. A profile kept here is tried at once when it is saved, as
a connection would read it, and refused by the name of the field at fault.

The settings' `onepassword` turns the 1Password integration on or off; left
out, it is on when some profile uses it. `td_settings_json()` gives the
outcome as `onepassword_on`, and `secrets`: where they are (`kind`:
`keychain`, `keyring` or `file`; for the file, `file`: `missing`, `locked`
or `open`) and which are kept (`stored`: profile id to field names, never a
value).

- `td_profile_secrets_put(id, json)` saves a saved profile's secrets, given
  as `{"password": "...", "psk": null}`: null or an empty one removes it.
- `td_vault_create(password)`, `td_vault_unlock(password)`,
  `td_vault_change(password)` and `td_vault_lock()` make, open, give another
  master password to, or close the passwords file. It stays open in the
  process that opened it, until it ends.

A failure because the file needs its master password carries `"vault":
"locked"` (or `"missing"`, not made yet): the app asks for it, then tries
again. Removing a profile removes its secrets; so does moving it to
1Password.

### The SAML login

A Cisco profile connects in four calls:

1. `td_saml_begin(profile_id, &login)` checks that the service answers,
   reads the profile's credentials (the account and the routes) and
   asks the gateway how to log in. It answers
   `{"ok": true, "id", "name", "login_url", "final_url", "token_cookie",
   "error_cookie", "idp_hosts", "user_agent", "username", "has_password"}`
   or `{"ok": false, "error"}`.
2. `td_saml_password(login)` returns the password, to be released with
   `td_secret_free`, which wipes it. It never travels inside the JSON.
3. The browser loads `login_url` until the gateway sets `token_cookie` (or
   `error_cookie`) for the host of `final_url`.
4. `td_saml_finish(login, token)` trades the token for the session and
   hands it to the service (protocol 5's `cisco` stack). It answers
   `{"ok": true, "message"}` (what the gateway said, if anything) or
   `{"ok": false, "error"}`. `td_saml_cancel(login)` abandons a login
   instead.

The app keeps the login's window hidden until it needs the user: when the
page shows an error or a number to type on the phone, or when nothing moves
for 15 seconds while no approval is awaited. A session that ends in
`expired` is logged in again once, the same way, unless its profile has
hours to be kept up in (below).

## Between tunneldeckctl and the app

Only the app has the browser, so `tunneldeckctl connect` hands a Cisco
profile to the running app, which connects it as its Connect button would.
The app listens on a socket of its own, `$XDG_RUNTIME_DIR/tunneldeck-app.sock`
on Linux and `app.sock` in the app's data folder on macOS (or without a
runtime folder), given to the app by `td_app_link_path()`. The socket is the
user's alone (0600), and the app turns away a peer of another uid.

One request per connection, a line of JSON:

```json
{"request": "connect", "profile": "acme"}
```

The app answers with lines of JSON until `done`, then closes the
connection:

- `{"event": "stage", "text", "number", "needs_user"}` where the sign-in
  stands, in the app's words and language: the number to type on the
  phone, if any, and whether the app's window waits for the user;
- `{"event": "done", "error"}` the sign-in is over. With `error` empty the
  service has the connection (`tunneldeckctl` then follows it there), or,
  if the service has none, the user gave up the sign-in in the app.

A request asked before the app has read its state waits for it.
`tunneldeckctl` opens the app when nothing listens (the bundle it is in on
macOS, the `tunneldeck` beside it on Linux, in a desktop session); closing
`tunneldeckctl` stops only its telling: the app carries on.

### Keeping a connection up

A profile's `keep_up` gives the hours, in local time, in which the app
connects it again when it drops:

```json
"keep_up": {"from": "08:00", "to": "18:00", "days": [1, 2, 3, 4, 5], "connect_at_start": true}
```

`days` are the days the hours begin on, 1 for Monday to 7 for Sunday; hours
that end before they begin go past midnight, and the same time for both is
the whole day. A connection that drops (fails or expires after it was up)
is connected again up to three times: 5 seconds, then 1 minute, then 5
minutes after the drop or the attempt before failed; up for 15 minutes, the
count starts over. A failure marked `refused` ends the attempts at once, as
does a disconnection by the user, which leaves the connection alone until
the hours end. Without a network no attempt is made or counted.
`connect_at_start` connects it, too, when the hours begin or the app opens
within them. Only the app does this, while it runs: the service knows
nothing of the hours.
