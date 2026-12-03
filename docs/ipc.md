# Messages

## Between the clients and the service

The service listens on a Unix stream socket:

- macOS: `/var/run/tunneldeck/tunneldeckd.sock`
- Linux: `/run/tunneldeck/tunneldeckd.sock`

A frame is a 4-byte big-endian length (1 byte to 1 MiB) followed by that many
bytes of JSON. The client sends requests and the service answers each one, in
order, with the same `id`. The types are in `tunneldeck-core/src/ipc.rs`.

```json
{"id": 1, "request": {"op": "hello", "protocol": 1, "client": "tunneldeck-client 0.1.0"}}
{"id": 1, "response": {"result": "hello", "protocol": 1, "version": "0.1.0", "authorized": true}}

{"id": 2, "request": {"op": "status"}}
{"id": 2, "response": {"result": "status", "version": "0.1.0", "pid": 123, "uptime_secs": 60, "dev": false}}
```

| Error | When |
| --- | --- |
| `unauthorized` | the program is not registered with the service; it may only say `hello` |
| `protocol_mismatch` | no `hello` yet, or one with another protocol version |
| `bad_request` | the frame is malformed; it is sent with `id` 0 and the connection is closed |

Unknown requests and unknown fields are malformed. A connection must say
`hello` within 5 seconds, and is closed after 5 idle minutes.

## Between the Rust library and the app

`td_state_json()` (`tunneldeck-client/include/tunneldeck.h`) returns
everything the app shows. [app/tests/state.json](../app/tests/state.json) is
a complete example: it is checked by the tests of both sides, and
`UPDATE_FIXTURES=1 cargo test -p tunneldeck-client` regenerates it.

- `service.state`: `running`, `not_running`, `outdated`, `unauthorized` or
  `failed`; the last two, and `not_running`, may carry a `reason` or `version`.
- `profiles`: the primary first, then by name. `state` is `disconnected` or
  `external` (connected by something other than TunnelDeck).
- `unmatched`: running VPNs that no profile accounts for.
- `dirt`: leftovers of dead sessions. Connecting on top of the `blocking`
  ones is likely to misbehave.
- `problems`: what could not be read. The rest is valid, but a list that is
  empty may only be so because of them.

### The SAML login

A Cisco profile logs in in four calls:

1. `td_saml_begin(profile_id, &login)` reads the credentials from 1Password
   and asks the gateway how to log in. It answers
   `{"ok": true, "id", "name", "login_url", "final_url", "token_cookie",
   "error_cookie", "idp_hosts", "user_agent", "username", "has_password",
   "credentials_problem"}` or `{"ok": false, "error"}`. Without credentials
   the login still goes on; `credentials_problem` says why the page will not
   be filled in.
2. `td_saml_password(login)` returns the password, to be released with
   `td_secret_free`, which wipes it. It never travels inside the JSON.
3. The browser loads `login_url` until the gateway sets `token_cookie` (or
   `error_cookie`) for the host of `final_url`.
4. `td_saml_finish(login, token)` trades the token for the session and saves
   it for `openconnect --cookie-on-stdin`. It answers `{"ok": true, "host",
   "fingerprint", "user_agent", "version", "message", "file"}` or
   `{"ok": false, "error"}`. The file holds the same fields as
   `openconnect-saml --authenticate json` (`host`, `cookie`, `fingerprint`),
   plus `useragent` and `version`. `td_saml_cancel(login)` abandons a login
   instead.
