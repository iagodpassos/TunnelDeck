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
