# hole-punching-coordinator

A coordinator for TCP hole punching between peers behind NATs, as a Cloudflare Worker. Two
clients that want a direct TCP connection, each behind its own home router, meet here: the
coordinator tells each where the other is and when to start, and each then connects to the
other while listening, so that both NATs let the connection through (a TCP simultaneous open,
or one side's connect accepted by the other's listener). The coordinator never carries their
traffic.

It is generic: each *network* (a tag in the URL, `ecsn` for ECSN nodes) is apart from the
others, and a network's clients agree on how they name each other (their *slots*) and how they
check, once linked, that the other is the one they wanted. The coordinator only matches slots.

## Why STUN

A punch aims at the public address *and port* each NAT gave a client. A Worker sees a client's
address (`CF-Connecting-IP`) but not its port, which Cloudflare's edge does not pass on. So each
client asks a STUN server, over TCP, from the port it will punch from: the STUN server answers
the address and port it saw, and the client keeps that connection open while it punches, which
keeps its NAT's mapping. Behind a NAT that maps each internal endpoint to one public endpoint
whatever the destination (endpoint-independent mapping, most home routers), the peer's connects
then reach that port. Behind a symmetric NAT (carrier-grade NAT, mobile networks, some
corporate ones) they do not, and the punch fails.

By default the clients use Cloudflare's TURN service, which answers STUN bindings over TCP
without credentials: `turn.cloudflare.com:3478`, and `:80` for networks that let only the web
out. A client that cannot reach a STUN server reports no public endpoint; the coordinator then
assumes its NAT keeps its local port.

## The protocol

A client opens a WebSocket on `/v1/<network>` (`<network>`: 1 to 32 lowercase letters, digits,
`-` or `_`). Each message is one JSON object in a text message, its kind in `type`. The text
message `ping` is answered `pong`, to keep the connection (and its NAT mapping) alive; Cloudflare
closes a WebSocket idle for 100 s.

| `type` | from | fields |
|---|---|---|
| `welcome` | coordinator | `network`; `ip`, the client's address as seen; `stun`, the STUN servers (`host:port`, TCP) |
| `register` | client | `slots`: up to 16 slots (64 hex digits), replacing the connection's; `[]` unregisters |
| `registered` | coordinator | `slots`: how many the connection has |
| `rendezvous` | client | `id` (u32, echoed back), `slot`: asks for the client registered under it |
| `prepare` | coordinator | `session` (16 hex digits), `role` (`initiator` to the requester, `responder` to the registrant), `id` (the requester's), `slot` |
| `endpoint` | client | `session`, `public` (`ip:port` from STUN, or `null`), `local` (its own `ip:port` of that connection), `took` (ms between `prepare` and this) |
| `punch` | coordinator | `session`, `role`, `peer` (`ip:port`), `peer_local` (the peer's own `ip:port` when both share a public address, else `null`), `delay`, `window`, `local_phase` (ms) |
| `result` | client | `session`, `linked` (bool): logged |
| `fail` | coordinator | `id` and/or `session`, `reason`: `unknown-slot`, `own-slot`, `rate-limited`, `busy`, `no-endpoint`, `peer-gone` |
| `log` | client | `text`: lines of the client's own log, up to 2,000 bytes, logged under it |
| `error` | coordinator | `reason`; the coordinator then closes the connection |

The flow:

1. The registrant sends `register` with its slots. A registration lives as long as its
   connection; when two connections register a slot, the newer one has it.
2. The requester sends `rendezvous` for the registrant's slot.
3. The coordinator sends both `prepare`. Each opens a TCP connection to a STUN server from a new
   local port, asks it for its binding, keeps the connection open, and answers `endpoint`.
4. Once both have answered (within 5 s, or both get `fail` `no-endpoint`), the coordinator sends
   both `punch`. It reckons each side's round trip from `prepare` to `endpoint` less `took`, and
   gives each a `delay` so that both start when the later one can, plus 300 ms.
5. Each side waits `delay`, then for `window` ms connects from its STUN connection's port to
   `peer` again 250 ms after each failure, while listening on that port; with `peer_local`, it
   first tries `peer_local` for `local_phase` ms (two clients behind one router rarely reach
   each other through its public address). The first connection made either way is the link.
   What it carries, and how each side proves who it is, is the network's business.
6. Each side sends `result`.

Limits, per connection: 3 `register` then one every 10 s; 3 `rendezvous` then one every 20 s;
one session at a time; a slot is in a session at most once every 10 s; messages up to 4 KiB.
Over a limit the answer is `fail` `rate-limited`; a malformed message gets `error` and the
connection closes.

`GET /v1/<network>/stats` counts a network's connections, slots and sessions being prepared.

## The crates

| crate | what |
|---|---|
| `hpc-protocol` | the messages, their JSON, a STUN binding over TCP, a WebSocket client's handshake and framing; `no_std` with `alloc`, for boards too |
| `hpc-core` | the coordinator of a network apart from any runtime: events in, what to send, close, keep and log out; all its state in its connections, so a hibernating runtime rebuilds it |
| `hpc-worker` | the Cloudflare Worker: a Durable Object per network, its WebSockets hibernating with their connection's state attached, the keepalive answered without waking it, the sessions' timeouts its alarm |
| `hpc` | natively: `hpc serve` (the coordinator, for tests or a server of one's own), `hpc stun` (a STUN server over TCP), `hpc punch` (a client that punches through to a peer and exchanges a line with it) |

## Building and running

The flake's shell (`nix develop`, or direnv's `use flake`) has the Rust toolchain of
`rust-toolchain.toml` with the wasm32 target, `worker-build`, the `wasm-bindgen-cli` of the
version in `Cargo.lock`, and `wrangler`.

```sh
nix flake check                          # the native crates, built and tested
nix build                                # result/bin/hpc
wrangler dev                             # the Worker on http://localhost:8787
hpc stun --listen 127.0.0.1:3479 &
hpc punch --url ws://127.0.0.1:8787/v1/test --register $(printf 'ab%.0s' $(seq 32)) --stun 127.0.0.1:3479 &
hpc punch --url ws://127.0.0.1:8787/v1/test --rendezvous $(printf 'ab%.0s' $(seq 32)) --stun 127.0.0.1:3479
```

`hpc serve --listen 0.0.0.0:8080 --stun-listen 0.0.0.0:3478 --stun <public-host>:3478` runs the
same coordinator and a STUN server on a machine of one's own instead.

## Deploying

The CI (`.github/workflows/ci.yml`) checks every push and pull request, and deploys `main` with
`wrangler deploy` (which builds the Worker with `worker-build`). It needs, in the repository's
environment `cloudflare`, two secrets:

- `CLOUDFLARE_API_TOKEN`: a Cloudflare API token from the template *Edit Cloudflare Workers*;
- `CLOUDFLARE_ACCOUNT_ID`: the account's id.

The Worker then answers at `https://hole-punching-coordinator.<account>.workers.dev`, its
WebSockets at `wss://…/v1/<network>`. Durable Objects on SQLite storage are in Cloudflare's free
plan. A custom domain goes in `wrangler.toml` (`routes`). A client without TLS (a board) needs
the plain `ws://` scheme to reach it: on a custom domain, *Always Use HTTPS* must leave its path
alone.

The coordinator's log (who connected, the sessions, the clients' own `log` lines) is in the
Worker's logs: the dashboard's Workers Logs, or `wrangler tail`.

## License

GPL-3.0-or-later.
