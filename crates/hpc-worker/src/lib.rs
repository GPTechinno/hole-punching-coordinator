//! The hole-punching coordinator as a Cloudflare Worker. The Worker sends `/v1/<network>` to
//! the Durable Object of that network (one per tag, named by it), which runs the network's
//! [`Coordinator`] over its clients' WebSockets.
//!
//! Only the networks of the `NETWORKS` variable are served, each with its owner's key, whose
//! signatures admit its clients, and the client keys it revoked. The coordinator's static key on
//! a network comes from the `NOISE_SECRET` secret when it is set ([`noise::network_secret`]),
//! or else is drawn once by the network's object and kept in its storage; `/v1/<network>/key`
//! gives its public half, which the clients trust.
//!
//! Before an upgrade reaches an object, the Worker refuses browsers (an `Origin` header) and
//! limits the upgrades of each address (the `UPGRADES` rate limit).
//!
//! The WebSockets hibernate: the object leaves memory while no event comes, and its sockets stay
//! open. Each socket is tagged with its connection's id and carries its connection's
//! [`Conn`](hpc_core::Conn) as its attachment, from which the object rebuilds the coordinator
//! when an event wakes it. The keepalive (`ping`) is answered `pong` by the runtime without
//! waking it. The handshakes' and sessions' timeouts are its alarm.
//!
//! A client's address is Cloudflare's `CF-Connecting-IP`. Its port, which Cloudflare does not
//! give, the client learns from a STUN server.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hpc_core::{Config, Conn, Coordinator, Out, Policy};
use hpc_protocol::msg::{from_hex, to_hex};
use hpc_protocol::{KEEPALIVE, KEEPALIVE_ANSWER, PATH, noise, valid_network};
use serde::{Deserialize, Serialize};
use worker::*;

/// The Durable Object namespace's binding.
const BINDING: &str = "NETWORK";
/// The rate limit of each address's upgrades.
const UPGRADES: &str = "UPGRADES";
/// Where an object keeps the static secret it drew.
const STORED_SECRET: &str = "noise-secret";
/// Milliseconds between two wakes of a network with connections and nothing to time.
const RECHECK_EVERY: u64 = 3_600_000;

const ABOUT: &str = "A hole-punching coordinator: the clients of a network connect a WebSocket \
to /v1/<network>, and authenticate with Noise IK to its key, /v1/<network>/key. \
https://github.com/GPTechinno/hole-punching-coordinator\n";

/// What a request's path asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ask {
    Connect,
    Key,
    Stats,
}

/// The network and what is asked of it, of a path `/v1/<network>[/key|/stats]`.
fn route(path: &str) -> Option<(&str, Ask)> {
    let rest = path.strip_prefix(PATH)?;
    let (tag, tail) = rest.split_once('/').unwrap_or((rest, ""));
    if !valid_network(tag) {
        return None;
    }
    let ask = match tail {
        "" => Ask::Connect,
        "key" => Ask::Key,
        "stats" => Ask::Stats,
        _ => return None,
    };
    Some((tag, ask))
}

/// A network of `NETWORKS`.
#[derive(Deserialize)]
struct NetworkVar {
    /// The owner's Ed25519 key (64 hex digits); absent: an open network.
    owner: Option<String>,
    /// The client keys no longer admitted.
    #[serde(default)]
    revoked: Vec<String>,
}

/// The policy of `network`, if it is served. A key that does not parse fails closed: a network
/// whose owner's key is unreadable admits no one.
fn policy(env: &Env, network: &str) -> Option<Policy> {
    let networks: HashMap<String, NetworkVar> = env.object_var("NETWORKS").ok()?;
    let n = networks.get(network)?;
    let owner = n.owner.as_ref().map(|hex| from_hex(hex).unwrap_or([0; 32]));
    Some(Policy {
        owner,
        revoked: n.revoked.iter().filter_map(|k| from_hex(k)).collect(),
    })
}

fn client_ip(req: &Request) -> Option<IpAddr> {
    let ip: IpAddr = req.headers().get("CF-Connecting-IP").ok()??.parse().ok()?;
    Some(ip.to_canonical())
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let url = req.url()?;
    if url.path() == "/" {
        return Response::ok(ABOUT);
    }
    let Some((tag, ask)) = route(url.path()) else {
        return Response::error("no such network", 404);
    };
    if policy(&env, tag).is_none() {
        return Response::error("no such network", 404);
    }
    if ask == Ask::Connect {
        if req.headers().get("Upgrade")?.as_deref() != Some("websocket") {
            return Response::error("a WebSocket is expected here", 426);
        }
        // a browser's page has no business here
        if req.headers().has("Origin")? {
            return Response::error("no browsers", 403);
        }
        if let (Ok(limit), Some(ip)) = (env.rate_limiter(UPGRADES), client_ip(&req))
            && !limit.limit(ip.to_string()).await?.success
        {
            return Response::error("too many connections", 429);
        }
    }
    let stub = env.durable_object(BINDING)?.id_from_name(tag)?.get_stub()?;
    stub.fetch_with_request(req).await
}

/// What a socket carries through hibernation: its network and its connection's state, as
/// base64 (Cloudflare keeps 2,048 bytes).
#[derive(Serialize, Deserialize)]
struct Attachment {
    network: String,
    conn: String,
}

fn attachment(ws: &WebSocket) -> Option<(String, Conn)> {
    let a: Attachment = ws.deserialize_attachment().ok().flatten()?;
    let conn = Conn::from_bytes(&BASE64.decode(a.conn).ok()?)?;
    Some((a.network, conn))
}

fn now() -> u64 {
    Date::now().as_millis()
}

/// Random bytes from the runtime's cryptographic generator.
fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::fill(&mut b).expect("crypto.getRandomValues");
    b
}

#[durable_object]
pub struct Network {
    state: State,
    env: Env,
    core: RefCell<Option<Coordinator>>,
    secret: Cell<Option<[u8; 32]>>,
}

impl Network {
    fn config(&self) -> Config {
        let mut config = Config::default();
        if let Ok(stun) = self.env.var("STUN") {
            let servers: Vec<String> = stun
                .to_string()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            if !servers.is_empty() {
                config.stun = servers;
            }
        }
        config
    }

    /// Our static secret on `network`: from the master secret, or the one we drew and keep.
    async fn secret(&self, network: &str) -> Result<[u8; 32]> {
        if let Some(s) = self.secret.get() {
            return Ok(s);
        }
        let master = self
            .env
            .secret("NOISE_SECRET")
            .ok()
            .and_then(|s| from_hex::<32>(s.to_string().trim()));
        let s = match master {
            Some(master) => noise::network_secret(&master, network),
            None => {
                let storage = self.state.storage();
                match storage.get::<String>(STORED_SECRET).await? {
                    Some(hex) => from_hex(&hex).ok_or("a stored secret that does not parse")?,
                    None => {
                        let s = random();
                        storage.put(STORED_SECRET, to_hex(&s)).await?;
                        s
                    }
                }
            }
        };
        self.secret.set(Some(s));
        Ok(s)
    }

    /// The coordinator, rebuilt from the sockets' attachments after hibernation.
    fn with_core<T>(
        &self,
        network: &str,
        secret: [u8; 32],
        f: impl FnOnce(&mut Coordinator) -> T,
    ) -> T {
        let mut core = self.core.borrow_mut();
        let core = core.get_or_insert_with(|| {
            let conns: Vec<Conn> = self
                .state
                .get_websockets()
                .iter()
                .filter_map(attachment)
                .map(|(_, c)| c)
                .collect();
            // a network no longer served admits no one new
            let policy = policy(&self.env, network).unwrap_or(Policy {
                owner: Some([0; 32]),
                revoked: Vec::new(),
            });
            Coordinator::restore(network, self.config(), policy, secret, conns)
        });
        f(core)
    }

    fn socket(&self, id: u64) -> Option<WebSocket> {
        self.state
            .get_websockets_with_tag(&id.to_string())
            .into_iter()
            .next()
    }

    /// Does what the coordinator asked, then sets the alarm for its next deadline.
    async fn apply(&self, network: &str, secret: [u8; 32], outs: Vec<Out>) {
        for out in outs {
            match out {
                Out::Send { to, data } => {
                    if let Some(ws) = self.socket(to) {
                        let _ = ws.send_with_bytes(data);
                    }
                }
                Out::SendText { to, text } => {
                    if let Some(ws) = self.socket(to) {
                        let _ = ws.send_with_str(text);
                    }
                }
                Out::Close { to, code, reason } => {
                    if let Some(ws) = self.socket(to) {
                        let _ = ws.close(Some(code), Some(reason));
                    }
                }
                Out::Save { id } => {
                    let conn = self.with_core(network, secret, |c| c.conn(id).cloned());
                    if let (Some(ws), Some(conn)) = (self.socket(id), conn) {
                        let a = Attachment {
                            network: network.into(),
                            conn: BASE64.encode(conn.to_bytes()),
                        };
                        let _ = ws.serialize_attachment(a);
                    }
                }
                Out::Log(line) => console_log!("[{network}] {line}"),
            }
        }
        // the next timeout, or within the hour while there are connections: an alarm wakes the
        // object after a deploy too, whose coordinator then checks its connections against the
        // configuration deployed
        let next = self.with_core(network, secret, |c| {
            c.deadline()
                .or_else(|| (c.stats().connections > 0).then(|| now() + RECHECK_EVERY))
        });
        if let Some(at) = next {
            let _ = self
                .state
                .storage()
                .set_alarm(ScheduledTime::new(js_sys::Date::new(&(at as f64).into())))
                .await;
        }
    }

    /// Runs `f` on the coordinator of the socket's network for its connection, and applies
    /// what it asks.
    async fn event(
        &self,
        ws: &WebSocket,
        f: impl FnOnce(&mut Coordinator, u64) -> Vec<Out>,
    ) -> Result<()> {
        let Some((network, conn)) = attachment(ws) else {
            return Ok(());
        };
        let secret = self.secret(&network).await?;
        let outs = self.with_core(&network, secret, |c| f(c, conn.id));
        self.apply(&network, secret, outs).await;
        Ok(())
    }
}

impl DurableObject for Network {
    fn new(state: State, env: Env) -> Self {
        if let Ok(pair) = worker_sys::WebSocketRequestResponsePair::new(KEEPALIVE, KEEPALIVE_ANSWER)
        {
            state.set_websocket_auto_response(&pair);
        }
        Self {
            state,
            env,
            core: RefCell::new(None),
            secret: Cell::new(None),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        let url = req.url()?;
        let Some((network, ask)) = route(url.path()) else {
            return Response::error("no such network", 404);
        };
        if policy(&self.env, network).is_none() {
            return Response::error("no such network", 404);
        }
        let secret = self.secret(network).await?;
        match ask {
            Ask::Key => return Response::ok(to_hex(&noise::public_key(&secret)) + "\n"),
            Ask::Stats => {
                let stats = self.with_core(network, secret, |c| c.stats());
                return Response::from_json(&stats);
            }
            Ask::Connect => {}
        }
        let agent = req.headers().get("User-Agent")?.unwrap_or_default();
        let pair = WebSocketPair::new()?;
        let id = u64::from_le_bytes(random());
        self.state
            .accept_websocket_with_tags(&pair.server, &[&id.to_string()]);
        let ip = client_ip(&req);
        let outs = self.with_core(network, secret, |c| c.open(id, ip, &agent, now()));
        self.apply(network, secret, outs).await;
        Response::from_websocket(pair.client)
    }

    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        match message {
            // answered by the runtime, unless it arrives in pieces
            WebSocketIncomingMessage::String(text) if text == KEEPALIVE => {
                let _ = ws.send_with_str(KEEPALIVE_ANSWER);
                Ok(())
            }
            WebSocketIncomingMessage::String(text) => {
                self.event(&ws, |c, id| c.text(id, &text, now())).await
            }
            WebSocketIncomingMessage::Binary(data) => {
                self.event(&ws, |c, id| c.binary(id, &data, now(), random()))
                    .await
            }
        }
    }

    async fn websocket_close(
        &self,
        ws: WebSocket,
        _code: usize,
        _reason: String,
        _clean: bool,
    ) -> Result<()> {
        self.event(&ws, |c, id| c.closed(id, now())).await
    }

    async fn websocket_error(&self, ws: WebSocket, _error: Error) -> Result<()> {
        self.event(&ws, |c, id| c.closed(id, now())).await
    }

    async fn alarm(&self) -> Result<Response> {
        let network = self
            .state
            .get_websockets()
            .first()
            .and_then(attachment)
            .map(|(n, _)| n);
        if let Some(network) = network {
            let secret = self.secret(&network).await?;
            let outs = self.with_core(&network, secret, |c| c.tick(now()));
            self.apply(&network, secret, outs).await;
        }
        Response::ok("")
    }
}
