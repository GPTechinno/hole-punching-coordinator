//! The hole-punching coordinator as a Cloudflare Worker. The Worker sends `/v1/<network>` to
//! the Durable Object of that network (one per tag, named by it), which runs the network's
//! [`Coordinator`] over its clients' WebSockets.
//!
//! The WebSockets hibernate: the object leaves memory while no event comes, and its sockets stay
//! open. Each socket is tagged with its connection's id and carries its connection's
//! [`Conn`](hpc_core::Conn) as its attachment, from which the object rebuilds the coordinator
//! when an event wakes it. The keepalive (`ping`) is answered `pong` by the runtime without
//! waking it. The sessions' timeouts are its alarm.
//!
//! A client's address is Cloudflare's `CF-Connecting-IP`. Its port, which Cloudflare does not
//! give, the client learns from a STUN server.

use std::cell::RefCell;
use std::net::IpAddr;

use hpc_core::{Config, Conn, Coordinator, Out};
use hpc_protocol::{KEEPALIVE, KEEPALIVE_ANSWER, PATH, valid_network};
use serde::{Deserialize, Serialize};
use worker::*;

/// The Durable Object namespace's binding.
const BINDING: &str = "NETWORK";

const ABOUT: &str = "A hole-punching coordinator: clients of a network connect a WebSocket to \
/v1/<network>; /v1/<network>/stats counts them. \
https://github.com/GPTechinno/hole-punching-coordinator\n";

/// The network and the connection's id of a request's path `/v1/<network>[/stats]`.
fn route(path: &str) -> Option<(&str, bool)> {
    let rest = path.strip_prefix(PATH)?;
    let (tag, tail) = rest.split_once('/').unwrap_or((rest, ""));
    if !valid_network(tag) {
        return None;
    }
    match tail {
        "" => Some((tag, false)),
        "stats" => Some((tag, true)),
        _ => None,
    }
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let url = req.url()?;
    if url.path() == "/" {
        return Response::ok(ABOUT);
    }
    let Some((tag, _)) = route(url.path()) else {
        return Response::error("no such network", 404);
    };
    let stub = env.durable_object(BINDING)?.id_from_name(tag)?.get_stub()?;
    stub.fetch_with_request(req).await
}

/// What a socket carries through hibernation, as JSON text (its ids are 64-bit integers, which
/// a JavaScript number does not hold).
#[derive(Serialize, Deserialize)]
struct Attachment {
    network: String,
    conn: Conn,
}

fn attachment(ws: &WebSocket) -> Option<Attachment> {
    let json: String = ws.deserialize_attachment().ok().flatten()?;
    serde_json::from_str(&json).ok()
}

#[durable_object]
pub struct Network {
    state: State,
    env: Env,
    core: RefCell<Option<Coordinator>>,
}

fn now() -> u64 {
    Date::now().as_millis()
}

fn random() -> u64 {
    // two draws of 32 bits: ids, not secrets (a client's messages only touch its own session)
    let draw = || (js_sys::Math::random() * 4_294_967_296.0) as u64;
    draw() << 32 | draw()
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

    /// The coordinator, rebuilt from the sockets' attachments after hibernation.
    fn with_core<T>(&self, network: &str, f: impl FnOnce(&mut Coordinator) -> T) -> T {
        let mut core = self.core.borrow_mut();
        let core = core.get_or_insert_with(|| {
            let conns: Vec<Conn> = self
                .state
                .get_websockets()
                .iter()
                .filter_map(attachment)
                .map(|a| a.conn)
                .collect();
            Coordinator::restore(network, self.config(), conns)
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
    async fn apply(&self, network: &str, outs: Vec<Out>) {
        for out in outs {
            match out {
                Out::Send { to, text } => {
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
                    let conn = self.with_core(network, |c| c.conn(id).cloned());
                    if let (Some(ws), Some(conn)) = (self.socket(id), conn) {
                        let a = Attachment {
                            network: network.into(),
                            conn,
                        };
                        if let Ok(json) = serde_json::to_string(&a) {
                            let _ = ws.serialize_attachment(json);
                        }
                    }
                }
                Out::Log(line) => console_log!("[{network}] {line}"),
            }
        }
        if let Some(at) = self.with_core(network, |c| c.deadline()) {
            let _ = self
                .state
                .storage()
                .set_alarm(ScheduledTime::new(js_sys::Date::new(&(at as f64).into())))
                .await;
        }
    }

    /// The network and connection of a socket.
    fn who(ws: &WebSocket) -> Option<(String, u64)> {
        let a = attachment(ws)?;
        Some((a.network, a.conn.id))
    }

    async fn closed(&self, ws: &WebSocket) {
        if let Some((network, id)) = Self::who(ws) {
            let outs = self.with_core(&network, |c| c.closed(id, now()));
            self.apply(&network, outs).await;
        }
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
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        let url = req.url()?;
        let Some((network, stats)) = route(url.path()) else {
            return Response::error("no such network", 404);
        };
        if stats {
            let stats = self.with_core(network, |c| c.stats());
            return Response::from_json(&stats);
        }
        if req.headers().get("Upgrade")?.as_deref() != Some("websocket") {
            return Response::error("a WebSocket is expected here", 426);
        }
        let headers = req.headers();
        let ip: Option<IpAddr> = headers
            .get("CF-Connecting-IP")?
            .and_then(|ip| ip.parse().ok())
            .map(|ip: IpAddr| ip.to_canonical());
        let agent = headers.get("User-Agent")?.unwrap_or_default();
        let pair = WebSocketPair::new()?;
        let id = random();
        self.state
            .accept_websocket_with_tags(&pair.server, &[&id.to_string()]);
        let outs = self.with_core(network, |c| c.open(id, ip, &agent, now()));
        self.apply(network, outs).await;
        Response::from_websocket(pair.client)
    }

    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        let WebSocketIncomingMessage::String(text) = message else {
            return Ok(());
        };
        let Some((network, id)) = Self::who(&ws) else {
            return Ok(());
        };
        if text == KEEPALIVE {
            // answered by the runtime, unless it arrives in pieces
            let _ = ws.send_with_str(KEEPALIVE_ANSWER);
            return Ok(());
        }
        let outs = self.with_core(&network, |c| c.message(id, &text, now(), random()));
        self.apply(&network, outs).await;
        Ok(())
    }

    async fn websocket_close(
        &self,
        ws: WebSocket,
        _code: usize,
        _reason: String,
        _clean: bool,
    ) -> Result<()> {
        self.closed(&ws).await;
        Ok(())
    }

    async fn websocket_error(&self, ws: WebSocket, _error: Error) -> Result<()> {
        self.closed(&ws).await;
        Ok(())
    }

    async fn alarm(&self) -> Result<Response> {
        let network = self
            .state
            .get_websockets()
            .first()
            .and_then(Self::who)
            .map(|(n, _)| n);
        if let Some(network) = network {
            let outs = self.with_core(&network, |c| c.tick(now()));
            self.apply(&network, outs).await;
        }
        Response::ok("")
    }
}
