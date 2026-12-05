//! The coordinator over TCP natively, as the Worker runs it: a WebSocket on `/v1/<network>` for
//! each configured network's clients, one [`Coordinator`] per network, its timeouts ticked.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use hpc_core::{Config, Coordinator, Out, Policy};
use hpc_protocol::{PATH, noise};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};

/// A network: its coordinator and the senders of its connections.
struct Network {
    core: Coordinator,
    senders: HashMap<u64, mpsc::UnboundedSender<Message>>,
}

#[derive(Clone)]
pub struct Server {
    config: Config,
    /// The networks served, and who may use each.
    policies: Arc<HashMap<String, Policy>>,
    /// The master secret, from which each network's static key comes.
    master: [u8; 32],
    networks: Arc<Mutex<HashMap<String, Arc<Mutex<Network>>>>>,
    started: Instant,
}

fn log(line: &str) {
    println!("{line}");
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::fill(&mut b).expect("random bytes");
    b
}

impl Server {
    pub fn new(config: Config, policies: HashMap<String, Policy>, master: [u8; 32]) -> Self {
        Self {
            config,
            policies: Arc::new(policies),
            master,
            networks: Arc::default(),
            started: Instant::now(),
        }
    }

    /// The coordinator's public key on `network`, which its clients pin.
    pub fn public_key(&self, network: &str) -> [u8; 32] {
        noise::public_key(&noise::network_secret(&self.master, network))
    }

    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn network(&self, tag: &str) -> Option<Arc<Mutex<Network>>> {
        let policy = self.policies.get(tag)?.clone();
        let mut networks = self.networks.lock().unwrap();
        if let Some(n) = networks.get(tag) {
            return Some(n.clone());
        }
        let secret = noise::network_secret(&self.master, tag);
        let n = Arc::new(Mutex::new(Network {
            core: Coordinator::new(tag, self.config.clone(), policy, secret),
            senders: HashMap::new(),
        }));
        networks.insert(tag.into(), n.clone());
        // its timeouts
        let (weak, server, tag) = (Arc::downgrade(&n), self.clone(), tag.to_string());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let Some(n) = weak.upgrade() else { return };
                let mut n = n.lock().unwrap();
                let now = server.now();
                if n.core.deadline().is_some_and(|d| d <= now) {
                    let outs = n.core.tick(now);
                    apply(&tag, &mut n, outs);
                }
            }
        });
        Some(n)
    }

    /// Serves the clients connecting to `listener`.
    pub async fn run(self, listener: TcpListener) {
        loop {
            let Ok((stream, from)) = listener.accept().await else {
                continue;
            };
            let server = self.clone();
            tokio::spawn(async move { server.connection(stream, from).await });
        }
    }

    async fn connection(&self, stream: TcpStream, from: SocketAddr) {
        let mut asked: Option<(String, String)> = None;
        let callback = |req: &Request, res: Response| -> Result<Response, ErrorResponse> {
            let tag = req.uri().path().strip_prefix(PATH).unwrap_or("");
            let refuse = |status, why: &str| {
                let mut e = ErrorResponse::new(Some(why.into()));
                *e.status_mut() = status;
                Err(e)
            };
            if !self.policies.contains_key(tag) {
                return refuse(StatusCode::NOT_FOUND, "no such network");
            }
            // a browser's page has no business here
            if req.headers().contains_key("origin") {
                return refuse(StatusCode::FORBIDDEN, "no browsers");
            }
            let agent = req
                .headers()
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            asked = Some((tag.into(), agent));
            Ok(res)
        };
        // a message larger than the coordinator takes closes the connection anyway
        let ws_config = WebSocketConfig::default()
            .max_message_size(Some(64 << 10))
            .max_frame_size(Some(64 << 10));
        let Ok(ws) =
            tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config))
                .await
        else {
            return;
        };
        let Some((tag, agent)) = asked else { return };
        let Some(network) = self.network(&tag) else {
            return;
        };
        let (mut sink, mut stream) = ws.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
        tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                let close = matches!(m, Message::Close(_));
                if sink.send(m).await.is_err() || close {
                    break;
                }
            }
            let _ = sink.close().await;
        });
        let id = u64::from_le_bytes(random());
        let ip: IpAddr = from.ip().to_canonical();
        {
            let mut n = network.lock().unwrap();
            n.senders.insert(id, tx.clone());
            let outs = n.core.open(id, Some(ip), &agent, self.now());
            apply(&tag, &mut n, outs);
            if !n.senders.contains_key(&id) {
                return;
            }
        }
        while let Some(Ok(m)) = stream.next().await {
            let mut n = network.lock().unwrap();
            let outs = match m {
                Message::Text(t) => n.core.text(id, t.as_str(), self.now()),
                Message::Binary(b) => n.core.binary(id, &b, self.now(), random()),
                Message::Close(_) => break,
                _ => continue,
            };
            apply(&tag, &mut n, outs);
            if !n.senders.contains_key(&id) {
                break;
            }
        }
        let mut n = network.lock().unwrap();
        n.senders.remove(&id);
        let outs = n.core.closed(id, self.now());
        apply(&tag, &mut n, outs);
    }
}

fn apply(tag: &str, n: &mut Network, outs: Vec<Out>) {
    for out in outs {
        match out {
            Out::Send { to, data } => {
                if let Some(tx) = n.senders.get(&to) {
                    let _ = tx.send(Message::binary(data));
                }
            }
            Out::SendText { to, text } => {
                if let Some(tx) = n.senders.get(&to) {
                    let _ = tx.send(Message::text(text));
                }
            }
            Out::Close { to, code, reason } => {
                if let Some(tx) = n.senders.remove(&to) {
                    let _ = tx.send(Message::Close(Some(CloseFrame {
                        code: CloseCode::from(code),
                        reason: reason.into(),
                    })));
                }
            }
            Out::Save { .. } => {}
            Out::Log(line) => log(&format!("[{tag}] {line}")),
        }
    }
}
