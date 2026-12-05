//! The coordinator over TCP natively, as the Worker runs it: a WebSocket on `/v1/<network>` for
//! each network's clients, one [`Coordinator`] per network, its timeouts ticked.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use hpc_core::{Config, Coordinator, Out};
use hpc_protocol::{KEEPALIVE, KEEPALIVE_ANSWER, PATH, valid_network};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

/// A network: its coordinator and the senders of its connections.
struct Network {
    core: Coordinator,
    senders: HashMap<u64, mpsc::UnboundedSender<Message>>,
}

#[derive(Clone)]
pub struct Server {
    config: Config,
    networks: Arc<Mutex<HashMap<String, Arc<Mutex<Network>>>>>,
    started: Instant,
}

fn log(line: &str) {
    println!("{line}");
}

impl Server {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            networks: Arc::default(),
            started: Instant::now(),
        }
    }

    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn network(&self, tag: &str) -> Arc<Mutex<Network>> {
        let mut networks = self.networks.lock().unwrap();
        if let Some(n) = networks.get(tag) {
            return n.clone();
        }
        let n = Arc::new(Mutex::new(Network {
            core: Coordinator::new(tag, self.config.clone()),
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
        n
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
            if !valid_network(tag) {
                let mut e = ErrorResponse::new(Some("no such network".into()));
                *e.status_mut() = StatusCode::NOT_FOUND;
                return Err(e);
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
        let Ok(ws) = tokio_tungstenite::accept_hdr_async(stream, callback).await else {
            return;
        };
        let Some((tag, agent)) = asked else { return };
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
        let network = self.network(&tag);
        let mut idb = [0; 8];
        getrandom::fill(&mut idb).expect("random bytes");
        let id = u64::from_le_bytes(idb);
        let ip: IpAddr = from.ip().to_canonical();
        {
            let mut n = network.lock().unwrap();
            n.senders.insert(id, tx.clone());
            let outs = n.core.open(id, Some(ip), &agent, self.now());
            apply(&tag, &mut n, outs);
        }
        while let Some(Ok(m)) = stream.next().await {
            let text = match m {
                Message::Text(t) => t,
                Message::Close(_) => break,
                _ => continue,
            };
            if text.as_str() == KEEPALIVE {
                let _ = tx.send(Message::text(KEEPALIVE_ANSWER));
                continue;
            }
            let mut random = [0; 8];
            getrandom::fill(&mut random).expect("random bytes");
            let mut n = network.lock().unwrap();
            let outs = n
                .core
                .message(id, &text, self.now(), u64::from_le_bytes(random));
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
            Out::Send { to, text } => {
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
