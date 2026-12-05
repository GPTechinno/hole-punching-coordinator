//! A client that punches through to one peer: it registers its slot or asks for the peer's, and
//! when the coordinator prepares a session, learns its public endpoint from a STUN server over a
//! connection it keeps open, then punches from that connection's port: it connects to the peer
//! and listens, the first connection either way being the link. On the link each side sends a
//! line and reads the other's, to show it carries data.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use hpc_protocol::noise::{self, Initiator, Transport};
use hpc_protocol::{ClientMsg, KEEPALIVE, PATH, Role, ServerMsg, SessionId, Slot};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

/// What the client wants of the coordinator.
#[derive(Clone, Copy, Debug)]
pub enum Want {
    /// To be found under this slot.
    Register(Slot),
    /// The peer registered under this slot.
    Rendezvous(Slot),
}

#[derive(Clone, Debug)]
pub struct Options {
    /// `ws://` or `wss://` URL of the network: `.../v1/<network>`.
    pub url: String,
    pub agent: String,
    pub want: Want,
    /// STUN servers instead of the coordinator's.
    pub stun: Option<Vec<String>>,
    /// The line sent on the link.
    pub greeting: String,
    /// When to give up.
    pub timeout: Duration,
    /// Our static secret (X25519).
    pub key: [u8; 32],
    /// The network owner's signature of our key ([`noise::enrollment`]); empty on an open
    /// network.
    pub enrollment: Vec<u8>,
    /// The coordinator's public key on the network, which we trust.
    pub coordinator: [u8; 32],
}

/// A punched link.
#[derive(Debug)]
pub struct Linked {
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub role: Role,
    /// The peer's line.
    pub greeting: String,
    pub stream: BufReader<TcpStream>,
}

/// Milliseconds between two connects of a punch.
const RETRY: Duration = Duration::from_millis(250);
/// Seconds between two requests for the peer.
const ASK_EVERY: Duration = Duration::from_secs(25);
const KEEP_EVERY: Duration = Duration::from_secs(30);

fn socket(addr: SocketAddr) -> std::io::Result<TcpSocket> {
    let s = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    s.set_reuseaddr(true)?;
    #[cfg(unix)]
    s.set_reuseport(true)?;
    Ok(s)
}

/// A connection to the first of `servers` that answers a binding, from a new port: the
/// connection, and the public address of that port.
async fn stun_from_new_port(servers: &[String]) -> Option<(TcpStream, Option<SocketAddr>)> {
    let mut fallback = None;
    for server in servers {
        let Ok(addrs) = tokio::net::lookup_host(server.as_str()).await else {
            continue;
        };
        for addr in addrs.filter(SocketAddr::is_ipv4) {
            let Ok(s) = socket(addr) else { continue };
            let unspecified: SocketAddr = "0.0.0.0:0".parse().expect("an address");
            if s.bind(unspecified).is_err() {
                continue;
            }
            let connect = tokio::time::timeout(Duration::from_secs(3), s.connect(addr)).await;
            let Ok(Ok(mut stream)) = connect else {
                continue;
            };
            match crate::stun::binding(&mut stream).await {
                Some(public) => return Some((stream, Some(public))),
                None => {
                    fallback.get_or_insert(stream);
                }
            }
        }
    }
    fallback.map(|s| (s, None))
}

/// Connects from `local` to the targets in turn (each for its milliseconds), again [`RETRY`]
/// after each failure, while listening on `local`; the first connection made either way.
pub async fn punch(local: SocketAddr, targets: &[(SocketAddr, Duration)]) -> Option<TcpStream> {
    let listener = socket(local).ok()?;
    listener.bind(local).ok()?;
    let listener: TcpListener = listener.listen(16).ok()?;
    for &(target, length) in targets {
        let end = Instant::now() + length;
        while Instant::now() < end {
            let attempt = async {
                let s = socket(local).ok()?;
                s.bind(local).ok()?;
                let left = end.saturating_duration_since(Instant::now());
                match tokio::time::timeout(left.min(Duration::from_secs(2)), s.connect(target))
                    .await
                {
                    Ok(Ok(stream)) => Some(stream),
                    _ => None,
                }
            };
            tokio::select! {
                accepted = listener.accept() => {
                    if let Ok((stream, _)) = accepted {
                        return Some(stream);
                    }
                }
                connected = attempt => {
                    if let Some(stream) = connected {
                        return Some(stream);
                    }
                    tokio::select! {
                        accepted = listener.accept() => {
                            if let Ok((stream, _)) = accepted {
                                return Some(stream);
                            }
                        }
                        _ = tokio::time::sleep(RETRY) => {}
                    }
                }
            }
        }
    }
    None
}

/// Runs the client until it is linked, or until its timeout.
pub async fn run(o: &Options) -> Result<Linked, String> {
    // wss:// URLs' TLS: aws-lc-rs's cryptography (an error only if another is installed already)
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let deadline = Instant::now() + o.timeout;
    let mut request = o
        .url
        .as_str()
        .into_client_request()
        .map_err(|e| e.to_string())?;
    if let Ok(agent) = o.agent.parse() {
        request.headers_mut().insert("user-agent", agent);
    }
    let network = o
        .url
        .split_once(PATH)
        .map(|(_, n)| n.trim_end_matches('/'))
        .ok_or_else(|| format!("{}: not a network's URL", o.url))?;
    let (ws, _) = tokio_tungstenite::connect_async(request)
        .await
        .map_err(|e| format!("{}: {e}", o.url))?;
    let (mut sink, mut stream) = ws.split();
    // the handshake: our key and enrollment, the coordinator's welcome
    let mut ephemeral = [0; 32];
    getrandom::fill(&mut ephemeral).map_err(|e| e.to_string())?;
    let (initiator, first) = Initiator::start(
        o.key,
        ephemeral,
        &o.coordinator,
        &noise::prologue(network),
        &o.enrollment,
    )
    .ok_or("no handshake")?;
    sink.send(Message::binary(first))
        .await
        .map_err(|e| e.to_string())?;
    let answer = loop {
        let next = tokio::time::timeout_at(deadline.into(), stream.next()).await;
        match next {
            Err(_) => return Err("timed out".into()),
            Ok(Some(Ok(Message::Binary(b)))) => break b,
            Ok(Some(Ok(Message::Close(frame)))) => {
                return Err(format!(
                    "refused: {}",
                    frame.map_or(String::new(), |f| f.reason.to_string())
                ));
            }
            Ok(None) | Ok(Some(Err(_))) => return Err("the coordinator closed".into()),
            Ok(Some(Ok(_))) => continue,
        }
    };
    let (mut transport, welcome): (Transport, Vec<u8>) = initiator
        .finish(&answer)
        .ok_or("not the coordinator we trust")?;
    let mut send = |m: ClientMsg| -> Result<Message, String> {
        let sealed = transport
            .send
            .encrypt(m.encode().as_bytes())
            .ok_or("no more nonces")?;
        Ok(Message::binary(sealed))
    };
    let mut recv = transport.recv;
    let mut pending = Some(welcome);
    let mut stun: Vec<String> = Vec::new();
    // the STUN connection of the session being prepared, kept open for its mapping
    let mut prepared: Option<(SessionId, TcpStream, SocketAddr)> = None;
    let mut asked: Option<Instant> = None;
    let mut kept = Instant::now();
    let mut next_id = 1u32;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err("timed out".into());
        }
        if let Want::Rendezvous(slot) = o.want
            && !stun.is_empty()
            && prepared.is_none()
            && asked.is_none_or(|at| now - at >= ASK_EVERY)
        {
            sink.send(send(ClientMsg::Rendezvous { id: next_id, slot })?)
                .await
                .map_err(|e| e.to_string())?;
            next_id += 1;
            asked = Some(now);
        }
        if now - kept >= KEEP_EVERY {
            sink.send(Message::text(KEEPALIVE))
                .await
                .map_err(|e| e.to_string())?;
            kept = now;
        }
        let plain = match pending.take() {
            Some(welcome) => welcome,
            None => {
                let next = tokio::time::timeout(Duration::from_secs(1), stream.next()).await;
                match next {
                    Err(_) => continue,
                    Ok(None) | Ok(Some(Err(_))) => return Err("the coordinator closed".into()),
                    Ok(Some(Ok(Message::Binary(b)))) => {
                        recv.decrypt(&b).ok_or("a message that does not open")?
                    }
                    Ok(Some(Ok(Message::Close(frame)))) => {
                        return Err(format!(
                            "closed: {}",
                            frame.map_or(String::new(), |f| f.reason.to_string())
                        ));
                    }
                    // the keepalive's answer
                    Ok(Some(Ok(_))) => continue,
                }
            }
        };
        let Ok(msg) = core::str::from_utf8(&plain)
            .map_err(|_| ())
            .and_then(|t| ServerMsg::decode(t).map_err(|_| ()))
        else {
            continue;
        };
        match msg {
            ServerMsg::Welcome {
                network,
                ip,
                stun: servers,
            } => {
                eprintln!("welcome to {network}, seen from {ip:?}");
                stun = o.stun.clone().unwrap_or(servers);
                if let Want::Register(slot) = o.want {
                    sink.send(send(ClientMsg::Register { slots: vec![slot] })?)
                        .await
                        .map_err(|e| e.to_string())?;
                }
            }
            ServerMsg::Registered { slots } => eprintln!("registered {slots} slot(s)"),
            ServerMsg::Prepare { session, role, .. } => {
                let started = Instant::now();
                let Some((conn, public)) = stun_from_new_port(&stun).await else {
                    eprintln!("session {session}: no STUN server answered");
                    continue;
                };
                let local = conn.local_addr().map_err(|e| e.to_string())?;
                eprintln!(
                    "session {session} as {}: {local} is {public:?}",
                    role.as_str()
                );
                let took = started.elapsed().as_millis() as u32;
                sink.send(send(ClientMsg::Endpoint {
                    session,
                    public,
                    local: Some(local),
                    took,
                })?)
                .await
                .map_err(|e| e.to_string())?;
                prepared = Some((session, conn, local));
            }
            ServerMsg::Punch {
                session,
                role,
                peer,
                peer_local,
                delay,
                window,
                local_phase,
            } => {
                let Some((_, _stun_conn, local)) = prepared.take().filter(|(s, ..)| *s == session)
                else {
                    continue;
                };
                tokio::time::sleep(Duration::from_millis(delay.into())).await;
                let mut targets = Vec::new();
                if let Some(pl) = peer_local.filter(|a| a.ip() != local.ip() && local_phase > 0) {
                    targets.push((pl, Duration::from_millis(local_phase.into())));
                }
                let rest = window.saturating_sub(if targets.is_empty() { 0 } else { local_phase });
                targets.push((peer, Duration::from_millis(rest.into())));
                eprintln!("session {session}: punching {targets:?} from {local}");
                let linked = match punch(local, &targets).await {
                    Some(conn) => greet(conn, local, role, &o.greeting).await,
                    None => None,
                };
                sink.send(send(ClientMsg::Result {
                    session,
                    linked: linked.is_some(),
                })?)
                .await
                .map_err(|e| e.to_string())?;
                match linked {
                    Some(link) => return Ok(link),
                    None => {
                        eprintln!("session {session}: not linked");
                        asked = None;
                    }
                }
            }
            ServerMsg::Fail {
                reason, session, ..
            } => {
                eprintln!("no pairing: {} ({session:?})", reason.as_str());
                if session.is_some() {
                    prepared = None;
                }
            }
            ServerMsg::Error { reason } => return Err(format!("refused: {reason}")),
        }
    }
}

/// Sends our line on a punched link and reads the peer's.
async fn greet(conn: TcpStream, local: SocketAddr, role: Role, line: &str) -> Option<Linked> {
    let peer = conn.peer_addr().ok()?;
    let mut stream = BufReader::new(conn);
    stream
        .get_mut()
        .write_all(format!("{line}\n").as_bytes())
        .await
        .ok()?;
    let mut theirs = String::new();
    let read = tokio::time::timeout(Duration::from_secs(10), stream.read_line(&mut theirs)).await;
    if !matches!(read, Ok(Ok(n)) if n > 0) {
        return None;
    }
    Some(Linked {
        peer,
        local,
        role,
        greeting: theirs.trim_end().into(),
        stream,
    })
}
