//! The coordinator of one network, apart from any runtime: it takes the connections' events
//! (opened, a message, closed, the time passing) and answers what to send, close, keep and log
//! ([`Out`]). The Cloudflare Worker and the native server run it the same way.
//!
//! A connection starts with a Noise handshake (`Noise_IK_25519_ChaChaPoly_BLAKE2s`,
//! [`hpc_protocol::noise`]): the client's first binary message carries its static key and its
//! enrollment, the network owner's Ed25519 signature of that key on this network
//! ([`hpc_protocol::noise::enrollment`]). A client not enrolled, or revoked, is closed before
//! anything else; one that does not finish its handshake in time too. Then every message is a
//! binary WebSocket message, a Noise transport message carrying one JSON object. Only the
//! keepalive (`ping`, answered `pong`) is plain text.
//!
//! All the state is in the connections ([`Conn`]): their keys and ciphers, their slots and
//! limits, their part in a session being prepared. A runtime that forgets the coordinator
//! between events (a Durable Object hibernating) keeps each connection's state with it
//! ([`Out::Save`], [`Conn::to_bytes`]) and rebuilds the coordinator from them
//! ([`Coordinator::restore`]).
//!
//! Time is in milliseconds, of any clock that does not go back.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use ed25519_dalek::{Signature, VerifyingKey};
use hpc_protocol::json::Error as JsonError;
use hpc_protocol::noise::{self, Cipher, Responder, Transport};
use hpc_protocol::{
    ClientMsg, FailReason, KEEPALIVE, KEEPALIVE_ANSWER, Role, ServerMsg, SessionId, Slot,
};
use serde::{Deserialize, Serialize};

/// Who may use a network.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// The owner's key (Ed25519), which signs its clients' enrollments; `None`: any client key
    /// is admitted (a network for tests).
    pub owner: Option<[u8; 32]>,
    /// Client keys no longer admitted.
    pub revoked: Vec<[u8; 32]>,
}

/// The limits and timings of a network.
#[derive(Clone, Debug)]
pub struct Config {
    /// The STUN servers announced in `welcome`.
    pub stun: Vec<String>,
    /// The most connections at once, and from one address.
    pub max_connections: usize,
    pub max_per_ip: usize,
    /// How long a connection has to finish its handshake (ms).
    pub handshake_timeout: u64,
    /// `register`: a burst, then one every interval (ms).
    pub register_burst: u64,
    pub register_every: u64,
    /// `rendezvous`: a burst, then one every interval (ms).
    pub rendezvous_burst: u64,
    pub rendezvous_every: u64,
    /// `log`: a burst, then one every interval (ms).
    pub log_burst: u64,
    pub log_every: u64,
    /// One session for a slot at most every interval (ms): spares its registrant.
    pub slot_every: u64,
    /// How long the sides have to report their endpoints (ms).
    pub endpoint_timeout: u64,
    /// Added to the later side's one-way time to the punch's start (ms).
    pub lead: u64,
    /// The punch's window, and its first phase toward a local address (ms).
    pub window: u32,
    pub local_phase: u32,
    /// The largest message taken (bytes); a larger one closes the connection.
    pub max_message: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            stun: hpc_protocol::STUN_SERVERS
                .iter()
                .map(|s| (*s).into())
                .collect(),
            max_connections: 4096,
            max_per_ip: 16,
            handshake_timeout: 10_000,
            register_burst: 3,
            register_every: 10_000,
            rendezvous_burst: 3,
            rendezvous_every: 20_000,
            log_burst: 30,
            log_every: 1_000,
            slot_every: 10_000,
            endpoint_timeout: 5_000,
            lead: 300,
            window: 10_000,
            local_phase: 3_000,
            max_message: 4096,
        }
    }
}

/// A rate limit's state: the theoretical arrival time of the generic cell rate algorithm.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Bucket(pub u64);

impl Bucket {
    /// Whether an event at `now` fits `burst` events then one every `every` ms; counts it if so.
    pub fn take(&mut self, now: u64, burst: u64, every: u64) -> bool {
        let allowed_from = self.0.saturating_sub(burst.saturating_sub(1) * every);
        if now < allowed_from {
            return false;
        }
        self.0 = self.0.max(now) + every;
        true
    }
}

/// What a side reported for its session.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Reported {
    pub public: Option<SocketAddr>,
    pub local: Option<SocketAddr>,
    /// Its round trip to the coordinator, from `prepare` to `endpoint` less the time it took.
    pub rtt: u64,
}

/// A side's role, kept with a connection.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum SideRole {
    Initiator,
    Responder,
}

impl From<SideRole> for Role {
    fn from(r: SideRole) -> Self {
        match r {
            SideRole::Initiator => Role::Initiator,
            SideRole::Responder => Role::Responder,
        }
    }
}

/// A connection's part in a session being prepared.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Part {
    pub session: u64,
    pub role: SideRole,
    /// The other side's connection.
    pub peer: u64,
    /// The requester's request id.
    pub id: Option<u32>,
    pub slot: [u8; 32],
    /// When `prepare` was sent.
    pub prepared: u64,
    pub reported: Option<Reported>,
}

/// A connection's two Noise ciphers.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ciphers {
    pub send_key: [u8; 32],
    pub send_nonce: u64,
    pub recv_key: [u8; 32],
    pub recv_nonce: u64,
}

impl Ciphers {
    fn of(t: &Transport) -> Self {
        Self {
            send_key: t.send.key,
            send_nonce: t.send.nonce,
            recv_key: t.recv.key,
            recv_nonce: t.recv.nonce,
        }
    }

    fn send(&mut self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let mut c = Cipher {
            key: self.send_key,
            nonce: self.send_nonce,
        };
        let out = c.encrypt(plaintext)?;
        self.send_nonce = c.nonce;
        Some(out)
    }

    fn recv(&mut self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        let mut c = Cipher {
            key: self.recv_key,
            nonce: self.recv_nonce,
        };
        let out = c.decrypt(ciphertext)?;
        self.recv_nonce = c.nonce;
        Some(out)
    }
}

/// A connection: who it is, its ciphers, what it registered, its limits, its session.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Conn {
    pub id: u64,
    /// Its public address as the coordinator sees it.
    pub ip: Option<IpAddr>,
    /// What it says it is (its user agent).
    pub agent: String,
    /// When it opened.
    pub opened: u64,
    /// Its static key, once its handshake is done.
    pub key: Option<[u8; 32]>,
    /// Its enrollment, checked again when the policy may have changed.
    pub enrollment: Vec<u8>,
    pub ciphers: Option<Ciphers>,
    pub slots: Vec<[u8; 32]>,
    /// When it last registered (orders two connections registering one slot: the newer wins).
    pub registered: u64,
    pub register_limit: Bucket,
    pub rendezvous_limit: Bucket,
    pub log_limit: Bucket,
    /// Its slots' last sessions: (the slot's first 8 bytes, when).
    pub sessions: Vec<(u64, u64)>,
    pub part: Option<Part>,
}

impl Conn {
    /// Its state as bytes, to keep with its socket.
    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(self).unwrap_or_default()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        postcard::from_bytes(bytes).ok()
    }
}

/// What the runtime does for the coordinator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    /// Send this binary message on that connection.
    Send { to: u64, data: Vec<u8> },
    /// Send this text message on that connection.
    SendText { to: u64, text: String },
    /// Close that connection (it is already forgotten).
    Close { to: u64, code: u16, reason: String },
    /// That connection's [`Conn`] changed: keep it with the connection.
    Save { id: u64 },
    /// A line for the coordinator's log.
    Log(String),
}

/// The coordinator's counts, for a status page.
#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
pub struct Stats {
    pub connections: usize,
    pub slots: usize,
    pub sessions: usize,
}

pub struct Coordinator {
    network: String,
    config: Config,
    policy: Policy,
    /// Our static secret.
    secret: [u8; 32],
    conns: BTreeMap<u64, Conn>,
    /// What the next event's outputs start with: the closes of [`Coordinator::restore`].
    pending: Vec<Out>,
}

/// The outputs of one event.
struct Outs(Vec<Out>);

impl Outs {
    fn save(&mut self, id: u64) {
        if !self.0.contains(&Out::Save { id }) {
            self.0.push(Out::Save { id });
        }
    }

    fn log(&mut self, line: String) {
        self.0.push(Out::Log(line));
    }
}

fn hex(bytes: &[u8]) -> String {
    hpc_protocol::msg::to_hex(bytes)
}

/// The first 8 bytes of a slot.
fn prefix(slot: &[u8; 32]) -> u64 {
    u64::from_be_bytes(slot[..8].try_into().expect("8 bytes"))
}

/// Whether `signature` is `owner`'s of `client`'s enrollment on `network`.
pub fn enrolled(owner: &[u8; 32], network: &str, client: &[u8; 32], signature: &[u8]) -> bool {
    let (Ok(owner), Ok(signature)) = (
        VerifyingKey::from_bytes(owner),
        <[u8; 64]>::try_from(signature).map(|s| Signature::from_bytes(&s)),
    ) else {
        return false;
    };
    owner
        .verify_strict(&noise::enrollment(network, client), &signature)
        .is_ok()
}

impl Coordinator {
    /// The coordinator of `network`, `secret` its static Noise secret.
    pub fn new(network: &str, config: Config, policy: Policy, secret: [u8; 32]) -> Self {
        Self {
            network: network.into(),
            config,
            policy,
            secret,
            conns: BTreeMap::new(),
            pending: Vec::new(),
        }
    }

    /// Why the policy refuses `key` with `enrollment`, if it does.
    fn refusal(&self, key: &[u8; 32], enrollment: &[u8]) -> Option<&'static str> {
        if self.policy.revoked.contains(key) {
            return Some("a revoked key");
        }
        match &self.policy.owner {
            Some(owner) if !enrolled(owner, &self.network, key, enrollment) => {
                Some("a key not enrolled")
            }
            _ => None,
        }
    }

    /// The coordinator again from its connections' states. The connections the policy no
    /// longer admits (revoked, or their owner changed) are closed with the next event.
    pub fn restore(
        network: &str,
        config: Config,
        policy: Policy,
        secret: [u8; 32],
        conns: impl IntoIterator<Item = Conn>,
    ) -> Self {
        let mut c = Self::new(network, config, policy, secret);
        for conn in conns {
            c.conns.insert(conn.id, conn);
        }
        let refused: Vec<(u64, &str)> = c
            .conns
            .values()
            .filter_map(|conn| Some((conn.id, c.refusal(&conn.key?, &conn.enrollment)?)))
            .collect();
        let mut out = Outs(Vec::new());
        for (id, why) in refused {
            c.refuse(&mut out, id, why, 0);
        }
        c.pending = out.0;
        c
    }

    pub fn network(&self) -> &str {
        &self.network
    }

    /// Our static public key, which the clients know beforehand.
    pub fn public_key(&self) -> [u8; 32] {
        noise::public_key(&self.secret)
    }

    pub fn conn(&self, id: u64) -> Option<&Conn> {
        self.conns.get(&id)
    }

    pub fn stats(&self) -> Stats {
        Stats {
            connections: self.conns.len(),
            slots: self.conns.values().map(|c| c.slots.len()).sum(),
            sessions: self.conns.values().filter(|c| c.part.is_some()).count() / 2,
        }
    }

    fn who(&self, id: u64) -> String {
        match self.conns.get(&id) {
            Some(c) => format!(
                "{:016x} {} {}{}",
                id,
                c.ip.map_or("?".into(), |ip| ip.to_string()),
                if c.agent.is_empty() { "-" } else { &c.agent },
                c.key
                    .map_or(String::new(), |k| format!(" key {}", hex(&k[..4])))
            ),
            None => format!("{id:016x}"),
        }
    }

    /// Sends `msg` to `to`, sealed with its cipher.
    fn send(&mut self, out: &mut Outs, to: u64, msg: &ServerMsg) {
        let Some(ciphers) = self.conns.get_mut(&to).and_then(|c| c.ciphers.as_mut()) else {
            return;
        };
        if let Some(data) = ciphers.send(msg.encode().as_bytes()) {
            out.0.push(Out::Send { to, data });
            out.save(to);
        }
    }

    /// A connection opened, from `ip`, saying it is `agent`: refused when the network or its
    /// address has too many already.
    pub fn open(&mut self, id: u64, ip: Option<IpAddr>, agent: &str, now: u64) -> Vec<Out> {
        let mut out = Outs(std::mem::take(&mut self.pending));
        let from_ip = self.conns.values().filter(|c| c.ip == ip).count();
        if self.conns.len() >= self.config.max_connections
            || (ip.is_some() && from_ip >= self.config.max_per_ip)
        {
            out.0.push(Out::Close {
                to: id,
                code: 1013,
                reason: "too many connections".into(),
            });
            out.log(format!(
                "{id:016x} {}: refused, too many connections",
                ip.map_or("?".into(), |ip| ip.to_string())
            ));
            return out.0;
        }
        let agent: String = agent.chars().filter(|c| !c.is_control()).take(64).collect();
        self.conns.insert(
            id,
            Conn {
                id,
                ip,
                agent,
                opened: now,
                key: None,
                enrollment: Vec::new(),
                ciphers: None,
                slots: Vec::new(),
                registered: now,
                register_limit: Bucket::default(),
                rendezvous_limit: Bucket::default(),
                log_limit: Bucket::default(),
                sessions: Vec::new(),
                part: None,
            },
        );
        out.save(id);
        out.0
    }

    /// The registrant of `slot`: the connection that registered it last.
    fn registrant(&self, slot: &[u8; 32]) -> Option<u64> {
        self.conns
            .values()
            .filter(|c| c.slots.contains(slot))
            .max_by_key(|c| (c.registered, c.id))
            .map(|c| c.id)
    }

    /// A text message on connection `id`: the keepalive only.
    pub fn text(&mut self, id: u64, text: &str, now: u64) -> Vec<Out> {
        let mut out = Outs(std::mem::take(&mut self.pending));
        if !self.conns.contains_key(&id) {
            return out.0;
        }
        if text == KEEPALIVE {
            out.0.push(Out::SendText {
                to: id,
                text: KEEPALIVE_ANSWER.into(),
            });
        } else {
            self.refuse(&mut out, id, "a text message other than the keepalive", now);
        }
        out.0
    }

    /// A binary message on connection `id`: its handshake, or a sealed message. `random` is
    /// fresh randomness, for an ephemeral key or a session.
    pub fn binary(&mut self, id: u64, data: &[u8], now: u64, random: [u8; 32]) -> Vec<Out> {
        let mut out = Outs(std::mem::take(&mut self.pending));
        let Some(conn) = self.conns.get_mut(&id) else {
            return out.0;
        };
        if data.len() > self.config.max_message + noise::TAG {
            self.refuse(&mut out, id, "message too large", now);
            return out.0;
        }
        let Some(ciphers) = conn.ciphers.as_mut() else {
            self.handshake(&mut out, id, data, now, random);
            return out.0;
        };
        let Some(plaintext) = ciphers.recv(data) else {
            self.refuse(&mut out, id, "a message that does not open", now);
            return out.0;
        };
        out.save(id);
        let Ok(text) = String::from_utf8(plaintext) else {
            self.refuse(&mut out, id, "not UTF-8", now);
            return out.0;
        };
        let session = u64::from_le_bytes(random[..8].try_into().expect("8 bytes"));
        self.message(&mut out, id, &text, now, session);
        out.0
    }

    fn handshake(&mut self, out: &mut Outs, id: u64, data: &[u8], now: u64, random: [u8; 32]) {
        let prologue = noise::prologue(&self.network);
        let Some(responder) = Responder::read(&self.secret, random, &prologue, data) else {
            self.refuse(out, id, "not a handshake", now);
            return;
        };
        let key = responder.rs;
        if let Some(why) = self.refusal(&key, &responder.payload) {
            self.refuse(out, id, why, now);
            return;
        }
        let enrollment = responder.payload.clone();
        let conn = self.conns.get(&id).expect("an open connection");
        let welcome = ServerMsg::Welcome {
            network: self.network.clone(),
            ip: conn.ip,
            stun: self.config.stun.clone(),
        };
        let Some((transport, answer)) = responder.accept(welcome.encode().as_bytes()) else {
            self.refuse(out, id, "no answer", now);
            return;
        };
        let conn = self.conns.get_mut(&id).expect("an open connection");
        conn.key = Some(key);
        conn.enrollment = enrollment;
        conn.ciphers = Some(Ciphers::of(&transport));
        out.0.push(Out::Send {
            to: id,
            data: answer,
        });
        out.save(id);
        out.log(format!("{}: connected", self.who(id)));
        // one connection a key: the newer one (a client that restarted) replaces the others
        let older: Vec<u64> = self
            .conns
            .values()
            .filter(|c| c.id != id && c.key == Some(key))
            .map(|c| c.id)
            .collect();
        for old in older {
            self.refuse(out, old, "replaced by a newer connection of its key", now);
        }
    }

    /// A JSON message on connection `id`, its handshake done.
    fn message(&mut self, out: &mut Outs, id: u64, text: &str, now: u64, session: u64) {
        let msg = match ClientMsg::decode(text) {
            Ok(msg) => msg,
            Err(e) => {
                let why = match e {
                    JsonError::Syntax => "not a JSON object".into(),
                    JsonError::Field(f) => format!("bad field `{f}`"),
                    JsonError::Type => "unknown type".into(),
                };
                self.refuse(out, id, &why, now);
                return;
            }
        };
        match msg {
            ClientMsg::Register { slots } => self.register(out, id, slots, now),
            ClientMsg::Rendezvous { id: request, slot } => {
                self.rendezvous(out, id, request, slot, now, session)
            }
            ClientMsg::Endpoint {
                session,
                public,
                local,
                took,
            } => self.endpoint(out, id, session, public, local, took, now),
            ClientMsg::Result { session, linked } => out.log(format!(
                "{}: session {session} {}",
                self.who(id),
                if linked { "linked" } else { "not linked" }
            )),
            ClientMsg::Log { text } => {
                let (burst, every) = (self.config.log_burst, self.config.log_every);
                let conn = self.conns.get_mut(&id).expect("an open connection");
                let allowed = conn.log_limit.take(now, burst, every);
                out.save(id);
                if allowed {
                    let who = self.who(id);
                    for line in text.lines().filter(|l| !l.is_empty()) {
                        let line: String = line.chars().filter(|c| !c.is_control()).collect();
                        out.log(format!("{who}: | {line}"));
                    }
                }
            }
        }
    }

    /// Closes connection `id` for `why`.
    fn refuse(&mut self, out: &mut Outs, id: u64, why: &str, now: u64) {
        if self.conns.get(&id).is_some_and(|c| c.ciphers.is_some()) {
            self.send(out, id, &ServerMsg::Error { reason: why.into() });
        }
        out.log(format!("{}: refused, {why}", self.who(id)));
        out.0.push(Out::Close {
            to: id,
            code: 1008,
            reason: why.into(),
        });
        let closed = self.closed(id, now);
        out.0.extend(closed);
    }

    fn fail(
        &mut self,
        out: &mut Outs,
        to: u64,
        id: Option<u32>,
        session: Option<SessionId>,
        reason: FailReason,
    ) {
        self.send(
            out,
            to,
            &ServerMsg::Fail {
                id,
                session,
                reason,
            },
        );
    }

    fn register(&mut self, out: &mut Outs, id: u64, slots: Vec<Slot>, now: u64) {
        let (burst, every) = (self.config.register_burst, self.config.register_every);
        let conn = self.conns.get_mut(&id).expect("an open connection");
        let allowed = conn.register_limit.take(now, burst, every);
        out.save(id);
        if !allowed {
            self.fail(out, id, None, None, FailReason::RateLimited);
            return;
        }
        let mut slots: Vec<[u8; 32]> = slots.into_iter().map(|s| s.0).collect();
        slots.sort();
        slots.dedup();
        let n = slots.len();
        conn.slots = slots;
        conn.registered = now;
        self.send(out, id, &ServerMsg::Registered { slots: n as u32 });
        out.log(format!("{}: {n} slots", self.who(id)));
    }

    fn rendezvous(
        &mut self,
        out: &mut Outs,
        id: u64,
        request: u32,
        slot: Slot,
        now: u64,
        session: u64,
    ) {
        let fail = |c: &mut Coordinator, out: &mut Outs, reason| {
            c.fail(out, id, Some(request), None, reason)
        };
        let (burst, every) = (self.config.rendezvous_burst, self.config.rendezvous_every);
        let conn = self.conns.get_mut(&id).expect("an open connection");
        let allowed = conn.rendezvous_limit.take(now, burst, every);
        out.save(id);
        if !allowed {
            return fail(self, out, FailReason::RateLimited);
        }
        if conn.part.is_some() {
            return fail(self, out, FailReason::Busy);
        }
        let Some(registrant) = self.registrant(&slot.0) else {
            return fail(self, out, FailReason::UnknownSlot);
        };
        if registrant == id {
            return fail(self, out, FailReason::OwnSlot);
        }
        let slot_every = self.config.slot_every;
        let r = self.conns.get_mut(&registrant).expect("a registrant");
        if r.part.is_some() {
            return fail(self, out, FailReason::Busy);
        }
        r.sessions
            .retain(|(_, at)| now.saturating_sub(*at) < slot_every);
        if r.sessions.iter().any(|(p, _)| *p == prefix(&slot.0)) {
            return fail(self, out, FailReason::RateLimited);
        }
        r.sessions.push((prefix(&slot.0), now));
        r.part = Some(Part {
            session,
            role: SideRole::Responder,
            peer: id,
            id: None,
            slot: slot.0,
            prepared: now,
            reported: None,
        });
        self.conns.get_mut(&id).expect("an open connection").part = Some(Part {
            session,
            role: SideRole::Initiator,
            peer: registrant,
            id: Some(request),
            slot: slot.0,
            prepared: now,
            reported: None,
        });
        let sid = SessionId(session);
        self.send(
            out,
            id,
            &ServerMsg::Prepare {
                session: sid,
                role: Role::Initiator,
                id: Some(request),
                slot,
            },
        );
        self.send(
            out,
            registrant,
            &ServerMsg::Prepare {
                session: sid,
                role: Role::Responder,
                id: None,
                slot,
            },
        );
        out.save(registrant);
        out.log(format!(
            "session {sid}: {} asks for {slot:?} of {}",
            self.who(id),
            self.who(registrant)
        ));
    }

    #[allow(clippy::too_many_arguments)]
    fn endpoint(
        &mut self,
        out: &mut Outs,
        id: u64,
        session: SessionId,
        public: Option<SocketAddr>,
        local: Option<SocketAddr>,
        took: u32,
        now: u64,
    ) {
        let conn = self.conns.get_mut(&id).expect("an open connection");
        let Some(part) = conn.part.as_mut().filter(|p| p.session == session.0) else {
            // a session that ended meanwhile
            return;
        };
        let rtt = now
            .saturating_sub(part.prepared)
            .saturating_sub(u64::from(took));
        part.reported = Some(Reported { public, local, rtt });
        let peer = part.peer;
        out.save(id);
        let ready = self
            .conns
            .get(&peer)
            .and_then(|p| p.part.as_ref())
            .is_some_and(|p| p.session == session.0 && p.reported.is_some());
        if ready {
            self.punch(out, id, peer);
        }
    }

    /// Both sides reported: tells each where and when to punch, and ends the session.
    fn punch(&mut self, out: &mut Outs, a: u64, b: u64) {
        let side = |c: &Coordinator, id: u64| {
            let conn = &c.conns[&id];
            let part = conn.part.clone().expect("a part");
            let r = part.reported.expect("reported");
            // without STUN, the address seen here with the local port: right behind a NAT
            // that keeps ports
            let public = r
                .public
                .or_else(|| Some(SocketAddr::new(conn.ip?, r.local?.port())));
            (part, r, public)
        };
        let (pa, ra, public_a) = side(self, a);
        let (pb, rb, public_b) = side(self, b);
        let sid = SessionId(pa.session);
        let (Some(public_a), Some(public_b)) = (public_a, public_b) else {
            for (id, part) in [(a, &pa), (b, &pb)] {
                self.fail(out, id, part.id, Some(sid), FailReason::NoEndpoint);
            }
            self.end(out, a);
            self.end(out, b);
            out.log(format!("session {sid}: an endpoint is unknown"));
            return;
        };
        // both behind one public address: each tries the other's own address first
        let same = public_a.ip() == public_b.ip() && ra.local.is_some() && rb.local.is_some();
        // the punch starts when the later side can have it, plus the lead
        let (da, db) = (ra.rtt / 2, rb.rtt / 2);
        let start = da.max(db) + self.config.lead;
        for (id, part, peer, peer_local, d) in [
            (a, &pa, public_b, rb.local, da),
            (b, &pb, public_a, ra.local, db),
        ] {
            let msg = ServerMsg::Punch {
                session: sid,
                role: part.role.into(),
                peer,
                peer_local: peer_local.filter(|_| same),
                delay: (start - d) as u32,
                window: self.config.window,
                local_phase: if same { self.config.local_phase } else { 0 },
            };
            self.send(out, id, &msg);
        }
        out.log(format!(
            "session {sid}: punch {} ({} ms) <-> {} ({} ms){}",
            public_a,
            ra.rtt,
            public_b,
            rb.rtt,
            if same { ", behind one address" } else { "" }
        ));
        self.end(out, a);
        self.end(out, b);
    }

    fn end(&mut self, out: &mut Outs, id: u64) {
        if let Some(c) = self.conns.get_mut(&id) {
            c.part = None;
            out.save(id);
        }
    }

    /// Connection `id` closed (or broke).
    pub fn closed(&mut self, id: u64, _now: u64) -> Vec<Out> {
        let mut out = Outs(std::mem::take(&mut self.pending));
        let who = self.who(id);
        let Some(conn) = self.conns.remove(&id) else {
            return out.0;
        };
        if let Some(part) = conn.part
            && let Some(peer) = self.conns.get(&part.peer)
            && peer
                .part
                .as_ref()
                .is_some_and(|p| p.session == part.session)
        {
            let request = peer.part.as_ref().and_then(|p| p.id);
            self.fail(
                &mut out,
                part.peer,
                request,
                Some(SessionId(part.session)),
                FailReason::PeerGone,
            );
            self.end(&mut out, part.peer);
        }
        if conn.key.is_some() {
            out.log(format!("{who}: closed"));
        }
        out.0
    }

    /// When [`Coordinator::tick`] has something to do next.
    pub fn deadline(&self) -> Option<u64> {
        let handshakes = self
            .conns
            .values()
            .filter(|c| c.ciphers.is_none())
            .map(|c| c.opened + self.config.handshake_timeout);
        let sessions = self
            .conns
            .values()
            .filter_map(|c| c.part.as_ref())
            .map(|p| p.prepared + self.config.endpoint_timeout);
        handshakes.chain(sessions).min()
    }

    /// Time passed: the handshakes not done in time are closed, and the sessions whose
    /// endpoints did not all come in time fail.
    pub fn tick(&mut self, now: u64) -> Vec<Out> {
        let mut out = Outs(std::mem::take(&mut self.pending));
        let slow: Vec<u64> = self
            .conns
            .values()
            .filter(|c| c.ciphers.is_none() && now >= c.opened + self.config.handshake_timeout)
            .map(|c| c.id)
            .collect();
        for id in slow {
            self.refuse(&mut out, id, "no handshake in time", now);
        }
        let late: Vec<(u64, u64)> = self
            .conns
            .values()
            .filter_map(|c| c.part.as_ref().map(|p| (c.id, p)))
            .filter(|(_, p)| now >= p.prepared + self.config.endpoint_timeout)
            .map(|(id, p)| (id, p.session))
            .collect();
        for (id, session) in late {
            let Some(part) = self.conns.get(&id).and_then(|c| c.part.clone()) else {
                continue;
            };
            if part.session != session {
                continue;
            }
            self.fail(
                &mut out,
                id,
                part.id,
                Some(SessionId(session)),
                FailReason::NoEndpoint,
            );
            self.end(&mut out, id);
            if part.reported.is_none() {
                out.log(format!(
                    "session {}: {} reported no endpoint",
                    SessionId(session),
                    self.who(id)
                ));
            }
        }
        out.0
    }
}

#[cfg(test)]
mod tests;
