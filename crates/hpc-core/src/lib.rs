//! The coordinator of one network, apart from any runtime: it takes the connections' events
//! (opened, a message, closed, the time passing) and answers what to send, close, keep and log
//! ([`Out`]). The Cloudflare Worker and the native server run it the same way.
//!
//! All its state is in the connections ([`Conn`]): their slots and limits, and their part in
//! a session being prepared. A runtime that forgets the coordinator between events (a Durable
//! Object hibernating) keeps each connection's [`Conn`] with it ([`Out::Save`]) and rebuilds the
//! coordinator from them ([`Coordinator::restore`]).
//!
//! Time is in milliseconds, of any clock that does not go back.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use hpc_protocol::json::Error as JsonError;
use hpc_protocol::{ClientMsg, FailReason, Role, ServerMsg, SessionId, Slot};
use serde::{Deserialize, Serialize};

/// The limits and timings of a network.
#[derive(Clone, Debug)]
pub struct Config {
    /// The STUN servers announced in `welcome`.
    pub stun: Vec<String>,
    /// `register`: a burst, then one every interval (ms).
    pub register_burst: u64,
    pub register_every: u64,
    /// `rendezvous`: a burst, then one every interval (ms).
    pub rendezvous_burst: u64,
    pub rendezvous_every: u64,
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
            register_burst: 3,
            register_every: 10_000,
            rendezvous_burst: 3,
            rendezvous_every: 20_000,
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

/// A connection's part in a session being prepared.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Part {
    pub session: u64,
    pub role: SideRole,
    /// The other side's connection.
    pub peer: u64,
    /// The requester's request id.
    pub id: Option<u32>,
    #[serde(with = "slot_hex")]
    pub slot: Slot,
    /// When `prepare` was sent.
    pub prepared: u64,
    pub reported: Option<Reported>,
}

/// [`Role`], kept with a connection.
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

mod slot_hex {
    use hpc_protocol::Slot;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(slot: &Slot, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(slot)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Slot, D::Error> {
        let text = String::deserialize(d)?;
        Slot::parse(&text).ok_or_else(|| serde::de::Error::custom("not a slot"))
    }
}

mod slots_hex {
    use hpc_protocol::Slot;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(slots: &[Slot], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(slots.iter().map(|slot| slot.to_string()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Slot>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|t| Slot::parse(t).ok_or_else(|| serde::de::Error::custom("not a slot")))
            .collect()
    }
}

/// A connection: who it is, what it registered, its limits, its session.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Conn {
    pub id: u64,
    /// Its public address as the coordinator sees it.
    pub ip: Option<IpAddr>,
    /// What it says it is (its user agent).
    pub agent: String,
    #[serde(with = "slots_hex")]
    pub slots: Vec<Slot>,
    /// When it last registered (orders two connections registering one slot: the newer wins).
    pub registered: u64,
    pub register_limit: Bucket,
    pub rendezvous_limit: Bucket,
    /// Its slots' last sessions: (slot as hex, when).
    pub sessions: Vec<(String, u64)>,
    pub part: Option<Part>,
}

/// What the runtime does for the coordinator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    /// Send this text message on that connection.
    Send { to: u64, text: String },
    /// Close that connection.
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
    conns: BTreeMap<u64, Conn>,
}

/// The outputs of one event.
struct Outs(Vec<Out>);

impl Outs {
    fn send(&mut self, to: u64, msg: &ServerMsg) {
        self.0.push(Out::Send {
            to,
            text: msg.encode(),
        });
    }

    fn save(&mut self, id: u64) {
        if !self.0.contains(&Out::Save { id }) {
            self.0.push(Out::Save { id });
        }
    }
}

impl Coordinator {
    pub fn new(network: &str, config: Config) -> Self {
        Self {
            network: network.into(),
            config,
            conns: BTreeMap::new(),
        }
    }

    /// The coordinator again from its connections' [`Conn`]s.
    pub fn restore(network: &str, config: Config, conns: impl IntoIterator<Item = Conn>) -> Self {
        let mut c = Self::new(network, config);
        for conn in conns {
            c.conns.insert(conn.id, conn);
        }
        c
    }

    pub fn network(&self) -> &str {
        &self.network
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
                "{} {} {}",
                id,
                c.ip.map_or("?".into(), |ip| ip.to_string()),
                if c.agent.is_empty() { "-" } else { &c.agent }
            ),
            None => format!("{id}"),
        }
    }

    /// A connection opened, from `ip`, saying it is `agent`.
    pub fn open(&mut self, id: u64, ip: Option<IpAddr>, agent: &str, now: u64) -> Vec<Out> {
        let mut out = Outs(Vec::new());
        let agent: String = agent.chars().take(64).collect();
        self.conns.insert(
            id,
            Conn {
                id,
                ip,
                agent,
                slots: Vec::new(),
                registered: now,
                register_limit: Bucket::default(),
                rendezvous_limit: Bucket::default(),
                sessions: Vec::new(),
                part: None,
            },
        );
        out.send(
            id,
            &ServerMsg::Welcome {
                network: self.network.clone(),
                ip,
                stun: self.config.stun.clone(),
            },
        );
        out.save(id);
        out.0.push(Out::Log(format!("{}: connected", self.who(id))));
        out.0
    }

    /// The connection that registered `slot` last, if any.
    fn registrant(&self, slot: &Slot) -> Option<u64> {
        self.conns
            .values()
            .filter(|c| c.slots.contains(slot))
            .max_by_key(|c| (c.registered, c.id))
            .map(|c| c.id)
    }

    /// A text message on connection `id`; `random` names a session it may start.
    pub fn message(&mut self, id: u64, text: &str, now: u64, random: u64) -> Vec<Out> {
        let mut out = Outs(Vec::new());
        if !self.conns.contains_key(&id) {
            return out.0;
        }
        if text.len() > self.config.max_message {
            self.refuse(&mut out, id, "message too large");
            return out.0;
        }
        let msg = match ClientMsg::decode(text) {
            Ok(msg) => msg,
            Err(e) => {
                let why = match e {
                    JsonError::Syntax => "not a JSON object".into(),
                    JsonError::Field(f) => format!("bad field `{f}`"),
                    JsonError::Type => "unknown type".into(),
                };
                self.refuse(&mut out, id, &why);
                return out.0;
            }
        };
        match msg {
            ClientMsg::Register { slots } => self.register(&mut out, id, slots, now),
            ClientMsg::Rendezvous { id: request, slot } => {
                self.rendezvous(&mut out, id, request, slot, now, random)
            }
            ClientMsg::Endpoint {
                session,
                public,
                local,
                took,
            } => self.endpoint(&mut out, id, session, public, local, took, now),
            ClientMsg::Result { session, linked } => out.0.push(Out::Log(format!(
                "{}: session {session} {}",
                self.who(id),
                if linked { "linked" } else { "not linked" }
            ))),
            ClientMsg::Log { text } => {
                let who = self.who(id);
                for line in text.lines().filter(|l| !l.is_empty()) {
                    out.0.push(Out::Log(format!("{who}: | {line}")));
                }
            }
        }
        out.0
    }

    fn refuse(&mut self, out: &mut Outs, id: u64, why: &str) {
        out.send(id, &ServerMsg::Error { reason: why.into() });
        out.0.push(Out::Close {
            to: id,
            code: 1008,
            reason: why.into(),
        });
        out.0
            .push(Out::Log(format!("{}: refused, {why}", self.who(id))));
        for o in self.closed(id, 0) {
            out.0.push(o);
        }
    }

    fn register(&mut self, out: &mut Outs, id: u64, mut slots: Vec<Slot>, now: u64) {
        let (burst, every) = (self.config.register_burst, self.config.register_every);
        let conn = self.conns.get_mut(&id).expect("an open connection");
        if !conn.register_limit.take(now, burst, every) {
            out.send(
                id,
                &ServerMsg::Fail {
                    id: None,
                    session: None,
                    reason: FailReason::RateLimited,
                },
            );
            return;
        }
        slots.sort();
        slots.dedup();
        conn.slots = slots;
        conn.registered = now;
        let n = conn.slots.len();
        out.send(id, &ServerMsg::Registered { slots: n as u32 });
        out.save(id);
        out.0.push(Out::Log(format!("{}: {n} slots", self.who(id))));
    }

    fn rendezvous(
        &mut self,
        out: &mut Outs,
        id: u64,
        request: u32,
        slot: Slot,
        now: u64,
        random: u64,
    ) {
        let fail = |out: &mut Outs, reason| {
            out.send(
                id,
                &ServerMsg::Fail {
                    id: Some(request),
                    session: None,
                    reason,
                },
            )
        };
        let (burst, every) = (self.config.rendezvous_burst, self.config.rendezvous_every);
        let conn = self.conns.get_mut(&id).expect("an open connection");
        let allowed = conn.rendezvous_limit.take(now, burst, every);
        out.save(id);
        if !allowed {
            return fail(out, FailReason::RateLimited);
        }
        if conn.part.is_some() {
            return fail(out, FailReason::Busy);
        }
        let Some(registrant) = self.registrant(&slot) else {
            return fail(out, FailReason::UnknownSlot);
        };
        if registrant == id {
            return fail(out, FailReason::OwnSlot);
        }
        let slot_every = self.config.slot_every;
        let hex = slot.to_string();
        let r = self.conns.get_mut(&registrant).expect("a registrant");
        if r.part.is_some() {
            return fail(out, FailReason::Busy);
        }
        r.sessions
            .retain(|(_, at)| now.saturating_sub(*at) < slot_every);
        if r.sessions.iter().any(|(s, _)| *s == hex) {
            return fail(out, FailReason::RateLimited);
        }
        r.sessions.push((hex, now));
        let session = random;
        r.part = Some(Part {
            session,
            role: SideRole::Responder,
            peer: id,
            id: None,
            slot,
            prepared: now,
            reported: None,
        });
        self.conns.get_mut(&id).expect("an open connection").part = Some(Part {
            session,
            role: SideRole::Initiator,
            peer: registrant,
            id: Some(request),
            slot,
            prepared: now,
            reported: None,
        });
        let sid = SessionId(session);
        out.send(
            id,
            &ServerMsg::Prepare {
                session: sid,
                role: Role::Initiator,
                id: Some(request),
                slot,
            },
        );
        out.send(
            registrant,
            &ServerMsg::Prepare {
                session: sid,
                role: Role::Responder,
                id: None,
                slot,
            },
        );
        out.save(id);
        out.save(registrant);
        out.0.push(Out::Log(format!(
            "session {sid}: {} asks for {slot:?} of {}",
            self.who(id),
            self.who(registrant)
        )));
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
            for (id, _) in [(a, b), (b, a)] {
                out.send(
                    id,
                    &ServerMsg::Fail {
                        id: self.conns[&id].part.as_ref().and_then(|p| p.id),
                        session: Some(sid),
                        reason: FailReason::NoEndpoint,
                    },
                );
            }
            self.end(out, a);
            self.end(out, b);
            out.0
                .push(Out::Log(format!("session {sid}: an endpoint is unknown")));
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
            out.send(
                id,
                &ServerMsg::Punch {
                    session: sid,
                    role: part.role.into(),
                    peer,
                    peer_local: peer_local.filter(|_| same),
                    delay: (start - d) as u32,
                    window: self.config.window,
                    local_phase: if same { self.config.local_phase } else { 0 },
                },
            );
        }
        out.0.push(Out::Log(format!(
            "session {sid}: punch {} ({} ms) <-> {} ({} ms){}",
            public_a,
            ra.rtt,
            public_b,
            rb.rtt,
            if same { ", behind one address" } else { "" }
        )));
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
        let mut out = Outs(Vec::new());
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
            out.send(
                part.peer,
                &ServerMsg::Fail {
                    id: peer.part.as_ref().and_then(|p| p.id),
                    session: Some(SessionId(part.session)),
                    reason: FailReason::PeerGone,
                },
            );
            self.end(&mut out, part.peer);
        }
        out.0.push(Out::Log(format!(
            "{} {}: closed",
            id,
            conn.ip.map_or("?".into(), |ip| ip.to_string())
        )));
        out.0
    }

    /// When [`Coordinator::tick`] has something to do next.
    pub fn deadline(&self) -> Option<u64> {
        self.conns
            .values()
            .filter_map(|c| c.part.as_ref())
            .map(|p| p.prepared + self.config.endpoint_timeout)
            .min()
    }

    /// Time passed: the sessions whose endpoints did not all come in time fail.
    pub fn tick(&mut self, now: u64) -> Vec<Out> {
        let mut out = Outs(Vec::new());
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
            out.send(
                id,
                &ServerMsg::Fail {
                    id: part.id,
                    session: Some(SessionId(session)),
                    reason: FailReason::NoEndpoint,
                },
            );
            self.end(&mut out, id);
            if part.reported.is_none() {
                out.0.push(Out::Log(format!(
                    "session {}: {} reported no endpoint",
                    SessionId(session),
                    self.who(id)
                )));
            }
        }
        out.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: u64 = 1;
    const B: u64 = 2;

    fn sent(outs: &[Out], to: u64) -> Vec<ServerMsg> {
        outs.iter()
            .filter_map(|o| match o {
                Out::Send { to: t, text } if *t == to => Some(ServerMsg::decode(text).unwrap()),
                _ => None,
            })
            .collect()
    }

    fn slot(n: u8) -> Slot {
        Slot([n; 32])
    }

    /// A registers slot 9, B asks for it.
    fn prepared() -> (Coordinator, SessionId) {
        let mut c = Coordinator::new("test", Config::default());
        c.open(A, Some("198.51.100.1".parse().unwrap()), "a", 0);
        c.open(B, Some("203.0.113.2".parse().unwrap()), "b", 0);
        let reg = ClientMsg::Register {
            slots: vec![slot(9)],
        }
        .encode();
        assert_eq!(
            sent(&c.message(A, &reg, 10, 0), A),
            [ServerMsg::Registered { slots: 1 }]
        );
        let ask = ClientMsg::Rendezvous {
            id: 5,
            slot: slot(9),
        }
        .encode();
        let outs = c.message(B, &ask, 20, 0xABCD);
        let sid = SessionId(0xABCD);
        assert_eq!(
            sent(&outs, B),
            [ServerMsg::Prepare {
                session: sid,
                role: Role::Initiator,
                id: Some(5),
                slot: slot(9)
            }]
        );
        assert_eq!(
            sent(&outs, A),
            [ServerMsg::Prepare {
                session: sid,
                role: Role::Responder,
                id: None,
                slot: slot(9)
            }]
        );
        (c, sid)
    }

    #[test]
    fn both_sides_punch_at_the_same_moment() {
        let (mut c, sid) = prepared();
        let ea = ClientMsg::Endpoint {
            session: sid,
            public: Some("198.51.100.1:40001".parse().unwrap()),
            local: Some("192.168.1.10:40001".parse().unwrap()),
            took: 50,
        };
        // A answers 150 ms after prepare, having spent 50: 100 ms of round trip
        assert!(sent(&c.message(A, &ea.encode(), 170, 0), A).is_empty());
        let eb = ClientMsg::Endpoint {
            session: sid,
            public: Some("203.0.113.2:51000".parse().unwrap()),
            local: Some("10.0.0.5:6000".parse().unwrap()),
            took: 80,
        };
        // B: 300 ms of round trip
        let outs = c.message(B, &eb.encode(), 400, 0);
        let (
            ServerMsg::Punch {
                peer: pa,
                delay: da,
                peer_local: la,
                ..
            },
            ServerMsg::Punch {
                peer: pb,
                delay: db,
                role,
                ..
            },
        ) = (&sent(&outs, A)[0], &sent(&outs, B)[0])
        else {
            panic!("no punch");
        };
        assert_eq!(*pa, "203.0.113.2:51000".parse().unwrap());
        assert_eq!(*pb, "198.51.100.1:40001".parse().unwrap());
        assert_eq!(*la, None, "two public addresses");
        assert_eq!(*role, Role::Initiator);
        // the later side's one way (150 ms) plus the lead: A waits 400 - 50, B 400 - 150
        assert_eq!((*da, *db), (400, 300));
        assert_eq!(c.stats().sessions, 0);
    }

    #[test]
    fn behind_one_address_each_gets_the_others_own() {
        let mut c = Coordinator::new("test", Config::default());
        c.open(A, Some("198.51.100.1".parse().unwrap()), "a", 0);
        c.open(B, Some("198.51.100.1".parse().unwrap()), "b", 0);
        c.message(
            A,
            &ClientMsg::Register {
                slots: vec![slot(1)],
            }
            .encode(),
            0,
            0,
        );
        c.message(
            B,
            &ClientMsg::Rendezvous {
                id: 1,
                slot: slot(1),
            }
            .encode(),
            0,
            7,
        );
        // no STUN: the seen address with the local port
        let e = |local: &str| ClientMsg::Endpoint {
            session: SessionId(7),
            public: None,
            local: Some(local.parse().unwrap()),
            took: 0,
        };
        c.message(A, &e("192.168.1.10:4000").encode(), 0, 0);
        let outs = c.message(B, &e("192.168.1.20:5000").encode(), 0, 0);
        let ServerMsg::Punch {
            peer,
            peer_local,
            local_phase,
            ..
        } = &sent(&outs, A)[0]
        else {
            panic!("no punch");
        };
        assert_eq!(*peer, "198.51.100.1:5000".parse().unwrap());
        assert_eq!(*peer_local, Some("192.168.1.20:5000".parse().unwrap()));
        assert_eq!(*local_phase, 3_000);
    }

    #[test]
    fn requests_fail_for_what_cannot_be_paired() {
        let (mut c, sid) = prepared();
        let ask = |id, s| ClientMsg::Rendezvous { id, slot: slot(s) }.encode();
        // B is in a session already
        assert_eq!(
            sent(&c.message(B, &ask(6, 9), 30, 1), B),
            [ServerMsg::Fail {
                id: Some(6),
                session: None,
                reason: FailReason::Busy
            }]
        );
        // the session times out without endpoints
        assert_eq!(c.deadline(), Some(5_020));
        let outs = c.tick(5_020);
        assert!(matches!(
            sent(&outs, A)[0],
            ServerMsg::Fail {
                reason: FailReason::NoEndpoint,
                ..
            }
        ));
        assert_eq!(
            sent(&outs, B),
            [ServerMsg::Fail {
                id: Some(5),
                session: Some(sid),
                reason: FailReason::NoEndpoint
            }]
        );
        // the slot had a session less than 10 s ago
        assert_eq!(
            sent(&c.message(B, &ask(7, 9), 6_000, 2), B)[0],
            ServerMsg::Fail {
                id: Some(7),
                session: None,
                reason: FailReason::RateLimited
            }
        );
        // B's bucket: three requests, the fourth within 20 s refused
        let outs = c.message(B, &ask(8, 4), 6_000, 3);
        assert_eq!(
            sent(&outs, B)[0],
            ServerMsg::Fail {
                id: Some(8),
                session: None,
                reason: FailReason::RateLimited
            }
        );
        assert_eq!(
            sent(&c.message(B, &ask(9, 4), 30_000, 3), B)[0],
            ServerMsg::Fail {
                id: Some(9),
                session: None,
                reason: FailReason::UnknownSlot
            }
        );
        assert_eq!(
            sent(&c.message(A, &ask(1, 9), 30_000, 3), A)[0],
            ServerMsg::Fail {
                id: Some(1),
                session: None,
                reason: FailReason::OwnSlot
            }
        );
    }

    #[test]
    fn a_side_going_away_ends_the_session() {
        let (mut c, sid) = prepared();
        let outs = c.closed(A, 30);
        assert_eq!(
            sent(&outs, B),
            [ServerMsg::Fail {
                id: Some(5),
                session: Some(sid),
                reason: FailReason::PeerGone
            }]
        );
        assert_eq!(
            c.stats(),
            Stats {
                connections: 1,
                slots: 0,
                sessions: 0
            }
        );
    }

    #[test]
    fn the_state_survives_through_the_connections() {
        let (c, sid) = prepared();
        // what a hibernating runtime keeps: each connection's Conn, as JSON
        let kept: Vec<String> = [A, B]
            .iter()
            .map(|id| serde_json::to_string(c.conn(*id).unwrap()).unwrap())
            .collect();
        let mut c = Coordinator::restore(
            "test",
            Config::default(),
            kept.iter().map(|j| serde_json::from_str(j).unwrap()),
        );
        let e = ClientMsg::Endpoint {
            session: sid,
            public: Some("198.51.100.1:1".parse().unwrap()),
            local: None,
            took: 0,
        };
        c.message(A, &e.encode(), 30, 0);
        let e = ClientMsg::Endpoint {
            session: sid,
            public: Some("203.0.113.2:2".parse().unwrap()),
            local: None,
            took: 0,
        };
        assert!(matches!(
            sent(&c.message(B, &e.encode(), 40, 0), A)[0],
            ServerMsg::Punch { .. }
        ));
    }

    #[test]
    fn a_bad_message_closes_the_connection() {
        let mut c = Coordinator::new("test", Config::default());
        c.open(A, None, "", 0);
        let outs = c.message(A, "{\"type\":\"register\",\"slots\":[\"zz\"]}", 0, 0);
        assert!(outs.contains(&Out::Close {
            to: A,
            code: 1008,
            reason: "bad field `slots`".into()
        }));
        assert!(c.conn(A).is_none());
    }

    #[test]
    fn the_bucket_takes_a_burst_then_one_an_interval() {
        let mut b = Bucket::default();
        assert!((0..3).all(|_| b.take(100, 3, 20)));
        assert!(!b.take(100, 3, 20));
        assert!(b.take(120, 3, 20));
        assert!(!b.take(121, 3, 20));
    }
}
