//! The messages, one JSON object a WebSocket text message, its kind in `type`.
//!
//! A client registers *slots*, 32-byte names it shares with the peers that may ask for it
//! (how a network derives them is its own business: the coordinator only matches them); a
//! client that wants a peer sends `rendezvous` for the peer's slot. The coordinator then
//! *prepares* a session: each side opens a connection to a STUN server from a new local port,
//! learns there the public address and port its NAT gave that connection, keeps it open, and
//! reports both with `endpoint`. Once both have, the coordinator sends each `punch`, with the
//! other side's endpoint and how long to wait, so that both start at the same moment; each side
//! then connects from that port to the other's endpoint and listens on it, the first connection
//! either way being the link, and reports how it went with `result`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, SocketAddr};

use crate::json::{self, Error, Object, Writer};

/// The most slots a connection registers.
pub const MAX_SLOTS: usize = 16;
/// The most bytes of one `log`.
pub const MAX_LOG: usize = 2000;

/// A name a client registers under, which its peers compute: 32 bytes, as 64 hex digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot(pub [u8; 32]);

/// A session the coordinator prepared between two clients: 16 hex digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SessionId(pub u64);

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// `text`'s hex digits as `N` bytes.
pub fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let b = text.as_bytes();
    if b.len() != 2 * N {
        return None;
    }
    let mut out = [0; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = hex_digit(b[2 * i])? << 4 | hex_digit(b[2 * i + 1])?;
    }
    Some(out)
}

/// `bytes` as lowercase hex digits.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 * bytes.len());
    for b in bytes {
        s.push(DIGITS[usize::from(b >> 4)] as char);
        s.push(DIGITS[usize::from(b & 15)] as char);
    }
    s
}

impl Slot {
    pub fn parse(text: &str) -> Option<Self> {
        from_hex(text).map(Self)
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&to_hex(&self.0))
    }
}

impl fmt::Debug for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // the first 8 digits name a slot enough in a log
        f.write_str(&to_hex(&self.0[..4]))
    }
}

impl SessionId {
    pub fn parse(text: &str) -> Option<Self> {
        from_hex::<8>(text).map(|b| Self(u64::from_be_bytes(b)))
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&to_hex(&self.0.to_be_bytes()))
    }
}

/// A side's part in a session: the requester initiates whatever the link carries, the
/// registrant responds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Initiator,
    Responder,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Initiator => "initiator",
            Role::Responder => "responder",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "initiator" => Some(Role::Initiator),
            "responder" => Some(Role::Responder),
            _ => None,
        }
    }

    pub fn other(self) -> Self {
        match self {
            Role::Initiator => Role::Responder,
            Role::Responder => Role::Initiator,
        }
    }
}

/// Why the coordinator paired no one, or stopped a session.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FailReason {
    /// No other connection registered the slot.
    UnknownSlot,
    /// The slot is the requester's own.
    OwnSlot,
    /// Over a limit: requests, or punches of the slot.
    RateLimited,
    /// One side is already in a session.
    Busy,
    /// A side did not report its endpoint in time.
    NoEndpoint,
    /// The other side went away.
    PeerGone,
}

impl FailReason {
    pub fn as_str(self) -> &'static str {
        match self {
            FailReason::UnknownSlot => "unknown-slot",
            FailReason::OwnSlot => "own-slot",
            FailReason::RateLimited => "rate-limited",
            FailReason::Busy => "busy",
            FailReason::NoEndpoint => "no-endpoint",
            FailReason::PeerGone => "peer-gone",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [
            FailReason::UnknownSlot,
            FailReason::OwnSlot,
            FailReason::RateLimited,
            FailReason::Busy,
            FailReason::NoEndpoint,
            FailReason::PeerGone,
        ]
        .into_iter()
        .find(|r| r.as_str() == text)
    }
}

/// What a client sends.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ClientMsg {
    /// The connection's slots, replacing its earlier ones (none: unregisters).
    Register { slots: Vec<Slot> },
    /// Asks for the client registered under `slot`; `id` comes back in `prepare` or `fail`.
    Rendezvous { id: u32, slot: Slot },
    /// A side's endpoint for `session`: its public address and port as the STUN server saw
    /// them (`None` if it could not ask), its own address and port, and the milliseconds it
    /// took between `prepare` and this answer.
    Endpoint {
        session: SessionId,
        public: Option<SocketAddr>,
        local: Option<SocketAddr>,
        took: u32,
    },
    /// How a punch went.
    Result { session: SessionId, linked: bool },
    /// Lines of the client's own log, for whoever watches the coordinator's.
    Log { text: String },
}

/// What the coordinator sends.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ServerMsg {
    /// First on a connection: the network, the client's public address as the coordinator sees
    /// it, and the STUN servers (`host:port`, TCP) to learn the port with.
    Welcome {
        network: String,
        ip: Option<IpAddr>,
        stun: Vec<String>,
    },
    /// `register` taken: how many slots the connection has.
    Registered { slots: u32 },
    /// A session starts: open a STUN connection from a new port and answer `endpoint`. The
    /// requester gets its request's `id`, the registrant its `slot`.
    Prepare {
        session: SessionId,
        role: Role,
        id: Option<u32>,
        slot: Slot,
    },
    /// Punch: wait `delay` ms, then for `window` ms connect from the port of the STUN
    /// connection to `peer` (to `peer_local` first, for `local_phase` ms, when both sides are
    /// behind the same public address) while listening on it.
    Punch {
        session: SessionId,
        role: Role,
        peer: SocketAddr,
        peer_local: Option<SocketAddr>,
        delay: u32,
        window: u32,
        local_phase: u32,
    },
    /// No pairing for request `id`, or session `session` stopped.
    Fail {
        id: Option<u32>,
        session: Option<SessionId>,
        reason: FailReason,
    },
    /// A message the coordinator could not take; the connection closes after it.
    Error { reason: String },
}

fn addr(o: &Object, key: &'static str) -> Result<Option<SocketAddr>, Error> {
    match o.opt_str(key)? {
        Some(s) => s.parse().map(Some).map_err(|_| Error::Field(key)),
        None => Ok(None),
    }
}

fn slot(o: &Object, key: &'static str) -> Result<Slot, Error> {
    Slot::parse(o.str(key)?).ok_or(Error::Field(key))
}

fn session(o: &Object, key: &'static str) -> Result<SessionId, Error> {
    SessionId::parse(o.str(key)?).ok_or(Error::Field(key))
}

fn u32_field(o: &Object, key: &'static str) -> Result<u32, Error> {
    u32::try_from(o.num(key)?).map_err(|_| Error::Field(key))
}

fn opt_u32(o: &Object, key: &'static str) -> Result<Option<u32>, Error> {
    o.opt_num(key)?
        .map(|n| u32::try_from(n).map_err(|_| Error::Field(key)))
        .transpose()
}

fn text(addr: Option<SocketAddr>) -> Option<String> {
    addr.map(|a| a.to_string())
}

impl ClientMsg {
    pub fn encode(&self) -> String {
        match self {
            ClientMsg::Register { slots } => {
                let hex: Vec<String> = slots.iter().map(|s| s.to_string()).collect();
                Writer::new("register")
                    .strings("slots", hex.iter().map(String::as_str))
                    .finish()
            }
            ClientMsg::Rendezvous { id, slot } => Writer::new("rendezvous")
                .num("id", u64::from(*id))
                .str("slot", &slot.to_string())
                .finish(),
            ClientMsg::Endpoint {
                session,
                public,
                local,
                took,
            } => Writer::new("endpoint")
                .str("session", &session.to_string())
                .opt_str("public", text(*public).as_deref())
                .opt_str("local", text(*local).as_deref())
                .num("took", u64::from(*took))
                .finish(),
            ClientMsg::Result { session, linked } => Writer::new("result")
                .str("session", &session.to_string())
                .bool("linked", *linked)
                .finish(),
            ClientMsg::Log { text } => Writer::new("log").str("text", text).finish(),
        }
    }

    pub fn decode(text: &str) -> Result<Self, Error> {
        let o = json::parse(text)?;
        Ok(match o.str("type")? {
            "register" => {
                let hex = o.strings("slots")?;
                if hex.len() > MAX_SLOTS {
                    return Err(Error::Field("slots"));
                }
                let slots = hex
                    .iter()
                    .map(|h| Slot::parse(h).ok_or(Error::Field("slots")))
                    .collect::<Result<_, _>>()?;
                ClientMsg::Register { slots }
            }
            "rendezvous" => ClientMsg::Rendezvous {
                id: u32_field(&o, "id")?,
                slot: slot(&o, "slot")?,
            },
            "endpoint" => ClientMsg::Endpoint {
                session: session(&o, "session")?,
                public: addr(&o, "public")?,
                local: addr(&o, "local")?,
                took: u32_field(&o, "took")?,
            },
            "result" => ClientMsg::Result {
                session: session(&o, "session")?,
                linked: o.bool("linked")?,
            },
            "log" => {
                let text = o.str("text")?;
                if text.len() > MAX_LOG {
                    return Err(Error::Field("text"));
                }
                ClientMsg::Log { text: text.into() }
            }
            _ => return Err(Error::Type),
        })
    }
}

impl ServerMsg {
    pub fn encode(&self) -> String {
        match self {
            ServerMsg::Welcome { network, ip, stun } => Writer::new("welcome")
                .str("network", network)
                .opt_str("ip", ip.map(|ip| ip.to_string()).as_deref())
                .strings("stun", stun.iter().map(String::as_str))
                .finish(),
            ServerMsg::Registered { slots } => Writer::new("registered")
                .num("slots", u64::from(*slots))
                .finish(),
            ServerMsg::Prepare {
                session,
                role,
                id,
                slot,
            } => Writer::new("prepare")
                .str("session", &session.to_string())
                .str("role", role.as_str())
                .opt_num("id", id.map(u64::from))
                .str("slot", &slot.to_string())
                .finish(),
            ServerMsg::Punch {
                session,
                role,
                peer,
                peer_local,
                delay,
                window,
                local_phase,
            } => Writer::new("punch")
                .str("session", &session.to_string())
                .str("role", role.as_str())
                .str("peer", &peer.to_string())
                .opt_str("peer_local", text(*peer_local).as_deref())
                .num("delay", u64::from(*delay))
                .num("window", u64::from(*window))
                .num("local_phase", u64::from(*local_phase))
                .finish(),
            ServerMsg::Fail {
                id,
                session,
                reason,
            } => Writer::new("fail")
                .opt_num("id", id.map(u64::from))
                .opt_str("session", session.map(|s| s.to_string()).as_deref())
                .str("reason", reason.as_str())
                .finish(),
            ServerMsg::Error { reason } => Writer::new("error").str("reason", reason).finish(),
        }
    }

    pub fn decode(text: &str) -> Result<Self, Error> {
        let o = json::parse(text)?;
        let role = |o: &Object| Role::parse(o.str("role")?).ok_or(Error::Field("role"));
        Ok(match o.str("type")? {
            "welcome" => ServerMsg::Welcome {
                network: o.str("network")?.into(),
                ip: match o.opt_str("ip")? {
                    Some(s) => Some(s.parse().map_err(|_| Error::Field("ip"))?),
                    None => None,
                },
                stun: o.strings("stun")?.to_vec(),
            },
            "registered" => ServerMsg::Registered {
                slots: u32_field(&o, "slots")?,
            },
            "prepare" => ServerMsg::Prepare {
                session: session(&o, "session")?,
                role: role(&o)?,
                id: opt_u32(&o, "id")?,
                slot: slot(&o, "slot")?,
            },
            "punch" => ServerMsg::Punch {
                session: session(&o, "session")?,
                role: role(&o)?,
                peer: addr(&o, "peer")?.ok_or(Error::Field("peer"))?,
                peer_local: addr(&o, "peer_local")?,
                delay: u32_field(&o, "delay")?,
                window: u32_field(&o, "window")?,
                local_phase: u32_field(&o, "local_phase")?,
            },
            "fail" => ServerMsg::Fail {
                id: opt_u32(&o, "id")?,
                session: match o.opt_str("session")? {
                    Some(s) => Some(SessionId::parse(s).ok_or(Error::Field("session"))?),
                    None => None,
                },
                reason: FailReason::parse(o.str("reason")?).ok_or(Error::Field("reason"))?,
            },
            "error" => ServerMsg::Error {
                reason: o.str("reason")?.into(),
            },
            _ => return Err(Error::Type),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn every_message_reads_back() {
        let s = Slot([0xAB; 32]);
        let session = SessionId(0x0123_4567_89AB_CDEF);
        let a: SocketAddr = "203.0.113.7:40123".parse().unwrap();
        let b: SocketAddr = "[2001:db8::1]:8333".parse().unwrap();
        for m in [
            ClientMsg::Register {
                slots: vec![s, Slot([1; 32])],
            },
            ClientMsg::Register { slots: vec![] },
            ClientMsg::Rendezvous { id: 7, slot: s },
            ClientMsg::Endpoint {
                session,
                public: Some(a),
                local: Some(b),
                took: 120,
            },
            ClientMsg::Endpoint {
                session,
                public: None,
                local: None,
                took: 0,
            },
            ClientMsg::Result {
                session,
                linked: true,
            },
            ClientMsg::Log {
                text: "boot\n\"x\"\n".into(),
            },
        ] {
            assert_eq!(
                ClientMsg::decode(&m.encode()),
                Ok(m.clone()),
                "{}",
                m.encode()
            );
        }
        for m in [
            ServerMsg::Welcome {
                network: "ecsn".into(),
                ip: Some(a.ip()),
                stun: vec!["turn.cloudflare.com:3478".into()],
            },
            ServerMsg::Registered { slots: 2 },
            ServerMsg::Prepare {
                session,
                role: Role::Initiator,
                id: Some(3),
                slot: s,
            },
            ServerMsg::Prepare {
                session,
                role: Role::Responder,
                id: None,
                slot: s,
            },
            ServerMsg::Punch {
                session,
                role: Role::Responder,
                peer: a,
                peer_local: Some(b),
                delay: 340,
                window: 10_000,
                local_phase: 3_000,
            },
            ServerMsg::Fail {
                id: Some(3),
                session: None,
                reason: FailReason::RateLimited,
            },
            ServerMsg::Fail {
                id: None,
                session: Some(session),
                reason: FailReason::PeerGone,
            },
            ServerMsg::Error {
                reason: "too many slots".into(),
            },
        ] {
            assert_eq!(
                ServerMsg::decode(&m.encode()),
                Ok(m.clone()),
                "{}",
                m.encode()
            );
        }
    }

    #[test]
    fn the_wire_looks_as_documented() {
        let m = ServerMsg::Punch {
            session: SessionId(1),
            role: Role::Initiator,
            peer: "198.51.100.2:5000".parse().unwrap(),
            peer_local: None,
            delay: 250,
            window: 10_000,
            local_phase: 0,
        };
        assert_eq!(
            m.encode(),
            r#"{"type":"punch","session":"0000000000000001","role":"initiator","peer":"198.51.100.2:5000","peer_local":null,"delay":250,"window":10000,"local_phase":0}"#
        );
    }

    #[test]
    fn bad_fields_are_refused() {
        assert_eq!(ClientMsg::decode(r#"{"type":"nope"}"#), Err(Error::Type));
        assert_eq!(
            ClientMsg::decode(r#"{"type":"rendezvous","id":1,"slot":"ab"}"#),
            Err(Error::Field("slot"))
        );
        assert_eq!(
            ClientMsg::decode(r#"{"type":"rendezvous","id":4294967296,"slot":"00"}"#),
            Err(Error::Field("id"))
        );
    }
}
