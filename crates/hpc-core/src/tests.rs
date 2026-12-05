use super::*;
use ed25519_dalek::{Signer, SigningKey};
use hpc_protocol::noise::Initiator;

const NET: &str = "test";
const SECRET: [u8; 32] = [9; 32];
const A: u64 = 1;
const B: u64 = 2;

fn owner() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn policy() -> Policy {
    Policy {
        owner: Some(owner().verifying_key().to_bytes()),
        revoked: Vec::new(),
    }
}

fn coordinator() -> Coordinator {
    Coordinator::new(NET, Config::default(), policy(), SECRET)
}

fn cert(secret: &[u8; 32]) -> Vec<u8> {
    owner()
        .sign(&noise::enrollment(NET, &noise::public_key(secret)))
        .to_bytes()
        .to_vec()
}

fn slot(n: u8) -> Slot {
    Slot([n; 32])
}

/// A client's side of a connection.
struct Client {
    id: u64,
    t: noise::Transport,
}

impl Client {
    /// Opens connection `id` from `ip` and does its handshake with `payload`; the client and
    /// its welcome, or the coordinator's outputs if it was refused.
    fn try_connect(
        c: &mut Coordinator,
        id: u64,
        ip: &str,
        secret: [u8; 32],
        payload: &[u8],
        now: u64,
    ) -> Result<(Self, ServerMsg), Vec<Out>> {
        let mut outs = c.open(id, Some(ip.parse().unwrap()), "t", now);
        if outs.iter().any(|o| matches!(o, Out::Close { .. })) {
            return Err(outs);
        }
        let (init, m1) = Initiator::start(
            secret,
            [id as u8 + 100; 32],
            &c.public_key(),
            &noise::prologue(NET),
            payload,
        )
        .unwrap();
        outs = c.binary(id, &m1, now, [id as u8; 32]);
        let Some(answer) = outs.iter().find_map(|o| match o {
            Out::Send { to, data } if *to == id => Some(data.clone()),
            _ => None,
        }) else {
            return Err(outs);
        };
        let (t, welcome) = init.finish(&answer).unwrap();
        Ok((
            Self { id, t },
            ServerMsg::decode(std::str::from_utf8(&welcome).unwrap()).unwrap(),
        ))
    }

    fn connect(c: &mut Coordinator, id: u64, ip: &str, now: u64) -> Self {
        let secret = [id as u8; 32];
        Self::try_connect(c, id, ip, secret, &cert(&secret), now)
            .unwrap()
            .0
    }

    fn say(&mut self, c: &mut Coordinator, msg: &ClientMsg, now: u64, random: u8) -> Vec<Out> {
        let data = self.t.send.encrypt(msg.encode().as_bytes()).unwrap();
        c.binary(self.id, &data, now, [random; 32])
    }

    /// What `outs` sends this client, opened in order.
    fn heard(&mut self, outs: &[Out]) -> Vec<ServerMsg> {
        outs.iter()
            .filter_map(|o| match o {
                Out::Send { to, data } if *to == self.id => {
                    let plain = self.t.recv.decrypt(data).expect("a message that opens");
                    Some(ServerMsg::decode(std::str::from_utf8(&plain).unwrap()).unwrap())
                }
                _ => None,
            })
            .collect()
    }
}

fn closed(outs: &[Out], id: u64) -> Option<String> {
    outs.iter().find_map(|o| match o {
        Out::Close { to, reason, .. } if *to == id => Some(reason.clone()),
        _ => None,
    })
}

/// A registers slot 9, B asks for it.
fn prepared() -> (Coordinator, Client, Client, SessionId) {
    let mut c = coordinator();
    let mut a = Client::connect(&mut c, A, "198.51.100.1", 0);
    let mut b = Client::connect(&mut c, B, "203.0.113.2", 0);
    let outs = a.say(
        &mut c,
        &ClientMsg::Register {
            slots: vec![slot(9)],
        },
        10,
        0,
    );
    assert_eq!(a.heard(&outs), [ServerMsg::Registered { slots: 1 }]);
    let outs = b.say(
        &mut c,
        &ClientMsg::Rendezvous {
            id: 5,
            slot: slot(9),
        },
        20,
        0xAB,
    );
    let sid = SessionId(u64::from_le_bytes([0xAB; 8]));
    assert_eq!(
        b.heard(&outs),
        [ServerMsg::Prepare {
            session: sid,
            role: Role::Initiator,
            id: Some(5),
            slot: slot(9)
        }]
    );
    assert_eq!(
        a.heard(&outs),
        [ServerMsg::Prepare {
            session: sid,
            role: Role::Responder,
            id: None,
            slot: slot(9)
        }]
    );
    (c, a, b, sid)
}

#[test]
fn an_enrolled_client_is_welcomed() {
    let mut c = coordinator();
    let secret = [3; 32];
    let (_, welcome) =
        Client::try_connect(&mut c, A, "198.51.100.1", secret, &cert(&secret), 0).unwrap();
    assert_eq!(
        welcome,
        ServerMsg::Welcome {
            network: NET.into(),
            ip: Some("198.51.100.1".parse().unwrap()),
            stun: Config::default().stun
        }
    );
    assert_eq!(c.conn(A).unwrap().key, Some(noise::public_key(&secret)));
}

#[test]
fn a_client_not_enrolled_is_closed_before_anything() {
    let mut c = coordinator();
    let secret = [3; 32];
    // no enrollment, another key's, another network's, a forged one
    let other = cert(&[4; 32]);
    let elsewhere = owner()
        .sign(&noise::enrollment("other", &noise::public_key(&secret)))
        .to_bytes()
        .to_vec();
    let mut forged = cert(&secret);
    forged[10] ^= 1;
    for (n, payload) in [Vec::new(), other, elsewhere, forged]
        .into_iter()
        .enumerate()
    {
        let id = 10 + n as u64;
        let outs = Client::try_connect(&mut c, id, "198.51.100.1", secret, &payload, 0)
            .err()
            .unwrap();
        assert_eq!(closed(&outs, id).as_deref(), Some("a key not enrolled"));
        assert!(!outs.iter().any(|o| matches!(o, Out::Send { .. })));
        assert!(c.conn(id).is_none());
    }
    // what is not a handshake at all
    c.open(20, None, "", 0);
    let outs = c.binary(20, b"GET / HTTP/1.1", 0, [0; 32]);
    assert_eq!(closed(&outs, 20).as_deref(), Some("not a handshake"));
}

#[test]
fn a_revoked_key_is_refused() {
    let secret = [3; 32];
    let mut p = policy();
    p.revoked.push(noise::public_key(&secret));
    let mut c = Coordinator::new(NET, Config::default(), p, SECRET);
    let outs = Client::try_connect(&mut c, A, "198.51.100.1", secret, &cert(&secret), 0)
        .err()
        .unwrap();
    assert_eq!(closed(&outs, A).as_deref(), Some("a revoked key"));
}

#[test]
fn an_open_network_admits_any_key() {
    let mut c = Coordinator::new(NET, Config::default(), Policy::default(), SECRET);
    assert!(Client::try_connect(&mut c, A, "198.51.100.1", [3; 32], &[], 0).is_ok());
}

#[test]
fn a_handshake_not_done_in_time_is_closed() {
    let mut c = coordinator();
    c.open(A, None, "", 0);
    assert_eq!(c.deadline(), Some(10_000));
    assert!(c.tick(9_999).is_empty());
    assert_eq!(
        closed(&c.tick(10_000), A).as_deref(),
        Some("no handshake in time")
    );
    assert!(c.conn(A).is_none());
}

#[test]
fn one_address_gets_so_many_connections() {
    let mut c = coordinator();
    for id in 0..16 {
        assert!(
            closed(
                &c.open(id, Some("198.51.100.1".parse().unwrap()), "", 0),
                id
            )
            .is_none()
        );
    }
    assert_eq!(
        closed(
            &c.open(99, Some("198.51.100.1".parse().unwrap()), "", 0),
            99
        )
        .as_deref(),
        Some("too many connections")
    );
    assert!(
        closed(
            &c.open(100, Some("198.51.100.2".parse().unwrap()), "", 0),
            100
        )
        .is_none()
    );
}

#[test]
fn a_replayed_or_forged_message_closes_the_connection() {
    let mut c = coordinator();
    let mut a = Client::connect(&mut c, A, "198.51.100.1", 0);
    let data =
        a.t.send
            .encrypt(ClientMsg::Register { slots: vec![] }.encode().as_bytes())
            .unwrap();
    assert!(closed(&c.binary(A, &data, 0, [0; 32]), A).is_none());
    assert_eq!(
        closed(&c.binary(A, &data, 0, [0; 32]), A).as_deref(),
        Some("a message that does not open")
    );
    let mut c = coordinator();
    let mut a = Client::connect(&mut c, A, "198.51.100.1", 0);
    let mut data = a.t.send.encrypt(b"{}").unwrap();
    data[0] ^= 1;
    assert!(closed(&c.binary(A, &data, 0, [0; 32]), A).is_some());
}

#[test]
fn only_the_keepalive_is_plain_text() {
    let mut c = coordinator();
    let _a = Client::connect(&mut c, A, "198.51.100.1", 0);
    assert_eq!(
        c.text(A, "ping", 0),
        [Out::SendText {
            to: A,
            text: "pong".into()
        }]
    );
    assert_eq!(
        closed(&c.text(A, "{\"type\":\"register\",\"slots\":[]}", 0), A).as_deref(),
        Some("a text message other than the keepalive")
    );
}

#[test]
fn both_sides_punch_at_the_same_moment() {
    let (mut c, mut a, mut b, sid) = prepared();
    let ea = ClientMsg::Endpoint {
        session: sid,
        public: Some("198.51.100.1:40001".parse().unwrap()),
        local: Some("192.168.1.10:40001".parse().unwrap()),
        took: 50,
    };
    // A answers 150 ms after prepare, having spent 50: 100 ms of round trip
    let outs = a.say(&mut c, &ea, 170, 0);
    assert!(a.heard(&outs).is_empty());
    let eb = ClientMsg::Endpoint {
        session: sid,
        public: Some("203.0.113.2:51000".parse().unwrap()),
        local: Some("10.0.0.5:6000".parse().unwrap()),
        took: 80,
    };
    // B: 300 ms of round trip
    let outs = b.say(&mut c, &eb, 400, 0);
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
    ) = (&a.heard(&outs)[0], &b.heard(&outs)[0])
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
    let mut c = coordinator();
    let mut a = Client::connect(&mut c, A, "198.51.100.1", 0);
    let mut b = Client::connect(&mut c, B, "198.51.100.1", 0);
    let outs = a.say(
        &mut c,
        &ClientMsg::Register {
            slots: vec![slot(1)],
        },
        0,
        0,
    );
    a.heard(&outs);
    let outs = b.say(
        &mut c,
        &ClientMsg::Rendezvous {
            id: 1,
            slot: slot(1),
        },
        0,
        7,
    );
    a.heard(&outs);
    b.heard(&outs);
    let sid = SessionId(u64::from_le_bytes([7; 8]));
    // no STUN: the seen address with the local port
    let e = |local: &str| ClientMsg::Endpoint {
        session: sid,
        public: None,
        local: Some(local.parse().unwrap()),
        took: 0,
    };
    a.say(&mut c, &e("192.168.1.10:4000"), 0, 0);
    let outs = b.say(&mut c, &e("192.168.1.20:5000"), 0, 0);
    let ServerMsg::Punch {
        peer,
        peer_local,
        local_phase,
        ..
    } = &a.heard(&outs)[0]
    else {
        panic!("no punch");
    };
    assert_eq!(*peer, "198.51.100.1:5000".parse().unwrap());
    assert_eq!(*peer_local, Some("192.168.1.20:5000".parse().unwrap()));
    assert_eq!(*local_phase, 3_000);
}

#[test]
fn requests_fail_for_what_cannot_be_paired() {
    let (mut c, mut a, mut b, sid) = prepared();
    let ask = |id, s| ClientMsg::Rendezvous { id, slot: slot(s) };
    // B is in a session already
    let outs = b.say(&mut c, &ask(6, 9), 30, 1);
    assert_eq!(
        b.heard(&outs),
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
        a.heard(&outs)[0],
        ServerMsg::Fail {
            reason: FailReason::NoEndpoint,
            ..
        }
    ));
    assert_eq!(
        b.heard(&outs),
        [ServerMsg::Fail {
            id: Some(5),
            session: Some(sid),
            reason: FailReason::NoEndpoint
        }]
    );
    // the slot had a session less than 10 s ago
    let outs = b.say(&mut c, &ask(7, 9), 6_000, 2);
    assert_eq!(
        b.heard(&outs)[0],
        ServerMsg::Fail {
            id: Some(7),
            session: None,
            reason: FailReason::RateLimited
        }
    );
    // B's bucket: three requests, the fourth within 20 s refused
    let outs = b.say(&mut c, &ask(8, 4), 6_000, 3);
    assert_eq!(
        b.heard(&outs)[0],
        ServerMsg::Fail {
            id: Some(8),
            session: None,
            reason: FailReason::RateLimited
        }
    );
    let outs = b.say(&mut c, &ask(9, 4), 30_000, 3);
    assert_eq!(
        b.heard(&outs)[0],
        ServerMsg::Fail {
            id: Some(9),
            session: None,
            reason: FailReason::UnknownSlot
        }
    );
    let outs = a.say(&mut c, &ask(1, 9), 30_000, 3);
    assert_eq!(
        a.heard(&outs)[0],
        ServerMsg::Fail {
            id: Some(1),
            session: None,
            reason: FailReason::OwnSlot
        }
    );
}

#[test]
fn a_side_going_away_ends_the_session() {
    let (mut c, _a, mut b, sid) = prepared();
    let outs = c.closed(A, 30);
    assert_eq!(
        b.heard(&outs),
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
    let (c, mut a, mut b, sid) = prepared();
    // what a hibernating runtime keeps: each connection's state, as bytes
    let kept: Vec<Vec<u8>> = [A, B]
        .iter()
        .map(|id| c.conn(*id).unwrap().to_bytes())
        .collect();
    let mut c = Coordinator::restore(
        NET,
        Config::default(),
        policy(),
        SECRET,
        kept.iter().map(|b| Conn::from_bytes(b).unwrap()),
    );
    let e = ClientMsg::Endpoint {
        session: sid,
        public: Some("198.51.100.1:1".parse().unwrap()),
        local: None,
        took: 0,
    };
    a.say(&mut c, &e, 30, 0);
    let e = ClientMsg::Endpoint {
        session: sid,
        public: Some("203.0.113.2:2".parse().unwrap()),
        local: None,
        took: 0,
    };
    let outs = b.say(&mut c, &e, 40, 0);
    assert!(matches!(a.heard(&outs)[0], ServerMsg::Punch { .. }));
}

#[test]
fn a_connections_state_fits_a_socket_attachment() {
    // the most a connection holds: 16 slots, 16 recent sessions, a session, a long agent
    let (mut c, _a, mut b, _) = prepared();
    let slots: Vec<Slot> = (0..16).map(|n| Slot([0xEE - n; 32])).collect();
    b.say(&mut c, &ClientMsg::Register { slots }, 100, 0);
    let mut conn = c.conn(A).unwrap().clone();
    conn.agent = "x".repeat(64);
    conn.slots = (0..16).map(|n| [n; 32]).collect();
    conn.sessions = (0..16).map(|n| (u64::MAX - n, u64::MAX)).collect();
    conn.ip = Some("2001:db8::1".parse().unwrap());
    let bytes = conn.to_bytes();
    assert_eq!(Conn::from_bytes(&bytes), Some(conn));
    // kept as base64 text, under Cloudflare's 2,048 bytes
    assert!(bytes.len().div_ceil(3) * 4 < 2000, "{} bytes", bytes.len());
}

#[test]
fn a_bad_message_closes_the_connection() {
    let mut c = coordinator();
    let mut a = Client::connect(&mut c, A, "198.51.100.1", 0);
    let data =
        a.t.send
            .encrypt(b"{\"type\":\"register\",\"slots\":[\"zz\"]}")
            .unwrap();
    let outs = c.binary(A, &data, 0, [0; 32]);
    assert_eq!(
        a.heard(&outs),
        [ServerMsg::Error {
            reason: "bad field `slots`".into()
        }]
    );
    assert_eq!(closed(&outs, A).as_deref(), Some("bad field `slots`"));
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

#[test]
fn a_newer_connection_of_a_key_replaces_the_older() {
    let mut c = coordinator();
    let secret = [5; 32];
    let (mut old, _) =
        Client::try_connect(&mut c, A, "198.51.100.1", secret, &cert(&secret), 0).unwrap();
    // the same key again, from elsewhere: its handshake's outputs close the older one
    c.open(B, Some("198.51.100.9".parse().unwrap()), "t", 10);
    let (init, m1) = Initiator::start(
        secret,
        [77; 32],
        &c.public_key(),
        &noise::prologue(NET),
        &cert(&secret),
    )
    .unwrap();
    let outs = c.binary(B, &m1, 10, [B as u8; 32]);
    let answer = outs.iter().find_map(|o| match o {
        Out::Send { to, data } if *to == B => Some(data.clone()),
        _ => None,
    });
    assert!(init.finish(&answer.unwrap()).is_some());
    assert_eq!(
        closed(&outs, A).as_deref(),
        Some("replaced by a newer connection of its key")
    );
    assert_eq!(
        old.heard(&outs),
        [ServerMsg::Error {
            reason: "replaced by a newer connection of its key".into()
        }]
    );
    assert!(c.conn(A).is_none());
    assert_eq!(c.conn(B).unwrap().key, Some(noise::public_key(&secret)));
}

#[test]
fn a_key_revoked_meanwhile_is_closed_after_a_restore() {
    let (c, _a, mut b, sid) = prepared();
    let kept: Vec<Conn> = [A, B]
        .iter()
        .map(|id| c.conn(*id).unwrap().clone())
        .collect();
    // the configuration changed while the runtime slept: A's key revoked
    let mut p = policy();
    p.revoked.push(noise::public_key(&[A as u8; 32]));
    let mut c = Coordinator::restore(NET, Config::default(), p, SECRET, kept);
    assert!(c.conn(A).is_none());
    // the next event carries A's close, and B's session ends
    let outs = c.tick(30);
    assert_eq!(closed(&outs, A).as_deref(), Some("a revoked key"));
    assert_eq!(
        b.heard(&outs),
        [ServerMsg::Fail {
            id: Some(5),
            session: Some(sid),
            reason: FailReason::PeerGone
        }]
    );
    // a new owner: B's enrollment no longer holds
    let kept = vec![c.conn(B).unwrap().clone()];
    let other = Policy {
        owner: Some(SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes()),
        revoked: Vec::new(),
    };
    let mut c = Coordinator::restore(NET, Config::default(), other, SECRET, kept);
    assert_eq!(
        closed(&c.tick(40), B).as_deref(),
        Some("a key not enrolled")
    );
    assert_eq!(c.stats().connections, 0);
}
