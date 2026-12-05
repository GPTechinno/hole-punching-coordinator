//! A coordinator and a STUN server on loopback, and clients that punch through to each other
//! through them.

use std::collections::HashMap;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use hpc::client::{self, Options, Want};
use hpc::server::Server;
use hpc_core::{Config, Policy};
use hpc_protocol::{Role, Slot, noise};
use tokio::net::TcpListener;

const MASTER: [u8; 32] = [0x11; 32];

fn owner() -> SigningKey {
    SigningKey::from_bytes(&[0x22; 32])
}

/// `enrolled`, whose clients the owner signs, and `open`.
fn policies() -> HashMap<String, Policy> {
    HashMap::from([
        (
            "enrolled".into(),
            Policy {
                owner: Some(owner().verifying_key().to_bytes()),
                revoked: vec![noise::public_key(&[0x66; 32])],
            },
        ),
        ("open".into(), Policy::default()),
    ])
}

/// A coordinator and its STUN server: the coordinator's address, and the server.
async fn coordinator() -> (String, Server) {
    let stun = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stun_addr = stun.local_addr().unwrap().to_string();
    tokio::spawn(hpc::stun::serve(stun));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let config = Config {
        stun: vec![stun_addr],
        ..Config::default()
    };
    let server = Server::new(config, policies(), MASTER);
    tokio::spawn(server.clone().run(listener));
    (addr, server)
}

fn options(addr: &str, server: &Server, network: &str, key: u8, want: Want, say: &str) -> Options {
    let key = [key; 32];
    let enrollment = owner()
        .sign(&noise::enrollment(network, &noise::public_key(&key)))
        .to_bytes()
        .to_vec();
    Options {
        url: format!("ws://{addr}/v1/{network}"),
        agent: "test".into(),
        want,
        stun: None,
        greeting: say.into(),
        timeout: Duration::from_secs(20),
        key,
        enrollment,
        coordinator: server.public_key(network),
    }
}

async fn pair(network: &str) {
    let (addr, server) = coordinator().await;
    let slot = Slot([0x5A; 32]);
    let a = options(&addr, &server, network, 1, Want::Register(slot), "from a");
    let b = options(&addr, &server, network, 2, Want::Rendezvous(slot), "from b");
    let registrant = tokio::spawn(async move { client::run(&a).await });
    // the registrant first, or the first request finds no one
    tokio::time::sleep(Duration::from_millis(300)).await;
    let requester = tokio::spawn(async move { client::run(&b).await });
    let (a, b) = (
        registrant.await.unwrap().unwrap(),
        requester.await.unwrap().unwrap(),
    );
    assert_eq!((a.role, b.role), (Role::Responder, Role::Initiator));
    assert_eq!(
        (a.greeting.as_str(), b.greeting.as_str()),
        ("from b", "from a")
    );
    assert_eq!(a.peer, b.local);
    assert_eq!(b.peer, a.local);
}

#[tokio::test(flavor = "multi_thread")]
async fn two_enrolled_clients_link_through_the_coordinator() {
    pair("enrolled").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_clients_of_an_open_network_link() {
    pair("open").await;
}

#[tokio::test]
async fn who_is_not_admitted_is_closed() {
    let (addr, server) = coordinator().await;
    let want = Want::Register(Slot([1; 32]));
    let mut o = options(&addr, &server, "enrolled", 3, want, "");
    o.timeout = Duration::from_secs(5);
    // not enrolled
    o.enrollment = Vec::new();
    assert_eq!(
        client::run(&o).await.unwrap_err(),
        "refused: a key not enrolled"
    );
    // enrolled on another network
    o.enrollment = options(&addr, &server, "other", 3, want, "").enrollment;
    assert_eq!(
        client::run(&o).await.unwrap_err(),
        "refused: a key not enrolled"
    );
    // revoked
    let o = options(&addr, &server, "enrolled", 0x66, want, "");
    assert_eq!(client::run(&o).await.unwrap_err(), "refused: a revoked key");
    // trusting another coordinator's key: its answer does not open
    let mut o = options(&addr, &server, "enrolled", 3, want, "");
    o.coordinator = server.public_key("open");
    assert!(client::run(&o).await.is_err());
}

#[tokio::test]
async fn only_the_configured_networks_are_served() {
    let (addr, _) = coordinator().await;
    for path in ["Not-A-Tag", "unknown"] {
        let url = format!("ws://{addr}/v1/{path}");
        assert!(tokio_tungstenite::connect_async(url).await.is_err());
    }
}
