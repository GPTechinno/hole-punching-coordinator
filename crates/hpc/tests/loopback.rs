//! A coordinator and a STUN server on loopback, and two clients that punch through to each
//! other through them.

use std::time::Duration;

use hpc::client::{self, Options, Want};
use hpc_core::Config;
use hpc_protocol::{Role, Slot};
use tokio::net::TcpListener;

#[tokio::test(flavor = "multi_thread")]
async fn two_clients_link_through_the_coordinator() {
    let stun = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stun_addr = stun.local_addr().unwrap().to_string();
    tokio::spawn(hpc::stun::serve(stun));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v1/test", listener.local_addr().unwrap());
    let config = Config {
        stun: vec![stun_addr],
        ..Config::default()
    };
    tokio::spawn(hpc::server::Server::new(config).run(listener));
    let slot = Slot([0x5A; 32]);
    let options = |want, say: &str| Options {
        url: url.clone(),
        agent: "test".into(),
        want,
        stun: None,
        greeting: say.into(),
        timeout: Duration::from_secs(20),
    };
    let a = options(Want::Register(slot), "from a");
    let b = options(Want::Rendezvous(slot), "from b");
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

#[tokio::test]
async fn a_network_is_named_by_a_tag() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(hpc::server::Server::new(Config::default()).run(listener));
    let bad = format!("ws://{addr}/v1/Not-A-Tag");
    assert!(tokio_tungstenite::connect_async(bad).await.is_err());
}
