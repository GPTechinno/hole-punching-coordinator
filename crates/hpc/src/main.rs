//! `hpc`: the coordinator, a STUN server, a test client, and the keys of a network.

use std::collections::HashMap;
use std::io::Write;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use hpc::client::{self, Options, Want};
use hpc_core::{Config, Policy};
use hpc_protocol::msg::{from_hex, to_hex};
use hpc_protocol::{Slot, noise, valid_network};
use tokio::net::TcpListener;

const USAGE: &str = "usage:
  hpc keygen FILE
      a new X25519 secret into FILE (a client's key, or the coordinator's master secret);
      prints its public key
  hpc ownergen FILE
      a new Ed25519 secret into FILE, a network owner's; prints its public key, which the
      coordinator's configuration names as the network's owner
  hpc enroll --owner FILE --network TAG CLIENT
      the owner's signature that admits the client key CLIENT (64 hex digits) to TAG
  hpc public FILE
      the public key of an X25519 secret
  hpc network-key --secret FILE --network TAG
      the coordinator's public key on TAG, from its master secret: what TAG's clients trust
  hpc serve [--listen ADDR] [--secret FILE] [--network TAG=OWNER]... [--open TAG]...
            [--revoke TAG=KEY]... [--stun-listen ADDR] [--stun HOST:PORT]...
      the coordinator on ADDR (0.0.0.0:8080), its networks at ws://ADDR/v1/<TAG>: each
      --network admits the clients its OWNER (64 hex digits) enrolled, each --open any client;
      --revoke refuses a client key; --secret its master secret (a new one each run without);
      --stun-listen also answers STUN bindings over TCP there; --stun the servers announced
      (by default Cloudflare's, turn.cloudflare.com:3478 and :80)
  hpc stun [--listen ADDR]
      a STUN server over TCP on ADDR (0.0.0.0:3478)
  hpc punch --url URL --coordinator KEY [--key FILE] [--enrollment SIGNATURE]
            (--register SLOT | --rendezvous SLOT) [--stun HOST:PORT]... [--agent NAME]
            [--say TEXT] [--timeout SECONDS]
      punches through to the peer of SLOT (64 hex digits) on the network of URL
      (ws[s]://host[:port]/v1/<network>), whose coordinator's key is KEY, with the client key
      of FILE (a new one without) and its enrollment; says TEXT to the peer and prints its
      answer";

fn fail(why: impl std::fmt::Display) -> ! {
    eprintln!("{why}\n{USAGE}");
    std::process::exit(2);
}

fn hex32(text: &str) -> [u8; 32] {
    from_hex(text.trim()).unwrap_or_else(|| fail(format!("{text}: not 64 hex digits")))
}

fn read_secret(path: &str) -> [u8; 32] {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| fail(format!("{path}: {e}")));
    from_hex(text.trim()).unwrap_or_else(|| fail(format!("{path}: not a secret (64 hex digits)")))
}

/// Writes a new secret into `path`, readable by its owner only; refuses to overwrite.
fn write_secret(path: &str, secret: &[u8; 32]) {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options
        .open(path)
        .unwrap_or_else(|e| fail(format!("{path}: {e}")));
    writeln!(f, "{}", to_hex(secret)).unwrap_or_else(|e| fail(format!("{path}: {e}")));
}

fn random32() -> [u8; 32] {
    let mut b = [0; 32];
    getrandom::fill(&mut b).expect("random bytes");
    b
}

fn tag(text: &str) -> String {
    if !valid_network(text) {
        fail(format!("{text}: not a network tag"));
    }
    text.into()
}

/// `TAG=HEX`.
fn tagged(text: &str) -> (String, [u8; 32]) {
    let (t, key) = text
        .split_once('=')
        .unwrap_or_else(|| fail(format!("{text}: TAG=KEY")));
    (tag(t), hex32(key))
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_default();
    let mut positional = Vec::new();
    let mut listen = None;
    let mut stun_listen = None;
    let mut stun: Vec<String> = Vec::new();
    let mut url = None;
    let mut want = None;
    let mut agent = format!("hpc/{}", env!("CARGO_PKG_VERSION"));
    let mut say = String::from("hello");
    let mut timeout = 120;
    let mut secret = None;
    let mut owner = None;
    let mut network = None;
    let mut key = None;
    let mut enrollment = Vec::new();
    let mut coordinator = None;
    let mut policies: HashMap<String, Policy> = HashMap::new();
    let mut revoked: Vec<(String, [u8; 32])> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .unwrap_or_else(|| fail(format!("{arg} needs a value")))
        };
        let slot = |s: String| Slot::parse(&s).unwrap_or_else(|| fail(format!("{s}: not a slot")));
        match arg.as_str() {
            "--listen" => listen = Some(value()),
            "--stun-listen" => stun_listen = Some(value()),
            "--stun" => stun.push(value()),
            "--url" => url = Some(value()),
            "--register" => want = Some(Want::Register(slot(value()))),
            "--rendezvous" => want = Some(Want::Rendezvous(slot(value()))),
            "--agent" => agent = value(),
            "--say" => say = value(),
            "--timeout" => {
                timeout = value()
                    .parse()
                    .unwrap_or_else(|_| fail("--timeout SECONDS"))
            }
            "--secret" => secret = Some(read_secret(&value())),
            "--owner" => owner = Some(value()),
            "--network" if command == "serve" => {
                let (t, owner) = tagged(&value());
                policies.entry(t).or_default().owner = Some(owner);
            }
            "--network" => network = Some(tag(&value())),
            "--open" => {
                policies.entry(tag(&value())).or_default();
            }
            "--revoke" => revoked.push(tagged(&value())),
            "--key" => key = Some(read_secret(&value())),
            "--enrollment" => {
                let v = value();
                enrollment = from_hex::<64>(v.trim())
                    .unwrap_or_else(|| fail(format!("{v}: not a signature (128 hex digits)")))
                    .to_vec();
            }
            "--coordinator" => coordinator = Some(hex32(&value())),
            "-h" | "--help" => fail(""),
            other if !other.starts_with('-') => positional.push(other.to_string()),
            other => fail(format!("{other}?")),
        }
    }
    let one = |what: &str| -> String {
        match positional.as_slice() {
            [p] => p.clone(),
            _ => fail(format!("one {what} is needed")),
        }
    };
    match command.as_str() {
        "keygen" => {
            let path = one("FILE");
            let s = random32();
            write_secret(&path, &s);
            println!("{}", to_hex(&noise::public_key(&s)));
        }
        "ownergen" => {
            let path = one("FILE");
            let s = random32();
            write_secret(&path, &s);
            println!(
                "{}",
                to_hex(&SigningKey::from_bytes(&s).verifying_key().to_bytes())
            );
        }
        "public" => println!("{}", to_hex(&noise::public_key(&read_secret(&one("FILE"))))),
        "enroll" => {
            let client = hex32(&one("CLIENT"));
            let owner = SigningKey::from_bytes(&read_secret(
                &owner.unwrap_or_else(|| fail("--owner is needed")),
            ));
            let network = network.unwrap_or_else(|| fail("--network is needed"));
            let signature = owner.sign(&noise::enrollment(&network, &client));
            println!("{}", to_hex(&signature.to_bytes()));
        }
        "network-key" => {
            let master = secret.unwrap_or_else(|| fail("--secret is needed"));
            let network = network.unwrap_or_else(|| fail("--network is needed"));
            let s = noise::network_secret(&master, &network);
            println!("{}", to_hex(&noise::public_key(&s)));
        }
        "serve" => {
            let addr = listen.unwrap_or_else(|| "0.0.0.0:8080".into());
            for (t, k) in revoked {
                policies
                    .get_mut(&t)
                    .unwrap_or_else(|| fail(format!("--revoke: {t} is not served")))
                    .revoked
                    .push(k);
            }
            if policies.is_empty() {
                fail("no network to serve (--network or --open)");
            }
            let listener = TcpListener::bind(&addr)
                .await
                .unwrap_or_else(|e| fail(format!("{addr}: {e}")));
            if let Some(s) = stun_listen {
                let l = TcpListener::bind(&s)
                    .await
                    .unwrap_or_else(|e| fail(format!("{s}: {e}")));
                println!("STUN on {s}");
                tokio::spawn(hpc::stun::serve(l));
            }
            let mut config = Config::default();
            if !stun.is_empty() {
                config.stun = stun;
            }
            let server = hpc::server::Server::new(
                config.clone(),
                policies.clone(),
                secret.unwrap_or_else(random32),
            );
            println!("coordinator on ws://{addr}, STUN servers {:?}", config.stun);
            let mut tags: Vec<_> = policies.iter().collect();
            tags.sort_by_key(|(t, _)| t.as_str());
            for (t, p) in tags {
                println!(
                    "  /v1/{t}: key {}, {}",
                    to_hex(&server.public_key(t)),
                    p.owner
                        .map_or("open".into(), |o| format!("owner {}", to_hex(&o)))
                );
            }
            server.run(listener).await;
        }
        "stun" => {
            let addr = listen.unwrap_or_else(|| "0.0.0.0:3478".into());
            let listener = TcpListener::bind(&addr)
                .await
                .unwrap_or_else(|e| fail(format!("{addr}: {e}")));
            println!("STUN on {addr}");
            hpc::stun::serve(listener).await;
        }
        "punch" => {
            let o = Options {
                url: url.unwrap_or_else(|| fail("--url is needed")),
                agent,
                want: want.unwrap_or_else(|| fail("--register or --rendezvous is needed")),
                stun: (!stun.is_empty()).then_some(stun),
                greeting: say,
                timeout: Duration::from_secs(timeout),
                key: key.unwrap_or_else(random32),
                enrollment,
                coordinator: coordinator.unwrap_or_else(|| fail("--coordinator is needed")),
            };
            match client::run(&o).await {
                Ok(link) => println!(
                    "linked as {} from {} with {}: \"{}\"",
                    link.role.as_str(),
                    link.local,
                    link.peer,
                    link.greeting
                ),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        _ => fail(""),
    }
}
