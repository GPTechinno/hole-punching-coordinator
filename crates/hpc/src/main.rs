//! `hpc serve`, `hpc stun` and `hpc punch`: the coordinator, a STUN server and a test client.

use std::time::Duration;

use hpc::client::{self, Options, Want};
use hpc_core::Config;
use hpc_protocol::Slot;
use tokio::net::TcpListener;

const USAGE: &str = "usage:
  hpc serve [--listen ADDR] [--stun-listen ADDR] [--stun HOST:PORT]...
      the coordinator on ADDR (0.0.0.0:8080), its networks at ws://ADDR/v1/<network>;
      --stun-listen also answers STUN bindings over TCP there; --stun the servers announced
      (by default Cloudflare's, turn.cloudflare.com:3478 and :80)
  hpc stun [--listen ADDR]
      a STUN server over TCP on ADDR (0.0.0.0:3478)
  hpc punch --url URL (--register SLOT | --rendezvous SLOT) [--stun HOST:PORT]... [--agent NAME]
            [--say TEXT] [--timeout SECONDS]
      punches through to the peer of SLOT (64 hex digits) on the network of URL
      (ws[s]://host[:port]/v1/<network>), says TEXT to it and prints its answer";

fn fail(why: impl std::fmt::Display) -> ! {
    eprintln!("{why}\n{USAGE}");
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_default();
    let mut listen = None;
    let mut stun_listen = None;
    let mut stun: Vec<String> = Vec::new();
    let mut url = None;
    let mut want = None;
    let mut agent = format!("hpc/{}", env!("CARGO_PKG_VERSION"));
    let mut say = String::from("hello");
    let mut timeout = 120;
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
            "-h" | "--help" => fail(""),
            other => fail(format!("{other}?")),
        }
    }
    match command.as_str() {
        "serve" => {
            let addr = listen.unwrap_or_else(|| "0.0.0.0:8080".into());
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
            println!(
                "coordinator on ws://{addr}/v1/<network>, STUN servers {:?}",
                config.stun
            );
            hpc::server::Server::new(config).run(listener).await;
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
