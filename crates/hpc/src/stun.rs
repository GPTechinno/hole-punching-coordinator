//! STUN over TCP: a server answering bindings with the address it sees, and a client's binding
//! from a socket it keeps open.

use std::net::SocketAddr;
use std::time::Duration;

use hpc_protocol::stun;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Answers every binding request on `listener`'s connections with the address it came from.
pub async fn serve(listener: TcpListener) {
    loop {
        let Ok((mut s, from)) = listener.accept().await else {
            continue;
        };
        tokio::spawn(async move {
            let from = SocketAddr::new(from.ip().to_canonical(), from.port());
            let mut buf = Vec::new();
            let mut chunk = [0; 512];
            loop {
                let read = tokio::time::timeout(Duration::from_secs(60), s.read(&mut chunk)).await;
                let Ok(Ok(n)) = read else { return };
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&chunk[..n]);
                while let Ok(Some((tid, used))) = stun::parse_request(&buf) {
                    buf.drain(..used);
                    if s.write_all(&stun::response(tid, from)).await.is_err() {
                        return;
                    }
                }
                if stun::parse_request(&buf).is_err() || buf.len() > 4096 {
                    return;
                }
            }
        });
    }
}

/// The public address of `s` as the STUN server at its other end sees it.
pub async fn binding(s: &mut TcpStream) -> Option<SocketAddr> {
    let mut tid = [0; 12];
    getrandom::fill(&mut tid).ok()?;
    s.write_all(&stun::request(tid)).await.ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0; 512];
    let answer = async {
        loop {
            let n = s.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            match stun::parse_response(&buf, tid) {
                Ok(Some((addr, _))) => return Some(addr),
                Ok(None) => {}
                Err(_) => return None,
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(3), answer)
        .await
        .ok()?
}
