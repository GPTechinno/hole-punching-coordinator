//! The protocol of the hole-punching coordinator, for its clients and itself: the messages
//! ([`msg`]) as JSON objects ([`json`]) over a WebSocket, whose client side is in [`ws`]; the
//! STUN binding over TCP ([`stun`]) a client learns its public port with. `no_std` with `alloc`,
//! so boards use it too.
//!
//! A client connects to `/v1/<network>` on the coordinator: each network is apart from the
//! others, named by its tag ([`valid_network`]). It may keep the connection alive with the text
//! message `ping`, which is answered `pong` (a WebSocket ping does as well).

#![no_std]

extern crate alloc;

pub mod json;
pub mod msg;
pub mod noise;
pub mod stun;
pub mod ws;

pub use msg::{ClientMsg, FailReason, Role, ServerMsg, SessionId, Slot};

/// The path of a network's WebSocket, before its tag.
pub const PATH: &str = "/v1/";
/// The text a client may send to keep its connection, and its answer.
pub const KEEPALIVE: &str = "ping";
pub const KEEPALIVE_ANSWER: &str = "pong";

/// STUN servers that answer a binding over TCP, without credentials: Cloudflare's TURN service
/// on its STUN port and on port 80 (for networks that let only the web out).
pub const STUN_SERVERS: &[&str] = &["turn.cloudflare.com:3478", "turn.cloudflare.com:80"];

/// Whether `tag` names a network: 1 to 32 lowercase letters, digits, `-` or `_`, starting with
/// a letter or a digit.
pub fn valid_network(tag: &str) -> bool {
    let b = tag.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_tags() {
        for ok in ["ecsn", "a", "floresta-signet", "x_1"] {
            assert!(valid_network(ok), "{ok}");
        }
        for bad in [
            "",
            "ECSN",
            "-x",
            "a/b",
            "a b",
            "0123456789012345678901234567890123",
        ] {
            assert!(!valid_network(bad), "{bad}");
        }
    }
}
