//! The hole-punching coordinator natively: [`server`] runs the coordinator over TCP as the
//! Worker runs it, [`stun`] answers bindings over TCP, [`client`] punches through to a peer.

pub mod client;
pub mod server;
pub mod stun;
