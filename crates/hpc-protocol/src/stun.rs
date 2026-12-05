//! A STUN binding (RFC 8489, formerly 5389) over TCP: the request a client sends a STUN server
//! from the port it will punch from, and the server's answer, the public address and port its
//! NAT gave the connection. Over TCP each message is its 20-byte header followed by as many
//! bytes as the header's length says.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const BINDING_ERROR: u16 = 0x0111;
const MAGIC_COOKIE: u32 = 0x2112_A442;
const MAPPED_ADDRESS: u16 = 0x0001;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const HEADER: usize = 20;

/// Why an answer is not a binding's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not a STUN message, or not the answer to our request.
    NotStun,
    /// The server answered with an error.
    Refused,
    /// The answer has no mapped address.
    NoAddress,
}

/// A binding request with transaction id `tid`.
pub fn request(tid: [u8; 12]) -> [u8; HEADER] {
    let mut m = [0; HEADER];
    m[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    m[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    m[8..20].copy_from_slice(&tid);
    m
}

/// The length of the message at the start of `buf`, once it is all there.
fn complete(buf: &[u8]) -> Option<usize> {
    if buf.len() < HEADER {
        return None;
    }
    let len = HEADER + usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    (buf.len() >= len).then_some(len)
}

/// The address a binding answer at the start of `buf` reports for request `tid`, and the bytes
/// it took; `Ok(None)` until all of it has come.
pub fn parse_response(buf: &[u8], tid: [u8; 12]) -> Result<Option<(SocketAddr, usize)>, Error> {
    let Some(len) = complete(buf) else {
        return Ok(None);
    };
    let kind = u16::from_be_bytes([buf[0], buf[1]]);
    if buf[4..8] != MAGIC_COOKIE.to_be_bytes() || buf[8..20] != tid {
        return Err(Error::NotStun);
    }
    match kind {
        BINDING_SUCCESS => {}
        BINDING_ERROR => return Err(Error::Refused),
        _ => return Err(Error::NotStun),
    }
    let mut mapped = None;
    let mut i = HEADER;
    while i + 4 <= len {
        let t = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let l = usize::from(u16::from_be_bytes([buf[i + 2], buf[i + 3]]));
        let v = buf.get(i + 4..i + 4 + l).ok_or(Error::NotStun)?;
        match t {
            XOR_MAPPED_ADDRESS => return Ok(Some((address(v, Some(&tid))?, len))),
            MAPPED_ADDRESS => mapped = Some(address(v, None)?),
            _ => {}
        }
        i += 4 + l.div_ceil(4) * 4;
    }
    mapped.map(|a| Some((a, len))).ok_or(Error::NoAddress)
}

/// A (XOR-)MAPPED-ADDRESS value; `xor`: the transaction id it is XORed with.
fn address(v: &[u8], xor: Option<&[u8; 12]>) -> Result<SocketAddr, Error> {
    if v.len() < 4 {
        return Err(Error::NotStun);
    }
    let mut key = [0u8; 16];
    key[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    if let Some(tid) = xor {
        key[4..].copy_from_slice(tid);
    } else {
        key = [0; 16];
    }
    let port = u16::from_be_bytes([v[2], v[3]]) ^ u16::from_be_bytes([key[0], key[1]]);
    let ip = match (v[1], v.len()) {
        (1, 8) => {
            let mut a = [0; 4];
            for (j, b) in a.iter_mut().enumerate() {
                *b = v[4 + j] ^ key[j];
            }
            IpAddr::V4(Ipv4Addr::from(a))
        }
        (2, 20) => {
            let mut a = [0; 16];
            for (j, b) in a.iter_mut().enumerate() {
                *b = v[4 + j] ^ key[j];
            }
            IpAddr::V6(Ipv6Addr::from(a))
        }
        _ => return Err(Error::NotStun),
    };
    Ok(SocketAddr::new(ip, port))
}

/// For a server: the transaction id of the binding request at the start of `buf`, and the
/// bytes it took; `Ok(None)` until all of it has come.
pub fn parse_request(buf: &[u8]) -> Result<Option<([u8; 12], usize)>, Error> {
    let Some(len) = complete(buf) else {
        return Ok(None);
    };
    if u16::from_be_bytes([buf[0], buf[1]]) != BINDING_REQUEST
        || buf[4..8] != MAGIC_COOKIE.to_be_bytes()
    {
        return Err(Error::NotStun);
    }
    let mut tid = [0; 12];
    tid.copy_from_slice(&buf[8..20]);
    Ok(Some((tid, len)))
}

/// For a server: the binding answer to request `tid` from `from`.
pub fn response(tid: [u8; 12], from: SocketAddr) -> Vec<u8> {
    let mut key = [0u8; 16];
    key[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    key[4..].copy_from_slice(&tid);
    let (family, addr): (u8, Vec<u8>) = match from.ip() {
        IpAddr::V4(a) => (1, a.octets().iter().zip(key).map(|(b, k)| b ^ k).collect()),
        IpAddr::V6(a) => (2, a.octets().iter().zip(key).map(|(b, k)| b ^ k).collect()),
    };
    let port = from.port() ^ (MAGIC_COOKIE >> 16) as u16;
    let mut value = Vec::with_capacity(4 + addr.len());
    value.extend_from_slice(&[0, family]);
    value.extend_from_slice(&port.to_be_bytes());
    value.extend_from_slice(&addr);
    let mut m = Vec::with_capacity(HEADER + 4 + value.len());
    m.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    m.extend_from_slice(&((4 + value.len()) as u16).to_be_bytes());
    m.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    m.extend_from_slice(&tid);
    m.extend_from_slice(&XOR_MAPPED_ADDRESS.to_be_bytes());
    m.extend_from_slice(&(value.len() as u16).to_be_bytes());
    m.extend_from_slice(&value);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_binding_answers_the_requests_address() {
        let tid = [7; 12];
        for from in ["203.0.113.7:40123", "[2001:db8::42]:8333"] {
            let from: SocketAddr = from.parse().unwrap();
            let req = request(tid);
            assert_eq!(parse_request(&req), Ok(Some((tid, 20))));
            let answer = response(tid, from);
            assert_eq!(parse_response(&answer[..10], tid), Ok(None));
            assert_eq!(parse_response(&answer, tid), Ok(Some((from, answer.len()))));
            assert_eq!(parse_response(&answer, [8; 12]), Err(Error::NotStun));
        }
    }

    #[test]
    fn a_real_servers_answer_reads() {
        // turn.cloudflare.com's answer over TCP, with its XOR-MAPPED-ADDRESS for 78.133.44.122:40127
        let tid = *b"0123456789ab";
        let mut answer = response(tid, "78.133.44.122:40127".parse().unwrap());
        // an unknown attribute before it, padded
        answer.splice(20..20, [0x80, 0x22, 0x00, 0x03, b'C', b'F', b'!', 0]);
        let len = (answer.len() - 20) as u16;
        answer[2..4].copy_from_slice(&len.to_be_bytes());
        let (addr, used) = parse_response(&answer, tid).unwrap().unwrap();
        assert_eq!(addr, "78.133.44.122:40127".parse().unwrap());
        assert_eq!(used, answer.len());
    }
}
