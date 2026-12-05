//! A WebSocket client's side of RFC 6455 over any byte stream: the opening handshake, and the
//! frames, the client's masked, the server's not.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

pub const CONTINUATION: u8 = 0x0;
pub const TEXT: u8 = 0x1;
pub const BINARY: u8 = 0x2;
pub const CLOSE: u8 = 0x8;
pub const PING: u8 = 0x9;
pub const PONG: u8 = 0xA;

/// The largest frame taken.
pub const MAX_FRAME: usize = 64 * 1024;

/// Why the other side's bytes are not WebSocket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The handshake's answer is not `101 Switching Protocols`.
    Refused(u16),
    /// The handshake's answer does not read as HTTP.
    NotHttp,
    /// A frame too large.
    TooLarge,
    /// A frame that breaks the framing rules.
    Malformed,
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The opening handshake's request for `path` on `host` (with its port when not the scheme's),
/// `key` 16 random bytes.
pub fn request(host: &str, path: &str, key: [u8; 16], user_agent: &str) -> String {
    let mut s = String::new();
    let _ = write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: {user_agent}\r\n\r\n",
        base64(&key)
    );
    s
}

/// The length of the handshake's answer at the start of `buf` once all of it has come;
/// `Ok(None)` until then.
pub fn response(buf: &[u8]) -> Result<Option<usize>, Error> {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() > 8192 {
            Err(Error::NotHttp)
        } else {
            Ok(None)
        };
    };
    let head = core::str::from_utf8(&buf[..end]).map_err(|_| Error::NotHttp)?;
    let status = head.lines().next().ok_or(Error::NotHttp)?;
    let mut parts = status.split(' ');
    if !parts.next().is_some_and(|v| v.starts_with("HTTP/1.")) {
        return Err(Error::NotHttp);
    }
    let code: u16 = parts
        .next()
        .and_then(|c| c.parse().ok())
        .ok_or(Error::NotHttp)?;
    if code != 101 {
        return Err(Error::Refused(code));
    }
    Ok(Some(end + 4))
}

/// A whole frame: FIN set, `opcode`, `payload` masked with `mask` (a client's, never zero in
/// spirit: random per frame).
pub fn encode(opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut f = Vec::with_capacity(payload.len() + 14);
    f.push(0x80 | opcode);
    match payload.len() {
        n if n < 126 => f.push(0x80 | n as u8),
        n if n < 65536 => {
            f.push(0x80 | 126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            f.push(0x80 | 127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    f.extend_from_slice(&mask);
    f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    f
}

/// A frame read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// The frame at the start of `buf` (masked or not) and the bytes it took; `Ok(None)` until all
/// of it has come.
pub fn decode(buf: &[u8]) -> Result<Option<(Frame, usize)>, Error> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let fin = buf[0] & 0x80 != 0;
    if buf[0] & 0x70 != 0 {
        return Err(Error::Malformed);
    }
    let opcode = buf[0] & 0x0F;
    let masked = buf[1] & 0x80 != 0;
    let (len, mut at) = match buf[1] & 0x7F {
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            (usize::from(u16::from_be_bytes([buf[2], buf[3]])), 4)
        }
        127 => {
            if buf.len() < 10 {
                return Ok(None);
            }
            let mut b = [0; 8];
            b.copy_from_slice(&buf[2..10]);
            (
                usize::try_from(u64::from_be_bytes(b)).map_err(|_| Error::TooLarge)?,
                10,
            )
        }
        n => (usize::from(n), 2),
    };
    if len > MAX_FRAME {
        return Err(Error::TooLarge);
    }
    if opcode >= CLOSE && (len > 125 || !fin) {
        return Err(Error::Malformed);
    }
    let mut mask = [0; 4];
    if masked {
        if buf.len() < at + 4 {
            return Ok(None);
        }
        mask.copy_from_slice(&buf[at..at + 4]);
        at += 4;
    }
    if buf.len() < at + len {
        return Ok(None);
    }
    let payload = buf[at..at + len]
        .iter()
        .enumerate()
        .map(|(i, b)| if masked { b ^ mask[i % 4] } else { *b })
        .collect();
    Ok(Some((
        Frame {
            fin,
            opcode,
            payload,
        },
        at + len,
    )))
}

/// Puts a message's frames back together: the text or binary data of a whole message, the
/// control frames as they come.
#[derive(Default)]
pub struct Assembler {
    partial: Option<(u8, Vec<u8>)>,
}

impl Assembler {
    /// Takes a frame; returns a whole message (its opcode and payload) when it ends one.
    pub fn push(&mut self, frame: Frame) -> Result<Option<(u8, Vec<u8>)>, Error> {
        match frame.opcode {
            CLOSE | PING | PONG => Ok(Some((frame.opcode, frame.payload))),
            CONTINUATION => {
                let (op, mut data) = self.partial.take().ok_or(Error::Malformed)?;
                data.extend_from_slice(&frame.payload);
                if data.len() > MAX_FRAME {
                    return Err(Error::TooLarge);
                }
                if frame.fin {
                    Ok(Some((op, data)))
                } else {
                    self.partial = Some((op, data));
                    Ok(None)
                }
            }
            TEXT | BINARY if self.partial.is_none() => {
                if frame.fin {
                    Ok(Some((frame.opcode, frame.payload)))
                } else {
                    self.partial = Some((frame.opcode, frame.payload));
                    Ok(None)
                }
            }
            _ => Err(Error::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_is_base64() {
        // RFC 6455's example key
        let key = *b"the sample nonce";
        assert_eq!(base64(&key), "dGhlIHNhbXBsZSBub25jZQ==");
        assert!(
            request("x.example:80", "/v1/ecsn", key, "t")
                .contains("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")
        );
    }

    #[test]
    fn the_answer_must_switch_protocols() {
        let ok = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x81";
        assert_eq!(response(&ok[..20]), Ok(None));
        assert_eq!(response(ok), Ok(Some(ok.len() - 1)));
        assert_eq!(
            response(b"HTTP/1.1 404 Not Found\r\n\r\n"),
            Err(Error::Refused(404))
        );
    }

    #[test]
    fn frames_of_every_length_read_back() {
        for len in [0, 5, 125, 126, 300, 65535, 65536] {
            let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let f = encode(TEXT, &payload, [1, 2, 3, 4]);
            assert_eq!(decode(&f[..f.len() - 1]), Ok(None));
            let (frame, used) = decode(&f).unwrap().unwrap();
            assert_eq!(
                (frame.opcode, frame.payload, used),
                (TEXT, payload, f.len())
            );
        }
    }

    #[test]
    fn a_fragmented_message_is_put_together() {
        let mut a = Assembler::default();
        let part = |fin, opcode, p: &[u8]| Frame {
            fin,
            opcode,
            payload: p.to_vec(),
        };
        assert_eq!(a.push(part(false, TEXT, b"hel")), Ok(None));
        assert_eq!(a.push(part(false, PING, b"")), Ok(Some((PING, Vec::new()))));
        assert_eq!(
            a.push(part(true, CONTINUATION, b"lo")),
            Ok(Some((TEXT, b"hello".to_vec())))
        );
    }
}
