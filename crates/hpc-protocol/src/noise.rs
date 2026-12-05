//! Noise (revision 34) for the coordinator's WebSockets: `Noise_IK_25519_ChaChaPoly_BLAKE2s`.
//!
//! The client (initiator) knows the coordinator's static key beforehand (IK's pre-message
//! `<- s`); its first message carries its own static key, encrypted, and a payload, its
//! enrollment ([`enrollment`]): the coordinator knows who the client is, and whether to admit it,
//! before it answers. Its answer completes the handshake and carries the first message of the
//! coordinator. Both then hold a [`Transport`], whose two [`Cipher`]s are plain values (a key and
//! a nonce), so that a runtime can keep them through hibernation.
//!
//! The prologue binds the handshake to the protocol's version and to the network
//! ([`prologue`]). The ephemeral keys are the caller's: this module draws no randomness.

use alloc::vec::Vec;

use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use x25519_dalek::{PublicKey, StaticSecret};

pub const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
/// The AEAD's tag.
pub const TAG: usize = 16;
const DH: usize = 32;
const HASH: usize = 32;
const BLOCK: usize = 64;

/// The prologue of a handshake on `network`.
pub fn prologue(network: &str) -> Vec<u8> {
    let mut p = Vec::from(&b"hpc/1\0"[..]);
    p.extend_from_slice(network.as_bytes());
    p
}

/// What a network's owner signs to enroll a client: the client's static key on that network.
pub fn enrollment(network: &str, client: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::from(&b"hpc/enroll/1\0"[..]);
    m.extend_from_slice(network.as_bytes());
    m.push(0);
    m.extend_from_slice(client);
    m
}

/// The coordinator's static secret on `network`, from its master secret: each network has its
/// own key, and one secret serves them all.
pub fn network_secret(master: &[u8; 32], network: &str) -> [u8; 32] {
    hmac(master, &[b"hpc/network/1\0", network.as_bytes()])
}

/// The public key of a static (or ephemeral) secret.
pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

fn dh(secret: &[u8; 32], public: &[u8; 32]) -> [u8; 32] {
    StaticSecret::from(*secret)
        .diffie_hellman(&PublicKey::from(*public))
        .to_bytes()
}

fn hash(parts: &[&[u8]]) -> [u8; HASH] {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; HASH] {
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..HASH].copy_from_slice(&hash(&[key]));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let (mut ipad, mut opad) = ([0x36u8; BLOCK], [0x5cu8; BLOCK]);
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Blake2s256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner: [u8; HASH] = inner.finalize().into();
    hash(&[&opad, &inner])
}

/// HKDF with two outputs.
fn hkdf(chaining_key: &[u8; HASH], input: &[u8]) -> ([u8; HASH], [u8; HASH]) {
    let temp = hmac(chaining_key, &[input]);
    let one = hmac(&temp, &[&[1]]);
    let two = hmac(&temp, &[&one, &[2]]);
    (one, two)
}

/// One direction's cipher: a key and the next nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cipher {
    pub key: [u8; 32],
    pub nonce: u64,
}

impl Cipher {
    fn nonce_bytes(&self) -> Nonce {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.nonce.to_le_bytes());
        Nonce::from(n)
    }

    fn seal(&mut self, ad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
        if self.nonce == u64::MAX {
            return None;
        }
        let aead = ChaCha20Poly1305::new_from_slice(&self.key).ok()?;
        let out = aead
            .encrypt(
                &self.nonce_bytes(),
                Payload {
                    msg: plaintext,
                    aad: ad,
                },
            )
            .ok()?;
        self.nonce += 1;
        Some(out)
    }

    fn open(&mut self, ad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
        if self.nonce == u64::MAX {
            return None;
        }
        let aead = ChaCha20Poly1305::new_from_slice(&self.key).ok()?;
        let out = aead
            .decrypt(
                &self.nonce_bytes(),
                Payload {
                    msg: ciphertext,
                    aad: ad,
                },
            )
            .ok()?;
        self.nonce += 1;
        Some(out)
    }

    /// A transport message: `plaintext` sealed. `None` once the nonces run out.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Option<Vec<u8>> {
        self.seal(&[], plaintext)
    }

    /// A transport message opened; `None` if it is not authentic.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        self.open(&[], ciphertext)
    }
}

/// The ciphers of a finished handshake, and its hash (a session's unique name).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transport {
    pub send: Cipher,
    pub recv: Cipher,
    pub hash: [u8; HASH],
}

/// Noise's symmetric state.
#[derive(Clone)]
struct Symmetric {
    chaining_key: [u8; HASH],
    h: [u8; HASH],
    cipher: Option<Cipher>,
}

impl Symmetric {
    fn new(prologue: &[u8]) -> Self {
        // the protocol's name is longer than a hash: hashed
        let h = hash(&[PROTOCOL_NAME]);
        let mut s = Self {
            chaining_key: h,
            h,
            cipher: None,
        };
        s.mix_hash(prologue);
        s
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = hash(&[&self.h, data]);
    }

    fn mix_key(&mut self, input: &[u8]) {
        let (ck, k) = hkdf(&self.chaining_key, input);
        self.chaining_key = ck;
        self.cipher = Some(Cipher { key: k, nonce: 0 });
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let h = self.h;
        let ciphertext = match self.cipher.as_mut() {
            Some(c) => c.seal(&h, plaintext)?,
            None => plaintext.to_vec(),
        };
        self.mix_hash(&ciphertext);
        Some(ciphertext)
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        let h = self.h;
        let plaintext = match self.cipher.as_mut() {
            Some(c) => c.open(&h, ciphertext)?,
            None => ciphertext.to_vec(),
        };
        self.mix_hash(ciphertext);
        Some(plaintext)
    }

    /// The transport's two keys: the initiator's sending one first.
    fn split(&self) -> (Cipher, Cipher) {
        let (one, two) = hkdf(&self.chaining_key, &[]);
        (Cipher { key: one, nonce: 0 }, Cipher { key: two, nonce: 0 })
    }
}

/// The client's side, between its first message and the coordinator's answer.
pub struct Initiator {
    sym: Symmetric,
    s: [u8; 32],
    e: [u8; 32],
}

impl Initiator {
    /// The first message, to the coordinator of static key `rs`: our ephemeral key, our static
    /// key `s` (encrypted) and `payload` (encrypted). `e` is a fresh random secret.
    pub fn start(
        s: [u8; 32],
        e: [u8; 32],
        rs: &[u8; 32],
        prologue: &[u8],
        payload: &[u8],
    ) -> Option<(Self, Vec<u8>)> {
        let mut sym = Symmetric::new(prologue);
        sym.mix_hash(rs);
        let mut msg = Vec::with_capacity(DH + DH + TAG + payload.len() + TAG);
        let e_pub = public_key(&e);
        sym.mix_hash(&e_pub);
        msg.extend_from_slice(&e_pub);
        sym.mix_key(&dh(&e, rs));
        msg.extend_from_slice(&sym.encrypt_and_hash(&public_key(&s))?);
        sym.mix_key(&dh(&s, rs));
        msg.extend_from_slice(&sym.encrypt_and_hash(payload)?);
        Some((Self { sym, s, e }, msg))
    }

    /// The coordinator's answer: the transport and its payload; `None` if it is not authentic.
    pub fn finish(mut self, msg: &[u8]) -> Option<(Transport, Vec<u8>)> {
        if msg.len() < DH + TAG {
            return None;
        }
        let mut re = [0; DH];
        re.copy_from_slice(&msg[..DH]);
        self.sym.mix_hash(&re);
        self.sym.mix_key(&dh(&self.e, &re));
        self.sym.mix_key(&dh(&self.s, &re));
        let payload = self.sym.decrypt_and_hash(&msg[DH..])?;
        let (send, recv) = self.sym.split();
        Some((
            Transport {
                send,
                recv,
                hash: self.sym.h,
            },
            payload,
        ))
    }
}

/// The coordinator's side, a client's first message read.
pub struct Responder {
    sym: Symmetric,
    e: [u8; 32],
    re: [u8; 32],
    /// The client's static key.
    pub rs: [u8; 32],
    /// The client's payload.
    pub payload: Vec<u8>,
}

impl Responder {
    /// Reads a client's first message with our static secret `s`; `e` a fresh random secret
    /// for our answer. `None` if it is not authentic.
    pub fn read(s: &[u8; 32], e: [u8; 32], prologue: &[u8], msg: &[u8]) -> Option<Self> {
        if msg.len() < DH + DH + TAG + TAG {
            return None;
        }
        let mut sym = Symmetric::new(prologue);
        sym.mix_hash(&public_key(s));
        let mut re = [0; DH];
        re.copy_from_slice(&msg[..DH]);
        sym.mix_hash(&re);
        sym.mix_key(&dh(s, &re));
        let rs: [u8; 32] = sym
            .decrypt_and_hash(&msg[DH..DH + DH + TAG])?
            .try_into()
            .ok()?;
        sym.mix_key(&dh(s, &rs));
        let payload = sym.decrypt_and_hash(&msg[DH + DH + TAG..])?;
        Some(Self {
            sym,
            e,
            re,
            rs,
            payload,
        })
    }

    /// Our answer, with `payload`, and the transport.
    pub fn accept(mut self, payload: &[u8]) -> Option<(Transport, Vec<u8>)> {
        let mut msg = Vec::with_capacity(DH + payload.len() + TAG);
        let e_pub = public_key(&self.e);
        self.sym.mix_hash(&e_pub);
        msg.extend_from_slice(&e_pub);
        self.sym.mix_key(&dh(&self.e, &self.re));
        self.sym.mix_key(&dh(&self.e, &self.rs));
        msg.extend_from_slice(&self.sym.encrypt_and_hash(payload)?);
        let (recv, send) = self.sym.split();
        Some((
            Transport {
                send,
                recv,
                hash: self.sym.h,
            },
            msg,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

    fn secret(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn ours_talk_to_each_other() {
        let (server, client) = (secret(1), secret(2));
        let p = prologue("ecsn");
        let (initiator, m1) =
            Initiator::start(client, secret(3), &public_key(&server), &p, b"cert").unwrap();
        let responder = Responder::read(&server, secret(4), &p, &m1).unwrap();
        assert_eq!(responder.rs, public_key(&client));
        assert_eq!(responder.payload, b"cert");
        let (mut st, m2) = responder.accept(b"welcome").unwrap();
        let (mut ct, payload) = initiator.finish(&m2).unwrap();
        assert_eq!(payload, b"welcome");
        assert_eq!(ct.hash, st.hash);
        let sealed = ct.send.encrypt(b"register").unwrap();
        assert_eq!(st.recv.decrypt(&sealed).unwrap(), b"register");
        let sealed = st.send.encrypt(b"registered").unwrap();
        assert_eq!(ct.recv.decrypt(&sealed).unwrap(), b"registered");
        // a replay, or another network's handshake, does not open
        assert!(
            st.recv
                .decrypt(&ct.send.encrypt(b"x").unwrap()[..])
                .is_some()
        );
        let mut wrong = m1.clone();
        wrong[40] ^= 1;
        assert!(Responder::read(&server, secret(4), &p, &wrong).is_none());
        assert!(Responder::read(&server, secret(4), &prologue("other"), &m1).is_none());
    }

    #[test]
    fn ours_talk_to_snow() {
        let (server, client) = (secret(5), secret(6));
        let p = prologue("test");
        // snow's client, our coordinator
        let mut snow_client = snow::Builder::new(PARAMS.parse().unwrap())
            .local_private_key(&client)
            .unwrap()
            .remote_public_key(&public_key(&server))
            .unwrap()
            .prologue(&p)
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut m1 = vec![0; 256];
        let n = snow_client.write_message(b"enrolled", &mut m1).unwrap();
        let responder = Responder::read(&server, secret(7), &p, &m1[..n]).unwrap();
        assert_eq!(
            (responder.rs, responder.payload.as_slice()),
            (public_key(&client), &b"enrolled"[..])
        );
        let (mut ours, m2) = responder.accept(b"hello").unwrap();
        let mut out = vec![0; 256];
        let n = snow_client.read_message(&m2, &mut out).unwrap();
        assert_eq!(&out[..n], b"hello");
        let mut snow_client = snow_client.into_transport_mode().unwrap();
        let n = snow_client.write_message(b"from snow", &mut out).unwrap();
        assert_eq!(ours.recv.decrypt(&out[..n]).unwrap(), b"from snow");
        let sealed = ours.send.encrypt(b"from us").unwrap();
        let n = snow_client.read_message(&sealed, &mut out).unwrap();
        assert_eq!(&out[..n], b"from us");

        // our client, snow's coordinator
        let mut snow_server = snow::Builder::new(PARAMS.parse().unwrap())
            .local_private_key(&server)
            .unwrap()
            .prologue(&p)
            .unwrap()
            .build_responder()
            .unwrap();
        let (initiator, m1) =
            Initiator::start(client, secret(8), &public_key(&server), &p, b"cert").unwrap();
        let n = snow_server.read_message(&m1, &mut out).unwrap();
        assert_eq!(&out[..n], b"cert");
        assert_eq!(
            snow_server.get_remote_static().unwrap(),
            &public_key(&client)
        );
        let mut m2 = vec![0; 256];
        let n = snow_server.write_message(b"welcome", &mut m2).unwrap();
        let (mut ours, payload) = initiator.finish(&m2[..n]).unwrap();
        assert_eq!(payload, b"welcome");
        let mut snow_server = snow_server.into_transport_mode().unwrap();
        let sealed = ours.send.encrypt(b"register").unwrap();
        let n = snow_server.read_message(&sealed, &mut out).unwrap();
        assert_eq!(&out[..n], b"register");
    }
}
