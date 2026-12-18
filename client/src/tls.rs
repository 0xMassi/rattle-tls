use std::fmt;
use std::io::{self, Read, Write};

use crate::aes128gcm;
use crate::chacha20poly1305;
use crate::ecdsa::Curve;
use crate::hash::Hash;
use crate::hkdf::{expand, extract};
use crate::hmac::hmac;
use crate::p256;
use crate::poly1305::equal;
use crate::sha256::{Sha256, digest};
use crate::x509::{Link, PublicKey, Trust, verify_chain};
use crate::x25519::{public_key, shared_secret};

const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const DATA: u8 = 23;
const MAX_PLAIN: usize = 1 << 14;
const MAX_MESSAGE: usize = 1 << 18;

const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Debug)]
pub enum TlsError {
    Io(io::Error),
    Alert(u8),
    Protocol(&'static str),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsError::Io(error) => write!(f, "{error}"),
            TlsError::Alert(code) => write!(f, "server sent alert {code}"),
            TlsError::Protocol(reason) => write!(f, "{reason}"),
        }
    }
}

impl From<io::Error> for TlsError {
    fn from(error: io::Error) -> TlsError {
        TlsError::Io(error)
    }
}

pub struct Entropy {
    pub random: [u8; 32],
    pub session: [u8; 32],
    pub secret: [u8; 32],
    pub p256_secret: [u8; 32],
}

pub struct Identity {
    pub links: Vec<Link>,
    pub staple: Option<Vec<u8>>,
    pub speaks_http2: bool,
}

pub struct Tls<S> {
    stream: S,
    reading: Option<Keys>,
    writing: Option<Keys>,
    pending: Vec<u8>,
}

impl<S: Read + Write> Tls<S> {
    pub fn connect(
        stream: S,
        host: &str,
        entropy: &Entropy,
        trust: &Trust,
    ) -> Result<(Tls<S>, Identity), TlsError> {
        let mut tls = Tls {
            stream,
            reading: None,
            writing: None,
            pending: Vec::new(),
        };
        let mut transcript = Sha256::new();

        let hello = client_hello(host, entropy);
        transcript.update(&hello);
        let mut record = vec![HANDSHAKE, 3, 1];
        record.extend_from_slice(&prefixed(2, &hello));
        tls.stream.write_all(&record)?;

        let answer = tls.message(2)?;
        let (suite, shared) = server_share(&answer, entropy)?;
        transcript.update(&answer);
        tls.at_record_boundary()?;

        let handshake = handshake_secret(&shared);
        let hash = transcript.clone().finish();
        let client_secret = derive(&handshake, b"c hs traffic", &hash);
        let server_secret = derive(&handshake, b"s hs traffic", &hash);
        tls.reading = Some(Keys::new(suite, &server_secret));

        let extensions = tls.message(8)?;
        let speaks_http2 = read_protocol(&extensions)?;
        transcript.update(&extensions);
        let certificates = tls.message(11)?;
        transcript.update(&certificates);
        let proof = tls.message(15)?;
        let hash = transcript.clone().finish();
        let mut identity = authenticate(&certificates, &proof, &hash, host, trust)?;
        transcript.update(&proof);
        let expected = finished(&server_secret, &transcript.clone().finish());
        let finish = tls.message(20)?;
        if !equal(&finish[4..], &expected) {
            return Err(TlsError::Protocol("wrong server Finished"));
        }
        transcript.update(&finish);
        tls.at_record_boundary()?;

        let hash = transcript.finish();
        let master = master_secret(&handshake);
        tls.reading = Some(Keys::new(suite, &derive(&master, b"s ap traffic", &hash)));
        tls.writing = Some(Keys::new(suite, &client_secret));
        tls.stream.write_all(&[20, 3, 3, 0, 1, 1])?;
        let mut reply = vec![20];
        reply.extend_from_slice(&prefixed(3, &finished(&client_secret, &hash)));
        tls.send(HANDSHAKE, &reply)?;
        tls.writing = Some(Keys::new(suite, &derive(&master, b"c ap traffic", &hash)));
        identity.speaks_http2 = speaks_http2;
        Ok((tls, identity))
    }

    pub fn write(&mut self, data: &[u8]) -> Result<(), TlsError> {
        for part in data.chunks(MAX_PLAIN) {
            self.send(DATA, part)?;
        }
        Ok(())
    }

    pub fn read(&mut self) -> Result<Option<Vec<u8>>, TlsError> {
        loop {
            let (kind, content) = self.receive()?;
            match kind {
                DATA => return Ok(Some(content)),
                ALERT => {
                    return match alert(&content) {
                        TlsError::Alert(0) => Ok(None),
                        error => Err(error),
                    };
                }
                HANDSHAKE => {
                    self.pending.extend_from_slice(&content);
                    while let Some(message) = self.take_message()? {
                        if message[0] != 4 {
                            return Err(TlsError::Protocol("unsupported message after handshake"));
                        }
                    }
                }
                _ => return Err(TlsError::Protocol("unknown content type")),
            }
        }
    }

    fn message(&mut self, kind: u8) -> Result<Vec<u8>, TlsError> {
        loop {
            if let Some(message) = self.take_message()? {
                if message[0] != kind {
                    return Err(TlsError::Protocol("unexpected handshake message"));
                }
                return Ok(message);
            }
            let (kind, content) = self.receive()?;
            match kind {
                HANDSHAKE => self.pending.extend_from_slice(&content),
                ALERT => return Err(alert(&content)),
                _ => return Err(TlsError::Protocol("unexpected record in handshake")),
            }
        }
    }

    fn take_message(&mut self) -> Result<Option<Vec<u8>>, TlsError> {
        if self.pending.len() < 4 {
            return Ok(None);
        }
        let length = number(&self.pending[1..4]);
        if length > MAX_MESSAGE {
            return Err(TlsError::Protocol("handshake message too long"));
        }
        if self.pending.len() < 4 + length {
            return Ok(None);
        }
        let message = self.pending[..4 + length].to_vec();
        self.pending = self.pending[4 + length..].to_vec();
        Ok(Some(message))
    }

    fn at_record_boundary(&self) -> Result<(), TlsError> {
        if self.pending.is_empty() {
            Ok(())
        } else {
            Err(TlsError::Protocol("data across a key change"))
        }
    }

    fn receive(&mut self) -> Result<(u8, Vec<u8>), TlsError> {
        loop {
            let mut header = [0u8; 5];
            self.stream.read_exact(&mut header)?;
            let length = number(&header[3..]);
            if length > MAX_PLAIN + 256 {
                return Err(TlsError::Protocol("record too long"));
            }
            let mut body = vec![0u8; length];
            self.stream.read_exact(&mut body)?;
            if header[0] == 20 && body == [1] {
                continue;
            }
            let Some(keys) = &mut self.reading else {
                return Ok((header[0], body));
            };
            if header[0] != DATA || length < 17 {
                return Err(TlsError::Protocol("unencrypted record"));
            }
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&body[length - 16..]);
            body.truncate(length - 16);
            let nonce = keys.next_nonce();
            if !keys.open(&nonce, &header, &mut body, &tag) {
                return Err(TlsError::Protocol("record fails authentication"));
            }
            while let Some(last) = body.pop() {
                if last != 0 {
                    return Ok((last, body));
                }
            }
            return Err(TlsError::Protocol("record without a type"));
        }
    }

    fn send(&mut self, kind: u8, content: &[u8]) -> Result<(), TlsError> {
        let Some(keys) = &mut self.writing else {
            return Err(TlsError::Protocol("no keys to write with"));
        };
        let mut body = content.to_vec();
        body.push(kind);
        let length = body.len() + 16;
        let mut record = vec![DATA, 3, 3, (length >> 8) as u8, length as u8];
        let nonce = keys.next_nonce();
        let tag = keys.seal(&nonce, &record, &mut body);
        record.extend_from_slice(&body);
        record.extend_from_slice(&tag);
        self.stream.write_all(&record)?;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Suite {
    Aes128Gcm,
    ChaCha20Poly1305,
}

enum Key {
    Aes128Gcm([u8; 16]),
    ChaCha20Poly1305([u8; 32]),
}

struct Keys {
    key: Key,
    iv: [u8; 12],
    sequence: u64,
}

impl Keys {
    fn new(suite: Suite, secret: &[u8; 32]) -> Keys {
        let key = match suite {
            Suite::Aes128Gcm => {
                let mut key = [0u8; 16];
                expand_label(secret, b"key", &[], &mut key);
                Key::Aes128Gcm(key)
            }
            Suite::ChaCha20Poly1305 => {
                let mut key = [0u8; 32];
                expand_label(secret, b"key", &[], &mut key);
                Key::ChaCha20Poly1305(key)
            }
        };
        let mut iv = [0u8; 12];
        expand_label(secret, b"iv", &[], &mut iv);
        Keys {
            key,
            iv,
            sequence: 0,
        }
    }

    fn seal(&self, nonce: &[u8; 12], extra: &[u8], data: &mut [u8]) -> [u8; 16] {
        match &self.key {
            Key::Aes128Gcm(key) => aes128gcm::seal(key, nonce, extra, data),
            Key::ChaCha20Poly1305(key) => chacha20poly1305::seal(key, nonce, extra, data),
        }
    }

    fn open(&self, nonce: &[u8; 12], extra: &[u8], data: &mut [u8], tag: &[u8; 16]) -> bool {
        match &self.key {
            Key::Aes128Gcm(key) => aes128gcm::open(key, nonce, extra, data, tag).is_ok(),
            Key::ChaCha20Poly1305(key) => {
                chacha20poly1305::open(key, nonce, extra, data, tag).is_ok()
            }
        }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.iv;
        let sequence = self.sequence.to_be_bytes();
        for i in 0..8usize {
            nonce[4 + i] ^= sequence[i];
        }
        self.sequence += 1;
        nonce
    }
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], TlsError> {
        if count > self.rest.len() {
            return Err(TlsError::Protocol("truncated message"));
        }
        let (taken, rest) = self.rest.split_at(count);
        self.rest = rest;
        Ok(taken)
    }

    fn number(&mut self, width: usize) -> Result<usize, TlsError> {
        Ok(number(self.take(width)?))
    }
}

fn number(bytes: &[u8]) -> usize {
    let mut out = 0;
    for byte in bytes {
        out = (out << 8) | *byte as usize;
    }
    out
}

fn alert(content: &[u8]) -> TlsError {
    if content.len() == 2 {
        TlsError::Alert(content[1])
    } else {
        TlsError::Protocol("malformed alert")
    }
}

fn prefixed(width: usize, body: &[u8]) -> Vec<u8> {
    let length = (body.len() as u32).to_be_bytes();
    let mut out = length[4 - width..].to_vec();
    out.extend_from_slice(body);
    out
}

fn client_hello(host: &str, entropy: &Entropy) -> Vec<u8> {
    let mut name = vec![0];
    name.extend_from_slice(&prefixed(2, host.as_bytes()));
    let mut share = vec![0, 29];
    share.extend_from_slice(&prefixed(2, &public_key(&entropy.secret)));
    share.extend_from_slice(&[0, 23]);
    share.extend_from_slice(&prefixed(2, &p256::public_key(&entropy.p256_secret)));
    let schemes = [4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1];

    let mut extensions = Vec::new();
    for (kind, body) in [
        (0u8, prefixed(2, &name)),
        (5, vec![1, 0, 0, 0, 0]),
        (10, prefixed(2, &[0, 29, 0, 23])),
        (13, prefixed(2, &schemes)),
        (16, prefixed(2, b"\x02h2\x08http/1.1")),
        (43, prefixed(1, &[3, 4])),
        (51, prefixed(2, &share)),
    ] {
        extensions.extend_from_slice(&[0, kind]);
        extensions.extend_from_slice(&prefixed(2, &body));
    }

    let mut body = vec![3, 3];
    body.extend_from_slice(&entropy.random);
    body.extend_from_slice(&prefixed(1, &entropy.session));
    body.extend_from_slice(&prefixed(2, &[0x13, 0x03, 0x13, 0x01]));
    body.extend_from_slice(&prefixed(1, &[0]));
    body.extend_from_slice(&prefixed(2, &extensions));
    let mut hello = vec![1];
    hello.extend_from_slice(&prefixed(3, &body));
    hello
}

fn server_share(message: &[u8], entropy: &Entropy) -> Result<(Suite, [u8; 32]), TlsError> {
    let mut reader = Reader { rest: message };
    reader.take(4)?;
    if reader.number(2)? != 0x0303 {
        return Err(TlsError::Protocol("wrong legacy version"));
    }
    if reader.take(32)? == &RETRY_RANDOM[..] {
        return Err(TlsError::Protocol("server accepts none of our keys"));
    }
    let length = reader.number(1)?;
    if reader.take(length)? != &entropy.session[..] {
        return Err(TlsError::Protocol("wrong session id"));
    }
    let suite = match reader.number(2)? {
        0x1301 => Suite::Aes128Gcm,
        0x1303 => Suite::ChaCha20Poly1305,
        _ => return Err(TlsError::Protocol("wrong cipher suite")),
    };
    if reader.number(1)? != 0 {
        return Err(TlsError::Protocol("wrong compression"));
    }
    let length = reader.number(2)?;
    let mut extensions = Reader {
        rest: reader.take(length)?,
    };
    if !reader.rest.is_empty() {
        return Err(TlsError::Protocol("bytes after ServerHello"));
    }
    let mut share = None;
    let mut is_tls13 = false;
    while !extensions.rest.is_empty() {
        let kind = extensions.number(2)?;
        let length = extensions.number(2)?;
        let body = extensions.take(length)?;
        if kind == 43 {
            is_tls13 = body == &[3, 4][..];
        } else if kind == 51 {
            if body.len() < 4 || number(&body[2..4]) != body.len() - 4 {
                return Err(TlsError::Protocol("wrong key share"));
            }
            share = match (number(&body[..2]), &body[4..]) {
                (29, theirs) if theirs.len() == 32 => {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(theirs);
                    shared_secret(&entropy.secret, &key)
                }
                (23, theirs) => p256::shared_secret(&entropy.p256_secret, theirs),
                _ => None,
            };
        }
    }
    match share {
        Some(key) if is_tls13 => Ok((suite, key)),
        _ => Err(TlsError::Protocol("not TLS 1.3 with one of our keys")),
    }
}

fn authenticate(
    certificates: &[u8],
    proof: &[u8],
    hash: &[u8; 32],
    host: &str,
    trust: &Trust,
) -> Result<Identity, TlsError> {
    let mut reader = Reader {
        rest: &certificates[4..],
    };
    if reader.number(1)? != 0 {
        return Err(TlsError::Protocol("wrong certificate context"));
    }
    let length = reader.number(3)?;
    if length != reader.rest.len() {
        return Err(TlsError::Protocol("wrong certificate list length"));
    }
    let mut chain = Vec::new();
    let mut staple = None;
    while !reader.rest.is_empty() {
        let length = reader.number(3)?;
        chain.push(reader.take(length)?);
        let length = reader.number(2)?;
        let extensions = reader.take(length)?;
        if chain.len() == 1 {
            staple = read_staple(extensions)?;
        }
    }
    let (key, links) = verify_chain(&chain, trust, host).map_err(TlsError::Protocol)?;

    let mut reader = Reader { rest: &proof[4..] };
    let scheme = reader.number(2)?;
    let length = reader.number(2)?;
    let signature = reader.take(length)?;
    if !reader.rest.is_empty() {
        return Err(TlsError::Protocol("bytes after CertificateVerify"));
    }
    let mut signed = vec![b' '; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    signed.extend_from_slice(hash);
    let is_proven = match (&key, scheme) {
        (PublicKey::Ec(key), 0x0403) if key.curve() == Curve::P256 => {
            key.verify(Hash::Sha256, &signed, signature)
        }
        (PublicKey::Ec(key), 0x0503) if key.curve() == Curve::P384 => {
            key.verify(Hash::Sha384, &signed, signature)
        }
        (PublicKey::Rsa(key), 0x0804) => key.verify_pss(Hash::Sha256, &signed, signature),
        (PublicKey::Rsa(key), 0x0805) => key.verify_pss(Hash::Sha384, &signed, signature),
        (PublicKey::Rsa(key), 0x0806) => key.verify_pss(Hash::Sha512, &signed, signature),
        _ => false,
    };
    if is_proven {
        Ok(Identity {
            links,
            staple,
            speaks_http2: false,
        })
    } else {
        Err(TlsError::Protocol("server does not own its certificate"))
    }
}

fn read_protocol(message: &[u8]) -> Result<bool, TlsError> {
    let mut reader = Reader {
        rest: &message[4..],
    };
    if reader.number(2)? != reader.rest.len() {
        return Err(TlsError::Protocol("wrong extensions length"));
    }
    while !reader.rest.is_empty() {
        let kind = reader.number(2)?;
        let length = reader.number(2)?;
        let body = reader.take(length)?;
        if kind == 16 {
            return match body {
                b"\x00\x03\x02h2" => Ok(true),
                b"\x00\x09\x08http/1.1" => Ok(false),
                _ => Err(TlsError::Protocol("server chose an unknown protocol")),
            };
        }
    }
    Ok(false)
}

fn read_staple(extensions: &[u8]) -> Result<Option<Vec<u8>>, TlsError> {
    let mut reader = Reader { rest: extensions };
    while !reader.rest.is_empty() {
        let kind = reader.number(2)?;
        let length = reader.number(2)?;
        let mut body = Reader {
            rest: reader.take(length)?,
        };
        if kind == 5 && body.number(1)? == 1 {
            let length = body.number(3)?;
            return Ok(Some(body.take(length)?.to_vec()));
        }
    }
    Ok(None)
}

fn expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let mut full = b"tls13 ".to_vec();
    full.extend_from_slice(label);
    let mut info = (out.len() as u16).to_be_bytes().to_vec();
    info.extend_from_slice(&prefixed(1, &full));
    info.extend_from_slice(&prefixed(1, context));
    expand(secret, &info, out);
}

fn derive(secret: &[u8; 32], label: &[u8], hash: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    expand_label(secret, label, hash, &mut out);
    out
}

fn handshake_secret(shared: &[u8; 32]) -> [u8; 32] {
    let early = extract(&[], &[0; 32]);
    extract(&derive(&early, b"derived", &digest(&[])), shared)
}

fn master_secret(handshake: &[u8; 32]) -> [u8; 32] {
    extract(&derive(handshake, b"derived", &digest(&[])), &[0; 32])
}

fn finished(secret: &[u8; 32], hash: &[u8; 32]) -> [u8; 32] {
    let mut key = [0u8; 32];
    expand_label(secret, b"finished", &[], &mut key);
    hmac(&key, hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{bytes, hex, unhex};

    struct Scripted {
        input: Vec<u8>,
        at: usize,
    }

    impl Read for Scripted {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let count = buffer.len().min(self.input.len() - self.at);
            buffer[..count].copy_from_slice(&self.input[self.at..self.at + count]);
            self.at += count;
            Ok(count)
        }
    }

    impl Write for Scripted {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn entropy() -> Entropy {
        Entropy {
            random: [1; 32],
            session: [2; 32],
            secret: [3; 32],
            p256_secret: [6; 32],
        }
    }

    fn server_hello() -> Vec<u8> {
        hello_with(0x03, 29, &public_key(&[4; 32]))
    }

    fn hello_with(suite: u8, group: u8, share: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[9; 32]);
        body.extend_from_slice(&prefixed(1, &[2; 32]));
        body.extend_from_slice(&[0x13, suite, 0]);
        let mut entry = vec![0, group];
        entry.extend_from_slice(&prefixed(2, share));
        let mut extensions = vec![0, 43, 0, 2, 3, 4, 0, 51];
        extensions.extend_from_slice(&prefixed(2, &entry));
        body.extend_from_slice(&prefixed(2, &extensions));
        let mut message = vec![2];
        message.extend_from_slice(&prefixed(3, &body));
        message
    }

    fn connect_to(input: Vec<u8>) -> Result<Tls<Scripted>, TlsError> {
        let trust = Trust {
            roots: Vec::new(),
            now: 0,
        };
        let (tls, _) = Tls::connect(Scripted { input, at: 0 }, "example.com", &entropy(), &trust)?;
        Ok(tls)
    }

    #[test]
    fn rfc_8448_key_schedule() {
        let shared = bytes("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        let hash = bytes("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
        let secret = handshake_secret(&shared);
        assert_eq!(
            hex(&secret),
            "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"
        );
        assert_eq!(
            hex(&derive(&secret, b"c hs traffic", &hash)),
            "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"
        );
        let server = derive(&secret, b"s hs traffic", &hash);
        assert_eq!(
            hex(&server),
            "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"
        );
        assert_eq!(
            hex(&Keys::new(Suite::Aes128Gcm, &server).iv),
            "5d313eb2671276ee13000b30"
        );
        let Key::Aes128Gcm(key) = Keys::new(Suite::Aes128Gcm, &server).key else {
            panic!("wrong key");
        };
        assert_eq!(hex(&key), "3fce516009c21727d0f2e4e86ee403bc");
        assert_eq!(
            hex(&master_secret(&secret)),
            "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"
        );
    }

    #[test]
    fn protocol_is_one_we_offered() {
        let read = |list: &[u8]| read_protocol(&[&[8, 0, 0, 0], list].concat()).ok();
        assert_eq!(read(b"\0\0"), Some(false));
        assert_eq!(read(b"\0\x09\0\x10\0\x05\0\x03\x02h2"), Some(true));
        assert_eq!(read(b"\0\x0d\0\0\0\0\0\x10\0\x05\0\x03\x02h2"), Some(true));
        assert_eq!(read(b"\0\x0f\0\x10\0\x0b\0\x09\x08http/1.1"), Some(false));
        for bad in [
            &b""[..],
            b"\0\x01",
            b"\0\x09\0\x10\0\x05\0\x03\x02h3",
            b"\0\x05\0\x10\0\x05\0",
        ] {
            assert_eq!(read(bad), None);
        }
    }

    #[test]
    fn nonces_follow_the_sequence() {
        let mut keys = Keys::new(Suite::ChaCha20Poly1305, &[0; 32]);
        let first = keys.next_nonce();
        assert_eq!(first, keys.iv);
        let mut second = first;
        second[11] ^= 1;
        assert_eq!(keys.next_nonce(), second);
    }

    #[test]
    fn server_hello_is_read_or_refused() {
        let good = server_hello();
        let shared = shared_secret(&[4; 32], &public_key(&[3; 32])).unwrap();
        assert_eq!(
            server_share(&good, &entropy()).unwrap(),
            (Suite::ChaCha20Poly1305, shared)
        );
        let theirs = p256::public_key(&[7; 32]);
        let shared = p256::shared_secret(&[6; 32], &theirs).unwrap();
        assert_eq!(
            server_share(&hello_with(0x01, 23, &theirs), &entropy()).unwrap(),
            (Suite::Aes128Gcm, shared)
        );
        for (suite, group, share) in [
            (0x02, 23, &theirs[..]),
            (0x01, 24, &theirs),
            (0x01, 29, &theirs),
            (0x01, 23, &theirs[..64]),
            (0x01, 23, &[4; 65]),
            (0x01, 29, &[0; 32]),
        ] {
            assert!(server_share(&hello_with(suite, group, share), &entropy()).is_err());
        }
        let mut other = entropy();
        other.session = [5; 32];
        assert!(server_share(&good, &other).is_err());
        for length in 0..good.len() {
            assert!(server_share(&good[..length], &entropy()).is_err());
        }
        for i in 4..good.len() {
            let mut changed = good.clone();
            changed[i] ^= 0xff;
            let _ = server_share(&changed, &entropy());
        }
        let mut retry = good.clone();
        retry[6..38].copy_from_slice(&RETRY_RANDOM);
        assert!(server_share(&retry, &entropy()).is_err());
    }

    #[test]
    fn hostile_servers_get_an_error() {
        let mut hello = vec![HANDSHAKE, 3, 3];
        hello.extend_from_slice(&prefixed(2, &server_hello()));
        let mut plain = hello.clone();
        plain.extend_from_slice(&[HANDSHAKE, 3, 3, 0, 4, 8, 0, 0, 0]);
        let mut forged = hello.clone();
        forged.extend_from_slice(&[DATA, 3, 3, 0, 20]);
        forged.extend_from_slice(&[0; 20]);
        for input in [
            vec![],
            b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(),
            vec![ALERT, 3, 3, 0, 2, 2, 40],
            vec![ALERT, 3, 3, 0, 0],
            vec![HANDSHAKE, 3, 3, 255, 255],
            vec![HANDSHAKE, 3, 3, 0, 4, 2, 255, 255, 255],
            hello,
            plain,
            forged,
        ] {
            assert!(connect_to(input).is_err());
        }
    }

    #[test]
    fn server_proves_it_owns_its_certificate() {
        let root = unhex(
            "3082016c30820113a0030201020214549ac69c9e1aed9e6a18573c036350b96dde26f9300a06082a8648ce3d040302300c310a300806035504030c0172301e170d3236303130313030303030305a170d3336303130313030303030305a300c310a300806035504030c01723059301306072a8648ce3d020106082a8648ce3d03010703420004b5c554b1283d0095416d1a0254321d92cc7b6d515ffad4ce3f7877d9eeb6ffd9e878181b5e91291c833626f4a00bedc92f4ea191cc97bab617dc942979096d84a3533051301d0603551d0e04160414bdfef67a4a9973fda98412190963a2cd148d8920301f0603551d23041830168014bdfef67a4a9973fda98412190963a2cd148d8920300f0603551d130101ff040530030101ff300a06082a8648ce3d04030203470030440220546a3da878d090a2a01b394e74d9a99701d401b058ae276e09908c98dedb321602200283a74d2b7dc324b17f3747fcdb82e4b90d477fea2d26a17e1b4b3632613a7c",
        );
        let leaf = unhex(
            "308201753082011aa00302010202146927385de4cc5aed186fa7227c7f4f60317bb81e300a06082a8648ce3d040302300c310a300806035504030c0172301e170d3236303130313030303030305a170d3336303130313030303030305a300c310a300806035504030c016c3059301306072a8648ce3d020106082a8648ce3d0301070342000472ab08032f5a48a19cebb9fc6645b8b7d38675e3cb9efec5abfc8aefe6a43fe562e7b113161d5d98675ca1db3fb52843388c0d5c40867800739f59da321e0e43a35a305830160603551d11040f300d820b6578616d706c652e636f6d301d0603551d0e0416041428da509b2e2fbf3dd3bf1b06422f069ba76fdf7a301f0603551d23041830168014bdfef67a4a9973fda98412190963a2cd148d8920300a06082a8648ce3d0403020349003046022100d1e85775d51756f43acd20d53390145b5daece5fda9e052b91be3fe0d51ee60c022100bf1a0cc41d50c19e96c5de64a5aa6eaa46a170c730dd298be66c62de5841dee5",
        );
        let signature = unhex(
            "30440220617f0410e1c91f7cdd431953a90bb2f203b9dd3bf5dc3fe6643faace89482906022029e79b9d6ffda7d71bc495f86c9755f7cd092f27717c4aa119c41192294b1d33",
        );
        let mut entry = prefixed(3, &leaf);
        entry.extend_from_slice(&[0, 0]);
        let mut body = vec![0];
        body.extend_from_slice(&prefixed(3, &entry));
        let mut certificates = vec![11];
        certificates.extend_from_slice(&prefixed(3, &body));
        let proof = |scheme: [u8; 2], signature: &[u8]| {
            let mut body = scheme.to_vec();
            body.extend_from_slice(&prefixed(2, signature));
            let mut message = vec![15];
            message.extend_from_slice(&prefixed(3, &body));
            message
        };
        let good = proof([4, 3], &signature);
        let trust = Trust {
            roots: vec![root],
            now: 1_797_627_600,
        };
        let host = "example.com";
        assert!(authenticate(&certificates, &good, &[7; 32], host, &trust).is_ok());

        assert!(authenticate(&certificates, &good, &[8; 32], host, &trust).is_err());
        assert!(authenticate(&certificates, &good, &[7; 32], "example.org", &trust).is_err());
        for scheme in [[5, 3], [8, 4], [4, 1], [0, 0]] {
            let wrong = proof(scheme, &signature);
            assert!(authenticate(&certificates, &wrong, &[7; 32], host, &trust).is_err());
        }
        for i in 4..good.len() {
            let mut changed = good.clone();
            changed[i] ^= 1;
            assert!(authenticate(&certificates, &changed, &[7; 32], host, &trust).is_err());
        }
        for i in 4..certificates.len() - 2 {
            let mut changed = certificates.clone();
            changed[i] ^= 1;
            assert!(authenticate(&changed, &good, &[7; 32], host, &trust).is_err());
        }
        for length in 4..certificates.len() {
            let short = &certificates[..length];
            assert!(authenticate(short, &good, &[7; 32], host, &trust).is_err());
        }
        let nobody = Trust {
            roots: Vec::new(),
            now: trust.now,
        };
        assert!(authenticate(&certificates, &good, &[7; 32], host, &nobody).is_err());
    }
}
