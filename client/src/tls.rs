use std::fmt;
use std::io::{self, Read, Write};

use crate::chacha20poly1305::{open, seal};
use crate::hkdf::{expand, extract};
use crate::hmac::hmac;
use crate::poly1305::equal;
use crate::sha256::{Sha256, digest};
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
}

pub struct Tls<S> {
    stream: S,
    reading: Option<Keys>,
    writing: Option<Keys>,
    pending: Vec<u8>,
}

impl<S: Read + Write> Tls<S> {
    pub fn connect(stream: S, host: &str, entropy: &Entropy) -> Result<Tls<S>, TlsError> {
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
        let theirs = server_share(&answer, &entropy.session)?;
        transcript.update(&answer);
        tls.at_record_boundary()?;

        let Some(shared) = shared_secret(&entropy.secret, &theirs) else {
            return Err(TlsError::Protocol("weak key share"));
        };
        let handshake = handshake_secret(&shared);
        let hash = transcript.clone().finish();
        let client_secret = derive(&handshake, b"c hs traffic", &hash);
        let server_secret = derive(&handshake, b"s hs traffic", &hash);
        tls.reading = Some(Keys::new(&server_secret));

        for kind in [8, 11, 15] {
            transcript.update(&tls.message(kind)?);
        }
        let expected = finished(&server_secret, &transcript.clone().finish());
        let finish = tls.message(20)?;
        if !equal(&finish[4..], &expected) {
            return Err(TlsError::Protocol("wrong server Finished"));
        }
        transcript.update(&finish);
        tls.at_record_boundary()?;

        let hash = transcript.finish();
        let master = master_secret(&handshake);
        tls.reading = Some(Keys::new(&derive(&master, b"s ap traffic", &hash)));
        tls.writing = Some(Keys::new(&client_secret));
        tls.stream.write_all(&[20, 3, 3, 0, 1, 1])?;
        let mut reply = vec![20];
        reply.extend_from_slice(&prefixed(3, &finished(&client_secret, &hash)));
        tls.send(HANDSHAKE, &reply)?;
        tls.writing = Some(Keys::new(&derive(&master, b"c ap traffic", &hash)));
        Ok(tls)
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
            if open(&keys.key, &nonce, &header, &mut body, &tag).is_err() {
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
        let tag = seal(&keys.key, &nonce, &record, &mut body);
        record.extend_from_slice(&body);
        record.extend_from_slice(&tag);
        self.stream.write_all(&record)?;
        Ok(())
    }
}

struct Keys {
    key: [u8; 32],
    iv: [u8; 12],
    sequence: u64,
}

impl Keys {
    fn new(secret: &[u8; 32]) -> Keys {
        let mut key = [0u8; 32];
        expand_label(secret, b"key", &[], &mut key);
        let mut iv = [0u8; 12];
        expand_label(secret, b"iv", &[], &mut iv);
        Keys {
            key,
            iv,
            sequence: 0,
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
    let schemes = [4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1];

    let mut extensions = Vec::new();
    for (kind, body) in [
        (0u8, prefixed(2, &name)),
        (10, prefixed(2, &[0, 29])),
        (13, prefixed(2, &schemes)),
        (16, prefixed(2, &prefixed(1, b"http/1.1"))),
        (43, prefixed(1, &[3, 4])),
        (51, prefixed(2, &share)),
    ] {
        extensions.extend_from_slice(&[0, kind]);
        extensions.extend_from_slice(&prefixed(2, &body));
    }

    let mut body = vec![3, 3];
    body.extend_from_slice(&entropy.random);
    body.extend_from_slice(&prefixed(1, &entropy.session));
    body.extend_from_slice(&prefixed(2, &[0x13, 0x03]));
    body.extend_from_slice(&prefixed(1, &[0]));
    body.extend_from_slice(&prefixed(2, &extensions));
    let mut hello = vec![1];
    hello.extend_from_slice(&prefixed(3, &body));
    hello
}

fn server_share(message: &[u8], session: &[u8; 32]) -> Result<[u8; 32], TlsError> {
    let mut reader = Reader { rest: message };
    reader.take(4)?;
    if reader.number(2)? != 0x0303 {
        return Err(TlsError::Protocol("wrong legacy version"));
    }
    if reader.take(32)? == &RETRY_RANDOM[..] {
        return Err(TlsError::Protocol("server refuses X25519"));
    }
    let length = reader.number(1)?;
    if reader.take(length)? != &session[..] {
        return Err(TlsError::Protocol("wrong session id"));
    }
    if reader.number(2)? != 0x1303 || reader.number(1)? != 0 {
        return Err(TlsError::Protocol("wrong cipher suite"));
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
            if body.len() != 36 || body[..4] != [0, 29, 0, 32] {
                return Err(TlsError::Protocol("wrong key share"));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&body[4..]);
            share = Some(key);
        }
    }
    match share {
        Some(key) if is_tls13 => Ok(key),
        _ => Err(TlsError::Protocol("not TLS 1.3")),
    }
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
    use crate::testing::{bytes, hex};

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
        }
    }

    fn server_hello() -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[9; 32]);
        body.extend_from_slice(&prefixed(1, &[2; 32]));
        body.extend_from_slice(&[0x13, 0x03, 0]);
        let mut extensions = vec![0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 29, 0, 32];
        extensions.extend_from_slice(&public_key(&[4; 32]));
        body.extend_from_slice(&prefixed(2, &extensions));
        let mut message = vec![2];
        message.extend_from_slice(&prefixed(3, &body));
        message
    }

    fn connect_to(input: Vec<u8>) -> Result<Tls<Scripted>, TlsError> {
        Tls::connect(Scripted { input, at: 0 }, "example.com", &entropy())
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
        assert_eq!(hex(&Keys::new(&server).iv), "5d313eb2671276ee13000b30");
        assert_eq!(
            hex(&master_secret(&secret)),
            "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"
        );
    }

    #[test]
    fn nonces_follow_the_sequence() {
        let mut keys = Keys::new(&[0; 32]);
        let first = keys.next_nonce();
        assert_eq!(first, keys.iv);
        let mut second = first;
        second[11] ^= 1;
        assert_eq!(keys.next_nonce(), second);
    }

    #[test]
    fn server_hello_is_read_or_refused() {
        let good = server_hello();
        assert_eq!(server_share(&good, &[2; 32]).unwrap(), public_key(&[4; 32]));
        assert!(server_share(&good, &[5; 32]).is_err());
        for length in 0..good.len() {
            assert!(server_share(&good[..length], &[2; 32]).is_err());
        }
        for i in 4..good.len() {
            let mut changed = good.clone();
            changed[i] ^= 0xff;
            let _ = server_share(&changed, &[2; 32]);
        }
        let mut retry = good.clone();
        retry[6..38].copy_from_slice(&RETRY_RANDOM);
        assert!(server_share(&retry, &[2; 32]).is_err());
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
}
