use std::fmt;
use std::io::{self, Read, Write};

use crate::aesgcm;
use crate::brotli::unbrotli;
use crate::chacha20poly1305;
use crate::ecdsa::Curve;
use crate::hash::Hash;
use crate::hkdf::{expand, extract};
use crate::hmac::hmac;
use crate::inflate::zlib;
use crate::mlkem;
use crate::p256;
use crate::poly1305::equal;
use crate::sha3::Sponge;
use crate::x509::{Link, PublicKey, Trust, verify_chain};
use crate::x25519::{public_key, shared_secret};

const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const DATA: u8 = 23;
const MAX_PLAIN: usize = 1 << 14;
const MAX_MESSAGE: usize = 1 << 18;
const CHANGE_CIPHER: [u8; 6] = [20, 3, 3, 0, 1, 1];
const X25519: usize = 29;
const P256: usize = 23;
const HYBRID: usize = 0x11ec;
const SETTINGS: usize = 0x44cd;
const PADDED_HELLO: usize = 512;
const MAX_TICKETS: usize = 8;
const CHUNK: usize = 17 * 1024;
const MAX_LIFE: u32 = 604_800;
const CIPHERS: [u8; 40] = [
    0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2c, 0xc0, 0x2b, 0xcc, 0xa9, 0xc0, 0x30, 0xc0, 0x2f,
    0xcc, 0xa8, 0xc0, 0x0a, 0xc0, 0x09, 0xc0, 0x14, 0xc0, 0x13, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x35,
    0x00, 0x2f, 0xc0, 0x08, 0xc0, 0x12, 0x00, 0x0a,
];
const CHROME_CIPHERS: [u8; 30] = [
    0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xcc, 0xa9,
    0xcc, 0xa8, 0xc0, 0x13, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f, 0x00, 0x35,
];
const CHROME_SCHEMES: [u8; 22] = [
    9, 4, 9, 5, 9, 6, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1,
];
const ANCHORS: [u8; 186] = [
    0x00, 0xb8, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x06, 0x05, 0x82,
    0xdf, 0x13, 0x02, 0x0d, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x12, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x13, 0x05, 0x82, 0xdf, 0x13,
    0x02, 0x14, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07, 0x08, 0x83, 0x9a, 0x64, 0x8c,
    0x9b, 0x2d, 0x01, 0x08, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09, 0x08, 0x83, 0x9a,
    0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b, 0x08,
    0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01,
    0x0d, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b,
    0x2d, 0x01, 0x13, 0x04, 0xd6, 0x79, 0x09, 0x01, 0x04, 0xd6, 0x79, 0x09, 0x04, 0x04, 0xd6, 0x79,
    0x09, 0x05, 0x04, 0xd6, 0x79, 0x09, 0x06, 0x04, 0xd6, 0x79, 0x09, 0x07, 0x04, 0xd6, 0x79, 0x09,
    0x08, 0x04, 0xd6, 0x79, 0x09, 0x0a, 0x04, 0xd6, 0x79, 0x09, 0x0b, 0x04, 0xd6, 0x79, 0x09, 0x0c,
    0x04, 0xd6, 0x79, 0x09, 0x0d, 0x04, 0xd6, 0x79, 0x09, 0x0f,
];
const SCHEMES: [u8; 20] = [4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 8, 5, 5, 1, 8, 6, 6, 1, 2, 1];

const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Browser {
    Chrome,
    Safari,
}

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
    pub grease: [u8; 32],
    pub kem: [u8; 32],
    pub kem_reject: [u8; 32],
    pub kem_point: [u8; 32],
}

pub struct Identity {
    pub links: Vec<Link>,
    pub staple: Option<Vec<u8>>,
    pub speaks_http2: bool,
    pub is_resumed: bool,
}

pub struct Ticket {
    hash: Hash,
    secret: Vec<u8>,
    label: Vec<u8>,
    mask: u32,
    pub life: u32,
    pub age: u32,
}

pub struct Tls<S> {
    stream: S,
    reading: Option<Keys>,
    writing: Option<Keys>,
    pending: Vec<u8>,
    resumption: Option<(Hash, Vec<u8>)>,
    pub tickets: Vec<Ticket>,
    chunk: Vec<u8>,
    at: usize,
}

impl<S: Read + Write> Tls<S> {
    pub fn connect(
        stream: S,
        host: &str,
        entropy: &Entropy,
        trust: &Trust,
        browser: Browser,
        offer: Option<&Ticket>,
    ) -> Result<(Tls<S>, Identity), TlsError> {
        let mut tls = Tls {
            stream,
            reading: None,
            writing: None,
            pending: Vec::new(),
            resumption: None,
            tickets: Vec::new(),
            chunk: Vec::new(),
            at: 0,
        };
        let mut offer = offer.filter(|_| browser == Browser::Chrome);
        let mut transcript = client_hello(browser, host, entropy, None, offer);
        if let Some(ticket) = offer {
            bind(&mut transcript, ticket, &[]);
        }
        tls.send_hello(1, &transcript)?;
        let mut answer = tls.message(&[2])?;
        let mut hello = server_hello(&answer, entropy)?;
        tls.at_record_boundary()?;
        let suite = hello.suite;
        let hash = suite.hash();
        let is_retry = hello.is_retry;
        if is_retry {
            let group = hello.group;
            if group != P256 {
                return Err(TlsError::Protocol("server wants a key we cannot make"));
            }
            let first = hash.digest(&transcript);
            transcript = vec![254];
            transcript.extend_from_slice(&prefixed(3, &first));
            transcript.extend_from_slice(&answer);
            offer = offer.filter(|ticket| ticket.hash == hash);
            let mut second = client_hello(browser, host, entropy, Some(&hello.cookie), offer);
            if let Some(ticket) = offer {
                bind(&mut second, ticket, &transcript);
            }
            tls.stream.write_all(&CHANGE_CIPHER)?;
            tls.send_hello(3, &second)?;
            transcript.extend_from_slice(&second);
            answer = tls.message(&[2])?;
            hello = server_hello(&answer, entropy)?;
            tls.at_record_boundary()?;
            if hello.is_retry || hello.suite != suite || hello.group != group {
                return Err(TlsError::Protocol("server changed its mind"));
            }
        } else if hello.group != X25519 && (hello.group != HYBRID || browser != Browser::Chrome) {
            return Err(TlsError::Protocol("server took a key we did not send"));
        }
        transcript.extend_from_slice(&answer);

        let key = match offer {
            Some(ticket) if hello.is_resumed && ticket.hash == hash => Some(&ticket.secret[..]),
            _ if hello.is_resumed => {
                return Err(TlsError::Protocol("server resumed what we did not offer"));
            }
            _ => None,
        };
        let shared = hello.agree(entropy)?;
        let handshake = handshake_secret(hash, key, &shared);
        let seen = hash.digest(&transcript);
        let client_secret = derive(hash, &handshake, b"c hs traffic", &seen);
        let server_secret = derive(hash, &handshake, b"s hs traffic", &seen);
        tls.reading = Some(Keys::new(suite, &server_secret));

        let extensions = tls.message(&[8])?;
        let (speaks_http2, has_settings) = read_protocol(&extensions)?;
        if has_settings && browser != Browser::Chrome {
            return Err(TlsError::Protocol("server answered what we did not ask"));
        }
        transcript.extend_from_slice(&extensions);
        let mut identity = Identity {
            links: Vec::new(),
            staple: None,
            speaks_http2,
            is_resumed: true,
        };
        if key.is_none() {
            let mut certificates = tls.message(&[11, 25])?;
            transcript.extend_from_slice(&certificates);
            if certificates[0] == 25 {
                certificates = unpack_certificates(&certificates, browser)?;
            }
            let proof = tls.message(&[15])?;
            let seen = hash.digest(&transcript);
            identity = authenticate(&certificates, &proof, &seen, host, trust)?;
            transcript.extend_from_slice(&proof);
        }
        let expected = finished(hash, &server_secret, &hash.digest(&transcript));
        let finish = tls.message(&[20])?;
        if !equal(&finish[4..], &expected) {
            return Err(TlsError::Protocol("wrong server Finished"));
        }
        transcript.extend_from_slice(&finish);
        tls.at_record_boundary()?;

        let seen = hash.digest(&transcript);
        let master = master_secret(hash, &handshake);
        let server_secret = derive(hash, &master, b"s ap traffic", &seen);
        tls.reading = Some(Keys::new(suite, &server_secret));
        tls.writing = Some(Keys::new(suite, &client_secret));
        let mut reply = Vec::new();
        if has_settings {
            reply.extend_from_slice(&[8, 0, 0, 6, 0, 4, 0x44, 0xcd, 0, 0]);
            transcript.extend_from_slice(&reply);
        }
        let proof = finished(hash, &client_secret, &hash.digest(&transcript));
        let mut finish = vec![20];
        finish.extend_from_slice(&prefixed(3, &proof));
        reply.extend_from_slice(&finish);
        transcript.extend_from_slice(&finish);
        let again = derive(hash, &master, b"res master", &hash.digest(&transcript));
        tls.resumption = Some((hash, again));
        let mut flight = if is_retry {
            Vec::new()
        } else {
            CHANGE_CIPHER.to_vec()
        };
        flight.extend_from_slice(&tls.seal(HANDSHAKE, &reply)?);
        tls.stream.write_all(&flight)?;
        let client_secret = derive(hash, &master, b"c ap traffic", &seen);
        tls.writing = Some(Keys::new(suite, &client_secret));
        identity.speaks_http2 = speaks_http2;
        Ok((tls, identity))
    }

    fn send_hello(&mut self, version: u8, hello: &[u8]) -> Result<(), TlsError> {
        let mut record = vec![HANDSHAKE, 3, version];
        record.extend_from_slice(&prefixed(2, hello));
        self.stream.write_all(&record)?;
        Ok(())
    }

    pub fn write(&mut self, parts: &[Vec<u8>]) -> Result<(), TlsError> {
        let mut out = Vec::new();
        for part in parts {
            for piece in part.chunks(MAX_PLAIN) {
                out.extend_from_slice(&self.seal(DATA, piece)?);
            }
        }
        self.stream.write_all(&out)?;
        Ok(())
    }

    pub fn read(&mut self) -> Result<Option<Vec<u8>>, TlsError> {
        loop {
            if let Some(part) = self.read_record()? {
                return Ok(part);
            }
        }
    }

    pub fn read_record(&mut self) -> Result<Option<Option<Vec<u8>>>, TlsError> {
        let (kind, content) = self.receive()?;
        match kind {
            DATA => Ok(Some(Some(content))),
            ALERT => match alert(&content) {
                TlsError::Alert(0) => Ok(Some(None)),
                error => Err(error),
            },
            HANDSHAKE => {
                self.pending.extend_from_slice(&content);
                while let Some(message) = self.take_message()? {
                    if message[0] != 4 {
                        return Err(TlsError::Protocol("unsupported message after handshake"));
                    }
                    self.keep_ticket(&message)?;
                }
                Ok(None)
            }
            _ => Err(TlsError::Protocol("unknown content type")),
        }
    }

    fn keep_ticket(&mut self, message: &[u8]) -> Result<(), TlsError> {
        let Some((hash, secret)) = self.resumption.clone() else {
            return Ok(());
        };
        let mut reader = Reader {
            rest: &message[4..],
        };
        let life = reader.number(4)? as u32;
        let mask = reader.number(4)? as u32;
        let length = reader.number(1)?;
        let nonce = reader.take(length)?;
        let length = reader.number(2)?;
        let label = reader.take(length)?.to_vec();
        let length = reader.number(2)?;
        let mut extensions = Reader {
            rest: reader.take(length)?,
        };
        if !reader.rest.is_empty() || label.is_empty() {
            return Err(TlsError::Protocol("malformed session ticket"));
        }
        let mut is_early = false;
        while !extensions.rest.is_empty() {
            is_early |= extensions.number(2)? == 42;
            let length = extensions.number(2)?;
            extensions.take(length)?;
        }
        if life > 0 && !is_early && self.tickets.len() < MAX_TICKETS {
            self.tickets.push(Ticket {
                hash,
                secret: derive(hash, &secret, b"resumption", nonce),
                label,
                mask,
                life: life.min(MAX_LIFE),
                age: 0,
            });
        }
        Ok(())
    }

    fn message(&mut self, kinds: &[u8]) -> Result<Vec<u8>, TlsError> {
        loop {
            if let Some(message) = self.take_message()? {
                if !kinds.contains(&message[0]) {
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
            self.pull(&mut header)?;
            let length = number(&header[3..]);
            if length > MAX_PLAIN + 256 {
                return Err(TlsError::Protocol("record too long"));
            }
            let mut body = vec![0u8; length];
            self.pull(&mut body)?;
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

    fn pull(&mut self, out: &mut [u8]) -> Result<(), TlsError> {
        let mut done = 0;
        while done < out.len() {
            if self.at == self.chunk.len() {
                let mut chunk = vec![0u8; CHUNK];
                let count = match self.stream.read(&mut chunk) {
                    Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                    Ok(count) => count,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                };
                chunk.truncate(count);
                self.chunk = chunk;
                self.at = 0;
            }
            let taken = (out.len() - done).min(self.chunk.len() - self.at);
            out[done..done + taken].copy_from_slice(&self.chunk[self.at..self.at + taken]);
            done += taken;
            self.at += taken;
        }
        Ok(())
    }

    pub fn has_more(&self) -> bool {
        self.at < self.chunk.len()
    }

    pub fn has_record(&self) -> bool {
        let rest = &self.chunk[self.at..];
        rest.len() >= 5 && rest.len() - 5 >= u16::from_be_bytes([rest[3], rest[4]]) as usize
    }

    fn seal(&mut self, kind: u8, content: &[u8]) -> Result<Vec<u8>, TlsError> {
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
        Ok(record)
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Suite {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Suite {
    fn hash(self) -> Hash {
        match self {
            Suite::Aes256Gcm => Hash::Sha384,
            _ => Hash::Sha256,
        }
    }
}

enum Key {
    AesGcm(Vec<u8>),
    ChaCha20Poly1305([u8; 32]),
}

struct Keys {
    key: Key,
    iv: [u8; 12],
    sequence: u64,
}

impl Keys {
    fn new(suite: Suite, secret: &[u8]) -> Keys {
        let hash = suite.hash();
        let mut key = [0u8; 32];
        let key = match suite {
            Suite::Aes128Gcm => {
                expand_label(hash, secret, b"key", &[], &mut key[..16]);
                Key::AesGcm(key[..16].to_vec())
            }
            Suite::Aes256Gcm => {
                expand_label(hash, secret, b"key", &[], &mut key);
                Key::AesGcm(key.to_vec())
            }
            Suite::ChaCha20Poly1305 => {
                expand_label(hash, secret, b"key", &[], &mut key);
                Key::ChaCha20Poly1305(key)
            }
        };
        let mut iv = [0u8; 12];
        expand_label(hash, secret, b"iv", &[], &mut iv);
        Keys {
            key,
            iv,
            sequence: 0,
        }
    }

    fn seal(&self, nonce: &[u8; 12], extra: &[u8], data: &mut [u8]) -> [u8; 16] {
        match &self.key {
            Key::AesGcm(key) => aesgcm::seal(key, nonce, extra, data),
            Key::ChaCha20Poly1305(key) => chacha20poly1305::seal(key, nonce, extra, data),
        }
    }

    fn open(&self, nonce: &[u8; 12], extra: &[u8], data: &mut [u8], tag: &[u8; 16]) -> bool {
        match &self.key {
            Key::AesGcm(key) => aesgcm::open(key, nonce, extra, data, tag).is_ok(),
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

fn client_hello(
    browser: Browser,
    host: &str,
    entropy: &Entropy,
    retry: Option<&[u8]>,
    offer: Option<&Ticket>,
) -> Vec<u8> {
    match browser {
        Browser::Chrome => chrome_hello(host, entropy, retry, offer),
        Browser::Safari => safari_hello(host, entropy, retry),
    }
}

fn bind(hello: &mut [u8], ticket: &Ticket, before: &[u8]) {
    let hash = ticket.hash;
    let cut = hello.len() - hash.size() - 3;
    let early = extract(hash, &[], &ticket.secret);
    let key = derive(hash, &early, b"res binder", &hash.digest(&[]));
    let mut seen = before.to_vec();
    seen.extend_from_slice(&hello[..cut]);
    let proof = finished(hash, &key, &hash.digest(&seen));
    hello[cut + 3..].copy_from_slice(&proof);
}

fn chrome_hello(
    host: &str,
    entropy: &Entropy,
    retry: Option<&[u8]>,
    offer: Option<&Ticket>,
) -> Vec<u8> {
    let mut dice = Sponge::shake256(&entropy.grease);
    let mut rolls = [0u8; 6];
    dice.squeeze(&mut rolls);
    let grease = |i: usize| [rolls[i] & 0xf0 | 0x0a; 2];
    let mut last = grease(2);
    if last == grease(1) {
        last = [last[0] ^ 0x10; 2];
    }

    let mut name = vec![0];
    name.extend_from_slice(&prefixed(2, host.as_bytes()));
    let mut groups = grease(4).to_vec();
    groups.extend_from_slice(&[0x11, 0xec, 0, 29, 0, 23, 0, 24]);
    let mut schemes = grease(3).to_vec();
    schemes.extend_from_slice(&CHROME_SCHEMES);
    let mut versions = grease(5).to_vec();
    versions.extend_from_slice(&[3, 4, 3, 3]);
    let mut share = Vec::new();
    let mut cookie = &[][..];
    if let Some(wanted) = retry {
        cookie = wanted;
        share.extend_from_slice(&[0, 23]);
        share.extend_from_slice(&prefixed(2, &p256::public_key(&entropy.p256_secret)));
    } else {
        let mut hybrid = mlkem::Secret::new(&entropy.kem, &entropy.kem_reject)
            .public()
            .to_vec();
        hybrid.extend_from_slice(&public_key(&entropy.kem_point));
        share.extend_from_slice(&grease(4));
        share.extend_from_slice(&[0, 1, 0, 0x11, 0xec]);
        share.extend_from_slice(&prefixed(2, &hybrid));
        share.extend_from_slice(&[0, 29]);
        share.extend_from_slice(&prefixed(2, &public_key(&entropy.secret)));
    }
    let mut hidden = vec![0, 0, 1, 0, 1, 0];
    dice.squeeze(&mut hidden[5..]);
    let mut point = [0u8; 33];
    dice.squeeze(&mut point);
    hidden.extend_from_slice(&prefixed(2, &point[1..]));
    let mut filler = vec![0u8; 144 + 32 * (point[0] as usize % 4)];
    dice.squeeze(&mut filler);
    hidden.extend_from_slice(&prefixed(2, &filler));

    let mut list = vec![
        ([0, 0], prefixed(2, &name)),
        ([0, 5], vec![1, 0, 0, 0, 0]),
        ([0, 10], prefixed(2, &groups)),
        ([0, 11], vec![1, 0]),
        ([0, 13], prefixed(2, &schemes)),
        ([0, 16], prefixed(2, b"\x02h2\x08http/1.1")),
        ([0, 18], vec![]),
        ([0, 23], vec![]),
        ([0, 27], vec![2, 0, 2]),
        ([0, 35], vec![]),
        ([0, 43], prefixed(1, &versions)),
        ([0, 44], prefixed(2, cookie)),
        ([0, 45], vec![1, 1]),
        ([0, 51], prefixed(2, &share)),
        ([0x44, 0xcd], prefixed(2, b"\x02h2")),
        ([0xca, 0x34], ANCHORS.to_vec()),
        ([0xfe, 0x0d], hidden),
        ([0xff, 1], vec![0]),
    ];
    let mut i = list.len() - 1;
    while i > 0 {
        let mut roll = [0u8; 2];
        dice.squeeze(&mut roll);
        list.swap(i, (roll[0] as usize * 256 + roll[1] as usize) % (i + 1));
        i -= 1;
    }
    let mut extensions = grease(1).to_vec();
    extensions.extend_from_slice(&[0, 0]);
    for (kind, body) in &list {
        if *kind != [0, 44] || !cookie.is_empty() {
            extensions.extend_from_slice(kind);
            extensions.extend_from_slice(&prefixed(2, body));
        }
    }
    extensions.extend_from_slice(&last);
    extensions.extend_from_slice(&[0, 1, 0]);
    if let Some(ticket) = offer {
        let mut identity = prefixed(2, &ticket.label);
        identity.extend_from_slice(&ticket.age.wrapping_add(ticket.mask).to_be_bytes());
        let mut keys = prefixed(2, &identity);
        let proof = vec![0; ticket.hash.size()];
        keys.extend_from_slice(&prefixed(2, &prefixed(1, &proof)));
        extensions.extend_from_slice(&[0, 41]);
        extensions.extend_from_slice(&prefixed(2, &keys));
    }

    let mut body = vec![3, 3];
    body.extend_from_slice(&entropy.random);
    body.extend_from_slice(&prefixed(1, &entropy.session));
    let mut ciphers = grease(0).to_vec();
    ciphers.extend_from_slice(&CHROME_CIPHERS);
    body.extend_from_slice(&prefixed(2, &ciphers));
    body.extend_from_slice(&prefixed(1, &[0]));
    body.extend_from_slice(&prefixed(2, &extensions));
    let mut hello = vec![1];
    hello.extend_from_slice(&prefixed(3, &body));
    hello
}

fn safari_hello(host: &str, entropy: &Entropy, retry: Option<&[u8]>) -> Vec<u8> {
    let grease = |i: usize| [entropy.grease[i] & 0xf0 | 0x0a; 2];
    let mut last = grease(3);
    if last == grease(2) {
        last = [last[0] ^ 0x10; 2];
    }

    let mut name = vec![0];
    name.extend_from_slice(&prefixed(2, host.as_bytes()));
    let mut groups = grease(1).to_vec();
    groups.extend_from_slice(&[0, 29, 0, 23, 0, 24, 0, 25]);
    let mut versions = grease(4).to_vec();
    versions.extend_from_slice(&[3, 4, 3, 3, 3, 2, 3, 1]);
    let mut share = Vec::new();
    let mut cookie = &[][..];
    if let Some(wanted) = retry {
        cookie = wanted;
        share.extend_from_slice(&[0, 23]);
        share.extend_from_slice(&prefixed(2, &p256::public_key(&entropy.p256_secret)));
    } else {
        share.extend_from_slice(&grease(1));
        share.extend_from_slice(&[0, 1, 0, 0, 29]);
        share.extend_from_slice(&prefixed(2, &public_key(&entropy.secret)));
    }

    let mut extensions = Vec::new();
    for (kind, body) in [
        (grease(2), vec![]),
        ([0, 0], prefixed(2, &name)),
        ([0, 23], vec![]),
        ([255, 1], vec![0]),
        ([0, 10], prefixed(2, &groups)),
        ([0, 11], vec![1, 0]),
        ([0, 16], prefixed(2, b"\x02h2\x08http/1.1")),
        ([0, 5], vec![1, 0, 0, 0, 0]),
        ([0, 13], prefixed(2, &SCHEMES)),
        ([0, 18], vec![]),
        ([0, 51], prefixed(2, &share)),
        ([0, 45], vec![1, 1]),
        ([0, 43], prefixed(1, &versions)),
        ([0, 44], prefixed(2, cookie)),
        ([0, 27], vec![2, 0, 1]),
        (last, vec![0]),
    ] {
        if kind != [0, 44] || !cookie.is_empty() {
            extensions.extend_from_slice(&kind);
            extensions.extend_from_slice(&prefixed(2, &body));
        }
    }

    let mut body = vec![3, 3];
    body.extend_from_slice(&entropy.random);
    body.extend_from_slice(&prefixed(1, &entropy.session));
    let mut ciphers = grease(0).to_vec();
    ciphers.extend_from_slice(&CIPHERS);
    body.extend_from_slice(&prefixed(2, &ciphers));
    body.extend_from_slice(&prefixed(1, &[0]));
    let length = 4 + body.len() + 2 + extensions.len();
    if retry.is_none() && length > 255 && length < PADDED_HELLO {
        let padding = if length + 4 < PADDED_HELLO {
            PADDED_HELLO - length - 4
        } else {
            1
        };
        extensions.extend_from_slice(&[0, 21]);
        extensions.extend_from_slice(&prefixed(2, &vec![0; padding]));
    }
    body.extend_from_slice(&prefixed(2, &extensions));
    let mut hello = vec![1];
    hello.extend_from_slice(&prefixed(3, &body));
    hello
}

#[derive(Debug)]
struct ServerHello {
    is_retry: bool,
    suite: Suite,
    group: usize,
    share: Vec<u8>,
    cookie: Vec<u8>,
    is_resumed: bool,
}

impl ServerHello {
    fn agree(&self, entropy: &Entropy) -> Result<Vec<u8>, TlsError> {
        let mut out = Vec::new();
        let mut key = [0u8; 32];
        let shared = if self.group == P256 {
            p256::shared_secret(&entropy.p256_secret, &self.share)
        } else if self.group == X25519 && self.share.len() == 32 {
            key.copy_from_slice(&self.share);
            shared_secret(&entropy.secret, &key)
        } else if self.group == HYBRID && self.share.len() == mlkem::CIPHERTEXT + 32 {
            let (sealed, point) = self.share.split_at(mlkem::CIPHERTEXT);
            let secret = mlkem::Secret::new(&entropy.kem, &entropy.kem_reject);
            out.extend_from_slice(&secret.open(sealed).unwrap_or([0; 32]));
            key.copy_from_slice(point);
            shared_secret(&entropy.kem_point, &key)
        } else {
            None
        };
        out.extend_from_slice(&shared.ok_or(TlsError::Protocol("wrong key share"))?);
        Ok(out)
    }
}

fn server_hello(message: &[u8], entropy: &Entropy) -> Result<ServerHello, TlsError> {
    let mut reader = Reader { rest: message };
    reader.take(4)?;
    if reader.number(2)? != 0x0303 {
        return Err(TlsError::Protocol("wrong legacy version"));
    }
    let is_retry = reader.take(32)? == &RETRY_RANDOM[..];
    let length = reader.number(1)?;
    let is_our_session = reader.take(length)? == &entropy.session[..];
    let suite = reader.number(2)?;
    if reader.number(1)? != 0 {
        return Err(TlsError::Protocol("wrong compression"));
    }
    let length = if reader.rest.is_empty() {
        0
    } else {
        reader.number(2)?
    };
    let mut extensions = Reader {
        rest: reader.take(length)?,
    };
    if !reader.rest.is_empty() {
        return Err(TlsError::Protocol("bytes after ServerHello"));
    }
    let mut group = 0;
    let mut share = Vec::new();
    let mut cookie = Vec::new();
    let mut is_tls13 = false;
    let mut is_resumed = false;
    while !extensions.rest.is_empty() {
        let kind = extensions.number(2)?;
        let length = extensions.number(2)?;
        let mut body = Reader {
            rest: extensions.take(length)?,
        };
        if kind == 43 {
            is_tls13 = body.rest == &[3, 4][..];
        } else if kind == 51 {
            group = body.number(2)?;
            if !is_retry {
                let length = body.number(2)?;
                share = body.take(length)?.to_vec();
            }
            if !body.rest.is_empty() {
                return Err(TlsError::Protocol("wrong key share"));
            }
        } else if kind == 44 && is_retry {
            let length = body.number(2)?;
            cookie = body.take(length)?.to_vec();
        } else if kind == 41 {
            if is_retry || body.rest != &[0, 0][..] {
                return Err(TlsError::Protocol("wrong session resumed"));
            }
            is_resumed = true;
        }
    }
    if !is_tls13 {
        return Err(TlsError::Protocol("server speaks no TLS 1.3"));
    }
    if !is_our_session {
        return Err(TlsError::Protocol("wrong session id"));
    }
    let suite = match suite {
        0x1301 => Suite::Aes128Gcm,
        0x1302 => Suite::Aes256Gcm,
        0x1303 => Suite::ChaCha20Poly1305,
        _ => return Err(TlsError::Protocol("wrong cipher suite")),
    };
    Ok(ServerHello {
        is_retry,
        suite,
        group,
        share,
        cookie,
        is_resumed,
    })
}

fn unpack_certificates(message: &[u8], browser: Browser) -> Result<Vec<u8>, TlsError> {
    let mut reader = Reader {
        rest: &message[4..],
    };
    let unpack = match browser {
        Browser::Chrome => unbrotli,
        Browser::Safari => zlib,
    };
    if reader.number(2)? != 1 + (browser == Browser::Chrome) as usize {
        return Err(TlsError::Protocol("wrong certificate compression"));
    }
    let length = reader.number(3)?;
    let packed = reader.number(3)?;
    if length > MAX_MESSAGE || packed != reader.rest.len() {
        return Err(TlsError::Protocol("wrong certificate length"));
    }
    let body = unpack(reader.rest, length).map_err(TlsError::Protocol)?;
    if body.len() != length {
        return Err(TlsError::Protocol("wrong certificate length"));
    }
    let mut out = vec![11];
    out.extend_from_slice(&prefixed(3, &body));
    Ok(out)
}

fn authenticate(
    certificates: &[u8],
    proof: &[u8],
    hash: &[u8],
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
            is_resumed: false,
        })
    } else {
        Err(TlsError::Protocol("server does not own its certificate"))
    }
}

fn read_protocol(message: &[u8]) -> Result<(bool, bool), TlsError> {
    let mut reader = Reader {
        rest: &message[4..],
    };
    if reader.number(2)? != reader.rest.len() {
        return Err(TlsError::Protocol("wrong extensions length"));
    }
    let mut speaks_http2 = false;
    let mut has_settings = false;
    while !reader.rest.is_empty() {
        let kind = reader.number(2)?;
        let length = reader.number(2)?;
        let body = reader.take(length)?;
        if kind == 16 {
            speaks_http2 = match body {
                b"\x00\x03\x02h2" => true,
                b"\x00\x09\x08http/1.1" => false,
                _ => return Err(TlsError::Protocol("server chose an unknown protocol")),
            };
        } else if kind == SETTINGS {
            has_settings = true;
        }
    }
    Ok((speaks_http2, has_settings))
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

fn expand_label(hash: Hash, secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    let mut full = b"tls13 ".to_vec();
    full.extend_from_slice(label);
    let mut info = (out.len() as u16).to_be_bytes().to_vec();
    info.extend_from_slice(&prefixed(1, &full));
    info.extend_from_slice(&prefixed(1, context));
    expand(hash, secret, &info, out);
}

fn derive(hash: Hash, secret: &[u8], label: &[u8], context: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; hash.size()];
    expand_label(hash, secret, label, context, &mut out);
    out
}

fn handshake_secret(hash: Hash, key: Option<&[u8]>, shared: &[u8]) -> Vec<u8> {
    let early = extract(hash, &[], key.unwrap_or(&vec![0; hash.size()]));
    let salt = derive(hash, &early, b"derived", &hash.digest(&[]));
    extract(hash, &salt, shared)
}

fn master_secret(hash: Hash, handshake: &[u8]) -> Vec<u8> {
    let salt = derive(hash, handshake, b"derived", &hash.digest(&[]));
    extract(hash, &salt, &vec![0; hash.size()])
}

fn finished(hash: Hash, secret: &[u8], seen: &[u8]) -> Vec<u8> {
    hmac(hash, &derive(hash, secret, b"finished", &[]), seen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlkem::tests::{SEALED, SHARED};
    use crate::testing::{bytes, counting, hex, unhex};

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
            kem: counting(1, 32).try_into().unwrap(),
            kem_reject: counting(101, 32).try_into().unwrap(),
            kem_point: [5; 32],
            grease: [
                0x9a, 0x8a, 0xda, 0x1a, 0x9a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        }
    }

    fn chacha_hello() -> Vec<u8> {
        hello_with(0x03, 29, &public_key(&[4; 32]))
    }

    fn hello_with(suite: u8, group: usize, share: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[9; 32]);
        body.extend_from_slice(&prefixed(1, &[2; 32]));
        body.extend_from_slice(&[0x13, suite, 0]);
        let mut entry = vec![(group >> 8) as u8, group as u8];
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
        let stream = Scripted { input, at: 0 };
        let (tls, _) = Tls::connect(
            stream,
            "example.com",
            &entropy(),
            &trust,
            Browser::Safari,
            None,
        )?;
        Ok(tls)
    }

    #[test]
    fn rfc_8448_key_schedule() {
        let shared = bytes("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        let hash = bytes("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
        let secret = handshake_secret(Hash::Sha256, None, &shared);
        assert_eq!(
            hex(&secret),
            "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"
        );
        assert_eq!(
            hex(&derive(Hash::Sha256, &secret, b"c hs traffic", &hash)),
            "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"
        );
        let server = derive(Hash::Sha256, &secret, b"s hs traffic", &hash);
        assert_eq!(
            hex(&server),
            "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"
        );
        assert_eq!(
            hex(&Keys::new(Suite::Aes128Gcm, &server).iv),
            "5d313eb2671276ee13000b30"
        );
        let Key::AesGcm(key) = Keys::new(Suite::Aes128Gcm, &server).key else {
            panic!("wrong key");
        };
        assert_eq!(hex(&key), "3fce516009c21727d0f2e4e86ee403bc");
        assert_eq!(
            hex(&master_secret(Hash::Sha256, &secret)),
            "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"
        );
    }

    #[test]
    fn tickets_become_keys() {
        let secret = unhex("7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c");
        let mut tls = Tls {
            stream: Scripted {
                input: Vec::new(),
                at: 0,
            },
            reading: None,
            writing: None,
            pending: Vec::new(),
            resumption: Some((Hash::Sha256, secret)),
            tickets: Vec::new(),
            chunk: Vec::new(),
            at: 0,
        };
        let ticket = b"\x04\0\0\x12\0\0\0\x1e\xfa\xd6\xaa\xc5\x02\0\0\0\x03abc\0\0";
        tls.keep_ticket(ticket).unwrap();
        let early = b"\x04\0\0\x1a\0\0\0\x1e\0\0\0\0\x02\0\0\0\x03abc\0\x08\0\x2a\0\x04\0\0\x04\0";
        tls.keep_ticket(early).unwrap();
        assert!(tls.keep_ticket(&ticket[..19]).is_err());
        assert_eq!(tls.tickets.len(), 1);
        let ticket = &mut tls.tickets[0];
        assert_eq!(
            hex(&ticket.secret),
            "4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3"
        );
        assert_eq!(
            hex(&extract(Hash::Sha256, &[], &ticket.secret)),
            "9b2188e9b2fc6d64d71dc329900e20bb41915000f678aa839cbb797cb7d8332c"
        );
        assert_eq!((ticket.life, ticket.mask), (30, 0xfad6aac5));
        ticket.age = 0x0529553c;

        let plain = chrome_hello("localhost", &entropy(), None, None);
        let mut ours = chrome_hello("localhost", &entropy(), None, Some(ticket));
        let offer = b"\0\x29\0\x2e\0\x09\0\x03abc\0\0\0\x01\0\x21\x20";
        let cut = plain.len() + offer.len();
        assert_eq!(ours.len(), cut + 32);
        assert_eq!(ours[plain.len()..cut], offer[..]);
        assert_eq!(ours[cut..], [0; 32]);
        bind(&mut ours, ticket, &[]);
        let key = derive(
            Hash::Sha256,
            &extract(Hash::Sha256, &[], &ticket.secret),
            b"res binder",
            &Hash::Sha256.digest(&[]),
        );
        assert_eq!(
            hex(&key),
            "69fe131a3bbad5d63c64eebcc30e395b9d8107726a13d074e389dbc8a4e47256"
        );
        let mut again = ours.clone();
        bind(&mut again, ticket, b"x");
        assert_ne!(ours[cut..], again[cut..]);
        assert_eq!(ours[9..cut], again[9..cut]);
    }

    #[test]
    fn protocol_is_one_we_offered() {
        let read = |list: &[u8]| read_protocol(&[&[8, 0, 0, 0], list].concat()).ok();
        assert_eq!(read(b"\0\0"), Some((false, false)));
        assert_eq!(read(b"\0\x09\0\x10\0\x05\0\x03\x02h2"), Some((true, false)));
        assert_eq!(
            read(b"\0\x0d\0\0\0\0\0\x10\0\x05\0\x03\x02h2"),
            Some((true, false))
        );
        assert_eq!(
            read(b"\0\x0f\0\x10\0\x0b\0\x09\x08http/1.1"),
            Some((false, false))
        );
        assert_eq!(
            read(b"\0\x0e\x44\xcd\0\x01\0\0\x10\0\x05\0\x03\x02h2"),
            Some((true, true))
        );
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
    fn hello_is_the_browsers() {
        let mut recorded = unhex(
            "010001fc030310c231fdc6bcf5dde5c9d9e0a1c4b70e33ad9fd10772ad2722ab0dfdc1a6571520d9ae9091f62c5ff20edd9c2eae0d648eb2e7a99f083deaf52cfdb67599d8b25c002a9a9a130113021303c02cc02bcca9c030c02fcca8c00ac009c014c013009d009c0035002fc008c012000a01000189dada000000000010000e00000b6578616d706c652e636f6d00170000ff01000100000a000c000a8a8a001d001700180019000b000201000010000e000c02683208687474702f312e31000500050100000000000d001600140403080404010503080508050501080606010201001200000033002b00298a8a000100001d0020a42a9bfdcee8ef484dd0d23fa48460cbb955f3675ac3365af1bf54da1d5f8529002d00020101002b000b0a9a9a0304030303020301001b00030200011a1a000100001500c5",
        );
        recorded.resize(PADDED_HELLO, 0);
        let mut entropy = entropy();
        entropy.random.copy_from_slice(&recorded[6..38]);
        entropy.session.copy_from_slice(&recorded[39..71]);
        let at = recorded.len() - 201 - 5 - 7 - 15 - 6 - 32;
        recorded[at..at + 32].copy_from_slice(&public_key(&entropy.secret));
        assert_eq!(
            hex(&safari_hello("example.com", &entropy, None)),
            hex(&recorded)
        );

        let mut recorded = unhex(
            "0100014f0303d0cd51fc60b04e3a9bb95ccd3b39e46567b7de91dc5a5b5ec0f3e7352fd6b1c9200b7171aadc2a1ebe127a03740e9c9dbbc5bfe47d1e24d4ad1fa243bf375917b5002acaca130113021303c02cc02bcca9c030c02fcca8c00ac009c014c013009d009c0035002fc008c012000a010000dc7a7a000000000010000e00000b6578616d706c652e636f6d00170000ff01000100000a000c000adada001d001700180019000b000201000010000e000c02683208687474702f312e31000500050100000000000d001600140403080404010503080508050501080606010201001200000033004700450017004104d2d46da3b442d55cd4d10e718992e4d42359c05de449b55a220beb85c9bbcec11676d477454e4ba5ad6038b81f933a7cc25cff4aa9414c81e42b62165a6f667a002d00020101002b000b0aaaaa0304030303020301001b0003020001baba000100",
        );
        entropy.random.copy_from_slice(&recorded[6..38]);
        entropy.session.copy_from_slice(&recorded[39..71]);
        entropy.grease[..5].copy_from_slice(&[0xc0, 0xdf, 0x71, 0xb2, 0xa3]);
        let at = recorded.len() - 5 - 7 - 15 - 6 - 65;
        recorded[at..at + 65].copy_from_slice(&p256::public_key(&entropy.p256_secret));
        assert_eq!(
            hex(&safari_hello("example.com", &entropy, Some(&[]))),
            hex(&recorded)
        );
    }

    fn shapes(hello: &[u8]) -> (Vec<u8>, Vec<usize>, Vec<(usize, Vec<u8>)>) {
        let mut reader = Reader {
            rest: &hello[4 + 2 + 32 + 33..],
        };
        let length = reader.number(2).unwrap();
        let ciphers = reader.take(length).unwrap()[2..].to_vec();
        assert_eq!(reader.take(2).unwrap(), [1, 0]);
        assert_eq!(reader.number(2).unwrap(), reader.rest.len());
        let mut order = Vec::new();
        let mut list = Vec::new();
        while !reader.rest.is_empty() {
            let kind = reader.number(2).unwrap();
            let length = reader.number(2).unwrap();
            let body = reader.take(length).unwrap();
            let is_grease = |kind: usize| kind & 0x0f0f == 0x0a0a && kind >> 8 == kind & 0xff;
            let shape = match kind {
                10 | 13 => [&body[..2], &body[4..]].concat(),
                43 => [&body[..1], &body[3..]].concat(),
                51 => {
                    let mut shares = Reader { rest: &body[2..] };
                    let mut shape = Vec::new();
                    while !shares.rest.is_empty() {
                        let group = shares.number(2).unwrap();
                        let length = shares.number(2).unwrap();
                        shares.take(length).unwrap();
                        let group = if is_grease(group) { 0 } else { group };
                        shape.extend_from_slice(&[group, length]);
                    }
                    format!("{shape:?}").into_bytes()
                }
                0xfe0d => {
                    let filler = body.len() - 42;
                    assert_eq!(body[6..8], [0, 32]);
                    assert_eq!(body[40..42], [(filler >> 8) as u8, filler as u8]);
                    assert!([144, 176, 208, 240].contains(&filler), "{filler}");
                    body[..5].to_vec()
                }
                _ => body.to_vec(),
            };
            order.push(kind);
            list.push((if is_grease(kind) { 0x0a0a } else { kind }, shape));
        }
        assert!(list[0] == (0x0a0a, vec![]) && list[list.len() - 1] == (0x0a0a, vec![0]));
        assert_ne!(order[0], order[order.len() - 1]);
        list.sort();
        (ciphers, order, list)
    }

    #[test]
    fn chrome_hello_is_the_browsers() {
        let first = unhex(
            "010007d403035bffe4b8018294834314cebaf3fd87c4d88256a93d6f96450b81501271cd73fc20f82fa378625f6aed1dac5dec40323f11220fcc6a5d1096f401f2185968f1254100209a9a130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f00350100076b4a4a00000010000e000c02683208687474702f312e3100120000000d001a0018aaaa09040905090604030804040105030805050108060601003304ef04edfafa00010011ec04c0fc2cb507a6bb091043e4e103f0028a770b7e702b1b2f79a1d6c68ecc8cbcfc9a749c09ace8551f645092fc513d3d140e65b54e9816a94bec07303a93ba62a5f36bb76499630713715c824ef8a8a39d685f10029282eb3cc9d783e13a52e9e6c9a9f006d6814e5d5201de95852d5757476099791a5bc2464de8f114196633fd78351d479ba6245cb2b8872c938867350daaca4a441ca8c68bcbe018b982e6406401c7599c2bf0614ae57b4dd6b614a70a6ae8bc54548577aa8a0a79d249b529a88f4ba655895374f8c641fc533de9cfcd853c7497694d538f0e8cb4e0c8b4a812196d78b498a3b9d487050e295d7d6cc89aea708da6705f118300056cc8b9b4af108dad375d01b48d7bd17a156538a9b9b0160298deca261d6671fa667503e8c004c9be8aa27dae52a03d1b6df2529fc725976df3314108b6ac33901f900743168644d8ba075557e3d98aeac8c4583c7a443179a044b319e960d7587889885f902b1495e6217f2441f321a3a3a7a645534afe654bbf48a410058d73d54484f9975cd83f6cd01f1a02cc47a566c817900bc86df7024d6225c48d3630ea045078e1a204f23807031785048f5aaa6922d531579899fe899689fca223b1122e2cc11edb9834d242dab83b5be22d40c6043a3794beb56023b5c52fd74f1c1720e8d998f97b3e4bd1bc3b806eb2025c008600d57317623cbdc4ec2fc638393a83837fd21d4453b5ac0a89f7d8738e95104e380948f2c4c17c93d130bbf2c151f9030fec492c4074942c2ab271b462d4e3cff2565b19fb84c881a988b6068e7c93851a91a5a813f7f44d0545ab13d35096a8a4db2c104a290ad921257b5231e5985d8db8b7d5311286d98669a41aafc4a9252a77e18913df4180416956aca7680495898eb32a13a4c7ffd01e3739623c94850b30784c3783ec0bb74d12c4bfd12d6e2b577aa4705a0167bf795703cb41408b67fcf23b895cbbc3143a465297bf4203c8b08929b3851563709fb9b8e23316d1c008d5900e2e6574c6d98a74d708db30b4f8f44bb14463e32c232b5bc47fe543932207666193bd573126f0980b0a8d5ecac478a9811872043bc9af3cd0c0f7a37a08b60b38e92729797f75a6733a1077ae10cc661584d10bb4def6c65f310349214b4df2bd6620294c91a3b6e57820f86360871e31053783fa48f567082dfa095f7615d6c538e4c35165b3ac8f35706984236ab668746a1646515790570b32f12a579cad7af5cd56c23e88fc37dba14b19d66e238b3743c00bfbea67909856ec95150b8442f96bc6d8c25215a0732f0183bb2b04fd818a26957d26c089959b2291aa5993e14bb92a9640769eba687296257457795a307c3164c07613d33744a02838a4a6cdf76aa3548b7b59b1f2ec2e159115a9105c001614006a2770b42e95d6697b38674f48b4c59511c74290be34cf8be7b5bab32dc2120c257a6604ec06ef688dfd69c60b9c70d43c3426faa5620cac80b17bde795261ea42f9835f47b73734959c06d24f4c66012e3372e90a579575530d4b9945f32ba9c483901c836cb68ffe506f762b97e553724bb29eb82aa3fb2cbdf7c50ba80b757194a6f4e67190f193dfd95f1821412c1b637d946a5220cd93b3473df1d0377f79ebfcb6f3569fa5782b4540435fc27c630e04527b047c4cc1e2c57f9161f77379771df95b3a80ac2106e0b32547f3272f69b0d0d2282838001d002001c5b50b4d6f7a16e76553ec9ab924b15aee13fd58e00f5700e4dca7395f1e01000b00020100fe0d011a0000010001500020639bcca5cf29f78f4c7d5bb2355a395e85ff119d1e21039818a84e0c0129186100f069092b83fb5c713eddf001142d03734ab9ffc1ceec2f08d598f48219a0677caba6a24c6c67452a6080be7e56c6d315df1b649a95bb06a372ca353321ed62f0553ff1903c479ec8c2ace3680c9329119cd467616008e77028cc5e3972e9d7251d71173aabbd2dec86a3ca74d0ef6cdec6462f38ea8eb9e897e920b2045060da7b7b04301070c1721587f486591ed0b5876aa36199b3f7bd79cd5f489da7f1e6726ea64bf80d96742903803b350ca33d4d5497f7eafd2007fcc82dab3cf73f36471698bf7ff0d2f175c63e28c05f91e20422b0c932a58763e6bea5a82125376d4ea9e2583309059c26a58612829b98ee8900170000000a000c000afafa11ec001d001700180023000044cd00050003026832001b0003020002002b0007062a2a03040303ff010001000000000e000c0000096c6f63616c686f7374000500050100000000ca3400ba00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f002d000201015a5a000100",
        );
        let second = unhex(
            "0100032c03035bffe4b8018294834314cebaf3fd87c4d88256a93d6f96450b81501271cd73fc20f82fa378625f6aed1dac5dec40323f11220fcc6a5d1096f401f2185968f1254100209a9a130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035010002c34a4a00000010000e000c02683208687474702f312e3100120000000d001a0018aaaa090409050906040308040401050308050501080606010033004700450017004104deda273e5e00f6566f1bf199c9c7d394ea80366ce144a51f6a682e1a14f2a3967679844c2bc364f05f7d827aa29bec550b668ad201d872bdc2b13f539c72bf74000b00020100fe0d011a0000010001500020639bcca5cf29f78f4c7d5bb2355a395e85ff119d1e21039818a84e0c0129186100f069092b83fb5c713eddf001142d03734ab9ffc1ceec2f08d598f48219a0677caba6a24c6c67452a6080be7e56c6d315df1b649a95bb06a372ca353321ed62f0553ff1903c479ec8c2ace3680c9329119cd467616008e77028cc5e3972e9d7251d71173aabbd2dec86a3ca74d0ef6cdec6462f38ea8eb9e897e920b2045060da7b7b04301070c1721587f486591ed0b5876aa36199b3f7bd79cd5f489da7f1e6726ea64bf80d96742903803b350ca33d4d5497f7eafd2007fcc82dab3cf73f36471698bf7ff0d2f175c63e28c05f91e20422b0c932a58763e6bea5a82125376d4ea9e2583309059c26a58612829b98ee8900170000000a000c000afafa11ec001d001700180023000044cd00050003026832001b0003020002002b0007062a2a03040303ff010001000000000e000c0000096c6f63616c686f7374000500050100000000ca3400ba00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f002d000201015a5a000100",
        );
        let ours = chrome_hello("localhost", &entropy(), None, None);
        let again = chrome_hello("localhost", &entropy(), Some(&[]), None);
        assert_eq!(ours[4..71], again[4..71]);
        let (ciphers, order, list) = shapes(&ours);
        assert_eq!((&ciphers, &list), (&shapes(&first).0, &shapes(&first).2));
        let (ciphers, same_order, list) = shapes(&again);
        assert_eq!((&ciphers, &list), (&shapes(&second).0, &shapes(&second).2));
        assert_eq!(order, same_order);

        let mut other = entropy();
        other.grease = [7; 32];
        let (_, other_order, other_list) = shapes(&chrome_hello("localhost", &other, None, None));
        assert_ne!(order, other_order);
        assert_eq!(other_list, shapes(&first).2);
        let with_cookie = chrome_hello("localhost", &entropy(), Some(b"crumbs"), None);
        let cookie = [&[0, 44, 0, 8, 0, 6][..], b"crumbs"].concat();
        assert!(with_cookie.windows(cookie.len()).any(|part| part == cookie));
        assert_eq!(with_cookie.len(), again.len() + cookie.len());
    }

    #[test]
    fn hello_length_and_grease() {
        let mut entropy = entropy();
        for (length, expected) in [
            (1, 512),
            (207, 512),
            (208, 513),
            (211, 516),
            (212, 512),
            (213, 513),
        ] {
            let hello = safari_hello(&"a".repeat(length), &entropy, None);
            assert_eq!(hello.len(), expected, "{length}");
        }
        entropy.grease = [0x55; 32];
        let hello = safari_hello("a", &entropy, Some(b"crumbs"));
        assert!(hello.ends_with(&[0x4a, 0x4a, 0, 1, 0]));
        let cookie = [&[0, 44, 0, 8, 0, 6][..], b"crumbs", &[0, 27]].concat();
        assert!(hello.windows(cookie.len()).any(|part| part == cookie));
    }

    #[test]
    fn server_hello_is_read_or_refused() {
        let agree = |message: &[u8]| {
            let hello = server_hello(message, &entropy()).ok()?;
            Some((hello.suite, hello.agree(&entropy()).ok()?))
        };
        let good = chacha_hello();
        let shared = shared_secret(&[4; 32], &public_key(&[3; 32])).unwrap();
        assert_eq!(
            agree(&good),
            Some((Suite::ChaCha20Poly1305, shared.to_vec()))
        );
        let mut share = unhex(SEALED);
        share.extend_from_slice(&public_key(&[4; 32]));
        let mut both = unhex(SHARED);
        both.extend_from_slice(&shared_secret(&[5; 32], &public_key(&[4; 32])).unwrap());
        assert_eq!(
            agree(&hello_with(0x01, HYBRID, &share)),
            Some((Suite::Aes128Gcm, both))
        );
        assert_eq!(agree(&hello_with(0x01, HYBRID, &share[1..])), None);
        let theirs = p256::public_key(&[7; 32]);
        let shared = p256::shared_secret(&[6; 32], &theirs).unwrap();
        for (suite, expected) in [(0x01, Suite::Aes128Gcm), (0x02, Suite::Aes256Gcm)] {
            assert_eq!(
                agree(&hello_with(suite, 23, &theirs)),
                Some((expected, shared.to_vec()))
            );
        }
        for (suite, group, share) in [
            (0x04, 23, &theirs[..]),
            (0x01, 24, &theirs),
            (0x01, 29, &theirs),
            (0x01, 23, &theirs[..64]),
            (0x01, 23, &[4; 65]),
            (0x01, 29, &[0; 32]),
        ] {
            assert_eq!(agree(&hello_with(suite, group, share)), None);
        }
        let mut old = good.clone();
        let at = good.len() - 42;
        assert_eq!(old[at - 4..at + 2], [0, 43, 0, 2, 3, 4]);
        old[at + 1] = 3;
        assert_eq!(agree(&old), None);
        assert_eq!(Suite::Aes256Gcm.hash(), Hash::Sha384);
        let mut other = entropy();
        other.session = [5; 32];
        assert!(server_hello(&good, &other).is_err());
        for length in 0..good.len() {
            assert_eq!(agree(&good[..length]), None);
        }
        for i in 4..good.len() {
            let mut changed = good.clone();
            changed[i] ^= 0xff;
            let _ = agree(&changed);
        }
    }

    fn retry_for(group: u8, cookie: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&RETRY_RANDOM);
        body.extend_from_slice(&prefixed(1, &[2; 32]));
        body.extend_from_slice(&[0x13, 3, 0]);
        let mut extensions = vec![0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, group];
        extensions.extend_from_slice(&[0, 44]);
        extensions.extend_from_slice(&prefixed(2, &prefixed(2, cookie)));
        body.extend_from_slice(&prefixed(2, &extensions));
        let mut message = vec![2];
        message.extend_from_slice(&prefixed(3, &body));
        message
    }

    #[test]
    fn retries_happen_once_and_as_agreed() {
        let hello = server_hello(&retry_for(23, b"crumbs"), &entropy()).unwrap();
        assert!(hello.is_retry && hello.group == P256 && hello.cookie == b"crumbs");
        let theirs = p256::public_key(&[7; 32]);
        let x25519 = chacha_hello();
        let p256 = hello_with(3, 23, &theirs);
        let answers = |list: &[&[u8]]| {
            let mut input = Vec::new();
            for message in list {
                input.extend_from_slice(&[HANDSHAKE, 3, 3]);
                input.extend_from_slice(&prefixed(2, message));
            }
            match connect_to(input) {
                Err(TlsError::Protocol(reason)) => reason,
                Err(TlsError::Io(_)) => "went on",
                _ => "something else",
            }
        };
        let retry = &retry_for(23, b"x")[..];
        assert_eq!(answers(&[&x25519]), "went on");
        assert_eq!(answers(&[&p256]), "server took a key we did not send");
        assert_eq!(answers(&[retry, &p256]), "went on");
        for second in [retry, &x25519, &hello_with(1, 23, &theirs)] {
            assert_eq!(answers(&[retry, second]), "server changed its mind");
        }
        for group in [24, 25, 29, 0] {
            assert_eq!(
                answers(&[&retry_for(group, b"x"), &p256]),
                "server wants a key we cannot make"
            );
        }
    }

    #[test]
    fn packed_certificates_come_back() {
        let packed = |kind: u8, length: u8, data: &[u8]| {
            let mut message = vec![25, 0, 0, 0, 0, kind, 0, 0, length];
            message.extend_from_slice(&prefixed(3, data));
            unpack_certificates(&message, Browser::Safari).ok()
        };
        let data = unhex("789c4b4e2d2ac94ccb4c4e2c4905001b2c0484");
        assert_eq!(
            packed(1, 11, &data),
            Some(b"\x0b\0\0\x0bcertificate".to_vec())
        );
        assert_eq!(packed(2, 11, &data), None);
        assert_eq!(packed(1, 10, &data), None);
        assert_eq!(packed(1, 12, &data), None);
        assert_eq!(packed(1, 11, &data[1..]), None);
        let mut longer = vec![25, 0, 0, 0, 0, 1, 0, 0, 11];
        longer.extend_from_slice(&prefixed(3, &data));
        longer.push(0);
        assert!(unpack_certificates(&longer, Browser::Safari).is_err());
        let mut message = vec![25, 0, 0, 0, 0, 2, 0, 0, 11];
        message.extend_from_slice(&prefixed(3, &unhex("1f0a00f825000298702501")));
        assert_eq!(
            unpack_certificates(&message, Browser::Chrome).ok(),
            Some(b"\x0b\0\0\x0bcertificate".to_vec())
        );
        assert!(unpack_certificates(&message, Browser::Safari).is_err());
        message[5] = 1;
        assert!(unpack_certificates(&message, Browser::Chrome).is_err());
    }

    #[test]
    fn hostile_servers_get_an_error() {
        let mut hello = vec![HANDSHAKE, 3, 3];
        hello.extend_from_slice(&prefixed(2, &chacha_hello()));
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
