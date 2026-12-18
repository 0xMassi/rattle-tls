mod bignum;
mod chacha20;
mod chacha20poly1305;
mod der;
mod ecdsa;
mod hash;
mod hkdf;
mod hmac;
mod http;
mod poly1305;
mod roots;
mod rsa;
mod sha256;
mod sha512;
mod tls;
mod x25519;
mod x509;

use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use http::Response;
use tls::{Entropy, Tls};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(url) = args.next() else {
        eprintln!("usage: client https://host[:port]/path [file for the body]");
        std::process::exit(2);
    };
    match fetch(&url) {
        Ok((timings, response)) => {
            println!("{url},{timings},{}", response.status);
            if let Some(path) = args.next() {
                if let Err(error) = save(&path, &response.body) {
                    eprintln!("{path}: {error}");
                    std::process::exit(1);
                }
            }
        }
        Err(error) => {
            println!("{url},,,,,,000");
            eprintln!("{url}: {error}");
            std::process::exit(1);
        }
    }
}

fn save(path: &str, body: &[u8]) -> std::io::Result<()> {
    File::create(path)?.write_all(body)
}

fn fetch(url: &str) -> Result<(String, Response), String> {
    let (host, port, path) = split_url(url).ok_or("not a plain https URL")?;
    let trust = roots::load()?;
    let entropy = Entropy {
        random: random()?,
        session: random()?,
        secret: random()?,
    };

    let start = Instant::now();
    let mut addresses = Vec::new();
    for address in (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS: {e}"))?
    {
        addresses.push(address);
    }
    let resolved = Instant::now();
    let mut stream = None;
    let mut last = String::from("no address");
    for address in &addresses {
        match TcpStream::connect_timeout(address, Duration::from_secs(5)) {
            Ok(open) => {
                stream = Some(open);
                break;
            }
            Err(error) => last = format!("connect: {error}"),
        }
    }
    let stream = stream.ok_or(last)?;
    let connected = Instant::now();
    let limit = Some(Duration::from_secs(20));
    stream.set_read_timeout(limit).map_err(|e| format!("{e}"))?;
    stream
        .set_write_timeout(limit)
        .map_err(|e| format!("{e}"))?;
    stream.set_nodelay(true).map_err(|e| format!("{e}"))?;

    let mut tls = Tls::connect(stream, host, &entropy, &trust).map_err(|e| format!("TLS: {e}"))?;
    let secured = Instant::now();
    tls.write(http::request(host, path).as_bytes())
        .map_err(|e| format!("send: {e}"))?;

    let mut received = Vec::new();
    let mut first = None;
    loop {
        let part = tls.read().map_err(|e| format!("receive: {e}"))?;
        if first.is_none() {
            first = Some(Instant::now());
        }
        if let Some(part) = &part {
            received.extend_from_slice(part);
        }
        if let Some(response) = http::parse(&received, part.is_none())? {
            let done = Instant::now();
            let first = first.unwrap_or(done);
            let timings = format!(
                "{:.2},{:.2},{:.2},{:.2},{:.2}",
                milliseconds(start, resolved),
                milliseconds(resolved, connected),
                milliseconds(connected, secured),
                milliseconds(secured, first),
                milliseconds(start, done),
            );
            return Ok((timings, response));
        }
    }
}

fn milliseconds(from: Instant, to: Instant) -> f64 {
    (to - from).as_secs_f64() * 1000.0
}

fn random() -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    let mut source = File::open("/dev/urandom").map_err(|e| format!("random: {e}"))?;
    source
        .read_exact(&mut out)
        .map_err(|e| format!("random: {e}"))?;
    Ok(out)
}

fn split_url(url: &str) -> Option<(&str, u16, &str)> {
    for byte in url.as_bytes() {
        if *byte <= 32 || *byte >= 127 {
            return None;
        }
    }
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok()?),
        None => (authority, 443),
    };
    if host.is_empty() || host.contains('@') {
        return None;
    }
    Some((host, port, path))
}

#[cfg(test)]
mod testing {
    use super::split_url;

    pub fn hex(bytes: &[u8]) -> String {
        let mut out = String::new();
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    pub fn bytes(text: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32usize {
            out[i] = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    pub fn unhex(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..text.len() / 2 {
            out.push(u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap());
        }
        out
    }

    pub fn counting(first: u8, length: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..length {
            out.push(((first as usize + i) % 256) as u8);
        }
        out
    }

    #[test]
    fn urls_split() {
        assert_eq!(split_url("https://a.b"), Some(("a.b", 443, "/")));
        assert_eq!(
            split_url("https://a.b:8443/x?y"),
            Some(("a.b", 8443, "/x?y"))
        );
        for bad in [
            "http://a.b/",
            "https://",
            "https://a b/",
            "https://a/\r\nx",
            "https://u@a/",
            "https://a:x/",
        ] {
            assert_eq!(split_url(bad), None);
        }
    }
}
