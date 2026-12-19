mod aes;
mod aesgcm;
mod bignum;
mod brotli;
mod chacha20;
mod chacha20poly1305;
mod cookies;
mod der;
mod dictionary;
mod ecdsa;
mod hash;
mod hkdf;
mod hmac;
mod hpack;
mod http;
mod http2;
mod inflate;
mod mlkem;
mod p256;
mod poly1305;
mod revocation;
mod roots;
mod rsa;
mod sha1;
mod sha256;
mod sha3;
mod sha512;
mod tls;
mod x25519;
mod x509;
mod zstd;

use std::fs::File;
use std::io::{Read, Write};
use std::net::ToSocketAddrs;
use std::time::{Duration, Instant};

use cookies::Jar;
use http::Response;
use tls::{Browser, Entropy, Tls};
use x509::Trust;

const MAX_HOPS: usize = 20;

fn main() {
    let mut args = std::env::args().skip(1).peekable();
    let mut browser = Browser::Chrome;
    if args.peek().map(String::as_str) == Some("--safari") {
        browser = Browser::Safari;
        args.next();
    }
    let Some(url) = args.next() else {
        eprintln!("usage: client [--safari] https://host[:port]/path [file for the body]");
        std::process::exit(2);
    };
    match browse(url, browser) {
        Ok(response) => {
            if let Some(path) = args.next() {
                if let Err(error) = save(&path, &response.body) {
                    eprintln!("{path}: {error}");
                    std::process::exit(1);
                }
            }
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}

fn browse(mut url: String, browser: Browser) -> Result<Response, String> {
    let trust = roots::load()?;
    let mut jar = Jar::new();
    for hop in 0..MAX_HOPS {
        let (timings, response) =
            fetch(&url, &trust, &mut jar, browser, hop > 0).map_err(|error| {
                println!("{url},,,,,,,000");
                format!("{url}: {error}")
            })?;
        println!("{url},{timings},{}", response.status);
        match &response.location {
            Some(location) if [301, 302, 303, 307, 308].contains(&response.status) => {
                url = http::follow(&url, location).ok_or("redirect to nowhere")?;
            }
            _ => return Ok(response),
        }
    }
    Err(format!("{url}: too many redirects"))
}

fn save(path: &str, body: &[u8]) -> std::io::Result<()> {
    File::create(path)?.write_all(body)
}

fn fetch(
    url: &str,
    trust: &Trust,
    jar: &mut Jar,
    browser: Browser,
    is_redirected: bool,
) -> Result<(String, Response), String> {
    let (host, port, path) =
        http::split_url(url, "https://", 443).ok_or("not a plain https URL")?;
    let entropy = Entropy {
        random: random()?,
        session: random()?,
        secret: random()?,
        p256_secret: random()?,
        grease: random()?,
        kem: random()?,
        kem_reject: random()?,
        kem_point: random()?,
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
    let stream = http::dial(&addresses, Duration::from_secs(20))?;
    let connected = Instant::now();
    let (mut tls, identity) =
        Tls::connect(stream, host, &entropy, trust, browser).map_err(|e| format!("TLS: {e}"))?;
    let secured = Instant::now();
    revocation::check(&identity.links, identity.staple.as_deref(), roots::now()?)
        .map_err(|e| format!("revocation: {e}"))?;
    let checked = Instant::now();
    let authority = if port == 443 {
        String::from(host)
    } else {
        format!("{host}:{port}")
    };
    let cookies = jar.header(host, path);
    let mut exchange = None;
    let request = if identity.speaks_http2 {
        exchange = Some(http2::Exchange::new(browser));
        http2::request(&authority, path, &cookies, browser, is_redirected)?
    } else {
        vec![http::request(&authority, path, &cookies, browser, is_redirected).into_bytes()]
    };
    tls.write(&request).map_err(|e| format!("send: {e}"))?;

    let mut received = Vec::new();
    let mut first = None;
    loop {
        let part = tls.read().map_err(|e| format!("receive: {e}"))?;
        let now = Instant::now();
        let response = match (&mut exchange, &part) {
            (Some(exchange), Some(part)) => {
                let mut reply = Vec::new();
                let response = exchange.take(part, &mut reply)?;
                if response.is_none() && !reply.is_empty() {
                    tls.write(&[reply]).map_err(|e| format!("send: {e}"))?;
                }
                if exchange.has_started() && first.is_none() {
                    first = Some(now);
                }
                response
            }
            (Some(_), None) => return Err(String::from("response cut short")),
            (None, _) => {
                first = first.or(Some(now));
                if let Some(part) = &part {
                    received.extend_from_slice(part);
                }
                http::parse(&received, part.is_none())?
            }
        };
        if let Some(response) = response {
            let done = Instant::now();
            let first = first.unwrap_or(done);
            let timings = format!(
                "{:.2},{:.2},{:.2},{:.2},{:.2},{:.2}",
                milliseconds(start, resolved),
                milliseconds(resolved, connected),
                milliseconds(connected, secured),
                milliseconds(secured, checked),
                milliseconds(checked, first),
                milliseconds(start, done),
            );
            for line in &response.cookies {
                jar.keep(line, host, path, trust.now);
            }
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

#[cfg(test)]
mod testing {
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
}
