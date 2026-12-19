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
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use cookies::Jar;
use http::Response;
use tls::{Browser, Entropy, Ticket, Tls};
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

struct Connection {
    host: String,
    port: u16,
    tls: Tls<TcpStream>,
    socket: TcpStream,
    exchange: Option<http2::Exchange>,
}

struct Visit<'a> {
    trust: &'a Trust,
    browser: Browser,
    jar: Jar,
    open: Option<Connection>,
    tickets: Vec<(String, u16, Ticket, Instant)>,
}

fn browse(mut url: String, browser: Browser) -> Result<Response, String> {
    let trust = roots::load()?;
    let mut visit = Visit {
        trust: &trust,
        browser,
        jar: Jar::new(),
        open: None,
        tickets: Vec::new(),
    };
    for hop in 0..MAX_HOPS {
        let (host, port, _) =
            http::split_url(&url, "https://", 443).ok_or("not a plain https URL")?;
        let mut is_kept = false;
        if let Some(open) = &mut visit.open {
            is_kept = is_alive(open) && open.host == host && open.port == port;
            keep_tickets(open, &mut visit.tickets);
        }
        if !is_kept {
            visit.open = None;
        }
        let mut result = fetch(&url, &mut visit, hop > 0);
        if result.is_err() && is_kept {
            result = fetch(&url, &mut visit, hop > 0);
        }
        let (timings, response) = result.map_err(|error| {
            println!("{url},,,,,,,000");
            format!("{url}: {error}")
        })?;
        println!("{url},{timings},{}", response.status);
        match &response.location {
            Some(location) if http::MOVES.contains(&response.status) => {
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

fn connect(host: &str, port: u16, visit: &mut Visit) -> Result<(Connection, [Instant; 4]), String> {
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
    let mut offer = None;
    let mut i = visit.tickets.len();
    while i > 0 && offer.is_none() {
        i -= 1;
        if visit.tickets[i].0 == host && visit.tickets[i].1 == port {
            let (_, _, mut ticket, born) = visit.tickets.remove(i);
            let age = born.elapsed();
            if age.as_secs() < ticket.life as u64 {
                ticket.age = age.as_millis() as u32;
                offer = Some(ticket);
            }
        }
    }

    let mut addresses = Vec::new();
    for address in (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS: {e}"))?
    {
        addresses.push(address);
    }
    let resolved = Instant::now();
    let stream = http::dial(&addresses, Duration::from_secs(20))?;
    let socket = stream.try_clone().map_err(|e| format!("{e}"))?;
    let connected = Instant::now();
    let (tls, identity) = Tls::connect(
        stream,
        host,
        &entropy,
        visit.trust,
        visit.browser,
        offer.as_ref(),
    )
    .map_err(|e| format!("TLS: {e}"))?;
    let secured = Instant::now();
    if !identity.is_resumed {
        revocation::check(&identity.links, identity.staple.as_deref(), roots::now()?)
            .map_err(|e| format!("revocation: {e}"))?;
    }
    let exchange = if identity.speaks_http2 {
        Some(http2::Exchange::new(visit.browser))
    } else {
        None
    };
    let connection = Connection {
        host: String::from(host),
        port,
        tls,
        socket,
        exchange,
    };
    Ok((connection, [resolved, connected, secured, Instant::now()]))
}

fn has_record(socket: &TcpStream) -> Option<bool> {
    let mut head = [0u8; 5];
    match socket.peek(&mut head) {
        Ok(0) => None,
        Ok(5) => {
            let mut record = vec![0u8; 5 + (head[3] as usize) * 256 + head[4] as usize];
            Some(matches!(socket.peek(&mut record), Ok(count) if count == record.len()))
        }
        _ => Some(false),
    }
}

fn is_quiet(socket: &TcpStream, wait: u64) -> bool {
    if wait == 0 {
        let _ = socket.set_nonblocking(true);
        let is_quiet = socket.peek(&mut [0u8; 1]).is_err();
        return socket.set_nonblocking(false).is_ok() && is_quiet;
    }
    let patience = socket.read_timeout().ok().flatten();
    let _ = socket.set_read_timeout(Some(Duration::from_millis(wait)));
    let is_quiet = socket.peek(&mut [0u8; 1]).is_err();
    let _ = socket.set_read_timeout(patience);
    is_quiet
}

fn is_alive(open: &mut Connection) -> bool {
    is_quiet(&open.socket, 2);
    loop {
        if open.socket.set_nonblocking(true).is_err() {
            return false;
        }
        let mut waiting = has_record(&open.socket);
        if open.socket.set_nonblocking(false).is_err() {
            return false;
        }
        if open.tls.has_more() {
            waiting = Some(true);
        }
        match waiting {
            None => return false,
            Some(false) => {
                let parting = match &mut open.exchange {
                    Some(exchange) => std::mem::take(&mut exchange.parting),
                    None => Vec::new(),
                };
                return parting.is_empty() || open.tls.write(&[parting]).is_ok();
            }
            Some(true) => {}
        }
        match (open.tls.read_record(), &mut open.exchange) {
            (Ok(None), _) => {}
            (Ok(Some(Some(part))), Some(exchange)) => {
                let mut reply = Vec::new();
                let has_more = open.tls.has_more();
                if exchange.take(&part, has_more, &mut reply).is_err() || exchange.is_closing {
                    return false;
                }
                if !reply.is_empty() && open.tls.write(&[reply]).is_err() {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

fn keep_tickets(open: &mut Connection, tickets: &mut Vec<(String, u16, Ticket, Instant)>) {
    while !open.tls.tickets.is_empty() {
        let ticket = open.tls.tickets.remove(0);
        tickets.push((open.host.clone(), open.port, ticket, Instant::now()));
    }
}

fn fetch(url: &str, visit: &mut Visit, is_redirected: bool) -> Result<(String, Response), String> {
    let (host, port, path) =
        http::split_url(url, "https://", 443).ok_or("not a plain https URL")?;
    let start = Instant::now();
    let (mut open, steps) = match visit.open.take() {
        Some(open) => (open, [start; 4]),
        None => connect(host, port, visit)?,
    };
    let authority = if port == 443 {
        String::from(host)
    } else {
        format!("{host}:{port}")
    };
    let cookies = visit.jar.header(host, path);
    let browser = visit.browser;
    let request = match &mut open.exchange {
        Some(exchange) => exchange.request(&authority, path, &cookies, is_redirected)?,
        None => {
            vec![http::request(&authority, path, &cookies, browser, is_redirected).into_bytes()]
        }
    };
    open.tls.write(&request).map_err(|e| format!("send: {e}"))?;

    let mut received = Vec::new();
    let mut first = None;
    loop {
        let part = open.tls.read().map_err(|e| format!("receive: {e}"))?;
        let now = Instant::now();
        let response = match (&mut open.exchange, &part) {
            (Some(exchange), Some(part)) => {
                let mut reply = Vec::new();
                let has_more = open.tls.has_more();
                let response = exchange.take(part, has_more, &mut reply)?;
                if response.is_none() && !open.tls.has_record() && is_quiet(&open.socket, 0) {
                    exchange.settle(&mut reply);
                    if exchange.is_holding() && is_quiet(&open.socket, 1) {
                        exchange.idle(&mut reply);
                    }
                }
                if !reply.is_empty() {
                    open.tls.write(&[reply]).map_err(|e| format!("send: {e}"))?;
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
                milliseconds(start, steps[0]),
                milliseconds(steps[0], steps[1]),
                milliseconds(steps[1], steps[2]),
                milliseconds(steps[2], steps[3]),
                milliseconds(steps[3], first),
                milliseconds(start, done),
            );
            for line in &response.cookies {
                visit.jar.keep(line, host, path, visit.trust.now);
            }
            keep_tickets(&mut open, &mut visit.tickets);
            let stays_open = match &open.exchange {
                Some(exchange) => !exchange.is_closing,
                None => response.stays_open,
            };
            if stays_open && browser == Browser::Chrome {
                visit.open = Some(open);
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
