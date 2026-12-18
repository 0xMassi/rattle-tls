use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::inflate::unpack;

pub const MAX_BODY: usize = 1 << 26;
pub const HEADERS: &[(&str, &str)] = &[
    ("Sec-Fetch-Dest", "document"),
    (
        "User-Agent",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Safari/605.1.15",
    ),
    (
        "Accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    ),
    ("Sec-Fetch-Site", "none"),
    ("Sec-Fetch-Mode", "navigate"),
    ("Accept-Language", "en-US,en;q=0.9"),
    ("Priority", "u=0, i"),
    ("Accept-Encoding", "gzip, deflate, br"),
];

const PATIENCE: Duration = Duration::from_secs(5);
const MAX_DOWNLOAD: u64 = 1 << 24;

#[derive(Debug, PartialEq, Default)]
pub struct Response {
    pub status: u16,
    pub location: Option<String>,
    pub cookies: Vec<String>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn note(&mut self, name: &str, value: &str) {
        if name.eq_ignore_ascii_case("location") && self.location.is_none() {
            self.location = Some(String::from(value));
        } else if name.eq_ignore_ascii_case("set-cookie") {
            self.cookies.push(String::from(value));
        }
    }
}

pub fn request(host: &str, path: &str, cookies: &str) -> String {
    let mut out = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (name, value) in HEADERS {
        if *name != "Priority" {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    if !cookies.is_empty() {
        out.push_str(&format!("Cookie: {cookies}\r\n"));
    }
    out.push_str("Connection: keep-alive\r\n\r\n");
    out
}

pub fn download(url: &str, question: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let (host, port, path) = split_url(url, "http://", 80).ok_or("not a plain http URL")?;
    let mut addresses = Vec::new();
    for address in (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS: {e}"))?
    {
        addresses.push(address);
    }
    let mut stream = dial(&addresses, PATIENCE)?;
    let mut message =
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes();
    if let Some(question) = question {
        message = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/ocsp-request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            question.len()
        )
        .into_bytes();
        message.extend_from_slice(question);
    }
    stream
        .write_all(&message)
        .map_err(|e| format!("send: {e}"))?;
    let mut received = Vec::new();
    stream
        .take(MAX_DOWNLOAD)
        .read_to_end(&mut received)
        .map_err(|e| format!("receive: {e}"))?;
    match parse(&received, true)? {
        Some(response) if response.status == 200 => Ok(response.body),
        Some(response) => Err(format!("status {}", response.status)),
        None => Err(String::from("no response")),
    }
}

pub fn dial(addresses: &[SocketAddr], patience: Duration) -> Result<TcpStream, String> {
    let mut last = String::from("no address");
    for address in addresses {
        match TcpStream::connect_timeout(address, Duration::from_secs(5)) {
            Ok(stream) => {
                let limit = Some(patience);
                stream.set_read_timeout(limit).map_err(|e| format!("{e}"))?;
                stream
                    .set_write_timeout(limit)
                    .map_err(|e| format!("{e}"))?;
                stream.set_nodelay(true).map_err(|e| format!("{e}"))?;
                return Ok(stream);
            }
            Err(error) => last = format!("connect: {error}"),
        }
    }
    Err(last)
}

pub fn split_url<'a>(url: &'a str, scheme: &str, port: u16) -> Option<(&'a str, u16, &'a str)> {
    for byte in url.as_bytes() {
        if *byte <= 32 || *byte >= 127 {
            return None;
        }
    }
    let rest = url.strip_prefix(scheme)?;
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok()?),
        None => (authority, port),
    };
    if host.is_empty() || host.contains('@') {
        return None;
    }
    Some((host, port, path))
}

pub fn follow(url: &str, location: &str) -> Option<String> {
    let location = location.split('#').next().unwrap_or("").trim();
    let mut target = String::new();
    for byte in location.bytes() {
        if byte > 32 && byte < 127 {
            target.push(byte as char);
        } else {
            target.push_str(&format!("%{byte:02X}"));
        }
    }
    let (scheme, rest) = url.split_once("://")?;
    let site = rest.split(['/', '?']).next()?;
    let path = rest[site.len()..].split('?').next()?;
    let is_absolute = match target.split_once("://") {
        Some((scheme, _)) => !scheme.contains(['/', '?']),
        None => false,
    };
    let mut full = if is_absolute {
        target
    } else if target.starts_with("//") {
        format!("{scheme}:{target}")
    } else if target.starts_with('/') {
        format!("{scheme}://{site}{target}")
    } else if target.is_empty() || target.starts_with('?') {
        format!("{scheme}://{site}{path}{target}")
    } else {
        let folder = &path[..path.rfind('/').map_or(0, |at| at)];
        format!("{scheme}://{site}{folder}/{target}")
    };
    let start = full.find("://")? + 3;
    if let Some(at) = full[start..].find(['/', '?']) {
        if full[start + at..].starts_with('?') {
            full.insert(start + at, '/');
        }
    }
    Some(full)
}

pub fn parse(received: &[u8], is_closed: bool) -> Result<Option<Response>, &'static str> {
    let Some(end) = find(received, b"\r\n\r\n") else {
        if is_closed || received.len() > 1 << 16 {
            return Err("no complete response head");
        }
        return Ok(None);
    };
    let head = String::from_utf8_lossy(&received[..end]).into_owned();
    let rest = &received[end + 4..];
    let mut lines = head.split("\r\n");
    let status = status(lines.next().unwrap_or(""))?;
    if status < 200 {
        return parse(rest, is_closed);
    }

    let mut response = Response {
        status,
        ..Response::default()
    };
    let mut length = None;
    let mut is_chunked = false;
    let mut encoding = String::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err("malformed header");
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            match value.parse::<usize>() {
                Ok(count) if count <= MAX_BODY => length = Some(count),
                _ => return Err("bad content length"),
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            is_chunked = value.eq_ignore_ascii_case("chunked");
        } else if name.eq_ignore_ascii_case("content-encoding") {
            encoding = value.to_ascii_lowercase();
        } else {
            response.note(name, value);
        }
    }
    if status == 204 || status == 304 {
        length = Some(0);
        is_chunked = false;
    }

    let body = if is_chunked {
        unchunk(rest)?
    } else if let Some(count) = length {
        if rest.len() < count {
            None
        } else {
            Some(rest[..count].to_vec())
        }
    } else if is_closed {
        Some(rest.to_vec())
    } else {
        None
    };
    match body {
        Some(body) => {
            response.body = unpack(&encoding, body, MAX_BODY)?;
            Ok(Some(response))
        }
        None if is_closed => Err("response cut short"),
        None if received.len() > 2 * MAX_BODY => Err("response too long"),
        None => Ok(None),
    }
}

fn status(line: &str) -> Result<u16, &'static str> {
    let mut words = line.split(' ');
    let is_http = words.next().unwrap_or("").starts_with("HTTP/1.");
    match words.next().unwrap_or("").parse::<u16>() {
        Ok(code) if is_http && code >= 100 && code < 600 => Ok(code),
        _ => Err("malformed status line"),
    }
}

fn unchunk(data: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
    let mut body = Vec::new();
    let mut at = 0;
    loop {
        let Some(end) = find(&data[at..], b"\r\n") else {
            return Ok(None);
        };
        let line = String::from_utf8_lossy(&data[at..at + end]).into_owned();
        let digits = line.split(';').next().unwrap_or("").trim();
        let size = match usize::from_str_radix(digits, 16) {
            Ok(size) if size <= MAX_BODY => size,
            _ => return Err("bad chunk size"),
        };
        at += end + 2;
        if size == 0 {
            return Ok(Some(body));
        }
        if data.len() < at + size + 2 {
            return Ok(None);
        }
        body.extend_from_slice(&data[at..at + size]);
        if data[at + size..at + size + 2] != *b"\r\n" {
            return Err("malformed chunk");
        }
        at += size + 2;
    }
}

fn find(data: &[u8], wanted: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + wanted.len() <= data.len() {
        if &data[i..i + wanted.len()] == wanted {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{follow, parse, request, split_url};

    #[test]
    fn urls_split() {
        let split = |url: &'static str| split_url(url, "https://", 443);
        assert_eq!(split("https://a.b"), Some(("a.b", 443, "/")));
        assert_eq!(split("https://a.b:8443/x?y"), Some(("a.b", 8443, "/x?y")));
        for bad in [
            "http://a.b/",
            "https://",
            "https://a b/",
            "https://a/\r\nx",
            "https://u@a/",
            "https://a:x/",
        ] {
            assert_eq!(split(bad), None);
        }
    }

    fn complete(text: &[u8], status: u16, body: &[u8]) {
        for cut in 0..text.len() {
            assert_eq!(parse(&text[..cut], false), Ok(None));
            assert!(parse(&text[..cut], true).is_err());
        }
        let response = parse(text, false).unwrap().unwrap();
        assert_eq!((response.status, &response.body[..]), (status, body));
    }

    #[test]
    fn bodies_end_where_they_should() {
        complete(
            b"HTTP/1.1 200 OK\r\ncontent-LENGTH: 5\r\n\r\nhello",
            200,
            b"hello",
        );
        complete(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n",
            404,
            b"",
        );
        complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;x=1\r\nhello\r\nA\r\n, 10 bytes\r\n0\r\n",
            200,
            b"hello, 10 bytes",
        );
        complete(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: Deflate\r\nContent-Length: 7\r\n\r\n\x01\x02\0\xfd\xffhi",
            200,
            b"hi",
        );
        let open = b"HTTP/1.1 200 OK\r\n\r\nhi";
        assert_eq!(parse(open, false), Ok(None));
        assert_eq!(parse(open, true).unwrap().unwrap().body, b"hi");
    }

    #[test]
    fn redirects_lead_somewhere() {
        for (from, location, to) in [
            ("https://a.b/c/d?e", "https://x.y/z", "https://x.y/z"),
            ("https://a.b/c/d?e", "//x.y/z", "https://x.y/z"),
            (
                "https://a.b/c/d?e",
                "/z?u=https://q/",
                "https://a.b/z?u=https://q/",
            ),
            ("https://a.b/c/d?e", "z", "https://a.b/c/z"),
            (
                "https://a.b/c/d?e",
                "z?u=https://q/",
                "https://a.b/c/z?u=https://q/",
            ),
            ("https://a.b/c/d?e", "?f", "https://a.b/c/d?f"),
            ("https://a.b", "z#top", "https://a.b/z"),
            ("https://a.b:9/", "https://x.y?z", "https://x.y/?z"),
            (
                "https://a.b:9/",
                "/caf\u{e9} x",
                "https://a.b:9/caf%C3%A9%20x",
            ),
            ("https://a.b/", "/a\r\nb", "https://a.b/a%0D%0Ab"),
        ] {
            assert_eq!(follow(from, location).as_deref(), Some(to), "{location}");
        }
    }

    #[test]
    fn response_headers_are_noted() {
        let text = b"HTTP/1.1 302 Found\r\nLocation: /x\r\nset-cookie: a=1\r\nSet-Cookie: b=2; Path=/\r\nContent-Length: 0\r\n\r\n";
        let response = parse(text, false).unwrap().unwrap();
        assert_eq!(response.location.as_deref(), Some("/x"));
        assert_eq!(response.cookies, ["a=1", "b=2; Path=/"]);
        let sent = request("a.b", "/", "a=1");
        assert!(sent.ends_with("\r\nCookie: a=1\r\nConnection: keep-alive\r\n\r\n"));
        assert!(!request("a.b", "/", "").contains("Cookie"));
    }

    #[test]
    fn malformed_responses_are_refused() {
        for text in [
            &b"SSH-2.0 hi\r\n\r\n"[..],
            b"HTTP/1.1 999 Odd\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabcd",
        ] {
            assert!(parse(text, false).is_err());
        }
    }
}
