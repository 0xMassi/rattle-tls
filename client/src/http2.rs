use crate::hpack::{Decoder, Encoder};
use crate::http::{MAX_BODY, MOVES, Response, headers};
use crate::inflate::unpack;
use crate::tls::Browser;

const DATA: u8 = 0;
const HEADERS_FRAME: u8 = 1;
const RESET: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH: u8 = 5;
const PING: u8 = 6;
const GO_AWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

const END_STREAM: u8 = 1;
const ACK: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY: u8 = 32;

const MAX_FRAME: usize = 1 << 14;
const MAX_BLOCK: usize = 1 << 18;
const START_WINDOW: u32 = 65535;
const READ: usize = 8192;

fn windows(browser: Browser) -> (u32, u32) {
    match browser {
        Browser::Chrome => (6_291_456, 15_663_105),
        Browser::Safari => (1 << 21, 10_420_225),
    }
}

fn write_frame(kind: u8, flags: u8, stream: u32, body: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&[kind, flags]);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(body);
}

pub struct Exchange {
    browser: Browser,
    encoder: Encoder,
    stream: u32,
    is_done: bool,
    pub is_closing: bool,
    pub parting: Vec<u8>,
    head: Vec<u8>,
    ahead: usize,
    is_counted: [bool; 2],
    buffer: Vec<u8>,
    received: usize,
    is_greeted: bool,
    decoder: Decoder,
    block: Option<(Vec<u8>, bool, bool)>,
    response: Option<Response>,
    length: Option<usize>,
    encoding: String,
    unreported: [usize; 2],
    patience: [usize; 2],
}

impl Exchange {
    pub fn new(browser: Browser) -> Exchange {
        let (window, growth) = windows(browser);
        let patience = match browser {
            Browser::Chrome => [((START_WINDOW + growth) / 2) as usize, window as usize / 2],
            Browser::Safari => [window as usize / 2 - 1; 2],
        };
        Exchange {
            browser,
            encoder: Encoder::new(),
            stream: 0,
            is_done: false,
            is_closing: false,
            parting: Vec::new(),
            head: Vec::new(),
            ahead: 0,
            is_counted: [false; 2],
            buffer: Vec::new(),
            received: 0,
            is_greeted: false,
            decoder: Decoder::new(),
            block: None,
            response: None,
            length: None,
            encoding: String::new(),
            unreported: [0; 2],
            patience,
        }
    }

    pub fn request(
        &mut self,
        host: &str,
        path: &str,
        cookies: &str,
        is_redirected: bool,
    ) -> Result<Vec<Vec<u8>>, &'static str> {
        let is_chrome = self.browser == Browser::Chrome;
        let mut out = Vec::new();
        if self.stream == 0 {
            let (window, growth) = windows(self.browser);
            out.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            let mut settings = if is_chrome {
                vec![0, 1, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 4]
            } else {
                vec![0, 2, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100, 0, 4]
            };
            settings.extend_from_slice(&window.to_be_bytes());
            settings.extend_from_slice(if is_chrome {
                &[0, 6, 0, 4, 0, 0]
            } else {
                &[0, 9, 0, 0, 0, 1]
            });
            write_frame(SETTINGS, 0, 0, &settings, &mut out);
            write_frame(WINDOW_UPDATE, 0, 0, &growth.to_be_bytes(), &mut out);
            self.stream = 1;
        } else {
            self.stream += 2;
        }
        self.is_done = false;
        self.response = None;
        self.length = None;
        self.encoding = String::new();
        self.unreported[1] = 0;

        let mut block = vec![if is_chrome { 128 } else { 0 }, 0, 0, 0, 255];
        block.extend_from_slice(&self.encoder.start());
        let first = [
            (":method", "GET"),
            (":authority", host),
            (":scheme", "https"),
        ];
        let order = if is_chrome { [0, 1, 2] } else { [0, 2, 1] };
        for i in order {
            block.extend_from_slice(&self.encoder.encode(first[i].0, first[i].1));
        }
        block.extend_from_slice(&self.encoder.encode(":path", path));
        for (name, value) in headers(self.browser, is_redirected) {
            block.extend_from_slice(&self.encoder.encode(&name.to_ascii_lowercase(), value));
        }
        if is_chrome {
            for cookie in cookies.split("; ") {
                if !cookie.is_empty() {
                    block.extend_from_slice(&self.encoder.encode("cookie", cookie));
                }
            }
            block.extend_from_slice(&self.encoder.encode("priority", "u=0, i"));
        } else if !cookies.is_empty() {
            block.extend_from_slice(&self.encoder.encode("cookie", cookies));
        }
        if block.len() > MAX_FRAME {
            return Err("URL too long");
        }
        let flags = END_STREAM | END_HEADERS | PRIORITY;
        let mut frame = Vec::new();
        write_frame(HEADERS_FRAME, flags, self.stream, &block, &mut frame);
        if is_chrome && !out.is_empty() {
            return Ok(vec![out, frame]);
        }
        out.extend_from_slice(&frame);
        Ok(vec![out])
    }

    fn count(&mut self, piece: &[u8], reply: &mut Vec<u8>) {
        let mut seen = [0usize; 2];
        let mut rest = piece;
        while !rest.is_empty() {
            if self.ahead == 0 {
                let wanted = (9 - self.head.len()).min(rest.len());
                self.head.extend_from_slice(&rest[..wanted]);
                rest = &rest[wanted..];
                if self.head.len() == 9 {
                    let head = &self.head;
                    self.ahead =
                        (head[0] as usize) << 16 | (head[1] as usize) << 8 | head[2] as usize;
                    let is_body = head[3] == DATA;
                    self.is_counted = [is_body, is_body && head[4] & END_STREAM == 0];
                    self.head = Vec::new();
                }
                continue;
            }
            let taken = self.ahead.min(rest.len());
            for level in 0..2usize {
                if self.is_counted[level] {
                    seen[level] += taken;
                }
            }
            self.ahead -= taken;
            rest = &rest[taken..];
        }
        for level in 0..2usize {
            self.unreported[level] += seen[level];
            let is_open = level == 0 || !self.is_done;
            if is_open && seen[level] > 0 && self.unreported[level] > self.patience[level] {
                let count = (self.unreported[level] as u32).to_be_bytes();
                write_frame(WINDOW_UPDATE, 0, level as u32 * self.stream, &count, reply);
                self.unreported[level] = 0;
            }
        }
    }

    pub fn has_started(&self) -> bool {
        self.response.is_some()
    }

    pub fn take(
        &mut self,
        part: &[u8],
        reply: &mut Vec<u8>,
    ) -> Result<Option<Response>, &'static str> {
        let response = self.read(part, reply)?;
        let size = if self.browser == Browser::Chrome {
            READ
        } else {
            part.len().max(1)
        };
        for piece in part.chunks(size) {
            self.count(piece, reply);
        }
        Ok(response)
    }

    fn read(&mut self, part: &[u8], reply: &mut Vec<u8>) -> Result<Option<Response>, &'static str> {
        self.received += part.len();
        if self.received > 2 * MAX_BODY {
            return Err("response too long");
        }
        self.buffer.extend_from_slice(part);
        let buffer = std::mem::take(&mut self.buffer);
        let mut rest = &buffer[..];
        while rest.len() >= 9 {
            let length = (rest[0] as usize) << 16 | (rest[1] as usize) << 8 | rest[2] as usize;
            if length > MAX_FRAME {
                return Err("frame too long");
            }
            if rest.len() < 9 + length {
                break;
            }
            let (frame, after) = rest.split_at(9 + length);
            rest = after;
            let stream = u32::from_be_bytes([frame[5] & 127, frame[6], frame[7], frame[8]]);
            if self.frame(frame[3], frame[4], stream, &frame[9..], reply)? {
                self.buffer = rest.to_vec();
                self.is_done = true;
                return self.finish().map(Some);
            }
        }
        self.buffer = rest.to_vec();
        Ok(None)
    }

    fn frame(
        &mut self,
        kind: u8,
        flags: u8,
        stream: u32,
        body: &[u8],
        reply: &mut Vec<u8>,
    ) -> Result<bool, &'static str> {
        if !self.is_greeted && (kind != SETTINGS || flags & ACK != 0) {
            return Err("server does not speak HTTP/2");
        }
        if self.block.is_some() && kind != CONTINUATION {
            return Err("headers were interrupted");
        }
        let is_stale = stream < self.stream || self.is_done;
        let is_ours = match kind {
            DATA | HEADERS_FRAME | RESET | CONTINUATION => stream != 0 && stream <= self.stream,
            SETTINGS | PING | GO_AWAY => stream == 0,
            _ => true,
        };
        if !is_ours {
            return Err("frame on the wrong stream");
        }
        match kind {
            DATA if is_stale => Ok(false),
            DATA => {
                let Some(response) = &mut self.response else {
                    return Err("body before headers");
                };
                response
                    .body
                    .extend_from_slice(without_padding(flags, body)?);
                if response.body.len() > MAX_BODY {
                    return Err("response too long");
                }
                Ok(flags & END_STREAM != 0)
            }
            HEADERS_FRAME => {
                let mut block = without_padding(flags, body)?;
                if flags & PRIORITY != 0 {
                    if block.len() < 5 {
                        return Err("malformed frame");
                    }
                    block = &block[5..];
                }
                let is_last = flags & END_STREAM != 0;
                self.headers(block.to_vec(), flags, is_last, is_stale)
            }
            CONTINUATION => {
                let Some((mut block, is_last, is_stale)) = self.block.take() else {
                    return Err("headers continue from nowhere");
                };
                block.extend_from_slice(body);
                self.headers(block, flags, is_last, is_stale)
            }
            RESET => {
                if is_stale {
                    Ok(false)
                } else {
                    Err("server gave up on the request")
                }
            }
            SETTINGS => {
                let is_ack = flags & ACK != 0;
                if body.len() % 6 != 0 || is_ack && !body.is_empty() {
                    return Err("malformed frame");
                }
                self.is_greeted = true;
                for entry in body.chunks(6) {
                    if entry[..2] == [0, 1] {
                        let size = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
                        self.encoder.resize(size as usize);
                    }
                }
                if !is_ack {
                    write_frame(SETTINGS, ACK, 0, &[], reply);
                }
                Ok(false)
            }
            PUSH => Err("server pushed, though told not to"),
            PING => {
                if body.len() != 8 {
                    return Err("malformed frame");
                }
                if flags & ACK == 0 {
                    write_frame(PING, ACK, 0, body, reply);
                }
                Ok(false)
            }
            GO_AWAY => {
                if body.len() < 8 {
                    return Err("malformed frame");
                }
                let last = u32::from_be_bytes([body[0] & 127, body[1], body[2], body[3]]);
                if last < self.stream && !self.is_done || body[4..8] != [0; 4] {
                    return Err("server closed the connection");
                }
                self.is_closing = true;
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn headers(
        &mut self,
        block: Vec<u8>,
        flags: u8,
        is_last: bool,
        is_stale: bool,
    ) -> Result<bool, &'static str> {
        if block.len() > MAX_BLOCK {
            return Err("headers too long");
        }
        if flags & END_HEADERS == 0 {
            self.block = Some((block, is_last, is_stale));
            return Ok(false);
        }
        let headers = self.decoder.decode(&block).ok_or("malformed headers")?;
        if is_stale {
            return Ok(false);
        }
        if self.response.is_some() {
            return if is_last {
                Ok(true)
            } else {
                Err("second set of headers")
            };
        }
        let mut status = None;
        let mut length = None;
        let mut encoding = String::new();
        let mut response = Response::default();
        for (name, value) in &headers {
            if name == b":status" {
                let code = match value[..] {
                    [a @ b'1'..=b'5', b @ b'0'..=b'9', c @ b'0'..=b'9'] => {
                        (a - b'0') as u16 * 100 + (b - b'0') as u16 * 10 + (c - b'0') as u16
                    }
                    _ => return Err("malformed status"),
                };
                if status.is_some() {
                    return Err("malformed status");
                }
                status = Some(code);
            } else if name == b"content-length" {
                let text = std::str::from_utf8(value).unwrap_or("");
                length = Some(text.parse::<usize>().map_err(|_| "bad content length")?);
            } else if name == b"content-encoding" {
                encoding = String::from_utf8_lossy(value).to_ascii_lowercase();
            } else {
                response.note(
                    &String::from_utf8_lossy(name),
                    &String::from_utf8_lossy(value),
                );
            }
        }
        match status {
            None => Err("no status"),
            Some(code) if code < 200 => {
                if is_last {
                    Err("response cut short")
                } else {
                    Ok(false)
                }
            }
            Some(code) => {
                let is_moving = response.location.is_some() && MOVES.contains(&code);
                response.status = code;
                self.response = Some(response);
                if is_moving && !is_last {
                    write_frame(RESET, 0, self.stream, &[0, 0, 0, 8], &mut self.parting);
                    return Ok(true);
                }
                self.length = length;
                self.encoding = encoding;
                Ok(is_last)
            }
        }
    }

    fn finish(&mut self) -> Result<Response, &'static str> {
        let mut response = self.response.take().ok_or("no status")?;
        match self.length {
            Some(length) if length != response.body.len() && response.status != 304 => {
                Err("response cut short")
            }
            _ => {
                let body = std::mem::take(&mut response.body);
                response.body = unpack(&self.encoding, body, MAX_BODY)?;
                Ok(response)
            }
        }
    }
}

fn without_padding(flags: u8, body: &[u8]) -> Result<&[u8], &'static str> {
    if flags & PADDED == 0 {
        return Ok(body);
    }
    match body.split_first() {
        Some((padding, rest)) if *padding as usize <= rest.len() => {
            Ok(&rest[..rest.len() - *padding as usize])
        }
        _ => Err("malformed frame"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hpack::encode;
    use crate::testing::hex;

    const OK: &[u8] = &[0x88];

    fn asked(browser: Browser) -> Exchange {
        let mut exchange = Exchange::new(browser);
        exchange.request("a.b", "/", "", false).unwrap();
        exchange
    }

    fn frames(list: &[(u8, u8, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        write_frame(SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 100], &mut out);
        for (kind, flags, stream, body) in list {
            write_frame(*kind, *flags, *stream, body, &mut out);
        }
        out
    }

    fn whole(list: &[(u8, u8, u32, &[u8])]) -> Result<Option<Response>, &'static str> {
        asked(Browser::Safari).take(&frames(list), &mut Vec::new())
    }

    fn page(body: &[u8]) -> Result<Option<Response>, &'static str> {
        Ok(Some(Response {
            status: 200,
            body: body.to_vec(),
            ..Response::default()
        }))
    }

    #[test]
    fn responses_are_put_together() {
        let mut early = encode(":status", "103");
        early.extend_from_slice(&encode("link", "</a.css>"));
        let sized = [OK, &encode("content-length", "5")[..]].concat();
        let packed = [OK, &encode("content-encoding", "deflate")[..]].concat();
        for (list, body) in [
            (vec![(1, 5, 1, OK)], &b""[..]),
            (
                vec![(1, 4, 1, OK), (0, 0, 1, b"he"), (0, 1, 1, b"llo")],
                b"hello",
            ),
            (
                vec![
                    (1, 4, 1, &early[..]),
                    (1, 4, 1, &sized),
                    (0, 1, 1, b"hello"),
                ],
                b"hello",
            ),
            (
                vec![
                    (1, 0, 1, &sized[..1]),
                    (9, 0, 1, &sized[1..3]),
                    (9, 4, 1, &sized[3..]),
                    (0, 1, 1, b"hello"),
                ],
                b"hello",
            ),
            (vec![(1, 1, 1, &OK[..0]), (9, 4, 1, OK)], b""),
            (
                vec![(1, 4, 1, &packed), (0, 1, 1, b"\x01\x02\0\xfd\xffhi")],
                b"hi",
            ),
            (
                vec![
                    (1, 44, 1, &[2, 0, 0, 0, 0, 9, 0x88, 0, 0]),
                    (0, 9, 1, &[3, b'h', b'i', 0, 0, 0]),
                ],
                b"hi",
            ),
            (
                vec![
                    (1, 4, 1, OK),
                    (0, 0, 1, b"hi"),
                    (1, 5, 1, &encode("grpc-status", "0")),
                ],
                b"hi",
            ),
            (
                vec![
                    (8, 0, 0, &[0, 0, 1, 0]),
                    (2, 0, 3, &[0; 5]),
                    (99, 7, 5, b"?"),
                    (4, 1, 0, b""),
                    (7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]),
                    (1, 4, 1, OK),
                    (0, 1, 1, b"hi"),
                ],
                b"hi",
            ),
        ] {
            assert_eq!(whole(&list), page(body));
            let bytes = frames(&list);
            let mut exchange = asked(Browser::Safari);
            for (i, byte) in bytes.iter().enumerate() {
                let result = exchange.take(&[*byte], &mut Vec::new());
                if i + 1 == bytes.len() {
                    assert_eq!(result, page(body));
                } else {
                    assert_eq!(result, Ok(None));
                }
            }
        }
    }

    #[test]
    fn response_headers_are_noted() {
        let block = [
            encode(":status", "302"),
            encode("location", "/x"),
            encode("set-cookie", "a=1"),
            encode("set-cookie", "b=2"),
        ]
        .concat();
        let response = whole(&[(1, 5, 1, &block)]).unwrap().unwrap();
        assert_eq!(response.location.as_deref(), Some("/x"));
        assert_eq!(response.cookies, ["a=1", "b=2"]);
    }

    #[test]
    fn servers_get_their_replies() {
        let mut reply = Vec::new();
        let input = frames(&[
            (6, 0, 0, b"12345678"),
            (6, 1, 0, b"notagain"),
            (4, 1, 0, b""),
        ]);
        assert_eq!(asked(Browser::Safari).take(&input, &mut reply), Ok(None));
        assert_eq!(
            reply,
            b"\0\0\0\x04\x01\0\0\0\0\0\0\x08\x06\x01\0\0\0\x0012345678"
        );
    }

    #[test]
    fn windows_reopen_halfway() {
        let part = [0u8; MAX_FRAME];
        let mut list = vec![(1, 4, 1, OK)];
        for _ in 0..64 {
            list.push((0, 0, 1, &part[..]));
        }
        let mut reply = Vec::new();
        let mut exchange = asked(Browser::Safari);
        exchange.take(&frames(&list[..64]), &mut reply).unwrap();
        assert_eq!(reply.len(), 9);
        reply.clear();
        let mut exchange = asked(Browser::Safari);
        exchange.take(&frames(&list), &mut reply).unwrap();
        assert_eq!(
            reply[9..],
            *b"\0\0\x04\x08\0\0\0\0\0\0\x10\0\0\0\0\x04\x08\0\0\0\0\x01\0\x10\0\0"
        );
        let mut more = Vec::new();
        write_frame(DATA, 0, 1, &part, &mut more);
        reply.clear();
        exchange.take(&more, &mut reply).unwrap();
        assert!(reply.is_empty());
    }

    #[test]
    fn misbehaving_servers_get_an_error() {
        let short = [OK, &encode("content-length", "6")[..]].concat();
        let odd = [OK, &encode("content-length", "x")[..]].concat();
        for list in [
            vec![(0, 1, 1, &b"hi"[..])],
            vec![(1, 4, 1, &short), (0, 1, 1, b"hello")],
            vec![(1, 4, 1, &odd)],
            vec![(1, 4, 3, OK)],
            vec![(1, 4, 1, &[0x88, 0x88])],
            vec![(1, 4, 1, &[0xff])],
            vec![(1, 4, 1, &encode("a", "b"))],
            vec![(1, 4, 1, &encode(":status", "2000"))],
            vec![(1, 5, 1, &encode(":status", "100"))],
            vec![(1, 4, 1, OK), (1, 4, 1, OK)],
            vec![(1, 0, 1, OK), (0, 1, 1, b"hi")],
            vec![(1, 0, 1, OK), (6, 0, 0, b"12345678")],
            vec![(9, 4, 1, OK)],
            vec![(1, 12, 1, &[9, 0x88])],
            vec![(1, 12, 1, b"")],
            vec![(1, 36, 1, &[0, 0, 0, 0])],
            vec![(3, 0, 1, &[0, 0, 0, 8])],
            vec![(4, 0, 0, &[0; 5])],
            vec![(4, 1, 0, &[0; 6])],
            vec![(4, 0, 1, b"")],
            vec![(5, 4, 1, &[0, 0, 0, 2, 0x82])],
            vec![(6, 0, 0, b"1234")],
            vec![(7, 0, 0, &[0; 8])],
            vec![(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 1])],
            vec![(7, 0, 0, b"")],
        ] {
            assert!(whole(&list).is_err(), "{list:?}");
        }
        let mut exchange = asked(Browser::Safari);
        assert!(
            exchange
                .take(b"HTTP/1.1 400 Bad Request\r\n\r\n", &mut Vec::new())
                .is_err()
        );
        let mut silent = Vec::new();
        write_frame(6, 0, 0, b"12345678", &mut silent);
        assert!(
            asked(Browser::Safari)
                .take(&silent, &mut Vec::new())
                .is_err()
        );
    }

    #[test]
    fn endless_headers_are_refused() {
        let part = [0u8; MAX_FRAME];
        let mut list = vec![(1, 0, 1, OK)];
        for _ in 0..17 {
            list.push((9, 0, 1, &part[..]));
        }
        assert!(whole(&list).is_err());
    }

    #[test]
    fn damaged_responses_never_panic() {
        let sized = [OK, &encode("content-length", "5")[..]].concat();
        let good = frames(&[(1, 4, 1, &sized), (0, 9, 1, b"\x02hello__")]);
        assert_eq!(
            asked(Browser::Safari).take(&good, &mut Vec::new()),
            page(b"hello")
        );
        for i in 0..good.len() {
            for flip in 1..=255u8 {
                let mut damaged = good.clone();
                damaged[i] ^= flip;
                let _ = asked(Browser::Safari).take(&damaged, &mut Vec::new());
            }
        }
    }

    #[test]
    fn request_is_the_browsers() {
        let recorded = "505249202a20485454502f322e300d0a0d0a534d0d0a0d0a000018040000000000000200000000000300000064000400200000000900000001000004080000000000009f000100012901250000000100000000ff8287418d2f91d35d055c87a6e32e3ef3bf04062f783f793d31408a4148b4a549275a42a13f8690e4b692d49f7ad8d07f66a281b0dae053fad0321aa49d13fda992a49685340c8a6adca7e28104416e277fb521aeba0bc8b1e63258700dae15c2da9fd66c7bf467fa5283752a988a4ea7fed4e25b1063d4c05e5da5370e51d8661c036b8570b753b0497ca589d34d1f43aeba0c41a4c7a98f33a69a3fdf9a68fa1d75d0620d263d4c79a68fbed00177febe58f9fbed00177b408a4148b4a549275906497f83a8f517408a4148b4a549275a93c85f86a87dcd30d25f518b2d4b70ddf45abefb4005df4086aec31ec327d785b6007d286f508d9bd9abfa5242cb40d25fa523b3609d1c01fb5105420c7aa00044cb4db8ebcf8e324859669cdd3ed48e04f83f";
        let cookies = "a=1; session=0123456789abcdefghij; b=two";
        let sent = Exchange::new(Browser::Safari)
            .request("example.com:36987", "/x?y=1", cookies, false)
            .unwrap();
        assert_eq!(hex(&sent.concat()), recorded);
        let long = "!".repeat(MAX_FRAME);
        assert!(
            Exchange::new(Browser::Safari)
                .request("a.b", &long, "", false)
                .is_err()
        );
        assert!(
            Exchange::new(Browser::Chrome)
                .request("a.b", &long, "", false)
                .is_err()
        );
    }

    #[test]
    fn requests_are_chromes() {
        let sent = Exchange::new(Browser::Chrome)
            .request("localhost:18450", "/some/path?q=1", "", false)
            .unwrap();
        assert_eq!((sent.len(), sent[0].len()), (2, 70));
        assert_eq!(
            hex(&sent.concat()),
            "505249202a20485454502f322e300d0a0d0a534d0d0a0d0a00001804000000000000010001000000020000000000040060000000060004000000000408000000000000ef00010001dd01250000000180000000ff82418ba0e41d139d09b8179a6c1f87048b6107a4ac5634cffe76803f40874148b1275ad1ffb8fe6f4f61e935b4ff3f7de0fe42dbdfcfd29fce93a57858bb60ea93f9fbef07f226bf9fa53f9c473cd4154bd3d87a4bfcfdf783f90b6f7f3f408b4148b1275ad1ad49e33505023f30408d4148b1275ad1ad5d034ca7b29f07226d61634f53224092b6b9ac1c8558d520a4b6c2ad617b5a54251f01317ad9d07f66a281b0dae053fad0321aa49d13fda992a49685340c8a6adca7e28104416e277fb521aeba0bc8b1e632586d975765c53facd8f7e8cff4a506ea5531149d4ffda97a7b0f49580b6f2e05c0b814dc394761986d975765cf53ec497ca589d34d1f43aeba0c41a4c7a98f33a69a3fdf9a68fa1d75d0620d263d4c79a68fbed00177fe8d48e62b1d3cd1f46a4731581f734bf46a473158f058ebfa352398ac0ebaa6faf963e7efb4005defa1d75d0620d263d4c20d35459162f924e3aa62fdf782367efb4005dd408a4148b4a549275906497f83a8f517408a4148b4a549275a93c85f86a87dcd30d25f408a4148b4a549275ad416cf023f31408a4148b4a549275a42a13f8690e4b692d49f50929bd9abfa5242cb40d25fa523b3e94f684c9f518b2d4b70ddf45abefb4005df4086aec31ec327d785b6007d286f"
        );
        let cookies = "first=1; second=two";
        let sent = Exchange::new(Browser::Chrome)
            .request("localhost:18445", "/next?x=1", cookies, true)
            .unwrap();
        assert_eq!(
            hex(&sent.concat()),
            "505249202a20485454502f322e300d0a0d0a534d0d0a0d0a00001804000000000000010001000000020000000000040060000000060004000000000408000000000000ef00010001ea01250000000180000000ff82418ba0e41d139d09b8179a69bf87048862a2f94ff9e600ff4092b6b9ac1c8558d520a4b6c2ad617b5a54251f01317ad9d07f66a281b0dae053fad0321aa49d13fda992a49685340c8a6adca7e28104416e277fb521aeba0bc8b1e632586d975765c53facd8f7e8cff4a506ea5531149d4ffda97a7b0f49580b6f2e05c0b814dc394761986d975765cf53ec497ca589d34d1f43aeba0c41a4c7a98f33a69a3fdf9a68fa1d75d0620d263d4c79a68fbed00177fe8d48e62b1d3cd1f46a4731581f734bf46a473158f058ebfa352398ac0ebaa6faf963e7efb4005defa1d75d0620d263d4c20d35459162f924e3aa62fdf782367efb4005dd408a4148b4a549275906497f83a8f517408a4148b4a549275a93c85f86a87dcd30d25f408a4148b4a549275ad416cf023f31408a4148b4a549275a42a13f8690e4b692d49f40874148b1275ad1ffb8fe6f4f61e935b4ff3f7de0fe42dbdfcfd29fce93a57858bb60ea93f9fbef07f226bf9fa53f9c473cd4154bd3d87a4bfcfdf783f90b6f7f3f408b4148b1275ad1ad49e33505023f30408d4148b1275ad1ad5d034ca7b29f07226d61634f532250929bd9abfa5242cb40d25fa523b3e94f684c9f518b2d4b70ddf45abefb4005df608594d6213007608741487aa4813e0f4086aec31ec327d785b6007d286f"
        );
    }

    #[test]
    fn chrome_reopens_each_window_by_itself() {
        let mut exchange = asked(Browser::Chrome);
        let mut reply = Vec::new();
        let mut input = Vec::new();
        write_frame(SETTINGS, 0, 0, &[], &mut input);
        write_frame(HEADERS_FRAME, END_HEADERS, 1, OK, &mut input);
        assert_eq!(exchange.take(&input, &mut reply), Ok(None));
        assert_eq!(hex(&reply), "000000040100000000");
        reply.clear();
        input.clear();
        write_frame(DATA, 0, 1, &[0; MAX_FRAME], &mut input);
        for _ in 0..1000 {
            assert_eq!(exchange.take(&input[..MAX_FRAME], &mut reply), Ok(None));
            assert_eq!(exchange.take(&input[MAX_FRAME..], &mut reply), Ok(None));
        }
        let mut sent = [Vec::new(), Vec::new()];
        for update in reply.chunks(13) {
            assert_eq!(update[..8], [0, 0, 4, 8, 0, 0, 0, 0]);
            let count = u32::from_be_bytes([update[9], update[10], update[11], update[12]]);
            sent[update[8] as usize].push(count);
        }
        assert_eq!(sent[1], [3153911, 3153920, 3145737, 3153911, 3153920]);
        assert_eq!(sent[0], [7872503, 7872512]);
    }

    #[test]
    fn connections_carry_more_than_one_request() {
        let mut exchange = Exchange::new(Browser::Chrome);
        let first = exchange
            .request("localhost:18450", "/start", "", false)
            .unwrap();
        assert_eq!(first.len(), 2);
        let mut input = Vec::new();
        write_frame(SETTINGS, 0, 0, &[], &mut input);
        write_frame(HEADERS_FRAME, END_HEADERS | END_STREAM, 1, OK, &mut input);
        write_frame(RESET, 0, 1, &[0; 4], &mut input);
        let mut reply = Vec::new();
        assert_eq!(exchange.take(&input, &mut reply), page(b""));
        assert_eq!(hex(&reply), "000000040100000000");
        let cookies = "first=1; second=two";
        let second = exchange
            .request("localhost:18450", "/second?x=1", cookies, true)
            .unwrap();
        assert_eq!(
            hex(&second.concat()),
            "00003001250000000380000000ff82cb870489610521ea93fcf3007fc7c6c5c4c3c2c1cac9c8c0bf608594d6213007608741487aa4813e0fc0"
        );
        let moved = [encode(":status", "302"), encode("location", "/x")].concat();
        input.clear();
        write_frame(DATA, 0, 1, b"late", &mut input);
        write_frame(HEADERS_FRAME, 0, 1, OK, &mut input);
        write_frame(CONTINUATION, END_HEADERS, 1, &[], &mut input);
        write_frame(HEADERS_FRAME, END_HEADERS, 3, &moved, &mut input);
        write_frame(DATA, 0, 3, b"moved", &mut input);
        reply.clear();
        let response = exchange.take(&input, &mut reply).unwrap().unwrap();
        assert_eq!((response.status, &response.body[..]), (302, &b""[..]));
        assert_eq!(hex(&exchange.parting), "00000403000000000300000008");
        assert!(reply.is_empty());
        assert_eq!(exchange.take(&[], &mut reply), Ok(None));
        input.clear();
        write_frame(DATA, 0, 5, &[], &mut input);
        assert!(exchange.take(&input, &mut reply).is_err());
        let mut exchange = asked(Browser::Chrome);
        input.clear();
        write_frame(SETTINGS, 0, 0, &[0, 1, 0, 1, 0, 0], &mut input);
        write_frame(HEADERS_FRAME, END_HEADERS | END_STREAM, 1, OK, &mut input);
        write_frame(GO_AWAY, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0], &mut input);
        assert_eq!(exchange.take(&input, &mut reply), page(b""));
        assert!(!exchange.is_closing);
        assert_eq!(exchange.take(&[], &mut reply), Ok(None));
        assert!(exchange.is_closing);
        let third = exchange.request("a.b", "/", "", false).unwrap().concat();
        assert_eq!(hex(&third[9..18]), "80000000ff3fe1ff03");
    }
}
