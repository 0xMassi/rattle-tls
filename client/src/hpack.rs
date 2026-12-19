const MAX_TABLE: usize = 65536;
const MAX_HEADERS: usize = 1 << 18;

const LENGTHS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

const STATIC: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

type Header = (Vec<u8>, Vec<u8>);

pub struct Decoder {
    table: Vec<Header>,
    size: usize,
    limit: usize,
    symbols: Vec<u16>,
}

impl Decoder {
    pub fn new() -> Decoder {
        let mut symbols = Vec::new();
        for length in 1..31u8 {
            for symbol in 0..257usize {
                if LENGTHS[symbol] == length {
                    symbols.push(symbol as u16);
                }
            }
        }
        Decoder {
            table: Vec::new(),
            size: 0,
            limit: MAX_TABLE,
            symbols,
        }
    }

    pub fn decode(&mut self, block: &[u8]) -> Option<Vec<Header>> {
        let mut rest = block;
        let mut out: Vec<Header> = Vec::new();
        let mut total = 0;
        while !rest.is_empty() {
            let first = rest[0];
            if first & 0xe0 == 0x20 {
                let limit = number(&mut rest, 5)?;
                if limit > MAX_TABLE || !out.is_empty() {
                    return None;
                }
                self.limit = limit;
                self.evict();
                continue;
            }
            let header = if first >= 0x80 {
                self.entry(number(&mut rest, 7)?)?
            } else {
                let is_kept = first & 0x40 != 0;
                let index = number(&mut rest, if is_kept { 6 } else { 4 })?;
                let name = if index == 0 {
                    self.text(&mut rest)?
                } else {
                    self.entry(index)?.0
                };
                let header = (name, self.text(&mut rest)?);
                if is_kept {
                    self.size += cost(&header);
                    self.table.insert(0, header.clone());
                    self.evict();
                }
                header
            };
            total += cost(&header);
            if total > MAX_HEADERS {
                return None;
            }
            out.push(header);
        }
        Some(out)
    }

    fn entry(&self, index: usize) -> Option<Header> {
        if index == 0 {
            return None;
        }
        if index <= STATIC.len() {
            let (name, value) = STATIC[index - 1];
            return Some((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
        }
        self.table.get(index - STATIC.len() - 1).cloned()
    }

    fn evict(&mut self) {
        while self.size > self.limit {
            let Some(oldest) = self.table.pop() else {
                return;
            };
            self.size -= cost(&oldest);
        }
    }

    fn text(&self, rest: &mut &[u8]) -> Option<Vec<u8>> {
        let is_packed = !rest.is_empty() && rest[0] >= 0x80;
        let length = number(rest, 7)?;
        if length > rest.len() {
            return None;
        }
        let (bytes, after) = rest.split_at(length);
        *rest = after;
        if is_packed {
            self.unpack(bytes)
        } else {
            Some(bytes.to_vec())
        }
    }

    fn unpack(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let mut counts = [0usize; 31];
        for length in LENGTHS {
            counts[length as usize] += 1;
        }
        let mut out = Vec::new();
        let mut code = 0usize;
        let mut first = 0usize;
        let mut skipped = 0usize;
        let mut length = 0usize;
        for byte in bytes {
            for shift in [7, 6, 5, 4, 3, 2, 1, 0] {
                code = (code << 1) | ((*byte >> shift) & 1) as usize;
                length += 1;
                first <<= 1;
                let count = counts[length];
                if code - first < count {
                    let symbol = self.symbols[skipped + code - first];
                    if symbol == 256 {
                        return None;
                    }
                    out.push(symbol as u8);
                    (code, first, skipped, length) = (0, 0, 0, 0);
                } else {
                    first += count;
                    skipped += count;
                }
            }
        }
        if length < 8 && code + 1 == 1 << length {
            Some(out)
        } else {
            None
        }
    }
}

fn cost(header: &Header) -> usize {
    header.0.len() + header.1.len() + 32
}

fn number(rest: &mut &[u8], width: u32) -> Option<usize> {
    let (first, mut after) = rest.split_first()?;
    let most = (1usize << width) - 1;
    let mut value = *first as usize & most;
    if value == most {
        let mut shift = 0;
        loop {
            let (byte, next) = after.split_first()?;
            after = next;
            if shift > 21 {
                return None;
            }
            value += (*byte as usize & 127) << shift;
            shift += 7;
            if *byte < 128 {
                break;
            }
        }
    }
    *rest = after;
    Some(value)
}

const START_TABLE: usize = 4096;

pub struct Encoder {
    table: Vec<(String, String)>,
    size: usize,
    limit: usize,
    lowest: usize,
    announced: usize,
}

impl Encoder {
    pub fn new() -> Encoder {
        Encoder {
            table: Vec::new(),
            size: 0,
            limit: START_TABLE,
            lowest: START_TABLE,
            announced: START_TABLE,
        }
    }

    pub fn resize(&mut self, limit: usize) {
        self.limit = limit;
        self.lowest = self.lowest.min(limit);
        self.evict();
    }

    pub fn start(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.lowest < self.announced || self.limit != self.announced {
            if self.lowest < self.limit && self.lowest < self.announced {
                write_number(0x20, 5, self.lowest, &mut out);
            }
            write_number(0x20, 5, self.limit, &mut out);
        }
        self.lowest = self.limit;
        self.announced = self.limit;
        out
    }

    pub fn encode(&mut self, name: &str, value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut index = 0;
        for i in 0..STATIC.len() + self.table.len() {
            let (known, held) = if i < STATIC.len() {
                STATIC[i]
            } else {
                let entry = &self.table[i - STATIC.len()];
                (entry.0.as_str(), entry.1.as_str())
            };
            if known == name && held == value {
                write_number(0x80, 7, i + 1, &mut out);
                return out;
            }
            if index == 0 && known == name {
                index = i + 1;
            }
        }
        let is_kept = !name.starts_with(':') || name == ":authority";
        if is_kept {
            write_number(0x40, 6, index, &mut out);
        } else {
            write_number(0, 4, index, &mut out);
        }
        if index == 0 {
            write_text(name, &mut out);
        }
        write_text(value, &mut out);
        if is_kept {
            self.size += name.len() + value.len() + 32;
            self.table
                .insert(0, (String::from(name), String::from(value)));
            self.evict();
        }
        out
    }

    fn evict(&mut self) {
        while self.size > self.limit {
            let Some(oldest) = self.table.pop() else {
                return;
            };
            self.size -= oldest.0.len() + oldest.1.len() + 32;
        }
    }
}

#[cfg(test)]
pub fn encode(name: &str, value: &str) -> Vec<u8> {
    Encoder::new().encode(name, value)
}

fn write_text(text: &str, out: &mut Vec<u8>) {
    let packed = pack(text.as_bytes());
    if packed.len() < text.len() {
        write_number(0x80, 7, packed.len(), out);
        out.extend_from_slice(&packed);
    } else {
        write_number(0, 7, text.len(), out);
        out.extend_from_slice(text.as_bytes());
    }
}

fn pack(text: &[u8]) -> Vec<u8> {
    let mut counts = [0u32; 31];
    for length in LENGTHS {
        counts[length as usize] += 1;
    }
    let mut next = [0u32; 31];
    for length in 1..31usize {
        next[length] = (next[length - 1] + counts[length - 1]) << 1;
    }
    let mut codes = [0u32; 257];
    for symbol in 0..257usize {
        let length = LENGTHS[symbol] as usize;
        codes[symbol] = next[length];
        next[length] += 1;
    }

    let mut out = Vec::new();
    let mut held = 0u64;
    let mut count = 0;
    for byte in text {
        let length = LENGTHS[*byte as usize];
        held = held << length | codes[*byte as usize] as u64;
        count += length;
        while count >= 8 {
            count -= 8;
            out.push((held >> count) as u8);
        }
    }
    if count > 0 {
        out.push((held << (8 - count)) as u8 | 0xff >> count);
    }
    out
}

fn write_number(flags: u8, width: u32, value: usize, out: &mut Vec<u8>) {
    let most = (1usize << width) - 1;
    if value < most {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | most as u8);
    let mut left = value - most;
    while left >= 128 {
        out.push((left % 128) as u8 | 128);
        left /= 128;
    }
    out.push(left as u8);
}

#[cfg(test)]
mod tests {
    use super::{Decoder, Encoder, encode, number};
    use crate::testing::{hex, unhex};

    fn read(decoder: &mut Decoder, block: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (name, value) in decoder.decode(&unhex(block)).unwrap() {
            out.push((
                String::from_utf8(name).unwrap(),
                String::from_utf8(value).unwrap(),
            ));
        }
        out
    }

    #[test]
    fn rfc_7541_responses() {
        let mut decoder = Decoder::new();
        decoder.limit = 256;
        for (block, status, date, size) in [
            (
                "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3",
                "302",
                "Mon, 21 Oct 2013 20:13:21 GMT",
                222,
            ),
            (
                "4883640effc1c0bf",
                "307",
                "Mon, 21 Oct 2013 20:13:21 GMT",
                222,
            ),
            (
                "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007",
                "200",
                "Mon, 21 Oct 2013 20:13:22 GMT",
                215,
            ),
        ] {
            let headers = read(&mut decoder, block);
            assert_eq!(headers[0], (":status".into(), status.into()));
            assert_eq!(headers[2], ("date".into(), date.into()));
            assert_eq!(decoder.size, size);
        }
    }

    #[test]
    fn encoded_headers_come_back() {
        for length in [0usize, 1, 126, 127, 128, 254, 255, 300, 20000] {
            let value = "x".repeat(length);
            let headers = Decoder::new().decode(&encode("name", &value)).unwrap();
            assert_eq!(headers, [(b"name".to_vec(), value.into_bytes())]);
        }
        let every: String = (0..=255u8).map(|byte| byte as char).collect();
        for (name, value) in [
            (":path", "/x?y"),
            (":path", "/"),
            ("cookie", "a=b"),
            ("x-all", &every),
        ] {
            let headers = Decoder::new().decode(&encode(name, value)).unwrap();
            assert_eq!(headers, [(name.into(), value.into())]);
        }
    }

    #[test]
    fn later_requests_point_at_earlier_ones() {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new();
        let first = [
            (":method", "GET"),
            (":authority", "localhost:18450"),
            (":path", "/start"),
            ("sec-ch-ua-mobile", "?0"),
            ("priority", "u=0, i"),
        ];
        let mut block = encoder.start();
        for (name, value) in first {
            block.extend_from_slice(&encoder.encode(name, value));
        }
        assert_eq!(decoder.decode(&block).unwrap().len(), 5);
        let second = [
            (":authority", "localhost:18450"),
            (":path", "/start"),
            ("sec-ch-ua-mobile", "?0"),
            ("cookie", "first=1"),
            ("sec-ch-ua-mobile", "?1"),
            ("priority", "u=0, i"),
        ];
        let mut block = encoder.start();
        for (name, value) in second {
            block.extend_from_slice(&encoder.encode(name, value));
        }
        assert_eq!(
            hex(&block),
            "c0 048461091d89 bf 608594d6213007 7f01023f31 c0".replace(' ', "")
        );
        let headers = decoder.decode(&block).unwrap();
        for i in 0..6usize {
            assert_eq!(headers[i], (second[i].0.into(), second[i].1.into()));
        }

        encoder.resize(0);
        encoder.resize(65536);
        let mut block = encoder.start();
        assert_eq!(hex(&block), "203fe1ff03");
        block.extend_from_slice(&encoder.encode("priority", "u=0, i"));
        block.extend_from_slice(&encoder.encode("priority", "u=0, i"));
        assert_eq!(decoder.decode(&block).unwrap().len(), 2);
        assert_eq!(block[block.len() - 1], 0xbe);
        assert!(encoder.start().is_empty());

        encoder.resize(40);
        encoder.encode("a", &"x".repeat(100));
        assert_eq!((encoder.table.len(), encoder.size), (0, 0));
    }

    #[test]
    fn malformed_blocks_are_refused() {
        for block in [
            "80",
            "be",
            "ff",
            "ffffffffff0f",
            "3fe2ff03",
            "8220",
            "0001",
            "000161",
            "00016102",
            "0001618100",
            "00016182ffff",
            "0001618184",
            "00016184ffffffff",
        ] {
            assert!(Decoder::new().decode(&unhex(block)).is_none(), "{block}");
        }
        let mut bomb = encode("a", &"x".repeat(4000));
        bomb[0] = 0x40;
        bomb.extend_from_slice(&[0xbe; 1000]);
        assert!(Decoder::new().decode(&bomb).is_none());
    }

    #[test]
    fn numbers_follow_the_rfc() {
        for (bytes, width, value) in [
            (&[10u8][..], 5, 10),
            (&[31, 154, 10], 5, 1337),
            (&[42], 8, 42),
        ] {
            let mut rest = bytes;
            assert_eq!(number(&mut rest, width), Some(value));
            assert!(rest.is_empty());
        }
    }
}
