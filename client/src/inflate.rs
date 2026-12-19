use crate::brotli::unbrotli;
use crate::zstd::unzstd;

const LENGTHS: [(u16, u32); 29] = [
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 1),
    (13, 1),
    (15, 1),
    (17, 1),
    (19, 2),
    (23, 2),
    (27, 2),
    (31, 2),
    (35, 3),
    (43, 3),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 4),
    (115, 4),
    (131, 5),
    (163, 5),
    (195, 5),
    (227, 5),
    (258, 0),
];
const NO_SYMBOL: u16 = u16::MAX;
const ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

pub fn unpack(encoding: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>, &'static str> {
    if body.is_empty() {
        return Ok(body);
    }
    match encoding {
        "" | "identity" => Ok(body),
        "br" => unbrotli(&body, limit),
        "zstd" => unzstd(&body, limit),
        "gzip" | "x-gzip" => gunzip(&body, limit),
        "deflate" if is_zlib(&body) => zlib(&body, limit),
        "deflate" => inflate(&body, limit).map(|(out, _)| out),
        _ => Err("body in an encoding we did not offer"),
    }
}

fn is_zlib(data: &[u8]) -> bool {
    data.len() > 2
        && data[0] & 15 == 8
        && data[1] & 32 == 0
        && (data[0] as usize * 256 + data[1] as usize) % 31 == 0
}

pub fn zlib(data: &[u8], limit: usize) -> Result<Vec<u8>, &'static str> {
    if !is_zlib(data) {
        return Err("not zlib data");
    }
    let (out, rest) = inflate(&data[2..], limit)?;
    if rest.len() < 4 || rest[..4] != adler32(&out).to_be_bytes() {
        return Err("damaged zlib data");
    }
    Ok(out)
}

fn gunzip(data: &[u8], limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let mut rest = data;
    loop {
        let (part, after) = inflate(gzip_body(rest).ok_or("not gzip data")?, limit - out.len())?;
        if after.len() < 8
            || after[..4] != crc32(&part).to_le_bytes()
            || after[4..8] != (part.len() as u32).to_le_bytes()
        {
            return Err("damaged gzip data");
        }
        out.extend_from_slice(&part);
        rest = &after[8..];
        if rest.len() < 2 || rest[..2] != [0x1f, 0x8b] {
            return Ok(out);
        }
    }
}

fn gzip_body(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 10 || data[..3] != [0x1f, 0x8b, 8] || data[3] & 0xe0 != 0 {
        return None;
    }
    let flags = data[3];
    let mut at = 10;
    if flags & 4 != 0 {
        at += 2 + *data.get(10)? as usize + 256 * *data.get(11)? as usize;
    }
    for flag in [8, 16] {
        if flags & flag != 0 {
            while *data.get(at)? != 0 {
                at += 1;
            }
            at += 1;
        }
    }
    if flags & 2 != 0 {
        at += 2;
    }
    data.get(at..)
}

pub struct Bits<'a> {
    data: &'a [u8],
    at: usize,
    held: u64,
    count: u32,
}

impl<'a> Bits<'a> {
    pub fn new(data: &'a [u8]) -> Bits<'a> {
        Bits {
            data,
            at: 0,
            held: 0,
            count: 0,
        }
    }

    pub fn align(&mut self) -> Result<(), &'static str> {
        if self.take(self.count % 8)? != 0 {
            return Err("damaged filler bits");
        }
        Ok(())
    }

    pub fn bytes(&mut self, count: usize) -> Result<&'a [u8], &'static str> {
        let rest = self.rest();
        if rest.len() < count {
            return Err("compressed data cut short");
        }
        let (taken, rest) = rest.split_at(count);
        *self = Bits::new(rest);
        Ok(taken)
    }

    fn fill(&mut self) {
        while self.count <= 56 && self.at < self.data.len() {
            self.held |= (self.data[self.at] as u64) << self.count;
            self.at += 1;
            self.count += 8;
        }
    }

    fn drop(&mut self, count: u32) -> Result<(), &'static str> {
        if count > self.count {
            return Err("compressed data cut short");
        }
        self.held >>= count;
        self.count -= count;
        Ok(())
    }

    pub fn take(&mut self, count: u32) -> Result<usize, &'static str> {
        self.fill();
        let out = self.held & ((1 << count) - 1);
        self.drop(count)?;
        Ok(out as usize)
    }

    pub fn symbol(&mut self, code: &Code) -> Result<usize, &'static str> {
        self.fill();
        let entry = code.table[(self.held & ((1 << code.width) - 1)) as usize];
        if entry == NO_SYMBOL {
            return Err("code without a meaning");
        }
        self.drop((entry & 15) as u32)?;
        Ok((entry >> 4) as usize)
    }

    fn rest(&self) -> &'a [u8] {
        &self.data[self.at - (self.count / 8) as usize..]
    }
}

pub struct Code {
    table: Vec<u16>,
    width: u32,
}

impl Code {
    pub fn only(symbol: usize) -> Code {
        Code {
            table: vec![(symbol << 4) as u16],
            width: 0,
        }
    }

    pub fn new(lengths: &[u8]) -> Result<Code, &'static str> {
        let mut counts = [0u32; 16];
        for length in lengths {
            counts[*length as usize] += 1;
        }
        counts[0] = 0;
        let mut next = [0u32; 16];
        let mut width = 1;
        let mut code = 0u32;
        for length in 1..16usize {
            code = (code + counts[length - 1]) << 1;
            next[length] = code;
            if counts[length] > 0 {
                width = length as u32;
            }
            if code + counts[length] > 1 << length {
                return Err("impossible code lengths");
            }
        }
        let mut table = vec![NO_SYMBOL; 1 << width];
        for symbol in 0..lengths.len() {
            let length = lengths[symbol] as usize;
            if length == 0 {
                continue;
            }
            let mut at = (next[length].reverse_bits() >> (32 - length)) as usize;
            next[length] += 1;
            while at < table.len() {
                table[at] = (symbol << 4 | length) as u16;
                at += 1 << length;
            }
        }
        Ok(Code { table, width })
    }
}

fn inflate(data: &[u8], limit: usize) -> Result<(Vec<u8>, &[u8]), &'static str> {
    let mut bits = Bits::new(data);
    let mut out = Vec::new();
    loop {
        let is_last = bits.take(1)? == 1;
        match bits.take(2)? {
            0 => {
                bits.drop(bits.count % 8)?;
                let length = bits.take(16)?;
                if bits.take(16)? != length ^ 0xffff {
                    return Err("damaged stored block");
                }
                if length > limit - out.len() {
                    return Err("unpacked data too long");
                }
                out.extend_from_slice(bits.bytes(length)?);
            }
            1 => {
                let mut lengths = [8u8; 288];
                lengths[144..256].fill(9);
                lengths[256..280].fill(7);
                let literals = Code::new(&lengths)?;
                let distances = Code::new(&[5; 32])?;
                block(&mut bits, &literals, &distances, limit, &mut out)?;
            }
            2 => {
                let (literals, distances) = read_codes(&mut bits)?;
                block(&mut bits, &literals, &distances, limit, &mut out)?;
            }
            _ => return Err("unknown block type"),
        }
        if is_last {
            return Ok((out, bits.rest()));
        }
    }
}

fn read_codes(bits: &mut Bits) -> Result<(Code, Code), &'static str> {
    let literals = bits.take(5)? + 257;
    let total = literals + bits.take(5)? + 1;
    let mut lengths = [0u8; 19];
    for i in 0..bits.take(4)? + 4 {
        lengths[ORDER[i]] = bits.take(3)? as u8;
    }
    let code = Code::new(&lengths)?;
    let mut lengths = Vec::new();
    while lengths.len() < total {
        let (value, count) = match bits.symbol(&code)? {
            16 => {
                let last = *lengths.last().ok_or("nothing to repeat")?;
                (last, 3 + bits.take(2)?)
            }
            17 => (0, 3 + bits.take(3)?),
            18 => (0, 11 + bits.take(7)?),
            length => (length as u8, 1),
        };
        lengths.resize(lengths.len() + count, value);
    }
    if lengths.len() > total || literals > 286 {
        return Err("impossible code lengths");
    }
    Ok((
        Code::new(&lengths[..literals])?,
        Code::new(&lengths[literals..])?,
    ))
}

fn block(
    bits: &mut Bits,
    literals: &Code,
    distances: &Code,
    limit: usize,
    out: &mut Vec<u8>,
) -> Result<(), &'static str> {
    loop {
        let symbol = bits.symbol(literals)?;
        if symbol == 256 {
            return Ok(());
        }
        if symbol < 256 {
            if out.len() == limit {
                return Err("unpacked data too long");
            }
            out.push(symbol as u8);
            continue;
        }
        let (base, extra) = *LENGTHS.get(symbol - 257).ok_or("unknown length")?;
        let length = base as usize + bits.take(extra)?;
        let symbol = bits.symbol(distances)?;
        if symbol > 29 {
            return Err("unknown distance");
        }
        let distance = if symbol < 4 {
            symbol + 1
        } else {
            let extra = symbol as u32 / 2 - 1;
            ((2 + symbol % 2) << extra) + bits.take(extra)? + 1
        };
        if distance > out.len() {
            return Err("copy from before the start");
        }
        if length > limit - out.len() {
            return Err("unpacked data too long");
        }
        let from = out.len() - distance;
        for i in 0..length {
            out.push(out[from + i]);
        }
    }
}

fn adler32(data: &[u8]) -> u32 {
    let mut low = 1u32;
    let mut high = 0u32;
    for byte in data {
        low = (low + *byte as u32) % 65521;
        high = (high + low) % 65521;
    }
    high << 16 | low
}

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for i in 0..256usize {
        let mut value = i as u32;
        for _ in 0..8 {
            value = (value >> 1) ^ ((value & 1) * 0xedb88320);
        }
        table[i] = value;
    }
    let mut out = u32::MAX;
    for byte in data {
        out = (out >> 8) ^ table[((out ^ *byte as u32) & 255) as usize];
    }
    !out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::unhex;

    fn text() -> Vec<u8> {
        let mut out = String::new();
        for i in 0..60 {
            out.push_str(&format!("line {i} of some text, {}\n", i * i * 7919));
        }
        out.into_bytes()
    }

    fn dynamic() -> Vec<u8> {
        unhex(
            "78da6d943b6ede400c84fb9c420748c1f7e3407f80008e5dd8458e9f8db5dc8254ab0145f25bcebcfd7e7f5d707dfcba3e3ffebcaeafd7dfaf9f17fc78fbff19db674fcc5ba1a6309adb2d712f4272bc2569129239c8ad69d7d2d3f5d6ac69140ab1ebbc4f1201bcfb45d3142c708f994d3341e1bd1dc2c3e250503a95d4c0acca0e06518079f7c4ce069983714f8b038f2a21ed3d7100f2402f423810013959d5764844119ad5b763223575ad9973c20fd7ba03783a8442451d154b1279d58e230a5ee2ee4b9d956024ea9e993a2b514396bd2f755692925caca8b35256a653db59a93be5e9db5919ad4b3c338fa332cda87d199e9c51ac7898cd10b0387367150809f546dc5985117bbd2f77560ba370dd067756e900e7aeb8b3422063a8a3641f7208625d34c774032b941d38471e80889797041ee3a280094e33214679588613392db1ec2fc38a624254c921d38bdf7fdf7bcb30a301ebc92b19d46cf9c92aea6450f3759e705272500b12e5ca5719d41290b59259e131488b9ae2088a35379fea4e8d5090b27a2b8f2059c6919a5c3b3562488c13f13ae45439d4746498047316731d21a6be62ac5e4c478a99addfd77beb88b1ef1759d7f20f0301048a",
        )
    }

    #[test]
    fn every_kind_of_block() {
        let mut stored = vec![1, 0, 0, 0, 0];
        stored[1..3].copy_from_slice(&(text().len() as u16).to_le_bytes());
        stored[3..5].copy_from_slice(&(!(text().len() as u16)).to_le_bytes());
        stored.extend_from_slice(&text());
        stored.extend_from_slice(b"after");
        assert_eq!(inflate(&stored, 1 << 16), Ok((text(), &b"after"[..])));

        let fixed = unhex("4b4c44054900");
        assert_eq!(
            inflate(&fixed, 99),
            Ok((b"aaaaaaaaaaaaaaaab".to_vec(), &[][..]))
        );

        assert_eq!(zlib(&dynamic(), 1 << 16), Ok(text()));
    }

    #[test]
    fn encodings_of_a_body() {
        let gzip = unhex("1f8b08000000000002ffcb48cdc9c957c84090008088f9e511000000");
        let twice = [&gzip[..], &gzip[..], b"junk"].concat();
        let named = [
            &[0x1f, 0x8b, 8, 30, 0, 0, 0, 0, 0, 0, 1, 0, 9][..],
            b"a\0b\0cc",
            &gzip[10..],
        ]
        .concat();
        let raw = &dynamic()[2..];
        for (encoding, body, expected) in [
            ("gzip", &gzip[..], &b"hello hello hello"[..]),
            ("x-gzip", &named, b"hello hello hello"),
            ("gzip", &twice, b"hello hello hellohello hello hello"),
            ("deflate", &dynamic(), &text()),
            ("deflate", raw, &text()),
            ("identity", b"as is", b"as is"),
            ("", b"as is", b"as is"),
            ("gzip", b"", b""),
        ] {
            assert_eq!(
                unpack(encoding, body.to_vec(), 1 << 16),
                Ok(expected.to_vec())
            );
        }
        assert!(unpack("zstd", b"x".to_vec(), 99).is_err());
        assert!(unpack("gzip", b"hello".to_vec(), 99).is_err());
        for i in 10..gzip.len() {
            let mut changed = gzip.clone();
            changed[i] ^= 1;
            assert!(unpack("gzip", changed, 99).is_err());
        }
    }

    #[test]
    fn damage_is_noticed() {
        let good = dynamic();
        for length in 0..good.len() {
            assert!(zlib(&good[..length], 1 << 16).is_err());
        }
        for i in 0..good.len() {
            for bit in 0..8 {
                let mut changed = good.clone();
                changed[i] ^= 1 << bit;
                let is_filler = i == good.len() - 5;
                assert!(is_filler || zlib(&changed, 1 << 16) != Ok(text()));
            }
        }
    }

    #[test]
    fn output_has_a_limit() {
        let size = text().len();
        assert!(zlib(&dynamic(), size).is_ok());
        assert!(zlib(&dynamic(), size - 1).is_err());
        let stored = [1, 2, 0, 253, 255, 7, 7];
        assert!(inflate(&stored, 2).is_ok());
        assert!(inflate(&stored, 1).is_err());
        let literals = [0x4b, 0x4c, 0x4a, 0x06, 0];
        assert_eq!(inflate(&literals, 3), Ok((b"abc".to_vec(), &[][..])));
        assert!(inflate(&literals, 2).is_err());
        let gzip = unhex("1f8b08000000000002ffcb48cdc9c957c84090008088f9e511000000");
        assert!(unpack("gzip", [&gzip[..], &gzip[..]].concat(), 33).is_err());
    }
}
