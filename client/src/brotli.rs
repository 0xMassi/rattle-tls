use Change::*;

use crate::dictionary::DICTIONARY;
use crate::inflate::{Bits, Code};

const LITERAL_CONTEXTS: usize = 64;
const DISTANCE_CONTEXTS: usize = 4;
const ORDER: [usize; 18] = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const WORD_BITS: [u32; 25] = [
    0, 0, 0, 0, 10, 10, 11, 11, 10, 10, 10, 10, 10, 9, 9, 8, 7, 7, 8, 7, 7, 6, 6, 5, 5,
];
const COUNTS: [(usize, u32); 26] = [
    (1, 2),
    (5, 2),
    (9, 2),
    (13, 2),
    (17, 3),
    (25, 3),
    (33, 3),
    (41, 3),
    (49, 4),
    (65, 4),
    (81, 4),
    (97, 4),
    (113, 5),
    (145, 5),
    (177, 5),
    (209, 5),
    (241, 6),
    (305, 6),
    (369, 7),
    (497, 8),
    (753, 9),
    (1265, 10),
    (2289, 11),
    (4337, 12),
    (8433, 13),
    (16625, 24),
];
const INSERTS: [(usize, u32); 24] = [
    (0, 0),
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 1),
    (8, 1),
    (10, 2),
    (14, 2),
    (18, 3),
    (26, 3),
    (34, 4),
    (50, 4),
    (66, 5),
    (98, 5),
    (130, 6),
    (194, 7),
    (322, 8),
    (578, 9),
    (1090, 10),
    (2114, 12),
    (6210, 14),
    (22594, 24),
];
const COPIES: [(usize, u32); 24] = [
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 1),
    (12, 1),
    (14, 2),
    (18, 2),
    (22, 3),
    (30, 3),
    (38, 4),
    (54, 4),
    (70, 5),
    (102, 5),
    (134, 6),
    (198, 7),
    (326, 8),
    (582, 9),
    (1094, 10),
    (2118, 24),
];
const CELLS: [(usize, usize); 11] = [
    (0, 0),
    (0, 8),
    (0, 0),
    (0, 8),
    (8, 0),
    (8, 8),
    (0, 16),
    (16, 0),
    (8, 16),
    (16, 8),
    (16, 16),
];
const NEAR: [(usize, isize); 16] = [
    (0, 0),
    (1, 0),
    (2, 0),
    (3, 0),
    (0, -1),
    (0, 1),
    (0, -2),
    (0, 2),
    (0, -3),
    (0, 3),
    (1, -1),
    (1, 1),
    (1, -2),
    (1, 2),
    (1, -3),
    (1, 3),
];
const UTF8_LAST: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    8, 12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12, 44, 44, 44, 44, 44, 44, 44, 44,
    44, 44, 32, 32, 24, 40, 28, 12, 12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48,
    52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12, 12, 56, 60, 60, 60, 56, 60, 60,
    60, 56, 60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12, 0,
    0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
    0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
    2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
    2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
];
const UTF8_BEFORE: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1,
    1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1,
    1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 1, 1, 1, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
];

#[derive(Clone, Copy)]
enum Change {
    Keep,
    DropFirst(usize),
    DropLast(usize),
    RaiseFirst,
    RaiseAll,
}

const CHANGES: [(&[u8], Change, &[u8]); 121] = [
    (b"", Keep, b""),
    (b"", Keep, b" "),
    (b" ", Keep, b" "),
    (b"", DropFirst(1), b""),
    (b"", RaiseFirst, b" "),
    (b"", Keep, b" the "),
    (b" ", Keep, b""),
    (b"s ", Keep, b" "),
    (b"", Keep, b" of "),
    (b"", RaiseFirst, b""),
    (b"", Keep, b" and "),
    (b"", DropFirst(2), b""),
    (b"", DropLast(1), b""),
    (b", ", Keep, b" "),
    (b"", Keep, b", "),
    (b" ", RaiseFirst, b" "),
    (b"", Keep, b" in "),
    (b"", Keep, b" to "),
    (b"e ", Keep, b" "),
    (b"", Keep, b"\""),
    (b"", Keep, b"."),
    (b"", Keep, b"\">"),
    (b"", Keep, b"\n"),
    (b"", DropLast(3), b""),
    (b"", Keep, b"]"),
    (b"", Keep, b" for "),
    (b"", DropFirst(3), b""),
    (b"", DropLast(2), b""),
    (b"", Keep, b" a "),
    (b"", Keep, b" that "),
    (b" ", RaiseFirst, b""),
    (b"", Keep, b". "),
    (b".", Keep, b""),
    (b" ", Keep, b", "),
    (b"", DropFirst(4), b""),
    (b"", Keep, b" with "),
    (b"", Keep, b"'"),
    (b"", Keep, b" from "),
    (b"", Keep, b" by "),
    (b"", DropFirst(5), b""),
    (b"", DropFirst(6), b""),
    (b" the ", Keep, b""),
    (b"", DropLast(4), b""),
    (b"", Keep, b". The "),
    (b"", RaiseAll, b""),
    (b"", Keep, b" on "),
    (b"", Keep, b" as "),
    (b"", Keep, b" is "),
    (b"", DropLast(7), b""),
    (b"", DropLast(1), b"ing "),
    (b"", Keep, b"\n\t"),
    (b"", Keep, b":"),
    (b" ", Keep, b". "),
    (b"", Keep, b"ed "),
    (b"", DropFirst(9), b""),
    (b"", DropFirst(7), b""),
    (b"", DropLast(6), b""),
    (b"", Keep, b"("),
    (b"", RaiseFirst, b", "),
    (b"", DropLast(8), b""),
    (b"", Keep, b" at "),
    (b"", Keep, b"ly "),
    (b" the ", Keep, b" of "),
    (b"", DropLast(5), b""),
    (b"", DropLast(9), b""),
    (b" ", RaiseFirst, b", "),
    (b"", RaiseFirst, b"\""),
    (b".", Keep, b"("),
    (b"", RaiseAll, b" "),
    (b"", RaiseFirst, b"\">"),
    (b"", Keep, b"=\""),
    (b" ", Keep, b"."),
    (b".com/", Keep, b""),
    (b" the ", Keep, b" of the "),
    (b"", RaiseFirst, b"'"),
    (b"", Keep, b". This "),
    (b"", Keep, b","),
    (b".", Keep, b" "),
    (b"", RaiseFirst, b"("),
    (b"", RaiseFirst, b"."),
    (b"", Keep, b" not "),
    (b" ", Keep, b"=\""),
    (b"", Keep, b"er "),
    (b" ", RaiseAll, b" "),
    (b"", Keep, b"al "),
    (b" ", RaiseAll, b""),
    (b"", Keep, b"='"),
    (b"", RaiseAll, b"\""),
    (b"", RaiseFirst, b". "),
    (b" ", Keep, b"("),
    (b"", Keep, b"ful "),
    (b" ", RaiseFirst, b". "),
    (b"", Keep, b"ive "),
    (b"", Keep, b"less "),
    (b"", RaiseAll, b"'"),
    (b"", Keep, b"est "),
    (b" ", RaiseFirst, b"."),
    (b"", RaiseAll, b"\">"),
    (b" ", Keep, b"='"),
    (b"", RaiseFirst, b","),
    (b"", Keep, b"ize "),
    (b"", RaiseAll, b"."),
    (b"\xc2\xa0", Keep, b""),
    (b" ", Keep, b","),
    (b"", RaiseFirst, b"=\""),
    (b"", RaiseAll, b"=\""),
    (b"", Keep, b"ous "),
    (b"", RaiseAll, b", "),
    (b"", RaiseFirst, b"='"),
    (b" ", RaiseFirst, b","),
    (b" ", RaiseAll, b"=\""),
    (b" ", RaiseAll, b", "),
    (b"", RaiseAll, b","),
    (b"", RaiseAll, b"("),
    (b"", RaiseAll, b". "),
    (b" ", RaiseAll, b"."),
    (b"", RaiseAll, b"='"),
    (b" ", RaiseAll, b". "),
    (b" ", RaiseFirst, b"=\""),
    (b" ", RaiseAll, b"='"),
    (b" ", RaiseFirst, b"='"),
];

pub fn unbrotli(data: &[u8], limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut bits = Bits::new(data);
    let window = read_window(&mut bits)?;
    let mut last = [4usize, 11, 15, 16];
    let mut out = Vec::new();
    loop {
        let is_last = bits.take(1)? == 1;
        if is_last && bits.take(1)? == 1 {
            break;
        }
        let nibbles = bits.take(2)? as u32 + 4;
        if nibbles == 7 {
            if bits.take(1)? != 0 {
                return Err("damaged brotli header");
            }
            let width = bits.take(2)? as u32;
            let mut length = 0;
            if width > 0 {
                length = bits.take(8 * width)? + 1;
                if width > 1 && length <= 1 << (8 * (width - 1)) {
                    return Err("damaged brotli header");
                }
            }
            bits.align()?;
            bits.bytes(length)?;
            if is_last {
                break;
            }
            continue;
        }
        let length = bits.take(4 * nibbles)? + 1;
        if nibbles > 4 && length <= 1 << (4 * (nibbles - 1)) {
            return Err("damaged brotli header");
        }
        if length > limit - out.len() {
            return Err("unpacked data too long");
        }
        if !is_last && bits.take(1)? == 1 {
            bits.align()?;
            out.extend_from_slice(bits.bytes(length)?);
            continue;
        }
        let end = out.len() + length;
        read_block(&mut bits, window, end, &mut last, &mut out)?;
        if is_last {
            break;
        }
    }
    bits.align()?;
    Ok(out)
}

fn read_window(bits: &mut Bits) -> Result<usize, &'static str> {
    let mut width = 16;
    if bits.take(1)? == 1 {
        width = match bits.take(3)? {
            0 => match bits.take(3)? {
                0 => 17,
                1 => return Err("unsupported brotli window"),
                more => 8 + more,
            },
            more => 17 + more,
        };
    }
    Ok((1 << width) - 16)
}

struct Kinds {
    count: usize,
    codes: Option<(Code, Code)>,
    current: usize,
    previous: usize,
    left: usize,
}

impl Kinds {
    fn read(bits: &mut Bits) -> Result<Kinds, &'static str> {
        let count = read_count(bits)?;
        let mut codes = None;
        let mut left = usize::MAX;
        if count > 1 {
            let kinds = read_code(bits, count + 2)?;
            let lengths = read_code(bits, COUNTS.len())?;
            left = read_length(bits, &lengths)?;
            codes = Some((kinds, lengths));
        }
        Ok(Kinds {
            count,
            codes,
            current: 0,
            previous: 1,
            left,
        })
    }

    fn step(&mut self, bits: &mut Bits) -> Result<(), &'static str> {
        if self.left == 0 {
            if let Some((kinds, lengths)) = &self.codes {
                let next = match bits.symbol(kinds)? {
                    0 => self.previous,
                    1 => (self.current + 1) % self.count,
                    symbol => symbol - 2,
                };
                self.previous = self.current;
                self.current = next;
                self.left = read_length(bits, lengths)?;
            }
        }
        self.left -= 1;
        Ok(())
    }
}

fn read_length(bits: &mut Bits, code: &Code) -> Result<usize, &'static str> {
    let (base, extra) = COUNTS[bits.symbol(code)?];
    Ok(base + bits.take(extra)?)
}

fn read_count(bits: &mut Bits) -> Result<usize, &'static str> {
    if bits.take(1)? == 0 {
        return Ok(1);
    }
    let width = bits.take(3)? as u32;
    Ok(1 + (1 << width) + bits.take(width)?)
}

fn read_code(bits: &mut Bits, size: usize) -> Result<Code, &'static str> {
    let skipped = bits.take(2)?;
    if skipped == 1 {
        return read_short_code(bits, size);
    }
    let mut lengths = [0u8; 18];
    let mut space = 32;
    let mut used = 0;
    let mut only = 0;
    for place in skipped..ORDER.len() {
        let length = read_code_length(bits)?;
        if length > 0 {
            lengths[ORDER[place]] = length;
            space -= 32 >> length;
            used += 1;
            only = ORDER[place];
        }
        if space <= 0 {
            break;
        }
    }
    let code = if used == 1 {
        Code::only(only)
    } else if space == 0 {
        Code::new(&lengths)?
    } else {
        return Err("impossible code lengths");
    };

    let mut lengths: Vec<u8> = Vec::new();
    let mut space = 1 << 15;
    let mut previous = 8u8;
    let mut repeated = (0, 0);
    while lengths.len() < size && space > 0 {
        let symbol = bits.symbol(&code)?;
        if symbol < 16 {
            lengths.push(symbol as u8);
            if symbol > 0 {
                previous = symbol as u8;
                space -= (1 << 15) >> symbol;
            }
            repeated = (0, 0);
            continue;
        }
        let width = symbol as u32 - 14;
        let before = if repeated.0 == symbol { repeated.1 } else { 0 };
        let mut total = bits.take(width)? + 3;
        if before > 0 {
            total += (before - 2) << width;
        }
        repeated = (symbol, total);
        let added = total - before;
        if added > size - lengths.len() {
            return Err("impossible code lengths");
        }
        let value = if symbol == 16 { previous } else { 0 };
        if value > 0 {
            space -= added as isize * ((1 << 15) >> value);
        }
        lengths.resize(lengths.len() + added, value);
    }
    if space != 0 {
        return Err("impossible code lengths");
    }
    Code::new(&lengths)
}

fn read_code_length(bits: &mut Bits) -> Result<u8, &'static str> {
    Ok(match bits.take(2)? {
        0 => 0,
        1 => 4,
        2 => 3,
        _ => {
            if bits.take(1)? == 0 {
                2
            } else if bits.take(1)? == 0 {
                1
            } else {
                5
            }
        }
    })
}

fn read_short_code(bits: &mut Bits, size: usize) -> Result<Code, &'static str> {
    let count = bits.take(2)? + 1;
    let width = usize::BITS - (size - 1).leading_zeros();
    let mut symbols = [0usize; 4];
    for i in 0..count {
        let symbol = bits.take(width)?;
        if symbol >= size || symbols[..i].contains(&symbol) {
            return Err("impossible code");
        }
        symbols[i] = symbol;
    }
    let depths: &[u8] = match count {
        1 => return Ok(Code::only(symbols[0])),
        2 => &[1, 1],
        3 => &[1, 2, 2],
        _ if bits.take(1)? == 0 => &[2, 2, 2, 2],
        _ => &[1, 2, 3, 3],
    };
    let mut lengths = vec![0u8; size];
    for i in 0..count {
        lengths[symbols[i]] = depths[i];
    }
    Code::new(&lengths)
}

fn read_map(bits: &mut Bits, size: usize) -> Result<(Vec<usize>, usize), &'static str> {
    let trees = read_count(bits)?;
    let mut map = Vec::new();
    if trees == 1 {
        map.resize(size, 0);
        return Ok((map, trees));
    }
    let most = if bits.take(1)? == 1 {
        bits.take(4)? + 1
    } else {
        0
    };
    let code = read_code(bits, trees + most)?;
    while map.len() < size {
        let symbol = bits.symbol(&code)?;
        if symbol == 0 || symbol > most {
            map.push(symbol.saturating_sub(most));
            continue;
        }
        let count = (1 << symbol) + bits.take(symbol as u32)?;
        if count > size - map.len() {
            return Err("context map too long");
        }
        map.resize(map.len() + count, 0);
    }
    if bits.take(1)? == 1 {
        let mut recent = [0usize; 256];
        for i in 0..256usize {
            recent[i] = i;
        }
        for entry in &mut map {
            let at = *entry;
            let value = recent[at];
            recent.copy_within(0..at, 1);
            recent[0] = value;
            *entry = value;
        }
    }
    Ok((map, trees))
}

fn read_codes(bits: &mut Bits, count: usize, size: usize) -> Result<Vec<Code>, &'static str> {
    let mut codes = Vec::new();
    for _ in 0..count {
        codes.push(read_code(bits, size)?);
    }
    Ok(codes)
}

fn read_block(
    bits: &mut Bits,
    window: usize,
    end: usize,
    last: &mut [usize; 4],
    out: &mut Vec<u8>,
) -> Result<(), &'static str> {
    let mut literals = Kinds::read(bits)?;
    let mut commands = Kinds::read(bits)?;
    let mut distances = Kinds::read(bits)?;
    let postfix = bits.take(2)? as u32;
    let direct = bits.take(4)? << postfix;
    let mut modes = Vec::new();
    for _ in 0..literals.count {
        modes.push(bits.take(2)?);
    }
    let (literal_map, count) = read_map(bits, LITERAL_CONTEXTS * literals.count)?;
    let (distance_map, distance_count) = read_map(bits, DISTANCE_CONTEXTS * distances.count)?;
    let literal_codes = read_codes(bits, count, 256)?;
    let command_codes = read_codes(bits, commands.count, 704)?;
    let distance_codes = read_codes(bits, distance_count, 16 + direct + (48 << postfix))?;

    while out.len() < end {
        commands.step(bits)?;
        let symbol = bits.symbol(&command_codes[commands.current])?;
        let (insert, copy) = CELLS[symbol >> 6];
        let (base, extra) = INSERTS[insert + (symbol >> 3 & 7)];
        let count = base + bits.take(extra)?;
        let (base, extra) = COPIES[copy + (symbol & 7)];
        let length = base + bits.take(extra)?;

        if count > end - out.len() {
            return Err("literals past the end of the block");
        }
        for _ in 0..count {
            literals.step(bits)?;
            let context = literal_context(modes[literals.current], out);
            let tree = literal_map[LITERAL_CONTEXTS * literals.current + context];
            out.push(bits.symbol(&literal_codes[tree])? as u8);
        }
        if out.len() == end {
            return Ok(());
        }

        let mut symbol = if symbol < 128 { Some(0) } else { None };
        if symbol.is_none() {
            distances.step(bits)?;
            let context = (length - 2).min(3);
            let tree = distance_map[DISTANCE_CONTEXTS * distances.current + context];
            symbol = Some(bits.symbol(&distance_codes[tree])?);
        }
        let symbol = symbol.unwrap_or(0);
        let distance = if symbol < 16 {
            let (index, change) = NEAR[symbol];
            let distance = last[index] as isize + change;
            if distance <= 0 {
                return Err("copy from an impossible distance");
            }
            distance as usize
        } else if symbol < 16 + direct {
            symbol - 15
        } else {
            let rest = symbol - direct - 16;
            let high = rest >> postfix;
            let low = rest & ((1 << postfix) - 1);
            let extra = 1 + (rest >> (postfix + 1)) as u32;
            let offset = ((2 + (high & 1)) << extra) - 4 + bits.take(extra)?;
            (offset << postfix) + low + direct + 1
        };

        let reach = out.len().min(window);
        if distance > reach {
            push_word(distance - reach - 1, length, out)?;
            if out.len() > end {
                return Err("word past the end of the block");
            }
            continue;
        }
        if symbol != 0 {
            *last = [distance, last[0], last[1], last[2]];
        }
        if length > end - out.len() {
            return Err("copy past the end of the block");
        }
        let from = out.len() - distance;
        for i in 0..length {
            out.push(out[from + i]);
        }
    }
    Ok(())
}

fn literal_context(mode: usize, out: &[u8]) -> usize {
    let last = if out.is_empty() {
        0
    } else {
        out[out.len() - 1]
    };
    let before = if out.len() < 2 { 0 } else { out[out.len() - 2] };
    match mode {
        0 => last as usize & 63,
        1 => last as usize >> 2,
        2 => (UTF8_LAST[last as usize] | UTF8_BEFORE[before as usize]) as usize,
        _ => magnitude(last) << 3 | magnitude(before),
    }
}

fn magnitude(byte: u8) -> usize {
    match byte {
        0 => 0,
        1..=15 => 1,
        16..=63 => 2,
        64..=127 => 3,
        128..=191 => 4,
        192..=239 => 5,
        240..=254 => 6,
        255 => 7,
    }
}

fn push_word(index: usize, length: usize, out: &mut Vec<u8>) -> Result<(), &'static str> {
    if length < 4 || length >= WORD_BITS.len() {
        return Err("no words of that length");
    }
    let mut at = 0;
    for size in 4..length {
        at += size << WORD_BITS[size];
    }
    let width = WORD_BITS[length];
    at += length * (index & ((1 << width) - 1));
    let (before, change, after) = *CHANGES
        .get(index >> width)
        .ok_or("copy from before the start")?;
    let mut word = DICTIONARY[at..at + length].to_vec();
    match change {
        Keep => {}
        DropFirst(count) => word = word[count.min(length)..].to_vec(),
        DropLast(count) => word.truncate(length.saturating_sub(count)),
        RaiseFirst => {
            raise(&mut word);
        }
        RaiseAll => {
            let mut at = 0;
            while at < length {
                at += raise(&mut word[at..]);
            }
        }
    }
    out.extend_from_slice(before);
    out.extend_from_slice(&word);
    out.extend_from_slice(after);
    Ok(())
}

fn raise(word: &mut [u8]) -> usize {
    if word[0] < 0xc0 {
        if word[0] >= b'a' && word[0] <= b'z' {
            word[0] ^= 32;
        }
        1
    } else if word[0] < 0xe0 {
        if word.len() > 1 {
            word[1] ^= 32;
        }
        2
    } else {
        if word.len() > 2 {
            word[2] ^= 5;
        }
        3
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::{Sha256, digest};
    use crate::testing::{hex, unhex};

    #[test]
    fn every_change_to_a_word() {
        let mut all = Sha256::new();
        for length in 4..25usize {
            for change in 0..121usize {
                for word in [0, (1 << WORD_BITS[length]) - 1] {
                    let mut out = Vec::new();
                    push_word(change << WORD_BITS[length] | word, length, &mut out).unwrap();
                    all.update(&out);
                }
            }
        }
        assert_eq!(
            hex(&all.finish()),
            "ec11597d069c8f7bf2b8b16d7b7434900a3a040b011b1d241e5e505bd06fa1e7"
        );
        assert_eq!(
            hex(&digest(DICTIONARY)),
            "20e42eb1b511c21806d4d227d07e5dd06877d8ce7b3a817f378f313653f35c70"
        );
        assert!(push_word(121 << 10, 4, &mut Vec::new()).is_err());
        assert!(push_word(0, 3, &mut Vec::new()).is_err());
        assert!(push_word(0, 25, &mut Vec::new()).is_err());
    }

    fn samples() -> [(Vec<u8>, Vec<u8>); 2] {
        let sentence = "Time is of the essence, said the international government. Пример: the information was available, and the difference between the two was the development of the language.\n";
        let mut bytes: Vec<u8> = (0..200).collect();
        bytes.extend_from_slice(&b"ab".repeat(400));
        [
            (
                unhex(
                    "e22b0094e3c08d75e39395a9b156d03103d4616f747712e46d4e2707ecdf41a3e689fe1d28510dea64a9980b86c21e28922f7b7a26a69f76286ddf5954edae86b3ba2c67e641022f64e1ee0c12b6ad8a7c155c",
                ),
                sentence.repeat(2).into_bytes(),
            ),
            (
                unhex(
                    "1be7030064c06e959795e48507c834c4974213fc8c80c010280c8e40ce8f01209c5e43a131581c9e40249129541a9dc164b1395c1e5f2014892552995ca154a9355a9dde6034992d569bdde174b93d5e9f3f100c8523d1583c914c01e94c3697975f5058545c525a565e5159555d535b57dfd0d8d4dcd2dad6ded1d9d5ddd3dbd73f3038343c323a363e3139353d333b37bfb0b8b4bcb2bab6beb1b9b5bdb3bbb77f7078747c727a767e7179757d737b77fff0f8f4fcf2faf6fef1f9f5fdf3fbf70fa48100",
                ),
                bytes,
            ),
        ]
    }

    #[test]
    fn official_encoder_is_understood() {
        for (packed, plain) in samples() {
            assert_eq!(unbrotli(&packed, plain.len()), Ok(plain.clone()));
            assert!(unbrotli(&packed, plain.len() - 1).is_err());
            for length in 0..packed.len() {
                assert!(unbrotli(&packed[..length], 1 << 16).is_err());
            }
        }
        assert_eq!(unbrotli(&[6], 0), Ok(Vec::new()));
    }

    #[test]
    fn damage_never_panics() {
        for (packed, _) in samples() {
            for i in 0..packed.len() {
                for flip in 1..=255u8 {
                    let mut damaged = packed.clone();
                    damaged[i] ^= flip;
                    let _ = unbrotli(&damaged, 1 << 16);
                }
            }
        }
    }
}
