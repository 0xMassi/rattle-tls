const MAX_WINDOW: usize = 1 << 23;
const MAX_BLOCK: usize = 1 << 17;
const CUT: &str = "zstd: cut short";

const RUN_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const MATCH_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
const RUN_COUNTS: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
const OFFSET_COUNTS: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];
const MATCH_COUNTS: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

struct Forward<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Forward<'a> {
    fn take(&mut self, count: u32) -> Result<usize, &'static str> {
        let mut out = 0usize;
        for i in 0..count {
            let byte = *self.data.get(self.at / 8).ok_or(CUT)?;
            out |= ((byte >> (self.at % 8)) as usize & 1) << i;
            self.at += 1;
        }
        Ok(out)
    }
}

struct Backward<'a> {
    data: &'a [u8],
    left: isize,
}

impl<'a> Backward<'a> {
    fn new(data: &'a [u8]) -> Result<Backward<'a>, &'static str> {
        match data.last() {
            Some(last) if *last != 0 => Ok(Backward {
                data,
                left: data.len() as isize * 8 - last.leading_zeros() as isize - 1,
            }),
            _ => Err("zstd: bit stream without an end"),
        }
    }

    fn peek(&self, count: u32) -> usize {
        let start = self.left - count as isize;
        let low = start.div_euclid(8);
        let mut value = 0u64;
        for i in 0..8isize {
            let index = low + i;
            if index >= 0 && (index as usize) < self.data.len() {
                value |= (self.data[index as usize] as u64) << (8 * i);
            }
        }
        ((value >> start.rem_euclid(8)) & ((1u64 << count) - 1)) as usize
    }

    fn take(&mut self, count: u32) -> usize {
        let out = self.peek(count);
        self.left -= count as isize;
        out
    }
}

#[derive(Clone, Copy)]
struct Cell {
    symbol: u8,
    bits: u8,
    base: u16,
}

struct Table {
    cells: Vec<Cell>,
    log: u32,
}

impl Table {
    fn read(bits: &mut Forward, max_log: u32, max_symbol: usize) -> Result<Table, &'static str> {
        let log = bits.take(4)? as u32 + 5;
        if log > max_log {
            return Err("zstd: table too fine");
        }
        let mut remaining = 1i32 << log;
        let mut counts: Vec<i16> = Vec::new();
        while remaining > 0 {
            let width = 32 - (remaining as u32 + 1).leading_zeros();
            let lower = (1usize << (width - 1)) - 1;
            let threshold = (1usize << width) - 2 - remaining as usize;
            let mut value = bits.take(width - 1)?;
            if value >= threshold {
                value |= bits.take(1)? << (width - 1);
                if value > lower {
                    value -= threshold;
                }
            }
            let count = value as i32 - 1;
            remaining -= count.abs();
            counts.push(count as i16);
            while count == 0 {
                let repeat = bits.take(2)?;
                counts.resize(counts.len() + repeat, 0);
                if repeat != 3 {
                    break;
                }
            }
            if counts.len() > max_symbol + 1 {
                return Err("zstd: table with too many symbols");
            }
        }
        if remaining != 0 {
            return Err("zstd: table does not add up");
        }
        bits.at = bits.at.div_ceil(8) * 8;
        Table::new(&counts, log)
    }

    fn new(counts: &[i16], log: u32) -> Result<Table, &'static str> {
        let size = 1usize << log;
        let mut cells = vec![
            Cell {
                symbol: 0,
                bits: 0,
                base: 0,
            };
            size
        ];
        let mut high = size;
        let mut next = vec![0u16; counts.len()];
        for symbol in 0..counts.len() {
            if counts[symbol] == -1 {
                high -= 1;
                cells[high].symbol = symbol as u8;
                next[symbol] = 1;
            } else {
                next[symbol] = counts[symbol] as u16;
            }
        }
        let step = (size >> 1) + (size >> 3) + 3;
        let mut at = 0usize;
        for symbol in 0..counts.len() {
            for _ in 0..counts[symbol].max(0) {
                cells[at].symbol = symbol as u8;
                at = (at + step) & (size - 1);
                while at >= high {
                    at = (at + step) & (size - 1);
                }
            }
        }
        if at != 0 {
            return Err("zstd: table does not add up");
        }
        for cell in cells.iter_mut() {
            let seen = next[cell.symbol as usize];
            next[cell.symbol as usize] += 1;
            let bits = log - (15 - seen.leading_zeros());
            cell.bits = bits as u8;
            cell.base = (((seen as usize) << bits) - size) as u16;
        }
        Ok(Table { cells, log })
    }

    fn only(symbol: u8) -> Table {
        Table {
            cells: vec![Cell {
                symbol,
                bits: 0,
                base: 0,
            }],
            log: 0,
        }
    }

    fn step(&self, state: &mut usize, bits: &mut Backward) {
        let cell = self.cells[*state];
        *state = cell.base as usize + bits.take(cell.bits as u32);
    }
}

struct Tree {
    cells: Vec<(u8, u8)>,
    log: u32,
}

impl Tree {
    fn read(data: &[u8]) -> Result<(Tree, usize), &'static str> {
        let header = *data.first().ok_or(CUT)? as usize;
        let mut weights: Vec<u8> = Vec::new();
        let used;
        if header < 128 {
            used = 1 + header;
            let packed = data.get(1..used).ok_or(CUT)?;
            let mut forward = Forward {
                data: packed,
                at: 0,
            };
            let table = Table::read(&mut forward, 6, 12)?;
            let mut bits = Backward::new(packed.get(forward.at / 8..).ok_or(CUT)?)?;
            let mut states = [bits.take(table.log), bits.take(table.log)];
            let mut turn = 0usize;
            while bits.left >= 0 {
                if weights.len() > 254 {
                    return Err("zstd: too many weights");
                }
                weights.push(table.cells[states[turn]].symbol);
                table.step(&mut states[turn], &mut bits);
                turn ^= 1;
            }
            weights.push(table.cells[states[turn]].symbol);
        } else {
            let count = header - 127;
            used = 1 + count.div_ceil(2);
            let packed = data.get(1..used).ok_or(CUT)?;
            for i in 0..count {
                weights.push(packed[i / 2] >> (4 - 4 * (i % 2)) & 15);
            }
        }

        let mut sum = 0usize;
        for weight in &weights {
            if *weight > 11 {
                return Err("zstd: weight too large");
            }
            sum += (1usize << *weight) >> 1;
        }
        if sum == 0 {
            return Err("zstd: no weights");
        }
        let log = usize::BITS - sum.leading_zeros();
        let missing = (1usize << log) - sum;
        if log > 11 || !missing.is_power_of_two() {
            return Err("zstd: weights do not add up");
        }
        weights.push(missing.trailing_zeros() as u8 + 1);
        let mut cells = Vec::new();
        for weight in 1..=log as u8 {
            for symbol in 0..weights.len() {
                if weights[symbol] == weight {
                    let span = 1usize << (weight - 1);
                    cells.resize(cells.len() + span, (symbol as u8, log as u8 + 1 - weight));
                }
            }
        }
        Ok((Tree { cells, log }, used))
    }

    fn unpack(&self, data: &[u8], count: usize, out: &mut Vec<u8>) -> Result<(), &'static str> {
        let mut bits = Backward::new(data)?;
        for _ in 0..count {
            let (symbol, length) = self.cells[bits.peek(self.log)];
            bits.left -= length as isize;
            out.push(symbol);
        }
        if bits.left != 0 {
            return Err("zstd: literals do not fill their stream");
        }
        Ok(())
    }
}

struct Frame {
    tree: Option<Tree>,
    tables: [Option<Table>; 3],
    history: [usize; 3],
    window: usize,
    start: usize,
}

fn little(bytes: &[u8]) -> usize {
    let mut out = 0usize;
    for i in 0..bytes.len() {
        out |= (bytes[i] as usize) << (8 * i);
    }
    out
}

fn take<'a>(rest: &mut &'a [u8], count: usize) -> Result<&'a [u8], &'static str> {
    if count > rest.len() {
        return Err(CUT);
    }
    let (taken, after) = rest.split_at(count);
    *rest = after;
    Ok(taken)
}

const PRIMES: [u64; 5] = [
    11400714785074694791,
    14029467366897019727,
    1609587929392839161,
    9650029242287828579,
    2870177450012600261,
];

fn round(sum: u64, input: u64) -> u64 {
    sum.wrapping_add(input.wrapping_mul(PRIMES[1]))
        .rotate_left(31)
        .wrapping_mul(PRIMES[0])
}

fn checksum(data: &[u8]) -> u32 {
    let mut rest = data;
    let mut hash = PRIMES[4];
    if data.len() >= 32 {
        let mut sums = [
            PRIMES[0].wrapping_add(PRIMES[1]),
            PRIMES[1],
            0,
            0u64.wrapping_sub(PRIMES[0]),
        ];
        while rest.len() >= 32 {
            for sum in sums.iter_mut() {
                *sum = round(*sum, little(&rest[..8]) as u64);
                rest = &rest[8..];
            }
        }
        hash = sums[0]
            .rotate_left(1)
            .wrapping_add(sums[1].rotate_left(7))
            .wrapping_add(sums[2].rotate_left(12))
            .wrapping_add(sums[3].rotate_left(18));
        for sum in sums {
            hash = (hash ^ round(0, sum))
                .wrapping_mul(PRIMES[0])
                .wrapping_add(PRIMES[3]);
        }
    }
    hash = hash.wrapping_add(data.len() as u64);
    while rest.len() >= 8 {
        hash = (hash ^ round(0, little(&rest[..8]) as u64))
            .rotate_left(27)
            .wrapping_mul(PRIMES[0])
            .wrapping_add(PRIMES[3]);
        rest = &rest[8..];
    }
    if rest.len() >= 4 {
        hash = (hash ^ (little(&rest[..4]) as u64).wrapping_mul(PRIMES[0]))
            .rotate_left(23)
            .wrapping_mul(PRIMES[1])
            .wrapping_add(PRIMES[2]);
        rest = &rest[4..];
    }
    for byte in rest {
        hash = (hash ^ (*byte as u64).wrapping_mul(PRIMES[4]))
            .rotate_left(11)
            .wrapping_mul(PRIMES[0]);
    }
    hash = (hash ^ hash >> 33).wrapping_mul(PRIMES[1]);
    hash = (hash ^ hash >> 29).wrapping_mul(PRIMES[2]);
    (hash ^ hash >> 32) as u32
}

pub fn unzstd(data: &[u8], limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let mut rest = data;
    if rest.is_empty() {
        return Err(CUT);
    }
    while !rest.is_empty() {
        let magic = little(take(&mut rest, 4)?);
        if magic & 0xffff_fff0 == 0x184d_2a50 {
            let length = little(take(&mut rest, 4)?);
            take(&mut rest, length)?;
            continue;
        }
        if magic != 0xfd2f_b528 {
            return Err("zstd: not a frame");
        }
        let flags = take(&mut rest, 1)?[0];
        if flags & 8 != 0 {
            return Err("zstd: reserved bit set");
        }
        let is_single = flags & 32 != 0;
        let mut window = 0usize;
        if !is_single {
            let described = take(&mut rest, 1)?[0] as usize;
            let base = 1usize << (10 + (described >> 3));
            window = base + base / 8 * (described & 7);
        }
        if little(take(&mut rest, [0, 1, 2, 4][flags as usize & 3])?) != 0 {
            return Err("zstd: needs a dictionary");
        }
        let width = [is_single as usize, 2, 4, 8][flags as usize >> 6];
        let mut length = little(take(&mut rest, width)?);
        if width == 2 {
            length += 256;
        }
        if is_single {
            window = length;
        }
        if window > MAX_WINDOW {
            return Err("zstd: window too large");
        }
        let mut frame = Frame {
            tree: None,
            tables: [None, None, None],
            history: [1, 4, 8],
            window,
            start: out.len(),
        };
        loop {
            let header = little(take(&mut rest, 3)?);
            let size = header >> 3;
            let before = out.len();
            if size > window.min(MAX_BLOCK) {
                return Err("zstd: block too large");
            }
            match header >> 1 & 3 {
                0 => out.extend_from_slice(take(&mut rest, size)?),
                1 => {
                    let byte = take(&mut rest, 1)?[0];
                    out.resize(out.len() + size, byte);
                }
                2 => frame.block(take(&mut rest, size)?, &mut out, limit)?,
                _ => return Err("zstd: wrong block"),
            }
            if out.len() - before > window.min(MAX_BLOCK) {
                return Err("zstd: block too large");
            }
            if out.len() > limit {
                return Err("zstd: too long");
            }
            if header & 1 != 0 {
                break;
            }
        }
        if width > 0 && out.len() - frame.start != length {
            return Err("zstd: wrong length");
        }
        if flags & 4 != 0 && little(take(&mut rest, 4)?) as u32 != checksum(&out[frame.start..]) {
            return Err("zstd: wrong checksum");
        }
    }
    Ok(out)
}

impl Frame {
    fn block(&mut self, data: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<(), &'static str> {
        let mut rest = data;
        let literals = self.literals(&mut rest)?;
        let first = take(&mut rest, 1)?[0] as usize;
        let count = if first < 128 {
            first
        } else if first < 255 {
            (first - 128) * 256 + take(&mut rest, 1)?[0] as usize
        } else {
            little(take(&mut rest, 2)?) + 0x7f00
        };
        if count == 0 {
            if !rest.is_empty() {
                return Err("zstd: bytes after the literals");
            }
            out.extend_from_slice(&literals);
            return Ok(());
        }

        let modes = take(&mut rest, 1)?[0];
        if modes & 3 != 0 {
            return Err("zstd: reserved bits set");
        }
        let fixed: [(&[i16], u32, u32, usize); 3] = [
            (&RUN_COUNTS, 6, 9, 35),
            (&OFFSET_COUNTS, 5, 8, 31),
            (&MATCH_COUNTS, 6, 9, 52),
        ];
        for i in 0..3usize {
            let (counts, log, max_log, max_symbol) = fixed[i];
            match modes >> (6 - 2 * i) & 3 {
                0 => self.tables[i] = Some(Table::new(counts, log)?),
                1 => self.tables[i] = Some(Table::only(take(&mut rest, 1)?[0])),
                2 => {
                    let mut forward = Forward { data: rest, at: 0 };
                    self.tables[i] = Some(Table::read(&mut forward, max_log, max_symbol)?);
                    take(&mut rest, forward.at / 8)?;
                }
                _ => {}
            }
        }
        let [Some(runs), Some(offsets), Some(matches)] = &self.tables else {
            return Err("zstd: table repeated before it was sent");
        };

        let mut run_base = [0usize; 36];
        for code in 1..36usize {
            run_base[code] = run_base[code - 1] + (1 << RUN_BITS[code - 1]);
        }
        let mut match_base = [3usize; 53];
        for code in 1..53usize {
            match_base[code] = match_base[code - 1] + (1 << MATCH_BITS[code - 1]);
        }
        let mut bits = Backward::new(rest)?;
        let mut run_state = bits.take(runs.log);
        let mut offset_state = bits.take(offsets.log);
        let mut match_state = bits.take(matches.log);
        let mut at = 0usize;
        for number in 0..count {
            let offset_code = offsets.cells[offset_state].symbol as u32;
            let match_code = matches.cells[match_state].symbol as usize;
            let run_code = runs.cells[run_state].symbol as usize;
            if offset_code > 31 || match_code > 52 || run_code > 35 {
                return Err("zstd: wrong sequence code");
            }
            let raw = (1usize << offset_code) + bits.take(offset_code);
            let length = match_base[match_code] + bits.take(MATCH_BITS[match_code] as u32);
            let run = run_base[run_code] + bits.take(RUN_BITS[run_code] as u32);
            if number + 1 < count {
                runs.step(&mut run_state, &mut bits);
                matches.step(&mut match_state, &mut bits);
                offsets.step(&mut offset_state, &mut bits);
            }
            if bits.left < 0 {
                return Err(CUT);
            }

            let [newest, middle, oldest] = self.history;
            let choice = if raw > 3 {
                4
            } else {
                raw - 1 + (run == 0) as usize
            };
            let offset = match choice {
                4 => raw - 3,
                0 => newest,
                1 => middle,
                2 => oldest,
                _ => newest - 1,
            };
            self.history = match choice {
                0 => self.history,
                1 => [offset, newest, oldest],
                _ => [offset, newest, middle],
            };
            if at + run > literals.len() {
                return Err("zstd: more literals used than sent");
            }
            out.extend_from_slice(&literals[at..at + run]);
            at += run;
            if offset == 0 || offset > out.len() - self.start || offset > self.window {
                return Err("zstd: match from before the start");
            }
            if out.len() + length > limit {
                return Err("zstd: too long");
            }
            for _ in 0..length {
                out.push(out[out.len() - offset]);
            }
        }
        if bits.left != 0 {
            return Err("zstd: sequences do not fill their stream");
        }
        out.extend_from_slice(&literals[at..]);
        Ok(())
    }

    fn literals(&mut self, rest: &mut &[u8]) -> Result<Vec<u8>, &'static str> {
        let first = *rest.first().ok_or(CUT)? as usize;
        let kind = first & 3;
        let format = first >> 2 & 3;
        let mut out = Vec::new();
        if kind < 2 {
            let width = [1, 2, 1, 3][format];
            let size = little(take(rest, width)?) >> [3, 4, 3, 4][format];
            if size > MAX_BLOCK {
                return Err("zstd: too many literals");
            }
            if kind == 0 {
                out.extend_from_slice(take(rest, size)?);
            } else {
                out.resize(size, take(rest, 1)?[0]);
            }
            return Ok(out);
        }
        let width = [3, 3, 4, 5][format];
        let sizes = little(take(rest, width)?) >> 4;
        let bits = [10, 10, 14, 18][format];
        let size = sizes & ((1 << bits) - 1);
        let mut packed = take(rest, sizes >> bits)?;
        if size > MAX_BLOCK {
            return Err("zstd: too many literals");
        }
        if kind == 2 {
            let (tree, used) = Tree::read(packed)?;
            self.tree = Some(tree);
            take(&mut packed, used)?;
        }
        let Some(tree) = &self.tree else {
            return Err("zstd: tree repeated before it was sent");
        };
        if format == 0 {
            tree.unpack(packed, size, &mut out)?;
            return Ok(out);
        }
        let jumps = take(&mut packed, 6)?;
        let part = size.div_ceil(4);
        if size < 3 * part {
            return Err("zstd: too few literals for four streams");
        }
        for i in 0..3usize {
            let length = little(&jumps[2 * i..2 * i + 2]);
            tree.unpack(take(&mut packed, length)?, part, &mut out)?;
        }
        tree.unpack(packed, size - 3 * part, &mut out)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::digest;
    use crate::testing::{hex, unhex};

    const STREAMS: [(&str, usize, &str); 4] = [
        (
            "28b52ffd6451051d05004209241d90ee3960831108669845033b91080201000000feffdf3f7ef7ffff8f183dde4e97c3dd6c35da4c1683bd5cad90b552a55027538934128540fff174381b4d0673b15428134904f27034180b450271301408034100109fb3fa709fdf947d97077bf99c4ecd47e5b47ebb8f7fb7bf92a2efc3b3977f0745f6392a3fcce9fe31b09dd5b7bbf96edde1f157329ddfe7e82f0300c00c1ec41f3f628a7af5424a95011e33300a",
            1617,
            "bf694e1f3b13310fa816521ddf97d9721290081c5e11c59a0b6607b71b7c64bc",
        ),
        (
            "28b52ffd603830452b004a708c101c402f89079c052a97052ae633e8ed6cfea4165e7693dd6e351c86e1de0d01fb00fb006987aa3c38dc9bf06f3eab74644272cb909b2e5cd628ca85e4920d577d78d857918f774cf9e8c46497a23458ae9871d48bc9261da9f0dc60efa29ff7a8ca81e9882d476db86c519308d7114b3e5af1d9413f05fed971d583d3125d89d05cb1e2a611af259a72a0ba63837f0bfed5930ac72523be1ab1d9a2250da25b463cf560b547877c14f7e6a7158f4d4a72213a63c54b1b46bb9464c271ca8e0ffd2cf6350faa1b969cf462b4464b1634876c39e9c463959e1cf04fd87b1f563b3425c175c88c972e6c16e94a82e986293f3df0afd04f5c708e803208c313a4ae40d8c1da03482798648005ca4530a600b985d50f0823484b61680395060e4a186ec10f9810408001b820a1c28009020888374cf9e9817f857ee23965c353135e8bd464c172c690af269c76a8ca83c3bd09ffe6b34a472624b70cb9e9c2658da25c482ed970d587877d15f978c7948f4e4c76294a83e58a1947bd986cd2910acf0df62efa798faa1c988ed872d486cb163589701db1e4a3159f1df453e09f1d573d382dd19508cd152b6e1af15aa22907aa3b36f8b7e05f3da9705c32e2ab119b2d5ad220ba65c4530f567b74c847716f7e5af1d8a42417a23356bcb461b44b49261ca7ecf8d0cf625ff3a0ba61c9492f466bb4644173c896934e3c56e9c901ff84bdf761b54353125c87cc78e9c26691ae24986e98f2d303ff0afdc473ca86a726bc16a9c982e58c215f4d3863959e1cf04fd87b1f563b3425c175c88c972e6c16e94a82e986293f3df0afd04f3ca76c786ac26b919a2c58ce18f2d584d30e557970b837e1df7c56e9c884e49621375db8ac51940bc9251baefaf0b0af221fef98f2d189c92e4569b05c31e3a817934d3a52e1b9c1de453fef519503d3115b8eda70d9a22611ae23967cb4e2b3837e0afcb3e3aa07a725ba12a1b962c54d235e4b34e54075c706ff16fcab27158e4b467c3562b3454b1a44b78c78eac16a8f0ef928eecd4f2b1e9b94e44274c68a97368c7629c984e3941d1ffa59ec6b1e54372c39e9c5688d962c680ed972d289c72a3d39e09fb0f73eac76684a82eb90192f5dd82cd295045303260410e0433f8b7dcd83ea862527bd18add19205cd215b4e3af158a52707fc13f6de87d50e4d49701d32e3a50b9b45ba9260ba61ca4f0ffc2bf413cf291b9e9af05aa4260b9633867c35e1b443551e1cee4df8379f553a3221b965c84d172e6b14e54272c986ab3e3cecabc8c73ba67c7462b24b511a2c57cc38eac564938e54786eb077d1cf7b54e5c074c496a3365cb6a84984eb88251fadf8eca09f02ffecb8eac16989ae4468ae5871d388d7124d3950ddb1c1bf05ffea4985e392115f8dd86cd19206d12d239e7ab0daa3433e8a7bf3d38ac72625b9109db1e2a50da35d4a32e13865c7877e16fb9a07d50d4b4e7a315aa3250b9a43b69c74e286dfa823c0effe19f32fcd0113409f200061af78fc68ff83fd3fd89fefff60ff07bbcff73fd8df83fdf9fe0ff67fb03f7fff83fd3fd89fef7f60ff07fbf3f93fd8ffa1fdf9fe07fb7fb03fdfff83fd1fcc9fef7fb0f707fbf3fd1fdaffc1fef9fe07fb7fb03fdfffc0fe1feccfed7fb0ff07fbf3fd0feeffc1fe7cff07fb3fb03fdfff60fd1feccff77fb0ff83fdf3fd0ff6ffe0fe7cff06fb3fd83bdfff60ff0ff6cff73fb1ff83fdf9fd0ff67f607f7eff83fa3fd89fefff60ff07f7e7fb3fd8ff83fdf9be0ff67fb07ebeff83fd3fd89fefff60ff07fbe7fb1fda7f83fdf9fe07f67fb03fbfffc1fe9fd89fef7f70ff07fbf3ed1fecff41fdf9fe07fb7fb03fdfffc1fe1fec9fef7fb0df07fbf3fd17ecffe0fe0e79070d66e3a897138f3c797f44947b47bdfc928e957b47bd9c78e4c9fb23a2dc3beae5c4db230fa1a3db15",
            12600,
            "7372d77e449e3feaf9c792b4f71070b513544d39ac620e0beab013da84e3123b",
        ),
        (
            "28b52ffd00184d0000106161010083d3032c",
            5000,
            "c526c6222044dab5674de9c4ac7f4566ebb5e4d8bf9d8ea34c9cc8a7cc3c869c",
        ),
        (
            "28b52ffd2000010000",
            0,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
    ];

    #[test]
    fn official_streams_unpack() {
        for (packed, length, wanted) in STREAMS {
            let out = unzstd(&unhex(packed), 1 << 20).unwrap();
            assert_eq!(out.len(), length);
            assert_eq!(hex(&digest(&out)), wanted);
        }
        let twice = [unhex(STREAMS[2].0), unhex(STREAMS[2].0)].concat();
        assert_eq!(unzstd(&twice, 1 << 20).unwrap().len(), 10000);
        assert_eq!(unzstd(&unhex(STREAMS[2].0), 4999), Err("zstd: too long"));
    }

    #[test]
    fn damaged_streams_are_refused_without_panic() {
        assert!(unzstd(&[], 1 << 20).is_err());
        let packed = unhex(STREAMS[0].0);
        for end in 0..packed.len() {
            assert!(unzstd(&packed[..end], 1 << 20).is_err());
        }
        for at in 0..packed.len() {
            for bit in 0..8u32 {
                let mut damaged = packed.clone();
                damaged[at] ^= 1 << bit;
                let whole = unzstd(&packed, 1 << 20);
                assert!(unzstd(&damaged, 1 << 20).map_or(true, |out| Ok(out) == whole));
            }
        }
        let other = unhex(STREAMS[1].0);
        for at in 0..other.len() {
            let mut damaged = other.clone();
            damaged[at] = damaged[at].wrapping_add(101);
            let _ = unzstd(&damaged, 1 << 20);
        }
    }
}
