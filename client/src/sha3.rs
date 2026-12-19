const ROUNDS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];
const ROTATIONS: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const LANES: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn permute(state: &mut [u64; 25]) {
    for round in ROUNDS {
        let mut columns = [0u64; 5];
        for x in 0..5usize {
            columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5usize {
            let mix = columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
            for y in 0..5usize {
                state[x + 5 * y] ^= mix;
            }
        }
        let mut carried = state[1];
        for i in 0..24usize {
            let next = state[LANES[i]];
            state[LANES[i]] = carried.rotate_left(ROTATIONS[i]);
            carried = next;
        }
        for y in 0..5usize {
            let mut row = [0u64; 5];
            row.copy_from_slice(&state[5 * y..5 * y + 5]);
            for x in 0..5usize {
                state[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        state[0] ^= round;
    }
}

pub struct Sponge {
    state: [u64; 25],
    rate: usize,
    at: usize,
}

impl Sponge {
    fn new(rate: usize, suffix: u8, input: &[u8]) -> Sponge {
        let mut sponge = Sponge {
            state: [0; 25],
            rate,
            at: 0,
        };
        for byte in input {
            sponge.mix(*byte);
            sponge.at += 1;
            if sponge.at == rate {
                permute(&mut sponge.state);
                sponge.at = 0;
            }
        }
        sponge.mix(suffix);
        sponge.at = rate - 1;
        sponge.mix(0x80);
        sponge.at = rate;
        sponge
    }

    pub fn shake128(input: &[u8]) -> Sponge {
        Sponge::new(168, 0x1f, input)
    }

    pub fn shake256(input: &[u8]) -> Sponge {
        Sponge::new(136, 0x1f, input)
    }

    fn mix(&mut self, byte: u8) {
        self.state[self.at / 8] ^= (byte as u64) << (8 * (self.at % 8));
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        for byte in out {
            if self.at == self.rate {
                permute(&mut self.state);
                self.at = 0;
            }
            *byte = (self.state[self.at / 8] >> (8 * (self.at % 8))) as u8;
            self.at += 1;
        }
    }
}

pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    Sponge::new(136, 0x06, input).squeeze(&mut out);
    out
}

pub fn sha3_512(input: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    Sponge::new(72, 0x06, input).squeeze(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{counting, hex};

    #[test]
    fn hashes_match_hashlib() {
        assert_eq!(
            hex(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        let long = counting(7, 1000);
        assert_eq!(
            hex(&sha3_256(&long)),
            "fe2adcaaec3ad6826adea38c0dc00e22a787986ceecae8015a9470bd3d9c347f"
        );
        assert_eq!(
            hex(&sha3_256(&long[..136])),
            "026bee5661c9fa695fcd985b3ea62f80bf059004318b3c4d2ed64d266a2a22c9"
        );
        assert_eq!(
            hex(&sha3_256(&long[..135])),
            "81ab384087ecb3c469df03d6674ecd65afef99dd9fce4bd733d4e88c3c0f700d"
        );
        assert_eq!(
            hex(&sha3_512(&long)),
            "edb31bac8c3a899c3f424aef68983a9d2726f81b3a649e54a44f4cff7c09e61d76aac27049050b057cff4b0486c56b7b629d18651908475227a8cd1abf9defde"
        );
        let mut out = [0u8; 400];
        Sponge::shake128(&long).squeeze(&mut out);
        assert_eq!(
            hex(&sha3_256(&out)),
            "85c6fcf18acf6ea6105f400bb8b6962b6ddd8a017a9cda9f9dc070432c40714b"
        );
        let mut sponge = Sponge::shake256(&long);
        sponge.squeeze(&mut out[..7]);
        sponge.squeeze(&mut out[7..]);
        assert_eq!(
            hex(&sha3_256(&out)),
            "44d6c1d3d29173ed580989757b081fb2a271f89a1cc9c3b2ba2ad8bf76d025e4"
        );
    }
}
