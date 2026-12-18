const LIMB: u64 = (1 << 26) - 1;

pub struct Poly1305 {
    r: [u64; 5],
    pad: u128,
    sum: [u64; 5],
    block: [u8; 17],
    filled: usize,
}

impl Poly1305 {
    pub fn new(key: &[u8; 32]) -> Poly1305 {
        let mut r = [0u8; 17];
        let mut pad = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            r[i] = key[i];
            pad[i] = key[16 + i];
            i += 1;
        }
        r[3] &= 15;
        r[7] &= 15;
        r[11] &= 15;
        r[15] &= 15;
        r[4] &= 252;
        r[8] &= 252;
        r[12] &= 252;
        Poly1305 {
            r: limbs(&r),
            pad: u128::from_le_bytes(pad),
            sum: [0; 5],
            block: [0; 17],
            filled: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut i = 0;
        while i < data.len() {
            self.block[self.filled] = data[i];
            self.filled += 1;
            if self.filled == 16 {
                self.absorb();
            }
            i += 1;
        }
    }

    pub fn finish(mut self) -> [u8; 16] {
        if self.filled > 0 {
            self.absorb();
        }
        let sum = carry(carry(self.sum));
        let mut reduced = sum;
        reduced[0] += 5;
        let mut i = 0;
        while i < 4 {
            reduced[i + 1] += reduced[i] >> 26;
            reduced[i] &= LIMB;
            i += 1;
        }
        let keep_reduced = 0u64.wrapping_sub(reduced[4] >> 26);
        let mut total = 0u128;
        let mut i = 0;
        while i < 5 {
            let limb = (reduced[i] & LIMB & keep_reduced) | (sum[i] & !keep_reduced);
            total |= (limb as u128) << (26 * i);
            i += 1;
        }
        total.wrapping_add(self.pad).to_le_bytes()
    }

    fn absorb(&mut self) {
        self.block[self.filled] = 1;
        let added = limbs(&self.block);
        let mut i = 0;
        while i < 5 {
            self.sum[i] += added[i];
            i += 1;
        }
        self.sum = multiply(&self.sum, &self.r);
        self.block = [0; 17];
        self.filled = 0;
    }
}

pub fn equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0;
    let mut i = 0;
    while i < left.len() {
        difference |= left[i] ^ right[i];
        i += 1;
    }
    difference == 0
}

fn limbs(bytes: &[u8; 17]) -> [u64; 5] {
    let mut out = [0u64; 5];
    let mut i = 0;
    while i < 17 {
        let bit = i * 8;
        let wide = (bytes[i] as u64) << (bit % 26);
        out[bit / 26] |= wide & LIMB;
        if bit / 26 < 4 {
            out[bit / 26 + 1] |= wide >> 26;
        }
        i += 1;
    }
    out
}

fn multiply(left: &[u64; 5], right: &[u64; 5]) -> [u64; 5] {
    let mut out = [0u64; 5];
    let mut i = 0;
    while i < 5 {
        let mut j = 0;
        while j < 5 {
            let product = left[i] * right[j];
            if i + j < 5 {
                out[i + j] += product;
            } else {
                out[i + j - 5] += product * 5;
            }
            j += 1;
        }
        i += 1;
    }
    carry(out)
}

fn carry(mut limbs: [u64; 5]) -> [u64; 5] {
    let mut i = 0;
    while i < 4 {
        limbs[i + 1] += limbs[i] >> 26;
        limbs[i] &= LIMB;
        i += 1;
    }
    limbs[0] += (limbs[4] >> 26) * 5;
    limbs[4] &= LIMB;
    limbs[1] += limbs[0] >> 26;
    limbs[0] &= LIMB;
    limbs
}

#[cfg(test)]
mod tests {
    use super::{Poly1305, equal};
    use crate::sha256::Sha256;
    use crate::testing::hex;

    fn tag(r: [u8; 16], pad: [u8; 16], message: &[u8]) -> String {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(&r);
        key[16..].copy_from_slice(&pad);
        let mut mac = Poly1305::new(&key);
        mac.update(message);
        hex(&mac.finish())
    }

    fn starting(first: u8, rest: u8) -> [u8; 16] {
        let mut out = [rest; 16];
        out[0] = first;
        out
    }

    #[test]
    fn rfc_8439_message() {
        let key = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let mut mac = Poly1305::new(&key);
        mac.update(b"Cryptographic Forum ");
        mac.update(b"Research Group");
        assert_eq!(hex(&mac.finish()), "a8061dc1305136c6c22b8baf0c0127a9");
    }

    #[test]
    fn rfc_8439_reduction_edges() {
        let (one, two) = (starting(1, 0), starting(2, 0));
        assert_eq!(
            tag(two, [0; 16], &[255; 16]),
            "03000000000000000000000000000000"
        );
        assert_eq!(
            tag(two, [255; 16], &two),
            "03000000000000000000000000000000"
        );
        let carried = [[255; 16], starting(0xf0, 255), starting(0x11, 0)].concat();
        assert_eq!(
            tag(one, [0; 16], &carried),
            "05000000000000000000000000000000"
        );
        let cancelled = [[255; 16], starting(0xfb, 0xfe), [1; 16]].concat();
        assert_eq!(
            tag(one, [0; 16], &cancelled),
            "00000000000000000000000000000000"
        );
        assert_eq!(
            tag(two, [0; 16], &starting(0xfd, 255)),
            "faffffffffffffffffffffffffffffff"
        );
    }

    #[test]
    fn largest_key_and_message_at_every_length_to_130() {
        let mut all = Sha256::new();
        for n in 0..131usize {
            let mut mac = Poly1305::new(&[255; 32]);
            mac.update(&vec![255; n]);
            all.update(&mac.finish());
        }
        assert_eq!(
            hex(&all.finish()),
            "40517a25ffaed5763c3f2fd89936c732e07cb094249626c435e557750c7ccb57"
        );
    }

    #[test]
    fn equal_sees_every_byte() {
        for i in 0..16usize {
            let mut other = [7; 16];
            other[i] = 6;
            assert!(!equal(&[7; 16], &other));
        }
        assert!(equal(&[7; 16], &[7; 16]));
        assert!(!equal(&[7; 16], &[7; 15]));
    }
}
