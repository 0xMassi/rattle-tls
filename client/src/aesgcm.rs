use crate::aes::Aes;
use crate::chacha20poly1305::BadTag;
use crate::poly1305::equal;

pub fn seal(key: &[u8], nonce: &[u8; 12], extra: &[u8], data: &mut [u8]) -> [u8; 16] {
    let cipher = Aes::new(key);
    apply(&cipher, nonce, data);
    tag(&cipher, nonce, extra, data)
}

pub fn open(
    key: &[u8],
    nonce: &[u8; 12],
    extra: &[u8],
    data: &mut [u8],
    expected: &[u8; 16],
) -> Result<(), BadTag> {
    let cipher = Aes::new(key);
    if !equal(&tag(&cipher, nonce, extra, data), expected) {
        return Err(BadTag);
    }
    apply(&cipher, nonce, data);
    Ok(())
}

fn counters(nonce: &[u8; 12], first: u32) -> [u8; 64] {
    let mut out = [0u8; 64];
    for i in 0..4usize {
        out[16 * i..16 * i + 12].copy_from_slice(nonce);
        let counter = first.wrapping_add(i as u32).to_be_bytes();
        out[16 * i + 12..16 * i + 16].copy_from_slice(&counter);
    }
    out
}

fn apply(cipher: &Aes, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = 2u32;
    for part in data.chunks_mut(64) {
        let stream = cipher.encrypt(&counters(nonce, counter));
        for i in 0..part.len() {
            part[i] ^= stream[i];
        }
        counter = counter.wrapping_add(4);
    }
}

fn tag(cipher: &Aes, nonce: &[u8; 12], extra: &[u8], sealed: &[u8]) -> [u8; 16] {
    let mut input = [0u8; 64];
    input[16..].copy_from_slice(&counters(nonce, 1)[..48]);
    let blocks = cipher.encrypt(&input);
    let mut hash = Ghash::new(&blocks[..16]);
    hash.update(extra);
    hash.update(sealed);
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(extra.len() as u64 * 8).to_be_bytes());
    lengths[8..].copy_from_slice(&(sealed.len() as u64 * 8).to_be_bytes());
    hash.update(&lengths);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&hash.high.to_be_bytes());
    out[8..].copy_from_slice(&hash.low.to_be_bytes());
    for i in 0..16usize {
        out[i] ^= blocks[16 + i];
    }
    out
}

struct Ghash {
    key_high: u64,
    key_low: u64,
    high: u64,
    low: u64,
}

impl Ghash {
    fn new(key: &[u8]) -> Ghash {
        Ghash {
            key_high: read(&key[..8]),
            key_low: read(&key[8..16]),
            high: 0,
            low: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        for part in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..part.len()].copy_from_slice(part);
            self.high ^= read(&block[..8]);
            self.low ^= read(&block[8..]);
            self.multiply();
        }
    }

    fn multiply(&mut self) {
        let (a0, a1) = multiply_wide(self.low, self.key_low);
        let (b0, b1) = multiply_wide(self.high, self.key_high);
        let (c0, c1) = multiply_wide(self.low ^ self.high, self.key_low ^ self.key_high);
        let product = [a0, a1 ^ c0 ^ a0 ^ b0, b0 ^ c1 ^ a1 ^ b1, b1];
        let v0 = product[0] << 1;
        let mut v1 = (product[1] << 1) | (product[0] >> 63);
        let mut v2 = (product[2] << 1) | (product[1] >> 63);
        let mut v3 = (product[3] << 1) | (product[2] >> 63);
        v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
        v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
        v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
        v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
        self.low = v2;
        self.high = v3;
    }
}

fn read(bytes: &[u8]) -> u64 {
    let mut out = 0u64;
    for byte in bytes {
        out = (out << 8) | *byte as u64;
    }
    out
}

fn multiply_wide(left: u64, right: u64) -> (u64, u64) {
    let reversed = multiply_low(left.reverse_bits(), right.reverse_bits());
    (multiply_low(left, right), reversed.reverse_bits() >> 1)
}

fn multiply_low(left: u64, right: u64) -> u64 {
    let mut out = 0u64;
    for lane in 0..4usize {
        let mut sum = 0u64;
        for i in 0..4usize {
            let a = left & (0x1111111111111111 << i);
            let b = right & (0x1111111111111111 << ((lane + 4 - i) % 4));
            sum ^= a.wrapping_mul(b);
        }
        out |= sum & (0x1111111111111111 << lane);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{multiply_wide, open, seal};
    use crate::testing::{counting, hex, unhex};

    #[test]
    fn products_match_long_multiplication() {
        let mut value = 0x9e3779b97f4a7c15u64;
        for _ in 0..1000 {
            let left = value;
            value = value.wrapping_mul(0xbf58476d1ce4e5b9).rotate_left(23) ^ left;
            let mut expected = 0u128;
            for bit in 0..64 {
                if value >> bit & 1 == 1 {
                    expected ^= (left as u128) << bit;
                }
            }
            let (low, high) = multiply_wide(left, value);
            assert_eq!((high as u128) << 64 | low as u128, expected);
        }
    }

    #[test]
    fn gcm_specification_cases() {
        let mut key = [0u8; 16];
        let mut nonce = [0u8; 12];
        assert_eq!(
            hex(&seal(&key, &nonce, &[], &mut [])),
            "58e2fccefa7e3061367f1d57a4e7455a"
        );
        key.copy_from_slice(&unhex("feffe9928665731c6d6a8f9467308308"));
        nonce.copy_from_slice(&unhex("cafebabefacedbaddecaf888"));
        let plain = unhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let extra = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let mut data = plain.clone();
        let tag = seal(&key, &nonce, &extra, &mut data);
        assert_eq!(
            hex(&data),
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
        );
        assert_eq!(hex(&tag), "5bc94fbc3221a5db94fae95ae7121a47");
        assert!(open(&key, &nonce, &extra, &mut data, &tag).is_ok());
        assert_eq!(data, plain);

        let key = [&key[..], &key[..]].concat();
        let tag = seal(&key, &nonce, &extra, &mut data);
        assert_eq!(
            hex(&data),
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        );
        assert_eq!(hex(&tag), "76fc6ece0f4e1768cddf8853bb2d551b");
    }

    #[test]
    fn changes_are_noticed() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        for length in 0..130 {
            let plain = counting(3, length);
            let mut sealed = plain.clone();
            let tag = seal(&key, &nonce, b"extra", &mut sealed);
            let mut back = sealed.clone();
            assert!(open(&key, &nonce, b"extra", &mut back, &tag).is_ok());
            assert_eq!(back, plain);
            let mut wrong = tag;
            wrong[length % 16] ^= 1;
            assert!(open(&key, &nonce, b"extra", &mut sealed.clone(), &wrong).is_err());
            assert!(open(&key, &nonce, b"extrb", &mut sealed.clone(), &tag).is_err());
            if length > 0 {
                let mut changed = sealed.clone();
                changed[length - 1] ^= 128;
                assert!(open(&key, &nonce, b"extra", &mut changed, &tag).is_err());
            }
        }
    }
}
