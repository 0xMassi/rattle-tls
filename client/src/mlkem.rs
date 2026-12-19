use crate::poly1305::equal;
use crate::sha3::{Sponge, sha3_256, sha3_512};

const Q: u32 = 3329;
pub const CIPHERTEXT: usize = 1088;

type Poly = [u16; 256];

fn divide(value: u32) -> u32 {
    ((value as u64 * 330_282_857) >> 40) as u32
}

fn reduce(value: u32) -> u16 {
    (value - divide(value) * Q) as u16
}

struct Roots {
    zeta: [u32; 128],
    gamma: [u32; 128],
}

impl Roots {
    fn new() -> Roots {
        let mut powers = [1u32; 256];
        for i in 1..256usize {
            powers[i] = powers[i - 1] * 17 % Q;
        }
        let mut roots = Roots {
            zeta: [0; 128],
            gamma: [0; 128],
        };
        for i in 0..128usize {
            let twisted = ((i as u8).reverse_bits() >> 1) as usize;
            roots.zeta[i] = powers[twisted];
            roots.gamma[i] = powers[2 * twisted + 1];
        }
        roots
    }

    fn forward(&self, f: &mut Poly) {
        let mut k = 1usize;
        let mut length = 128usize;
        while length >= 2 {
            let mut start = 0usize;
            while start < 256 {
                let zeta = self.zeta[k];
                k += 1;
                for j in start..start + length {
                    let t = reduce(zeta * f[j + length] as u32) as u32;
                    f[j + length] = reduce(f[j] as u32 + Q - t);
                    f[j] = reduce(f[j] as u32 + t);
                }
                start += 2 * length;
            }
            length /= 2;
        }
    }

    fn inverse(&self, f: &mut Poly) {
        let mut k = 128usize;
        let mut length = 2usize;
        while length <= 128 {
            let mut start = 0usize;
            while start < 256 {
                k -= 1;
                let zeta = self.zeta[k];
                for j in start..start + length {
                    let t = f[j] as u32;
                    f[j] = reduce(t + f[j + length] as u32);
                    f[j + length] = reduce(zeta * (f[j + length] as u32 + Q - t));
                }
                start += 2 * length;
            }
            length *= 2;
        }
        for value in f.iter_mut() {
            *value = reduce(*value as u32 * 3303);
        }
    }

    fn add_product(&self, a: &Poly, b: &Poly, out: &mut Poly) {
        for i in 0..128usize {
            let (a0, a1) = (a[2 * i] as u32, a[2 * i + 1] as u32);
            let (b0, b1) = (b[2 * i] as u32, b[2 * i + 1] as u32);
            let high = reduce(a1 * b1) as u32;
            let low = reduce(a0 * b0 + high * self.gamma[i]) as u32;
            let cross = reduce(a0 * b1 + a1 * b0) as u32;
            out[2 * i] = reduce(out[2 * i] as u32 + low);
            out[2 * i + 1] = reduce(out[2 * i + 1] as u32 + cross);
        }
    }
}

fn uniform(seed: &[u8], column: u8, row: u8) -> Poly {
    let mut input = seed.to_vec();
    input.push(column);
    input.push(row);
    let mut sponge = Sponge::shake128(&input);
    let mut out = [0u16; 256];
    let mut count = 0usize;
    while count < 256 {
        let mut bytes = [0u8; 3];
        sponge.squeeze(&mut bytes);
        let first = bytes[0] as u16 | (bytes[1] as u16 & 15) << 8;
        let second = (bytes[1] >> 4) as u16 | (bytes[2] as u16) << 4;
        for candidate in [first, second] {
            if candidate < Q as u16 && count < 256 {
                out[count] = candidate;
                count += 1;
            }
        }
    }
    out
}

fn matrix(seed: &[u8]) -> [[Poly; 3]; 3] {
    let mut out = [[[0u16; 256]; 3]; 3];
    for row in 0..3usize {
        for column in 0..3usize {
            out[row][column] = uniform(seed, column as u8, row as u8);
        }
    }
    out
}

fn noise(seed: &[u8], counter: &mut u8) -> Poly {
    let mut input = seed.to_vec();
    input.push(*counter);
    *counter += 1;
    let mut bytes = [0u8; 128];
    Sponge::shake256(&input).squeeze(&mut bytes);
    let mut out = [0u16; 256];
    for i in 0..256usize {
        let bits = (bytes[i / 2] >> (4 * (i % 2))) as u32;
        let plus = (bits & 1) + (bits >> 1 & 1);
        let minus = (bits >> 2 & 1) + (bits >> 3 & 1);
        out[i] = reduce(Q + plus - minus);
    }
    out
}

fn pack(poly: &Poly, bits: u32, out: &mut Vec<u8>) {
    let mut buffer = 0u32;
    let mut held = 0u32;
    for value in poly {
        buffer |= (*value as u32) << held;
        held += bits;
        while held >= 8 {
            out.push(buffer as u8);
            buffer >>= 8;
            held -= 8;
        }
    }
}

fn unpack(data: &[u8], bits: u32) -> Poly {
    let mut out = [0u16; 256];
    let mut buffer = 0u32;
    let mut held = 0u32;
    let mut at = 0usize;
    for value in out.iter_mut() {
        while held < bits {
            buffer |= (data[at] as u32) << held;
            at += 1;
            held += 8;
        }
        *value = (buffer & ((1 << bits) - 1)) as u16;
        buffer >>= bits;
        held -= bits;
    }
    out
}

fn squeeze(poly: &mut Poly, bits: u32) {
    for value in poly.iter_mut() {
        *value = (divide(((*value as u32) << bits) + 1664) & ((1 << bits) - 1)) as u16;
    }
}

fn stretch(poly: &mut Poly, bits: u32) {
    for value in poly.iter_mut() {
        *value = ((*value as u32 * Q + (1 << (bits - 1))) >> bits) as u16;
    }
}

pub struct Secret {
    s: [Poly; 3],
    public: Vec<u8>,
    digest: [u8; 32],
    reject: [u8; 32],
}

impl Secret {
    pub fn new(seed: &[u8; 32], reject: &[u8; 32]) -> Secret {
        let roots = Roots::new();
        let mut input = seed.to_vec();
        input.push(3);
        let seeds = sha3_512(&input);
        let a = matrix(&seeds[..32]);
        let mut counter = 0u8;
        let mut s = [[0u16; 256]; 3];
        for poly in s.iter_mut() {
            *poly = noise(&seeds[32..], &mut counter);
            roots.forward(poly);
        }
        let mut public = Vec::new();
        for row in 0..3usize {
            let mut t = noise(&seeds[32..], &mut counter);
            roots.forward(&mut t);
            for column in 0..3usize {
                roots.add_product(&a[row][column], &s[column], &mut t);
            }
            pack(&t, 12, &mut public);
        }
        public.extend_from_slice(&seeds[..32]);
        let digest = sha3_256(&public);
        Secret {
            s,
            public,
            digest,
            reject: *reject,
        }
    }

    pub fn public(&self) -> &[u8] {
        &self.public
    }

    pub fn open(&self, sealed: &[u8]) -> Option<[u8; 32]> {
        if sealed.len() != CIPHERTEXT {
            return None;
        }
        let roots = Roots::new();
        let mut w = [0u16; 256];
        for i in 0..3usize {
            let mut u = unpack(&sealed[320 * i..], 10);
            stretch(&mut u, 10);
            roots.forward(&mut u);
            roots.add_product(&self.s[i], &u, &mut w);
        }
        roots.inverse(&mut w);
        let mut v = unpack(&sealed[960..], 4);
        stretch(&mut v, 4);
        for i in 0..256usize {
            w[i] = reduce(v[i] as u32 + Q - w[i] as u32);
        }
        squeeze(&mut w, 1);
        let mut input = Vec::new();
        pack(&w, 1, &mut input);
        let again_from = input.clone();
        input.extend_from_slice(&self.digest);
        let derived = sha3_512(&input);
        let again = seal(&self.public, &again_from, &derived[32..], &roots);

        let mut input = self.reject.to_vec();
        input.extend_from_slice(sealed);
        let mut fallback = [0u8; 32];
        Sponge::shake256(&input).squeeze(&mut fallback);
        let mask = (equal(&again, sealed) as u8).wrapping_neg();
        let mut key = [0u8; 32];
        for i in 0..32usize {
            key[i] = derived[i] & mask | fallback[i] & !mask;
        }
        Some(key)
    }
}

fn seal(public: &[u8], message: &[u8], coins: &[u8], roots: &Roots) -> Vec<u8> {
    let a = matrix(&public[1152..]);
    let mut counter = 0u8;
    let mut y = [[0u16; 256]; 3];
    for poly in y.iter_mut() {
        *poly = noise(coins, &mut counter);
        roots.forward(poly);
    }
    let mut out = Vec::new();
    for row in 0..3usize {
        let mut u = [0u16; 256];
        for column in 0..3usize {
            roots.add_product(&a[column][row], &y[column], &mut u);
        }
        roots.inverse(&mut u);
        let error = noise(coins, &mut counter);
        for i in 0..256usize {
            u[i] = reduce(u[i] as u32 + error[i] as u32);
        }
        squeeze(&mut u, 10);
        pack(&u, 10, &mut out);
    }
    let mut v = [0u16; 256];
    for i in 0..3usize {
        let t = unpack(&public[384 * i..], 12);
        roots.add_product(&t, &y[i], &mut v);
    }
    roots.inverse(&mut v);
    let error = noise(coins, &mut counter);
    for i in 0..256usize {
        let bit = (message[i / 8] >> (i % 8) & 1) as u32;
        v[i] = reduce(v[i] as u32 + error[i] as u32 + 1665 * bit);
    }
    squeeze(&mut v, 4);
    pack(&v, 4, &mut out);
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::testing::{counting, hex, unhex};

    pub const SEALED: &str = "742c823aa15fb35bf9c41d36c4505b59550c68cd44b7e9c29c3d33b96e44441b94196b55702845faa6fe7fecd65f298b45db953f6275064487646afe675dbd2defc431fd48257da56f778742fe6eda21476c9c0daf8d7e836d71ed8969e0fb99131fbfbf40368a2fd450d82d307f0a45b2c59ae2fa70bbfb9d9204802d472fad948764acb85d531a614922ee158e97b1fe10857e91f6eba6f5facb23986268766bb8201bb7ea1f4dc33eeb591b41b2038a2ca955750608a65f41911c7646bfffde24bcde23e65e9032a429644cb88922b83c6b9bdcab436f73ef97fc175b148ff83253b22be8caa3afaccb91320d9abaa2ff3e2a5bd520288d71438bc73de3a101b0d0f6efcc2362df3f7d2cf6ae1cf2f39f72b0d608cf34ba8f118f985cd2c37adf0c83c5cdb886556e49ad1e42fc8db8df3a04cc2b116cc70541399ed5a0482b6adb86977a511db360009ebec4dcbaa453dbc6571492739025f4f001d717b2de18a46657bef6a8a2671520e2b83a6f2dd85e2e05e4246d4c0c7e40a42458edbb646975e5f1b2465efd158dd12b92f091acbaf412385602bcffaba5f03166087d40a1315c3b4056e0f8ca2115eb9aa92c79e73d30a6f636b32664d46d724f459be802077df3b0b0c38a9bc418495b8f2fd1cf3327b35344c24bcc59899d6160614ab2ed71abd9ea0917dc3c4a909e2b06d24f19370a8e410cf0724c519a57874fb19b7bb1ceab5d0999f0e3a56a5c7dabd3efdd543f7eec62a20d8cc671801476bd00776315ce4e000aeb6ef9e56c57b37901b46fd56280a0ed56d68cfcb58afdb9dc891ff71734a9c6c758686ad734d167a9fca4187f49358204c376f620304bdea4a408251355c23a588ae0f17558b8008c4d2bc70500372def8f03685f901cc15daed4ffe93a49951b871da86b4641c79672af79da35ed0d998293efb5bef7a4cf4c38bd0eb04a04b8039fdc6b1bd69aece509055f0e105b192207e474781a28cf38ae687652d0770f1d38bbef53b8a6a56f5789349edd6ab96e6b47e8942e1b9c387697b53ae5ee33bd27524549d049b4bc34c67fdd048cf6987d94b8261a5733ff77b49efec3d2ca7b4ff4f497829be9626b1f126693b9caa17df146f09e1031ba3355b08a740be4695a887f02c2a7baf79e3eda05c4ebb101259e808561812a8571e0b03992d9372b3384701dc6bbf1b5d3595964c9d8c0275dd95590bc48da711c2339385f897c753f197db80b4fa4576e7f73090de4e40d86f254f34d93511041510cae75808cacb84dd39bc7167046455db97d94f816a9e4bfc1306c37686d9525dcb98bbb9892c69ad7e47a49bde5681e1c75c48cbaa9fd0b1f8aa8a6aa0ec30fd350ab3078d622771a1b71eb76567012fc4f4fae3dbab80a153d203aabe2a2dfdef5a822055342774b2b7b28e84efc5e706d29201a0d4e414f9e3182f1c9d2e8f9300393f86d0b49992ef8f2c0d23e64175c532fb7cd60c7be24d64fc3cc546e1c93558ee35425af6f81267335e518e852e1908e26bb56929243";
    pub const SHARED: &str = "32742719a1cf5f02e6255260ea7356f3ada736d05d8d3657443f07ccaab3f4ef";

    #[test]
    fn division_is_exact() {
        for value in 0..1u32 << 25 {
            assert_eq!(divide(value), value / Q);
        }
    }

    #[test]
    fn transform_comes_back() {
        let roots = Roots::new();
        let mut poly = [0u16; 256];
        for i in 0..256usize {
            poly[i] = (i * 13 % 3329) as u16;
        }
        let before = poly;
        roots.forward(&mut poly);
        assert_ne!(poly, before);
        roots.inverse(&mut poly);
        assert_eq!(poly, before);
    }

    #[test]
    fn openssl_agrees() {
        let seed: [u8; 32] = counting(1, 32).try_into().unwrap();
        let reject: [u8; 32] = counting(101, 32).try_into().unwrap();
        let secret = Secret::new(&seed, &reject);
        assert_eq!(secret.public().len(), 1184);
        assert_eq!(
            hex(&sha3_256(secret.public())),
            "d0856bf2bc25822831ef54264bee3f9774934802ffceb9e8b4fd82e6b01cc26e"
        );
        let mut sealed = unhex(SEALED);
        assert_eq!(hex(&secret.open(&sealed).unwrap()), SHARED);
        sealed[500] ^= 4;
        assert_eq!(
            hex(&secret.open(&sealed).unwrap()),
            "d78b0fcbb23b4c30c8190f2cfe3a7d00ce18199b79968c906d26e1722c9f065a"
        );
        assert!(secret.open(&sealed[1..]).is_none());
    }
}
