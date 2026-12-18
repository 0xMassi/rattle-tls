const K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

const INITIAL_512: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const INITIAL_384: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

struct Sha512 {
    state: [u64; 8],
    block: [u8; 128],
    filled: usize,
    length: u128,
}

impl Sha512 {
    fn new(state: [u64; 8]) -> Sha512 {
        Sha512 {
            state,
            block: [0; 128],
            filled: 0,
            length: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        let mut i = 0;
        while i < data.len() {
            self.push(data[i]);
            i += 1;
        }
        self.length += data.len() as u128;
    }

    fn finish(mut self) -> [u8; 64] {
        let bits = (self.length * 8).to_be_bytes();
        self.push(0x80);
        while self.filled != 112 {
            self.push(0);
        }
        let mut i = 0;
        while i < 16 {
            self.push(bits[i]);
            i += 1;
        }
        let mut out = [0u8; 64];
        let mut i = 0;
        while i < 64 {
            out[i] = self.state[i / 8].to_be_bytes()[i % 8];
            i += 1;
        }
        out
    }

    fn push(&mut self, byte: u8) {
        self.block[self.filled] = byte;
        self.filled += 1;
        if self.filled == 128 {
            self.state = compress(self.state, &self.block);
            self.filled = 0;
        }
    }
}

pub fn digest_512(data: &[u8]) -> [u8; 64] {
    let mut hash = Sha512::new(INITIAL_512);
    hash.update(data);
    hash.finish()
}

pub fn digest_384(data: &[u8]) -> [u8; 48] {
    let mut hash = Sha512::new(INITIAL_384);
    hash.update(data);
    let whole = hash.finish();
    let mut out = [0u8; 48];
    out.copy_from_slice(&whole[..48]);
    out
}

fn compress(state: [u64; 8], block: &[u8; 128]) -> [u64; 8] {
    let mut w = [0u64; 80];
    let mut t = 0;
    while t < 16 {
        w[t] = u64::from_be_bytes([
            block[t * 8],
            block[t * 8 + 1],
            block[t * 8 + 2],
            block[t * 8 + 3],
            block[t * 8 + 4],
            block[t * 8 + 5],
            block[t * 8 + 6],
            block[t * 8 + 7],
        ]);
        t += 1;
    }
    while t < 80 {
        let (near, far) = (w[t - 2], w[t - 15]);
        let sigma0 = far.rotate_right(1) ^ far.rotate_right(8) ^ (far >> 7);
        let sigma1 = near.rotate_right(19) ^ near.rotate_right(61) ^ (near >> 6);
        w[t] = sigma1
            .wrapping_add(w[t - 7])
            .wrapping_add(sigma0)
            .wrapping_add(w[t - 16]);
        t += 1;
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
    let mut t = 0;
    while t < 80 {
        let sum0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let sum1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let choice = (e & f) ^ (!e & g);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let temp1 = h
            .wrapping_add(sum1)
            .wrapping_add(choice)
            .wrapping_add(K[t])
            .wrapping_add(w[t]);
        let temp2 = sum0.wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
        t += 1;
    }

    [
        state[0].wrapping_add(a),
        state[1].wrapping_add(b),
        state[2].wrapping_add(c),
        state[3].wrapping_add(d),
        state[4].wrapping_add(e),
        state[5].wrapping_add(f),
        state[6].wrapping_add(g),
        state[7].wrapping_add(h),
    ]
}

#[cfg(test)]
mod tests {
    use super::{INITIAL_384, INITIAL_512, Sha512, digest_384, digest_512};
    use crate::testing::{counting, hex};

    #[test]
    fn nist_vectors() {
        assert_eq!(
            hex(&digest_384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            hex(&digest_512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hex(&digest_512(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
    }

    #[test]
    fn every_length_to_256() {
        let mut short = Sha512::new(INITIAL_384);
        let mut long = Sha512::new(INITIAL_512);
        for n in 0..257usize {
            let message = counting(n as u8, n);
            short.update(&digest_384(&message));
            long.update(&digest_512(&message));
        }
        assert_eq!(
            hex(&short.finish()[..48]),
            "ea7035d92d6f61eb5108d6a3f3cd771d7ef2cdc39f8c90c4e34a795767b532ea68977665fc1e46e23750ac0bea55196e"
        );
        assert_eq!(
            hex(&long.finish()),
            "7a3538fe6716b41449cea8d7a684f67ac60965478c05eab34d88202def3619acded7844dcc5818d13530ec2616b2c0bceed276d0cb9a3ad7c902b5e80cf31e4c"
        );
    }
}
