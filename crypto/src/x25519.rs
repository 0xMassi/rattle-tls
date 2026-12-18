const LIMB: u64 = (1 << 51) - 1;

pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    scale(secret, &base)
}

pub fn shared_secret(secret: &[u8; 32], their_public: &[u8; 32]) -> Option<[u8; 32]> {
    let shared = scale(secret, their_public);
    let mut any = 0;
    let mut i = 0;
    while i < 32 {
        any |= shared[i];
        i += 1;
    }
    if any == 0 { None } else { Some(shared) }
}

fn scale(secret: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut scalar = *secret;
    scalar[0] &= 248;
    scalar[31] = (scalar[31] & 127) | 64;

    let x1 = unpack(point);
    let (mut x2, mut z2) = ([1, 0, 0, 0, 0], [0; 5]);
    let (mut x3, mut z3) = (x1, [1, 0, 0, 0, 0]);
    let mut swapped = 0;
    let mut step = 0;
    while step < 255 {
        let at = 254 - step;
        let bit = ((scalar[at / 8] >> (at % 8)) & 1) as u64;
        swap(swapped ^ bit, &mut x2, &mut x3);
        swap(swapped ^ bit, &mut z2, &mut z3);
        swapped = bit;

        let a = add(&x2, &z2);
        let b = subtract(&x2, &z2);
        let aa = multiply(&a, &a);
        let bb = multiply(&b, &b);
        let e = subtract(&aa, &bb);
        let da = multiply(&subtract(&x3, &z3), &a);
        let cb = multiply(&add(&x3, &z3), &b);
        let sum = add(&da, &cb);
        let difference = subtract(&da, &cb);
        x3 = multiply(&sum, &sum);
        z3 = multiply(&x1, &multiply(&difference, &difference));
        x2 = multiply(&aa, &bb);
        z2 = multiply(&e, &add(&aa, &multiply(&e, &[121665, 0, 0, 0, 0])));
        step += 1;
    }
    swap(swapped, &mut x2, &mut x3);
    swap(swapped, &mut z2, &mut z3);
    pack(&multiply(&x2, &invert(&z2)))
}

fn swap(flag: u64, left: &mut [u64; 5], right: &mut [u64; 5]) {
    let mask = 0u64.wrapping_sub(flag);
    let mut i = 0;
    while i < 5 {
        let changed = mask & (left[i] ^ right[i]);
        left[i] ^= changed;
        right[i] ^= changed;
        i += 1;
    }
}

fn unpack(bytes: &[u8; 32]) -> [u64; 5] {
    let mut out = [0u64; 5];
    let mut i = 0;
    while i < 32 {
        let bit = i * 8;
        let wide = (bytes[i] as u64) << (bit % 51);
        out[bit / 51] |= wide & LIMB;
        if bit / 51 < 4 {
            out[bit / 51 + 1] |= wide >> 51;
        }
        i += 1;
    }
    out
}

fn pack(element: &[u64; 5]) -> [u8; 32] {
    let mut limbs = *element;
    let mut pass = 0;
    while pass < 2 {
        let top = carry(&mut limbs);
        limbs[0] += 19 * top;
        pass += 1;
    }
    let mut above = limbs;
    above[0] += 19;
    let past_prime = carry(&mut above);
    limbs[0] += 19 * past_prime;
    carry(&mut limbs);

    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let bit = i * 8;
        let mut wide = limbs[bit / 51] >> (bit % 51);
        if bit / 51 < 4 {
            wide |= limbs[bit / 51 + 1] << (51 - bit % 51);
        }
        out[i] = wide as u8;
        i += 1;
    }
    out
}

fn carry(limbs: &mut [u64; 5]) -> u64 {
    let mut i = 0;
    while i < 4 {
        limbs[i + 1] += limbs[i] >> 51;
        limbs[i] &= LIMB;
        i += 1;
    }
    let top = limbs[4] >> 51;
    limbs[4] &= LIMB;
    top
}

fn add(left: &[u64; 5], right: &[u64; 5]) -> [u64; 5] {
    let mut out = *left;
    let mut i = 0;
    while i < 5 {
        out[i] += right[i];
        i += 1;
    }
    out
}

fn subtract(left: &[u64; 5], right: &[u64; 5]) -> [u64; 5] {
    let mut out = *left;
    out[0] += 2 * (LIMB - 18);
    let mut i = 1;
    while i < 5 {
        out[i] += 2 * LIMB;
        i += 1;
    }
    let mut i = 0;
    while i < 5 {
        out[i] -= right[i];
        i += 1;
    }
    out
}

fn multiply(left: &[u64; 5], right: &[u64; 5]) -> [u64; 5] {
    let mut wide = [0u128; 5];
    let mut i = 0;
    while i < 5 {
        let mut j = 0;
        while j < 5 {
            let product = (left[i] as u128) * (right[j] as u128);
            if i + j < 5 {
                wide[i + j] += product;
            } else {
                wide[i + j - 5] += product * 19;
            }
            j += 1;
        }
        i += 1;
    }
    let mut out = [0u64; 5];
    let mut over = 0u128;
    let mut i = 0;
    while i < 5 {
        let total = wide[i] + over;
        out[i] = (total as u64) & LIMB;
        over = total >> 51;
        i += 1;
    }
    let first = (out[0] as u128) + over * 19;
    out[0] = (first as u64) & LIMB;
    out[1] += (first >> 51) as u64;
    out
}

fn invert(element: &[u64; 5]) -> [u64; 5] {
    let mut out = *element;
    let mut step = 1;
    while step < 255 {
        let bit = 254 - step;
        out = multiply(&out, &out);
        if bit != 2 && bit != 4 {
            out = multiply(&out, element);
        }
        step += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{pack, public_key, scale, shared_secret, unpack};
    use crate::sha256::{Sha256, digest};
    use crate::testing::hex;

    fn bytes(text: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32usize {
            out[i] = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn rfc_7748_vectors() {
        let first = scale(
            &bytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
            &bytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
        );
        assert_eq!(
            hex(&first),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
        let second = scale(
            &bytes("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
            &bytes("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
        );
        assert_eq!(
            hex(&second),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );
    }

    #[test]
    fn rfc_7748_thousand_rounds() {
        let mut point = [0u8; 32];
        point[0] = 9;
        let mut secret = point;
        for _ in 0..1000 {
            let next = scale(&secret, &point);
            point = secret;
            secret = next;
        }
        assert_eq!(
            hex(&secret),
            "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
        );
    }

    #[test]
    fn rfc_7748_key_exchange() {
        let alice = bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob = bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        assert_eq!(
            hex(&public_key(&alice)),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            hex(&public_key(&bob)),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
        let shared = bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(shared_secret(&alice, &public_key(&bob)), Some(shared));
        assert_eq!(shared_secret(&bob, &public_key(&alice)), Some(shared));
    }

    #[test]
    fn hundred_hashed_key_pairs() {
        let mut all = Sha256::new();
        for n in 0..100u8 {
            let theirs = public_key(&digest(&[n, 1]));
            all.update(&theirs);
            all.update(&shared_secret(&digest(&[n, 0]), &theirs).unwrap());
        }
        assert_eq!(
            hex(&all.finish()),
            "4e92799ed1e53c64753370b9934df68787da2b78ca7f46ffb2f0eead126d65ae"
        );
    }

    #[test]
    fn weak_public_keys_are_refused() {
        let mut one = [0u8; 32];
        one[0] = 1;
        let mut prime = [255u8; 32];
        prime[0] = 0xed;
        prime[31] = 0x7f;
        for weak in [
            [0u8; 32],
            one,
            prime,
            bytes("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            bytes("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        ] {
            assert_eq!(shared_secret(&[0x55; 32], &weak), None);
        }
    }

    #[test]
    fn packing_reduces_past_the_prime() {
        for n in 0..19u8 {
            let mut input = [255u8; 32];
            input[0] = 0xed + n;
            input[31] = 0x7f;
            let mut expected = [0u8; 32];
            expected[0] = n;
            assert_eq!(pack(&unpack(&input)), expected);
        }
        let mut below = [255u8; 32];
        below[0] = 0xec;
        below[31] = 0x7f;
        assert_eq!(pack(&unpack(&below)), below);
    }
}
