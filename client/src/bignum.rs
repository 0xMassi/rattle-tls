pub struct Modulus {
    limbs: Vec<u64>,
    inverse: u64,
    one: Vec<u64>,
    square: Vec<u64>,
}

impl Modulus {
    pub fn new(bytes: &[u8]) -> Option<Modulus> {
        let size = bytes.len().div_ceil(8);
        let limbs = limbs(bytes, size);
        if size == 0 || limbs[0] & 1 == 0 || limbs[size - 1] == 0 {
            return None;
        }
        if size == 1 && limbs[0] == 1 {
            return None;
        }
        let mut inverse = 1u64;
        let mut round = 0;
        while round < 6 {
            let error = 2u64.wrapping_sub(limbs[0].wrapping_mul(inverse));
            inverse = inverse.wrapping_mul(error);
            round += 1;
        }
        let mut modulus = Modulus {
            limbs,
            inverse: 0u64.wrapping_sub(inverse),
            one: vec![0; size],
            square: Vec::new(),
        };
        let mut power = vec![0u64; size];
        power[0] = 1;
        let mut bit = 0;
        while bit < 128 * size {
            if bit == 64 * size {
                modulus.one = power.clone();
            }
            power = modulus.add(&power, &power);
            bit += 1;
        }
        modulus.square = power;
        Some(modulus)
    }

    pub fn size(&self) -> usize {
        self.limbs.len()
    }

    pub fn bits(&self) -> usize {
        let top = self.limbs[self.limbs.len() - 1];
        64 * self.limbs.len() - top.leading_zeros() as usize
    }

    pub fn read(&self, bytes: &[u8]) -> Option<Vec<u64>> {
        if bytes.len() > 8 * self.size() {
            return None;
        }
        let value = limbs(bytes, self.size());
        if is_less(&value, &self.limbs) {
            Some(value)
        } else {
            None
        }
    }

    pub fn reduce_once(&self, value: &[u64]) -> Vec<u64> {
        if is_less(value, &self.limbs) {
            value.to_vec()
        } else {
            subtract(value, &self.limbs).0
        }
    }

    pub fn one(&self) -> Vec<u64> {
        self.one.clone()
    }

    pub fn enter(&self, value: &[u64]) -> Vec<u64> {
        self.multiply(value, &self.square)
    }

    pub fn leave(&self, value: &[u64]) -> Vec<u64> {
        let mut one = vec![0u64; self.size()];
        one[0] = 1;
        self.multiply(value, &one)
    }

    pub fn add(&self, left: &[u64], right: &[u64]) -> Vec<u64> {
        let mut sum = Vec::with_capacity(left.len());
        let mut over = 0u128;
        let mut i = 0;
        while i < left.len() {
            let total = left[i] as u128 + right[i] as u128 + over;
            sum.push(total as u64);
            over = total >> 64;
            i += 1;
        }
        if over == 0 && is_less(&sum, &self.limbs) {
            sum
        } else {
            subtract(&sum, &self.limbs).0
        }
    }

    pub fn subtract(&self, left: &[u64], right: &[u64]) -> Vec<u64> {
        let (difference, is_negative) = subtract(left, right);
        if !is_negative {
            return difference;
        }
        let mut out = Vec::with_capacity(left.len());
        let mut over = 0u128;
        let mut i = 0;
        while i < left.len() {
            let total = difference[i] as u128 + self.limbs[i] as u128 + over;
            out.push(total as u64);
            over = total >> 64;
            i += 1;
        }
        out
    }

    pub fn multiply(&self, left: &[u64], right: &[u64]) -> Vec<u64> {
        let size = self.size();
        let mut sum = vec![0u64; size + 2];
        let mut i = 0;
        while i < size {
            let mut over = 0u128;
            let mut j = 0;
            while j < size {
                let total = left[i] as u128 * right[j] as u128 + sum[j] as u128 + over;
                sum[j] = total as u64;
                over = total >> 64;
                j += 1;
            }
            let total = sum[size] as u128 + over;
            sum[size] = total as u64;
            sum[size + 1] = (total >> 64) as u64;

            let factor = sum[0].wrapping_mul(self.inverse);
            let mut over = (factor as u128 * self.limbs[0] as u128 + sum[0] as u128) >> 64;
            let mut j = 1;
            while j < size {
                let total = factor as u128 * self.limbs[j] as u128 + sum[j] as u128 + over;
                sum[j - 1] = total as u64;
                over = total >> 64;
                j += 1;
            }
            let total = sum[size] as u128 + over;
            sum[size - 1] = total as u64;
            sum[size] = sum[size + 1] + (total >> 64) as u64;
            i += 1;
        }
        let is_over = sum[size] != 0;
        sum.truncate(size);
        if is_over || !is_less(&sum, &self.limbs) {
            subtract(&sum, &self.limbs).0
        } else {
            sum
        }
    }

    pub fn power(&self, base: &[u64], exponent: &[u64]) -> Vec<u64> {
        let mut out = self.one();
        let mut bit = 64 * exponent.len();
        while bit > 0 {
            bit -= 1;
            out = self.multiply(&out, &out);
            if (exponent[bit / 64] >> (bit % 64)) & 1 == 1 {
                out = self.multiply(&out, base);
            }
        }
        out
    }

    pub fn invert_modulo_prime(&self, value: &[u64]) -> Vec<u64> {
        let mut two = vec![0u64; self.size()];
        two[0] = 2;
        self.power(value, &subtract(&self.limbs, &two).0)
    }
}

pub fn limbs(bytes: &[u8], size: usize) -> Vec<u64> {
    let mut out = vec![0u64; size];
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[bytes.len() - 1 - i] as u64;
        out[i / 8] |= byte << (i % 8 * 8);
        i += 1;
    }
    out
}

pub fn to_bytes(limbs: &[u64], length: usize) -> Vec<u8> {
    let mut out = vec![0u8; length];
    let mut i = 0;
    while i < length {
        if i / 8 < limbs.len() {
            out[length - 1 - i] = (limbs[i / 8] >> (i % 8 * 8)) as u8;
        }
        i += 1;
    }
    out
}

pub fn is_zero(value: &[u64]) -> bool {
    for limb in value {
        if *limb != 0 {
            return false;
        }
    }
    true
}

fn is_less(left: &[u64], right: &[u64]) -> bool {
    let mut i = left.len();
    while i > 0 {
        i -= 1;
        if left[i] != right[i] {
            return left[i] < right[i];
        }
    }
    false
}

fn subtract(left: &[u64], right: &[u64]) -> (Vec<u64>, bool) {
    let mut out = Vec::with_capacity(left.len());
    let mut borrow = 0u64;
    let mut i = 0;
    while i < left.len() {
        let first = left[i].wrapping_sub(right[i]);
        let second = first.wrapping_sub(borrow);
        borrow = (left[i] < right[i] || first < borrow) as u64;
        out.push(second);
        i += 1;
    }
    (out, borrow == 1)
}

#[cfg(test)]
mod tests {
    use super::{Modulus, limbs, to_bytes};

    #[test]
    fn small_arithmetic_matches_native() {
        for n in [3u64, 5, 97, 255, 65_537, u64::MAX] {
            let modulus = Modulus::new(&n.to_be_bytes()).unwrap();
            for a in [0, 1, 2, n / 2, n - 2, n - 1] {
                for b in [0, 1, 2, n / 2, n - 2, n - 1] {
                    let (a, b) = (a % n, b % n);
                    let (wide_a, wide_b, wide_n) = (a as u128, b as u128, n as u128);
                    let product = modulus.multiply(&modulus.enter(&[a]), &modulus.enter(&[b]));
                    let expected = (wide_a * wide_b % wide_n) as u64;
                    assert_eq!(modulus.leave(&product), [expected]);
                    let expected = ((wide_a + wide_b) % wide_n) as u64;
                    assert_eq!(modulus.add(&[a], &[b]), [expected]);
                    let expected = ((wide_a + wide_n - wide_b) % wide_n) as u64;
                    assert_eq!(modulus.subtract(&[a], &[b]), [expected]);
                }
            }
        }
    }

    #[test]
    fn unusable_moduli_are_refused() {
        for bytes in [&[][..], &[0], &[1], &[4], &[0, 0, 0, 0, 0, 0, 0, 0, 3]] {
            assert!(Modulus::new(bytes).is_none());
        }
    }

    #[test]
    fn bytes_round_trip() {
        let bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        assert_eq!(to_bytes(&limbs(&bytes, 2), 10), bytes);
    }
}
