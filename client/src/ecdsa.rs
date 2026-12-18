use crate::bignum::{Modulus, is_zero, limbs};
use crate::der::{Der, SEQUENCE};
use crate::hash::Hash;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Curve {
    P256,
    P384,
}

struct Constants {
    prime: &'static [u8],
    order: &'static [u8],
    b: &'static [u8],
    x: &'static [u8],
    y: &'static [u8],
}

impl Curve {
    fn size(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
        }
    }

    fn constants(self) -> Constants {
        match self {
            Curve::P256 => Constants {
                prime: &[
                    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                ],
                order: &[
                    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff,
                    0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9,
                    0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
                ],
                b: &[
                    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76,
                    0x98, 0x86, 0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce,
                    0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
                ],
                x: &[
                    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63,
                    0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1,
                    0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
                ],
                y: &[
                    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c,
                    0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6,
                    0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
                ],
            },
            Curve::P384 => Constants {
                prime: &[
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
                ],
                order: &[
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63,
                    0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7,
                    0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
                ],
                b: &[
                    0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b, 0xe3,
                    0xf8, 0x2d, 0x19, 0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12, 0x03, 0x14,
                    0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a, 0xc6, 0x56, 0x39, 0x8d, 0x8a, 0x2e, 0xd1,
                    0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef,
                ],
                x: &[
                    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3,
                    0x20, 0xad, 0x74, 0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7,
                    0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38, 0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29,
                    0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7,
                ],
                y: &[
                    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92,
                    0x92, 0xdc, 0x29, 0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda,
                    0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0, 0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81,
                    0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
                ],
            },
        }
    }
}

pub struct EcKey {
    curve: Curve,
    field: Modulus,
    order: Modulus,
    point: Point,
}

#[derive(Clone)]
struct Point {
    x: Vec<u64>,
    y: Vec<u64>,
    z: Vec<u64>,
}

impl EcKey {
    pub fn new(curve: Curve, encoded: &[u8]) -> Option<EcKey> {
        let size = curve.size();
        if encoded.len() != 1 + 2 * size || encoded[0] != 4 {
            return None;
        }
        let constants = curve.constants();
        let field = Modulus::new(constants.prime)?;
        let order = Modulus::new(constants.order)?;
        let x = field.enter(&field.read(&encoded[1..1 + size])?);
        let y = field.enter(&field.read(&encoded[1 + size..])?);

        let b = field.enter(&field.read(constants.b)?);
        let cube = field.multiply(&field.multiply(&x, &x), &x);
        let triple = field.add(&field.add(&x, &x), &x);
        let right = field.add(&field.subtract(&cube, &triple), &b);
        if field.multiply(&y, &y) != right {
            return None;
        }
        let z = field.one();
        Some(EcKey {
            curve,
            field,
            order,
            point: Point { x, y, z },
        })
    }

    pub fn curve(&self) -> Curve {
        self.curve
    }

    pub fn verify(&self, hash: Hash, message: &[u8], signature: &[u8]) -> bool {
        self.accepts(hash, message, signature).is_some()
    }

    fn accepts(&self, hash: Hash, message: &[u8], signature: &[u8]) -> Option<()> {
        let mut der = Der::new(signature);
        let mut pair = der.inside(SEQUENCE)?;
        der.finish()?;
        let r = self.order.read(pair.natural()?)?;
        let s = self.order.read(pair.natural()?)?;
        pair.finish()?;
        if is_zero(&r) || is_zero(&s) {
            return None;
        }

        let size = self.curve.size();
        let digest = hash.digest(message);
        let kept = &digest[..digest.len().min(size)];
        let e = self.order.reduce_once(&limbs(kept, size / 8));
        let inverse = self.order.invert_modulo_prime(&self.order.enter(&s));
        let with_base = self.order.multiply(&e, &inverse);
        let with_key = self.order.multiply(&r, &inverse);

        let sum = self.combine(&with_base, &with_key)?;
        if is_zero(&sum.z) {
            return None;
        }
        let field = &self.field;
        let inverse = field.invert_modulo_prime(&sum.z);
        let x = field.leave(&field.multiply(&sum.x, &field.multiply(&inverse, &inverse)));
        if self.order.reduce_once(&x) == r {
            Some(())
        } else {
            None
        }
    }

    fn combine(&self, with_base: &[u64], with_key: &[u64]) -> Option<Point> {
        let field = &self.field;
        let constants = self.curve.constants();
        let base = Point {
            x: field.enter(&field.read(constants.x)?),
            y: field.enter(&field.read(constants.y)?),
            z: field.one(),
        };
        let both = self.add(&base, &self.point);
        let mut sum = self.infinity();
        let mut bit = 64 * with_base.len();
        while bit > 0 {
            bit -= 1;
            sum = self.double(&sum);
            let has_base = (with_base[bit / 64] >> (bit % 64)) & 1 == 1;
            let has_key = (with_key[bit / 64] >> (bit % 64)) & 1 == 1;
            if has_base && has_key {
                sum = self.add(&sum, &both);
            } else if has_base {
                sum = self.add(&sum, &base);
            } else if has_key {
                sum = self.add(&sum, &self.point);
            }
        }
        Some(sum)
    }

    fn infinity(&self) -> Point {
        Point {
            x: self.field.one(),
            y: self.field.one(),
            z: vec![0; self.field.size()],
        }
    }

    fn double(&self, point: &Point) -> Point {
        let field = &self.field;
        let delta = field.multiply(&point.z, &point.z);
        let gamma = field.multiply(&point.y, &point.y);
        let beta = field.multiply(&point.x, &gamma);
        let product = field.multiply(
            &field.subtract(&point.x, &delta),
            &field.add(&point.x, &delta),
        );
        let alpha = field.add(&field.add(&product, &product), &product);
        let beta2 = field.add(&beta, &beta);
        let beta4 = field.add(&beta2, &beta2);
        let beta8 = field.add(&beta4, &beta4);
        let x = field.subtract(&field.multiply(&alpha, &alpha), &beta8);
        let yz = field.multiply(&point.y, &point.z);
        let square = field.multiply(&gamma, &gamma);
        let square2 = field.add(&square, &square);
        let square4 = field.add(&square2, &square2);
        let square8 = field.add(&square4, &square4);
        let y = field.subtract(
            &field.multiply(&alpha, &field.subtract(&beta4, &x)),
            &square8,
        );
        Point {
            x,
            y,
            z: field.add(&yz, &yz),
        }
    }

    fn add(&self, left: &Point, right: &Point) -> Point {
        if is_zero(&left.z) {
            return right.clone();
        }
        if is_zero(&right.z) {
            return left.clone();
        }
        let field = &self.field;
        let left_z2 = field.multiply(&left.z, &left.z);
        let right_z2 = field.multiply(&right.z, &right.z);
        let u1 = field.multiply(&left.x, &right_z2);
        let u2 = field.multiply(&right.x, &left_z2);
        let s1 = field.multiply(&left.y, &field.multiply(&right.z, &right_z2));
        let s2 = field.multiply(&right.y, &field.multiply(&left.z, &left_z2));
        let h = field.subtract(&u2, &u1);
        let r = field.subtract(&s2, &s1);
        if is_zero(&h) {
            return if is_zero(&r) {
                self.double(left)
            } else {
                self.infinity()
            };
        }
        let h2 = field.multiply(&h, &h);
        let h3 = field.multiply(&h, &h2);
        let v = field.multiply(&u1, &h2);
        let r2 = field.multiply(&r, &r);
        let x = field.subtract(&field.subtract(&r2, &h3), &field.add(&v, &v));
        let y = field.subtract(
            &field.multiply(&r, &field.subtract(&v, &x)),
            &field.multiply(&s1, &h3),
        );
        Point {
            x,
            y,
            z: field.multiply(&h, &field.multiply(&left.z, &right.z)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Curve, EcKey};
    use crate::hash::Hash;
    use crate::testing::unhex;

    fn check(curve: Curve, hash: Hash, key: &str, signature: &str) {
        let encoded = unhex(key);
        let signature = unhex(signature);
        let key = EcKey::new(curve, &encoded).unwrap();
        assert!(key.verify(hash, b"webclaw", &signature));
        assert!(!key.verify(hash, b"other", &signature));
        for i in 0..signature.len() {
            let mut changed = signature.clone();
            changed[i] ^= 1;
            assert!(!key.verify(hash, b"webclaw", &changed));
        }
        let mut longer = signature.clone();
        longer.push(0);
        assert!(!key.verify(hash, b"webclaw", &longer));
        for i in 0..encoded.len() {
            let mut changed = encoded.clone();
            changed[i] ^= 1;
            assert!(EcKey::new(curve, &changed).is_none());
        }
    }

    #[test]
    fn openssl_signatures() {
        check(
            Curve::P256,
            Hash::Sha256,
            "0408212fbd2cf0b405f6fb0fab0a70246a6b0dc05461149aeb8f3432ed57ba866a5516ffc97bbb733e3ea1dd3a6fa939c8691beb701bf3bda216aeb7cc295b9632",
            "3044022040ca2d4371b0d1b96238643d83328c8ebc29246c5905f2e9b7c75d415033cb6602201916c4b87cb4fd257213b7855f58026d244d798fbf00f439d0152550a5552cd1",
        );
        check(
            Curve::P256,
            Hash::Sha512,
            "0408212fbd2cf0b405f6fb0fab0a70246a6b0dc05461149aeb8f3432ed57ba866a5516ffc97bbb733e3ea1dd3a6fa939c8691beb701bf3bda216aeb7cc295b9632",
            "304402207b24821adf95233f2f0198cabcf6be672572a9e399dc197dad60cdda8cbeafff02200ad79dc0d62f829c9a2fd9ec24f37d0571663c9590247a3a9340c9dd04777c2e",
        );
        check(
            Curve::P384,
            Hash::Sha384,
            "04b787a5433f8e7cf45cb0dd4499deddfe6d6e73286ca765ab16bed563e4eeb2b6c46a8a8c71be4657b77025838d474567aa1680faed29fa18d33baf2630822230181931cf6d6c96063f7e105d99162b74da9dd128274c600e053dbf70ae012519",
            "3064023033ea0964c67f59e69b546187607e08e006751568fbb4861a6dd809a1e5b1c90d2b8511e3d158f2af9916e359e0485d42023057ed559645ae8db3509bd48388a11ac84280a503819346bd591759ed085ade9f7880deb16e70d3cb602f8a08e373ded5",
        );
        check(
            Curve::P384,
            Hash::Sha256,
            "04b787a5433f8e7cf45cb0dd4499deddfe6d6e73286ca765ab16bed563e4eeb2b6c46a8a8c71be4657b77025838d474567aa1680faed29fa18d33baf2630822230181931cf6d6c96063f7e105d99162b74da9dd128274c600e053dbf70ae012519",
            "3066023100ce06a2b9eecd784b2145713f7ce25357c51eb457e68dfa1ec3f01a22dbb3136171e5a95afdd62a1aea554f9579e22c16023100dd4bfbbea4185e3a25933fab791745a4eae9660efcffcf2e47018d1298fdd318b5efcaec36e8a6e803b309b388b2a005",
        );
    }
}
