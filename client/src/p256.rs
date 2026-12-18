type Element = [u64; 4];

const PRIME: Element = [
    0xffffffffffffffff,
    0x00000000ffffffff,
    0x0000000000000000,
    0xffffffff00000001,
];
const ONE: Element = [
    0x0000000000000001,
    0xffffffff00000000,
    0xffffffffffffffff,
    0x00000000fffffffe,
];
const SQUARE: Element = [
    0x0000000000000003,
    0xfffffffbffffffff,
    0xfffffffffffffffe,
    0x00000004fffffffd,
];
const B: Element = [
    0xd89cdf6229c4bddf,
    0xacf005cd78843090,
    0xe5a220abf7212ed6,
    0xdc30061d04874834,
];
const BASE: Point = Point {
    x: [
        0x79e730d418a9143c,
        0x75ba95fc5fedb601,
        0x79fb732b77622510,
        0x18905f76a53755c6,
    ],
    y: [
        0xddf25357ce95560a,
        0x8b4ab8e4ba19e45c,
        0xd2e88688dd21f325,
        0x8571ff1825885d85,
    ],
    z: ONE,
};

#[derive(Clone, Copy)]
struct Point {
    x: Element,
    y: Element,
    z: Element,
}

pub fn public_key(secret: &[u8; 32]) -> [u8; 65] {
    let (x, y) = flatten(&multiply_point(secret, &BASE));
    let mut out = [4u8; 65];
    out[1..33].copy_from_slice(&x);
    out[33..].copy_from_slice(&y);
    out
}

pub fn shared_secret(secret: &[u8; 32], their_public: &[u8]) -> Option<[u8; 32]> {
    if their_public.len() != 65 || their_public[0] != 4 {
        return None;
    }
    let point = Point {
        x: read(&their_public[1..33])?,
        y: read(&their_public[33..])?,
        z: ONE,
    };
    let cube = multiply(&multiply(&point.x, &point.x), &point.x);
    let right = add(&subtract(&cube, &triple(&point.x)), &B);
    if multiply(&point.y, &point.y) != right {
        return None;
    }
    let product = multiply_point(secret, &point);
    if product.z == [0; 4] {
        return None;
    }
    Some(flatten(&product).0)
}

fn multiply_point(secret: &[u8; 32], point: &Point) -> Point {
    let mut out = Point {
        x: [0; 4],
        y: ONE,
        z: [0; 4],
    };
    for byte in secret {
        for shift in [7, 6, 5, 4, 3, 2, 1, 0] {
            out = add_points(&out, &out);
            let sum = add_points(&out, point);
            let mask = 0u64.wrapping_sub(((*byte >> shift) & 1) as u64);
            out = Point {
                x: choose(mask, &sum.x, &out.x),
                y: choose(mask, &sum.y, &out.y),
                z: choose(mask, &sum.z, &out.z),
            };
        }
    }
    out
}

fn add_points(left: &Point, right: &Point) -> Point {
    let xx = multiply(&left.x, &right.x);
    let yy = multiply(&left.y, &right.y);
    let zz = multiply(&left.z, &right.z);
    let xy = cross(&left.x, &left.y, &right.x, &right.y, &xx, &yy);
    let yz = cross(&left.y, &left.z, &right.y, &right.z, &yy, &zz);
    let xz = cross(&left.x, &left.z, &right.x, &right.z, &xx, &zz);

    let u = triple(&subtract(&xz, &multiply(&B, &zz)));
    let minus = subtract(&yy, &u);
    let plus = add(&yy, &u);
    let zz3 = triple(&zz);
    let v = subtract(&triple(&xx), &zz3);
    let w = triple(&subtract(&subtract(&multiply(&B, &xz), &zz3), &xx));
    Point {
        x: subtract(&multiply(&xy, &plus), &multiply(&yz, &w)),
        y: add(&multiply(&plus, &minus), &multiply(&v, &w)),
        z: add(&multiply(&yz, &minus), &multiply(&xy, &v)),
    }
}

fn cross(
    a: &Element,
    b: &Element,
    c: &Element,
    d: &Element,
    ac: &Element,
    bd: &Element,
) -> Element {
    let all = multiply(&add(a, b), &add(c, d));
    subtract(&subtract(&all, ac), bd)
}

fn triple(value: &Element) -> Element {
    add(&add(value, value), value)
}

fn flatten(point: &Point) -> ([u8; 32], [u8; 32]) {
    let inverse = invert(&point.z);
    (
        write(&multiply(&point.x, &inverse)),
        write(&multiply(&point.y, &inverse)),
    )
}

fn invert(value: &Element) -> Element {
    let mut exponent = PRIME;
    exponent[0] -= 2;
    let mut out = ONE;
    let mut bit = 256;
    while bit > 0 {
        bit -= 1;
        out = multiply(&out, &out);
        if (exponent[bit / 64] >> (bit % 64)) & 1 == 1 {
            out = multiply(&out, value);
        }
    }
    out
}

fn read(bytes: &[u8]) -> Option<Element> {
    let mut out = [0u64; 4];
    for i in 0..32usize {
        out[3 - i / 8] = (out[3 - i / 8] << 8) | bytes[i] as u64;
    }
    if minus(&out, &PRIME).1 == 0 {
        return None;
    }
    Some(multiply(&out, &SQUARE))
}

fn write(value: &Element) -> [u8; 32] {
    let plain = multiply(value, &[1, 0, 0, 0]);
    let mut out = [0u8; 32];
    for i in 0..32usize {
        out[i] = (plain[3 - i / 8] >> (56 - 8 * (i % 8))) as u8;
    }
    out
}

fn choose(mask: u64, yes: &Element, no: &Element) -> Element {
    let mut out = [0u64; 4];
    for i in 0..4usize {
        out[i] = (yes[i] & mask) | (no[i] & !mask);
    }
    out
}

fn minus(left: &Element, right: &Element) -> (Element, u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4usize {
        let total = (left[i] as u128)
            .wrapping_sub(right[i] as u128)
            .wrapping_sub(borrow as u128);
        out[i] = total as u64;
        borrow = (total >> 64) as u64 & 1;
    }
    (out, borrow)
}

fn plus(left: &Element, right: &Element) -> (Element, u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u64;
    for i in 0..4usize {
        let total = left[i] as u128 + right[i] as u128 + carry as u128;
        out[i] = total as u64;
        carry = (total >> 64) as u64;
    }
    (out, carry)
}

fn reduce(value: &Element, carry: u64) -> Element {
    let (less, borrow) = minus(value, &PRIME);
    choose(0u64.wrapping_sub(borrow & (1 - carry)), value, &less)
}

fn add(left: &Element, right: &Element) -> Element {
    let (sum, carry) = plus(left, right);
    reduce(&sum, carry)
}

fn subtract(left: &Element, right: &Element) -> Element {
    let (difference, borrow) = minus(left, right);
    let back = choose(0u64.wrapping_sub(borrow), &PRIME, &[0; 4]);
    plus(&difference, &back).0
}

fn multiply(left: &Element, right: &Element) -> Element {
    let mut sum = [0u64; 6];
    for i in 0..4usize {
        let mut over = 0u128;
        for j in 0..4usize {
            let total = left[i] as u128 * right[j] as u128 + sum[j] as u128 + over;
            sum[j] = total as u64;
            over = total >> 64;
        }
        let total = sum[4] as u128 + over;
        sum[4] = total as u64;
        sum[5] = (total >> 64) as u64;

        let factor = sum[0];
        let mut over = (factor as u128 * PRIME[0] as u128 + factor as u128) >> 64;
        for j in 1..4usize {
            let total = factor as u128 * PRIME[j] as u128 + sum[j] as u128 + over;
            sum[j - 1] = total as u64;
            over = total >> 64;
        }
        let total = sum[4] as u128 + over;
        sum[3] = total as u64;
        sum[4] = sum[5] + (total >> 64) as u64;
    }
    reduce(&[sum[0], sum[1], sum[2], sum[3]], sum[4])
}

#[cfg(test)]
mod tests {
    use super::{public_key, shared_secret};
    use crate::testing::{bytes, hex, unhex};

    #[test]
    fn rfc_5903_exchange() {
        let ours = bytes("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433");
        let theirs = bytes("c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53");
        let shared = "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de";
        assert_eq!(
            hex(&public_key(&ours)),
            "04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c37725811805271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3"
        );
        assert_eq!(
            hex(&shared_secret(&ours, &public_key(&theirs)).unwrap()),
            shared
        );
        assert_eq!(
            hex(&shared_secret(&theirs, &public_key(&ours)).unwrap()),
            shared
        );
    }

    #[test]
    fn edges_of_the_group() {
        let order = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
        let base = public_key(&bytes(&format!("{}01", "00".repeat(31))));
        assert!(shared_secret(&bytes(order), &base).is_none());
        assert!(shared_secret(&[0; 32], &base).is_none());
        let before = public_key(&bytes(&order.replace("632551", "632550")));
        assert_eq!(before[..33], base[..33]);
        assert!(before[33..] != base[33..]);
        let after = public_key(&bytes(&order.replace("632551", "632552")));
        assert_eq!(after, base);
    }

    #[test]
    fn points_off_the_curve_are_refused() {
        let good = public_key(&[5; 32]);
        for i in 0..65 {
            let mut changed = good;
            changed[i] ^= 1;
            assert!(shared_secret(&[3; 32], &changed).is_none());
        }
        for length in 0..65 {
            assert!(shared_secret(&[3; 32], &good[..length]).is_none());
        }
        let prime = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
        let zero = "00".repeat(32);
        let root = "66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4";
        assert!(shared_secret(&[3; 32], &unhex(&format!("04{zero}{root}"))).is_some());
        assert!(shared_secret(&[3; 32], &unhex(&format!("04{prime}{root}"))).is_none());
        assert!(shared_secret(&[3; 32], &[0; 65]).is_none());
    }
}
