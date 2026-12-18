use crate::hash::Hash;
use crate::hmac::hmac;

pub fn extract(hash: Hash, salt: &[u8], secret: &[u8]) -> Vec<u8> {
    hmac(hash, salt, secret)
}

pub fn expand(hash: Hash, key: &[u8], info: &[u8], out: &mut [u8]) {
    assert!(out.len() <= 255 * hash.size());
    let mut block = Vec::new();
    let mut count = 0u8;
    for part in out.chunks_mut(hash.size()) {
        count += 1;
        block.extend_from_slice(info);
        block.push(count);
        block = hmac(hash, key, &block);
        part.copy_from_slice(&block[..part.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::{expand, extract};

    const MAX_OUTPUT: usize = 255 * 32;
    use crate::hash::Hash;
    use crate::sha256::{Sha256, digest};
    use crate::testing::{counting, hex};

    #[test]
    fn rfc_5869_vectors() {
        let prk = extract(Hash::Sha256, &counting(0x00, 13), &[0x0b; 22]);
        assert_eq!(
            hex(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let mut okm = [0u8; 42];
        expand(Hash::Sha256, &prk, &counting(0xf0, 10), &mut okm);
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        let prk = extract(Hash::Sha256, &counting(0x60, 80), &counting(0x00, 80));
        assert_eq!(
            hex(&prk),
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
        );
        let mut okm = [0u8; 82];
        expand(Hash::Sha256, &prk, &counting(0xb0, 80), &mut okm);
        assert_eq!(
            hex(&okm),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
        );
        let prk = extract(Hash::Sha256, b"", &[0x0b; 22]);
        assert_eq!(
            hex(&prk),
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
        );
        let mut okm = [0u8; 42];
        expand(Hash::Sha256, &prk, b"", &mut okm);
        assert_eq!(
            hex(&okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }

    #[test]
    fn every_output_length_to_100() {
        let mut all = Sha256::new();
        for n in 0..101usize {
            let mut out = vec![0u8; n];
            expand(Hash::Sha256, &[7; 32], b"info", &mut out);
            all.update(&out);
        }
        assert_eq!(
            hex(&all.finish()),
            "c7b00eec7d2470b815faaa99423b8dc9bda71bd20cda5f548d5feb9d3035711b"
        );
    }

    #[test]
    fn longest_output() {
        let mut out = vec![0u8; MAX_OUTPUT];
        expand(Hash::Sha256, &[7; 32], b"info", &mut out);
        assert_eq!(
            hex(&digest(&out)),
            "bbb5f84edaeaac97025da57168f1a3b2bd44fd81febd64ebf3f2b0ad54284b72"
        );
    }

    #[test]
    #[should_panic]
    fn too_long_an_output_panics() {
        let mut out = vec![0u8; MAX_OUTPUT + 1];
        expand(Hash::Sha256, &[7; 32], b"info", &mut out);
    }
}
