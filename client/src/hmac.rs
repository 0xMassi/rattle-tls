use crate::hash::Hash;

pub fn hmac(hash: Hash, key: &[u8], data: &[u8]) -> Vec<u8> {
    let width = if hash == Hash::Sha256 { 64 } else { 128 };
    let mut short = if key.len() > width {
        hash.digest(key)
    } else {
        key.to_vec()
    };
    short.resize(width, 0);
    let mut inner = Vec::new();
    let mut outer = Vec::new();
    for byte in short {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5c);
    }
    inner.extend_from_slice(data);
    outer.extend_from_slice(&hash.digest(&inner));
    hash.digest(&outer)
}

#[cfg(test)]
mod tests {
    use super::hmac;
    use crate::hash::Hash;
    use crate::sha256::Sha256;
    use crate::testing::{counting, hex};

    #[test]
    fn rfc_4231_vectors() {
        assert_eq!(
            hex(&hmac(Hash::Sha256, &[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac(
                Hash::Sha256,
                b"Jefe",
                b"what do ya want for nothing?"
            )),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac(Hash::Sha256, &[0xaa; 20], &[0xdd; 50])),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        assert_eq!(
            hex(&hmac(Hash::Sha256, &counting(1, 25), &[0xcd; 50])),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );
        assert_eq!(
            hex(&hmac(
                Hash::Sha256,
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        assert_eq!(hex(&hmac(Hash::Sha256, &[0xaa; 131], b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.")), "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
    }

    #[test]
    fn rfc_4231_vectors_for_sha_384() {
        assert_eq!(
            hex(&hmac(
                Hash::Sha384,
                b"Jefe",
                b"what do ya want for nothing?"
            )),
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
        );
        assert_eq!(
            hex(&hmac(
                Hash::Sha384,
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"
        );
    }

    #[test]
    fn every_key_length_to_130() {
        let mut all = Sha256::new();
        for n in 0..131usize {
            all.update(&hmac(Hash::Sha256, &counting(n as u8, n), &counting(3, n)));
        }
        assert_eq!(
            hex(&all.finish()),
            "baef33c14010f4c609353099a6cd4b8d988905b51cae0de2d1032151cb18e9fe"
        );
    }
}
