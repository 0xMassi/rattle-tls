use crate::bignum::{Modulus, limbs, to_bytes};
use crate::hash::Hash;

pub struct RsaKey {
    modulus: Modulus,
    exponent: u64,
    length: usize,
}

impl RsaKey {
    pub fn new(modulus: &[u8], exponent: &[u8]) -> Option<RsaKey> {
        if exponent.is_empty() || exponent.len() > 4 {
            return None;
        }
        let exponent = limbs(exponent, 1)[0];
        let modulus = Modulus::new(modulus)?;
        if modulus.bits() < 2048 || modulus.bits() > 8192 || exponent < 3 || exponent & 1 == 0 {
            return None;
        }
        let length = modulus.bits().div_ceil(8);
        Some(RsaKey {
            modulus,
            exponent,
            length,
        })
    }

    pub fn verify_pkcs1(&self, hash: Hash, message: &[u8], signature: &[u8]) -> bool {
        let Some(found) = self.recover(signature) else {
            return false;
        };
        let identifier = match hash {
            Hash::Sha256 => 1,
            Hash::Sha384 => 2,
            Hash::Sha512 => 3,
        };
        let size = hash.size() as u8;
        let mut tail = vec![0, 0x30, 17 + size, 0x30, 13, 6, 9];
        tail.extend_from_slice(&[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, identifier]);
        tail.extend_from_slice(&[5, 0, 4, size]);
        tail.extend_from_slice(&hash.digest(message));
        let mut expected = vec![0xff; self.length - tail.len()];
        expected[0] = 0;
        expected[1] = 1;
        expected.extend_from_slice(&tail);
        found == expected
    }

    pub fn verify_pss(&self, hash: Hash, message: &[u8], signature: &[u8]) -> bool {
        let Some(found) = self.recover(signature) else {
            return false;
        };
        let spare = (8 - (self.modulus.bits() - 1) % 8) % 8;
        let mut encoded = &found[..];
        if self.modulus.bits() % 8 == 1 {
            if encoded[0] != 0 {
                return false;
            }
            encoded = &encoded[1..];
        }
        let size = hash.size();
        let masked_length = encoded.len() - size - 1;
        let (masked, rest) = encoded.split_at(masked_length);
        let (inner, trailer) = rest.split_at(size);
        let allowed = 0xffu8 >> spare;
        if trailer[0] != 0xbc || masked[0] & !allowed != 0 {
            return false;
        }

        let mut block = mask(hash, inner, masked_length);
        let mut i = 0;
        while i < masked_length {
            block[i] ^= masked[i];
            i += 1;
        }
        block[0] &= allowed;
        let (padding, salt) = block.split_at(masked_length - size);
        let mut i = 0;
        while i < padding.len() - 1 {
            if padding[i] != 0 {
                return false;
            }
            i += 1;
        }
        if padding[padding.len() - 1] != 1 {
            return false;
        }
        let mut salted = vec![0u8; 8];
        salted.extend_from_slice(&hash.digest(message));
        salted.extend_from_slice(salt);
        hash.digest(&salted) == inner
    }

    fn recover(&self, signature: &[u8]) -> Option<Vec<u8>> {
        if signature.len() != self.length {
            return None;
        }
        let value = self.modulus.enter(&self.modulus.read(signature)?);
        let power = self.modulus.power(&value, &[self.exponent]);
        Some(to_bytes(&self.modulus.leave(&power), self.length))
    }
}

fn mask(hash: Hash, seed: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter = 0u32;
    while out.len() < length {
        let mut input = seed.to_vec();
        input.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&hash.digest(&input));
        counter += 1;
    }
    out.truncate(length);
    out
}

#[cfg(test)]
mod tests {
    use super::RsaKey;
    use crate::hash::Hash;
    use crate::testing::unhex;

    const MODULUS: &str = "b2340ae5c57418cf61349a24d2b0512b51d6f0ba72687f4bf7e246a9967182847d4c2d70608eaadb23452c8defc34bd966430503d94db8332d52ca3fa4a42f10a8c2e4a0dc2e61d66bc6039b6b29e31e93159b2314bb453dd3658b81510dd0c2284cf7fa25094b23968948eee71f860f5b076f80f0449415693a54dda60409357adc77fd7a65a5955b7af6c1e967df661b2539fd86f62a936294ee15e7d2948df7c5236ad5f54d62efa62077ed87d8c4107cf8245e127ebc672f3e5baef4f57ac252c9f6fcb812e9b27708d005c02b0c3cb5c2ff0b04d08c811b596b7b0e2fb217b4f77a4e792702879d0fbbfa0d69afdd01f04588d8c98821afc446812d7e39";

    fn check(hash: Hash, pkcs1: &str, pss: &str) {
        let key = RsaKey::new(&unhex(MODULUS), &[1, 0, 1]).unwrap();
        let (pkcs1, pss) = (unhex(pkcs1), unhex(pss));
        assert!(key.verify_pkcs1(hash, b"webclaw", &pkcs1));
        assert!(key.verify_pss(hash, b"webclaw", &pss));
        assert!(!key.verify_pkcs1(hash, b"webclaw", &pss));
        assert!(!key.verify_pss(hash, b"webclaw", &pkcs1));
        assert!(!key.verify_pkcs1(hash, b"other", &pkcs1));
        assert!(!key.verify_pss(hash, b"other", &pss));
        assert!(!key.verify_pss(hash, b"webclaw", &pss[1..]));
        for i in [0usize, 100, 255] {
            let (mut pkcs1, mut pss) = (pkcs1.clone(), pss.clone());
            pkcs1[i] ^= 1;
            pss[i] ^= 1;
            assert!(!key.verify_pkcs1(hash, b"webclaw", &pkcs1));
            assert!(!key.verify_pss(hash, b"webclaw", &pss));
        }
    }

    #[test]
    fn openssl_signatures() {
        check(
            Hash::Sha256,
            "1e69ae32296142dd5a29a2c0ad2d672bc1ad5291b7cf46bc19b7aba9e39a801409e757c08d522d0ed5cdf2e7473ce15b7db1bea0887a735ca63a72914dce2079d575052729d612462ac32010d9ec0dc39973aebccd8dda6e4795b027b968940f23a65ec3911ebcb763ba53a3dbd87e1fc28c6f318c35f3fcc8769362c2feb749d01c55d4ec987dc0ce872ab53eddab0e162dd4895569c26e85528e1e0fe9e03ad85bb180aaaac9ba7f48729649cfe058a5c6fd456efbc697cf75fb9804ead574cb6dab7fa5683fc23d56953c500d1e139ece7ea6641f44195909ae2236a2f36318778d3b2cd9bfec8006c5cbd85f98f52a13bb0217bb37f4db22f9c3d207199c",
            "93f71207967f791d820579e090fbb8ec821c6236c8f95d0bb4450a12b0cb2f0f5ff5302b8548b725e89f31b82e33e3e4b97b627dc523ea0c2289903bcdbb19c24825bf37e801ad1c1479d4d42bb2a55a664a1fa23a55f692898e3d0cd07ebe5a8b60ebcaa279d474d52bb47dbeac6684f08a4f93710c2c504816d9ec35970cf86be264ae1ba8bb87c4e59503148d779cfda0da018d95c428d3a7744e0d10871102148f4da4eca09ad86a6f1594c7666da006976b8f6dfc8c964f1a7e6dd88b5532797b4d1bba8d1ad4eb0e8865c726f9a1de08724fbf4ed8876d378e3654de4ca81b932b7e0fee758038fbe33e8127bb8a12dd86f13b345246bf2a09e1262136",
        );
        check(
            Hash::Sha512,
            "1a48d6d5892e12abe8ca3a963adf0f073bda4eea4f3c94fe6a84af0cac58c785a3abf0e7ea91b662e926c2fe895524d4228f88a2ae38f16faaa96662f1d91debe76e94c79e4eb762c5a484ae26ae020935a64cf819bc6c140662cfa50a1d50546430a1b8f3b990173f9e33c9aff209bb15934066b85191f3b6e91eb977e7a3b62b1e64c3eebacc3bcebb76be4eff6bcae076b7551c7d1f7a02d8f501deef08e52ec0620e16c2116fc1edd3108cb507697b26b21dd79b53e36ad59128509a34a328d15fc096dadad9c2ac514e627e0f5fe5fce0eee07690966fac7f3f59708a8309e1fb033b343b7c76fa9bf3f150d9074fac2ccd16d6e4ef6a37f327dcf11879",
            "741723349dcd9466450b5f91d852e91e71e7ceb49e77764faa84007c25a56ecde168bd9109c9568f1e7713d5166bad140401739aab85303af9473aeb26747b434d802cfa822870d3ce6a285036f3d73f4cc1bcb5b10a1eec5bd09e89488592b688a7ae061677a8b30cdc69b6a2217b1213ec128be30de64b2c1da19d3ac6b39822120a6c4f95a9b1b8237cb6819c3a1a3e5d8c516f202f12d3a2250323ebb6f7f778da2ba3513c922ee390dd46fed2c9b9b813370a3b7755b911cb5fd3707f67b1f3a526b73aac103bc5d355052b9da5d87739b64a5809a5a9a810b7a2559f07e52dae2ea017f8a1d2fa4e2ea84dcdfac9e427433ba5b7849742cc1a9d142488",
        );
    }

    #[test]
    fn weak_keys_are_refused() {
        assert!(RsaKey::new(&[0xff; 128], &[1, 0, 1]).is_none());
        assert!(RsaKey::new(&unhex(MODULUS), &[1]).is_none());
        assert!(RsaKey::new(&unhex(MODULUS), &[2]).is_none());
        assert!(RsaKey::new(&unhex(MODULUS), &[]).is_none());
    }
}
