use crate::chacha20;
use crate::poly1305::{Poly1305, equal};

#[derive(Debug, PartialEq)]
pub struct BadTag;

pub fn seal(key: &[u8; 32], nonce: &[u8; 12], extra: &[u8], data: &mut [u8]) -> [u8; 16] {
    chacha20::apply(key, 1, nonce, data);
    tag(key, nonce, extra, data)
}

pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    extra: &[u8],
    data: &mut [u8],
    expected: &[u8; 16],
) -> Result<(), BadTag> {
    if !equal(&tag(key, nonce, extra, data), expected) {
        return Err(BadTag);
    }
    chacha20::apply(key, 1, nonce, data);
    Ok(())
}

fn tag(key: &[u8; 32], nonce: &[u8; 12], extra: &[u8], sealed: &[u8]) -> [u8; 16] {
    let first = chacha20::block(key, 0, nonce);
    let mut once = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        once[i] = first[i];
        i += 1;
    }
    let mut mac = Poly1305::new(&once);
    update_padded(&mut mac, extra);
    update_padded(&mut mac, sealed);
    mac.update(&(extra.len() as u64).to_le_bytes());
    mac.update(&(sealed.len() as u64).to_le_bytes());
    mac.finish()
}

fn update_padded(mac: &mut Poly1305, data: &[u8]) {
    mac.update(data);
    let mut length = data.len();
    while length % 16 != 0 {
        mac.update(&[0]);
        length += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::{BadTag, open, seal};
    use crate::sha256::Sha256;
    use crate::testing::{counting, hex};

    fn key() -> [u8; 32] {
        counting(0x80, 32).try_into().unwrap()
    }

    #[test]
    fn rfc_8439_sealing() {
        let nonce = [7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let extra = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plain = *b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut data = plain;
        let tag = seal(&key(), &nonce, &extra, &mut data);
        assert_eq!(
            hex(&data),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
        );
        assert_eq!(hex(&tag), "1ae10b594f09e26a7e902ecbd0600691");
        assert_eq!(open(&key(), &nonce, &extra, &mut data, &tag), Ok(()));
        assert_eq!(data, plain);
    }

    #[test]
    fn every_length_to_200() {
        let mut all = Sha256::new();
        for n in 0..201usize {
            let mut data = counting(n as u8, n);
            let tag = seal(&key(), &[n as u8; 12], &counting(1, n % 37), &mut data);
            all.update(&data);
            all.update(&tag);
        }
        assert_eq!(
            hex(&all.finish()),
            "202493592ae773193e350d130d6f0dc1b0e9a3b139eefb39ed41ed3544a9dc2b"
        );
    }

    #[test]
    fn any_change_is_refused_and_leaves_the_data_sealed() {
        let (nonce, extra) = ([3; 12], [4; 5]);
        let mut sealed = counting(0, 40);
        let tag = seal(&key(), &nonce, &extra, &mut sealed);
        for i in 0..40usize {
            let mut data = sealed.clone();
            data[i] ^= 1;
            let changed = data.clone();
            assert_eq!(open(&key(), &nonce, &extra, &mut data, &tag), Err(BadTag));
            assert_eq!(data, changed);
        }
        let mut data = sealed.clone();
        assert_eq!(open(&[0; 32], &nonce, &extra, &mut data, &tag), Err(BadTag));
        assert_eq!(open(&key(), &[2; 12], &extra, &mut data, &tag), Err(BadTag));
        assert_eq!(open(&key(), &nonce, &[4; 6], &mut data, &tag), Err(BadTag));
        assert_eq!(
            open(&key(), &nonce, &extra, &mut data, &[0; 16]),
            Err(BadTag)
        );
        assert_eq!(data, sealed);
    }
}
