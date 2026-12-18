use crate::sha256;
use crate::sha512;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn size(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha256 => sha256::digest(data).to_vec(),
            Hash::Sha384 => sha512::digest_384(data).to_vec(),
            Hash::Sha512 => sha512::digest_512(data).to_vec(),
        }
    }
}
