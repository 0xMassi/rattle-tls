pub mod chacha20;
pub mod chacha20poly1305;
pub mod hkdf;
pub mod hmac;
pub mod poly1305;
pub mod sha256;
pub mod x25519;

#[cfg(test)]
mod testing {
    pub fn hex(bytes: &[u8]) -> String {
        let mut out = String::new();
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    pub fn counting(first: u8, length: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..length {
            out.push(((first as usize + i) % 256) as u8);
        }
        out
    }
}
