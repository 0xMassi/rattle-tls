use std::time::{SystemTime, UNIX_EPOCH};

use crate::x509::Trust;

const FILES: [&str; 2] = ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem"];

pub fn now() -> Result<i64, String> {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| String::from("the clock is before 1970"))?;
    Ok(since.as_secs() as i64)
}

pub fn load() -> Result<Trust, String> {
    let now = now()?;
    if let Ok(path) = std::env::var("SSL_CERT_FILE") {
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
        return Ok(Trust {
            roots: read_pem(&text),
            now,
        });
    }
    for path in FILES {
        if let Ok(text) = std::fs::read_to_string(path) {
            return Ok(Trust {
                roots: read_pem(&text),
                now,
            });
        }
    }
    Err(String::from("no file of trusted authorities"))
}

fn read_pem(text: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut current = None;
    for line in text.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            current = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(bytes) = current.take().and_then(|text| decode_base64(&text)) {
                out.push(bytes);
            }
        } else if let Some(text) = &mut current {
            text.push_str(line);
        }
    }
    out
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut bits = 0u32;
    let mut count = 0;
    for byte in text.trim_end_matches('=').as_bytes() {
        let value = match *byte {
            b'A'..=b'Z' => *byte - b'A',
            b'a'..=b'z' => *byte - b'a' + 26,
            b'0'..=b'9' => *byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = (bits << 6) | value as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{decode_base64, read_pem};

    #[test]
    fn base64_is_decoded() {
        for (text, bytes) in [
            ("", ""),
            ("Zg==", "f"),
            ("Zm8=", "fo"),
            ("Zm9vYmFy", "foobar"),
        ] {
            assert_eq!(decode_base64(text).unwrap(), bytes.as_bytes());
        }
        assert_eq!(decode_base64("+/+/"), Some(vec![251, 255, 191]));
        assert!(decode_base64("Zm9*").is_none());
    }

    #[test]
    fn certificates_are_found_between_other_lines() {
        let text = "# one\n-----BEGIN CERTIFICATE-----\nZm9v\r\nYmFy\n-----END CERTIFICATE-----\nnoise\n-----BEGIN CERTIFICATE-----\nZg==\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nZg==\n";
        assert_eq!(read_pem(text), [b"foobar".to_vec(), b"f".to_vec()]);
    }
}
