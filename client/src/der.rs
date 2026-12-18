pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OBJECT: u8 = 0x06;
pub const SEQUENCE: u8 = 0x30;

pub struct Der<'a> {
    rest: &'a [u8],
}

pub struct Element<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub whole: &'a [u8],
}

impl<'a> Der<'a> {
    pub fn new(bytes: &'a [u8]) -> Der<'a> {
        Der { rest: bytes }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub fn finish(&self) -> Option<()> {
        if self.is_empty() { Some(()) } else { None }
    }

    pub fn has(&self, tag: u8) -> bool {
        !self.rest.is_empty() && self.rest[0] == tag
    }

    pub fn next(&mut self) -> Option<Element<'a>> {
        let all = self.rest;
        if all.len() < 2 || all[0] & 31 == 31 {
            return None;
        }
        let mut start = 2;
        let mut length = all[1] as usize;
        if length >= 128 {
            let width = length - 128;
            if width == 0 || width > 3 || all.len() < 2 + width {
                return None;
            }
            length = 0;
            for byte in &all[2..2 + width] {
                length = (length << 8) | *byte as usize;
            }
            if length < 128 || length >> (8 * (width - 1)) == 0 {
                return None;
            }
            start += width;
        }
        if all.len() - start < length {
            return None;
        }
        let (whole, rest) = all.split_at(start + length);
        self.rest = rest;
        Some(Element {
            tag: whole[0],
            content: &whole[start..],
            whole,
        })
    }

    pub fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        let element = self.next()?;
        if element.tag == tag {
            Some(element.content)
        } else {
            None
        }
    }

    pub fn whole(&mut self, tag: u8) -> Option<&'a [u8]> {
        let element = self.next()?;
        if element.tag == tag {
            Some(element.whole)
        } else {
            None
        }
    }

    pub fn inside(&mut self, tag: u8) -> Option<Der<'a>> {
        Some(Der::new(self.expect(tag)?))
    }

    pub fn natural(&mut self) -> Option<&'a [u8]> {
        let content = self.expect(INTEGER)?;
        if content.is_empty() || content[0] >= 128 {
            return None;
        }
        if content.len() == 1 || content[0] != 0 {
            return Some(content);
        }
        if content[1] < 128 {
            return None;
        }
        Some(&content[1..])
    }

    pub fn whole_bits(&mut self) -> Option<&'a [u8]> {
        let content = self.expect(BIT_STRING)?;
        if content.is_empty() || content[0] != 0 {
            return None;
        }
        Some(&content[1..])
    }
}

pub fn wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = content.len().to_be_bytes();
    let mut out = vec![tag];
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else {
        let mut first = 0;
        while length[first] == 0 {
            first += 1;
        }
        out.push(128 + (length.len() - first) as u8);
        out.extend_from_slice(&length[first..]);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests {
    use super::{Der, INTEGER, SEQUENCE, wrap};

    #[test]
    fn wrapped_content_comes_back() {
        for length in [0usize, 1, 127, 128, 255, 256, 65535, 65536] {
            let content = vec![7u8; length];
            let bytes = wrap(SEQUENCE, &content);
            let mut der = Der::new(&bytes);
            assert_eq!(der.expect(SEQUENCE), Some(&content[..]));
            assert!(der.is_empty());
        }
    }

    #[test]
    fn elements_are_read() {
        let mut der = Der::new(&[0x30, 3, 2, 1, 5, 2, 2, 0, 200]);
        let mut inner = der.inside(SEQUENCE).unwrap();
        assert_eq!(inner.natural(), Some(&[5][..]));
        assert!(inner.is_empty());
        assert_eq!(der.natural(), Some(&[200][..]));
        assert!(der.finish().is_some());

        let mut long = vec![2, 0x81, 200];
        long.extend_from_slice(&[7; 200]);
        assert_eq!(Der::new(&long).expect(INTEGER).unwrap().len(), 200);
    }

    #[test]
    fn malformed_elements_are_refused() {
        for bytes in [
            &[][..],
            &[2],
            &[2, 1],
            &[2, 0x80, 0, 0],
            &[2, 0x81, 1, 7],
            &[2, 0x82, 0, 200],
            &[2, 0x84, 0xff, 0xff, 0xff, 0xff],
            &[0x1f, 1, 1],
        ] {
            assert!(Der::new(bytes).next().is_none());
        }
        for bytes in [&[2, 0][..], &[2, 1, 128], &[2, 2, 0, 5], &[3, 1, 0]] {
            assert!(Der::new(bytes).natural().is_none());
        }
    }
}
