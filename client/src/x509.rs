use crate::der::{BIT_STRING, Der, INTEGER, OBJECT, OCTET_STRING, SEQUENCE};
use crate::ecdsa::{Curve, EcKey};
use crate::hash::Hash;
use crate::rsa::RsaKey;

const RSA_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
const EC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
const P384: &[u8] = &[0x2b, 0x81, 4, 0, 0x22];
const SERVER_AUTH: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 1];
const ANSWER_SIGNING: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 9];
const AUTHORITY_ACCESS: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 1];
const RESPONDER: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 1];
const DNS_NAME: u8 = 0x82;
const URI: u8 = 0x86;
const MAX_INTERMEDIATES: usize = 6;
const MAX_SIGNATURES: usize = 50;

pub struct Trust {
    pub roots: Vec<Vec<u8>>,
    pub now: i64,
}

pub enum PublicKey {
    Rsa(RsaKey),
    Ec(EcKey),
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Algorithm {
    Pkcs1(Hash),
    Ecdsa(Hash),
}

pub struct Signed<'a> {
    whole: &'a [u8],
    pub content: &'a [u8],
    pub algorithm: &'a [u8],
    signature: &'a [u8],
}

pub struct Certificate<'a> {
    pub signed: Signed<'a>,
    serial: &'a [u8],
    pub issuer: &'a [u8],
    subject: &'a [u8],
    not_before: i64,
    not_after: i64,
    pub key: &'a [u8],
    pub extensions: Extensions<'a>,
}

pub struct Extensions<'a> {
    is_ca: bool,
    path_length: Option<usize>,
    pub can_sign: bool,
    can_sign_certificates: bool,
    can_sign_lists: bool,
    can_serve: bool,
    pub can_answer: bool,
    names: Option<&'a [u8]>,
    lists: Vec<String>,
    responders: Vec<String>,
    pub has_unsupported: bool,
}

pub struct Extension<'a> {
    pub object: &'a [u8],
    pub is_critical: bool,
    pub value: &'a [u8],
}

pub struct Link {
    pub serial: Vec<u8>,
    pub is_ca: bool,
    pub lifetime: i64,
    pub lists: Vec<String>,
    pub responders: Vec<String>,
    pub issuer: Vec<u8>,
    pub key: Vec<u8>,
    pub signs_lists: bool,
}

pub fn verify_chain(
    chain: &[&[u8]],
    trust: &Trust,
    host: &str,
) -> Result<(PublicKey, Vec<Link>), &'static str> {
    let Some((first, others)) = chain.split_first() else {
        return Err("no certificate");
    };
    let leaf = parse(first).ok_or("malformed certificate")?;
    leaf.check_dates(trust.now)?;
    if leaf.extensions.has_unsupported {
        return Err("certificate has an unsupported critical extension");
    }
    if leaf.extensions.is_ca {
        return Err("certificate belongs to an authority, not a site");
    }
    if !leaf.extensions.can_serve || !leaf.extensions.can_sign {
        return Err("certificate is not for servers");
    }
    if !covers(leaf.extensions.names, host) {
        return Err("certificate is for another site");
    }
    let key = read_key(leaf.key).ok_or("certificate has an unsupported key")?;

    let mut roots = Vec::new();
    for root in &trust.roots {
        if let Some(root) = parse(root) {
            roots.push(root);
        }
    }
    let mut intermediates = Vec::new();
    for other in others {
        if let Some(other) = parse(other) {
            intermediates.push(other);
        }
    }
    let mut search = Search {
        roots: &roots,
        intermediates: &intermediates,
        now: trust.now,
        signatures: 0,
    };
    match search.reach_root(&leaf, 0) {
        Some(links) => Ok((key, links)),
        None => Err("certificate is not from a trusted authority"),
    }
}

struct Search<'a> {
    roots: &'a [Certificate<'a>],
    intermediates: &'a [Certificate<'a>],
    now: i64,
    signatures: usize,
}

impl<'a> Search<'a> {
    fn reach_root(&mut self, child: &Certificate<'a>, below: usize) -> Option<Vec<Link>> {
        for root in self.roots {
            if self.signed(root, child, below) {
                return Some(vec![child.link(root)]);
            }
        }
        if below == MAX_INTERMEDIATES {
            return None;
        }
        for issuer in self.intermediates {
            if self.signed(issuer, child, below) {
                if let Some(mut links) = self.reach_root(issuer, below + 1) {
                    links.push(child.link(issuer));
                    return Some(links);
                }
            }
        }
        None
    }

    fn signed(&mut self, issuer: &Certificate<'a>, child: &Certificate<'a>, below: usize) -> bool {
        if issuer.subject != child.issuer || !issuer.can_issue(self.now, below) {
            return false;
        }
        if self.signatures == MAX_SIGNATURES {
            return false;
        }
        self.signatures += 1;
        child.signed.is_by(issuer.key)
    }
}

impl Signed<'_> {
    pub fn is_by(&self, key: &[u8]) -> bool {
        match (read_key(key), read_algorithm(self.algorithm)) {
            (Some(PublicKey::Rsa(key)), Some(Algorithm::Pkcs1(hash))) => {
                key.verify_pkcs1(hash, self.whole, self.signature)
            }
            (Some(PublicKey::Ec(key)), Some(Algorithm::Ecdsa(hash))) => {
                key.verify(hash, self.whole, self.signature)
            }
            _ => false,
        }
    }
}

impl<'a> Certificate<'a> {
    fn link(&self, issuer: &Certificate<'a>) -> Link {
        Link {
            serial: self.serial.to_vec(),
            is_ca: self.extensions.is_ca,
            lifetime: self.not_after - self.not_before,
            lists: self.extensions.lists.clone(),
            responders: self.extensions.responders.clone(),
            issuer: issuer.subject.to_vec(),
            key: issuer.key.to_vec(),
            signs_lists: issuer.extensions.can_sign_lists,
        }
    }

    pub fn check_dates(&self, now: i64) -> Result<(), &'static str> {
        if now < self.not_before {
            Err("certificate is not valid yet")
        } else if now > self.not_after {
            Err("certificate has expired")
        } else {
            Ok(())
        }
    }

    fn can_issue(&self, now: i64, below: usize) -> bool {
        let extensions = &self.extensions;
        let is_deep_enough = match extensions.path_length {
            Some(limit) => below <= limit,
            None => true,
        };
        extensions.is_ca
            && extensions.can_sign_certificates
            && extensions.can_serve
            && !extensions.has_unsupported
            && is_deep_enough
            && self.check_dates(now).is_ok()
    }
}

pub fn parse(bytes: &[u8]) -> Option<Certificate<'_>> {
    let mut outer = Der::new(bytes);
    let mut certificate = outer.inside(SEQUENCE)?;
    outer.finish()?;
    let signed = read_signed(&mut certificate)?;
    certificate.finish()?;

    let mut body = Der::new(signed.content);
    let mut version = body.inside(0xa0)?;
    if version.expect(INTEGER)? != [2] {
        return None;
    }
    version.finish()?;
    let serial = body.expect(INTEGER)?;
    if body.expect(SEQUENCE)? != signed.algorithm {
        return None;
    }
    let issuer = body.whole(SEQUENCE)?;
    let mut dates = body.inside(SEQUENCE)?;
    let not_before = read_time(&mut dates)?;
    let not_after = read_time(&mut dates)?;
    dates.finish()?;
    let subject = body.whole(SEQUENCE)?;
    let key = body.expect(SEQUENCE)?;
    for tag in [0x81, 0x82, 0xa1, 0xa2] {
        if body.has(tag) {
            body.next()?;
        }
    }
    let extensions = read_extensions(&mut body)?;
    body.finish()?;
    Some(Certificate {
        signed,
        serial,
        issuer,
        subject,
        not_before,
        not_after,
        key,
        extensions,
    })
}

pub fn read_signed<'a>(der: &mut Der<'a>) -> Option<Signed<'a>> {
    let body = der.next()?;
    if body.tag != SEQUENCE {
        return None;
    }
    Some(Signed {
        whole: body.whole,
        content: body.content,
        algorithm: der.expect(SEQUENCE)?,
        signature: der.whole_bits()?,
    })
}

pub fn read_extension<'a>(list: &mut Der<'a>) -> Option<Extension<'a>> {
    let mut extension = list.inside(SEQUENCE)?;
    let object = extension.expect(OBJECT)?;
    let is_critical = extension.has(1);
    if is_critical && extension.expect(1)? != [0xff] {
        return None;
    }
    let value = extension.expect(OCTET_STRING)?;
    extension.finish()?;
    Some(Extension {
        object,
        is_critical,
        value,
    })
}

pub fn read_uris(point: &[u8], out: &mut Vec<String>) -> Option<()> {
    let mut point = Der::new(point);
    if !point.has(0xa0) {
        return Some(());
    }
    let mut names = point.inside(0xa0)?;
    point.finish()?;
    while !names.is_empty() {
        let name = names.next()?;
        if name.tag == URI {
            out.push(String::from_utf8(name.content.to_vec()).ok()?);
        }
    }
    Some(())
}

pub fn key_bits(content: &[u8]) -> Option<&[u8]> {
    let mut der = Der::new(content);
    der.next()?;
    der.whole_bits()
}

fn read_algorithm(content: &[u8]) -> Option<Algorithm> {
    let mut der = Der::new(content);
    let object = der.expect(OBJECT)?;
    let (last, start) = object.split_last()?;
    if start == &RSA_KEY[..8] {
        if der.expect(5)? != [] as [u8; 0] {
            return None;
        }
        der.finish()?;
        return match *last {
            11 => Some(Algorithm::Pkcs1(Hash::Sha256)),
            12 => Some(Algorithm::Pkcs1(Hash::Sha384)),
            13 => Some(Algorithm::Pkcs1(Hash::Sha512)),
            _ => None,
        };
    }
    der.finish()?;
    if start != [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3] {
        return None;
    }
    match *last {
        2 => Some(Algorithm::Ecdsa(Hash::Sha256)),
        3 => Some(Algorithm::Ecdsa(Hash::Sha384)),
        4 => Some(Algorithm::Ecdsa(Hash::Sha512)),
        _ => None,
    }
}

fn read_key(content: &[u8]) -> Option<PublicKey> {
    let mut der = Der::new(content);
    let mut algorithm = der.inside(SEQUENCE)?;
    let bits = der.whole_bits()?;
    der.finish()?;
    let object = algorithm.expect(OBJECT)?;
    if object == RSA_KEY {
        let mut outer = Der::new(bits);
        let mut pair = outer.inside(SEQUENCE)?;
        outer.finish()?;
        let modulus = pair.natural()?;
        let exponent = pair.natural()?;
        pair.finish()?;
        return Some(PublicKey::Rsa(RsaKey::new(modulus, exponent)?));
    }
    if object != EC_KEY {
        return None;
    }
    let curve = algorithm.expect(OBJECT)?;
    algorithm.finish()?;
    let curve = if curve == P256 {
        Curve::P256
    } else if curve == P384 {
        Curve::P384
    } else {
        return None;
    };
    Some(PublicKey::Ec(EcKey::new(curve, bits)?))
}

fn read_extensions<'a>(body: &mut Der<'a>) -> Option<Extensions<'a>> {
    let mut out = Extensions {
        is_ca: false,
        path_length: None,
        can_sign: true,
        can_sign_certificates: true,
        can_sign_lists: true,
        can_serve: true,
        can_answer: false,
        names: None,
        lists: Vec::new(),
        responders: Vec::new(),
        has_unsupported: false,
    };
    if body.is_empty() {
        return Some(out);
    }
    let mut wrapper = body.inside(0xa3)?;
    let mut list = wrapper.inside(SEQUENCE)?;
    wrapper.finish()?;
    let mut seen: Vec<&[u8]> = Vec::new();
    while !list.is_empty() {
        let Extension {
            object,
            is_critical,
            value,
        } = read_extension(&mut list)?;
        for other in &seen {
            if *other == object {
                return None;
            }
        }
        seen.push(object);

        let mut der = Der::new(value);
        match object {
            [0x55, 0x1d, 19] => {
                let mut limits = der.inside(SEQUENCE)?;
                if limits.has(1) {
                    out.is_ca = limits.expect(1)? == [0xff];
                }
                if limits.has(INTEGER) {
                    let length = limits.natural()?;
                    if length.len() != 1 || !out.is_ca {
                        return None;
                    }
                    out.path_length = Some(length[0] as usize);
                }
                limits.finish()?;
            }
            [0x55, 0x1d, 15] => {
                let bits = der.expect(BIT_STRING)?;
                if bits.len() < 2 || bits[0] > 7 {
                    return None;
                }
                out.can_sign = bits[1] & 0x80 != 0;
                out.can_sign_certificates = bits[1] & 4 != 0;
                out.can_sign_lists = bits[1] & 2 != 0;
            }
            [0x55, 0x1d, 37] => {
                let mut purposes = der.inside(SEQUENCE)?;
                out.can_serve = false;
                while !purposes.is_empty() {
                    let purpose = purposes.expect(OBJECT)?;
                    out.can_serve |= purpose == SERVER_AUTH;
                    out.can_answer |= purpose == ANSWER_SIGNING;
                }
            }
            [0x55, 0x1d, 17] => out.names = Some(der.expect(SEQUENCE)?),
            [0x55, 0x1d, 31] => {
                let mut points = der.inside(SEQUENCE)?;
                while !points.is_empty() {
                    let mut point = points.inside(SEQUENCE)?;
                    if point.has(0xa0) {
                        let names = point.expect(0xa0)?;
                        if point.is_empty() {
                            read_uris(names, &mut out.lists)?;
                        }
                    }
                }
            }
            AUTHORITY_ACCESS => {
                let mut services = der.inside(SEQUENCE)?;
                while !services.is_empty() {
                    let mut service = services.inside(SEQUENCE)?;
                    let method = service.expect(OBJECT)?;
                    let place = service.next()?;
                    if method == RESPONDER && place.tag == URI {
                        out.responders
                            .push(String::from_utf8(place.content.to_vec()).ok()?);
                    }
                }
            }
            [0x55, 0x1d, 30] => {
                out.has_unsupported = true;
                continue;
            }
            [0x55, 0x1d, 32] => continue,
            _ => {
                out.has_unsupported |= is_critical;
                continue;
            }
        }
        der.finish()?;
    }
    Some(out)
}

fn covers(names: Option<&[u8]>, host: &str) -> bool {
    let host = host.as_bytes();
    let mut is_address = true;
    for byte in host {
        if !byte.is_ascii_digit() && *byte != b'.' {
            is_address = false;
        }
    }
    let Some(names) = names else {
        return false;
    };
    let mut der = Der::new(names);
    let mut is_covered = false;
    while !der.is_empty() {
        let Some(name) = der.next() else {
            return false;
        };
        if name.tag == DNS_NAME && !is_address && matches(name.content, host) {
            is_covered = true;
        }
    }
    is_covered
}

fn matches(pattern: &[u8], host: &[u8]) -> bool {
    if host.is_empty() || pattern.contains(&0) {
        return false;
    }
    if let Some(suffix) = pattern.strip_prefix(b"*") {
        let Some(dot) = host.iter().position(|byte| *byte == b'.') else {
            return false;
        };
        return dot > 0
            && suffix.len() > 1
            && suffix[0] == b'.'
            && suffix[1..].contains(&b'.')
            && !suffix.contains(&b'*')
            && suffix.eq_ignore_ascii_case(&host[dot..]);
    }
    !pattern.contains(&b'*') && pattern.eq_ignore_ascii_case(host)
}

pub fn read_time(der: &mut Der<'_>) -> Option<i64> {
    let element = der.next()?;
    let (digits, century_width) = match element.tag {
        0x17 if element.content.len() == 13 => (element.content, 0),
        0x18 if element.content.len() == 15 => (element.content, 2),
        _ => return None,
    };
    if digits[digits.len() - 1] != b'Z' {
        return None;
    }
    let mut pairs = [0i64; 7];
    let mut i = 0;
    while i < digits.len() - 1 {
        if !digits[i].is_ascii_digit() {
            return None;
        }
        let slot = (i + 2 - century_width) / 2;
        pairs[slot] = pairs[slot] * 10 + (digits[i] - b'0') as i64;
        i += 1;
    }
    let [mut century, year, month, day, hour, minute, second] = pairs;
    if century_width == 0 {
        century = if year < 50 { 20 } else { 19 };
    }
    seconds(century * 100 + year, month, day, hour, minute, second)
}

pub fn seconds(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
) -> Option<i64> {
    if month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let lengths = [
        31,
        28 + is_leap as i64,
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day < 1 || day > lengths[month as usize - 1] {
        return None;
    }
    let mut days = day - 1;
    for length in &lengths[..month as usize - 1] {
        days += *length;
    }
    let before = year + 399;
    days += (year - 1970) * 365 + (before / 4 - before / 100 + before / 400) - 574;
    Some(((days * 24 + hour) * 60 + minute) * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::{matches, read_time};
    use crate::der::Der;

    fn time(text: &str) -> Option<i64> {
        let mut bytes = vec![if text.len() == 13 { 0x17 } else { 0x18 }, text.len() as u8];
        bytes.extend_from_slice(text.as_bytes());
        read_time(&mut Der::new(&bytes))
    }

    #[test]
    fn times_become_unix_seconds() {
        assert_eq!(time("700101000000Z"), Some(0));
        assert_eq!(time("500101000000Z"), Some(-631152000));
        assert_eq!(time("491231235959Z"), Some(2524607999));
        assert_eq!(time("240229120000Z"), Some(1709208000));
        assert_eq!(time("000301000000Z"), Some(951868800));
        assert_eq!(time("261218213000Z"), Some(1797629400));
        assert_eq!(time("20500101000000Z"), Some(2524608000));
        assert_eq!(time("21000301000000Z"), Some(4107542400));
        assert_eq!(time("20000229235959Z"), Some(951868799));
        assert_eq!(time("99991231235959Z"), Some(253402300799));
        assert_eq!(time("19700101000001Z"), Some(1));
        for bad in [
            "250229000000Z",
            "251301000000Z",
            "250100000000Z",
            "250101240000Z",
            "2501010000000",
            "25010100000xZ",
            "21000229000000Z",
            "202501010000Z",
        ] {
            assert_eq!(time(bad), None);
        }
    }

    #[test]
    fn names_match_whole_labels() {
        for (pattern, host) in [
            ("example.com", "example.com"),
            ("EXAMPLE.com", "example.COM"),
            ("*.example.com", "www.example.com"),
        ] {
            assert!(matches(pattern.as_bytes(), host.as_bytes()));
        }
        for (pattern, host) in [
            ("example.com", "www.example.com"),
            ("example.com", "example.com.evil.net"),
            ("example.com\0.evil.net", "example.com"),
            ("*.example.com", "example.com"),
            ("*.example.com", "a.b.example.com"),
            ("*.example.com", ".example.com"),
            ("*.com", "example.com"),
            ("*", "example"),
            ("*", "example.com"),
            ("w*.example.com", "www.example.com"),
            ("www.*.com", "www.example.com"),
            ("*.*.com", "www.example.com"),
            ("", ""),
        ] {
            assert!(!matches(pattern.as_bytes(), host.as_bytes()));
        }
    }
}
