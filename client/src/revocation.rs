use std::path::{Path, PathBuf};

use crate::der::{Der, INTEGER, OBJECT, OCTET_STRING, SEQUENCE, wrap};
use crate::http;
use crate::roots;
use crate::sha1;
use crate::sha256;
use crate::x509::{Link, key_bits, parse, read_extension, read_signed, read_time, read_uris};

const SHA1: &[u8] = &[0x2b, 14, 3, 2, 0x1a];
const SHA256: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];
const BASIC_ANSWER: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 1, 1];
const SHORT_LIFE: i64 = 7 * 24 * 3600;
const REFRESH: i64 = 3600;
const MALFORMED: &str = "malformed revocation data";

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Status {
    Good,
    Revoked,
}

pub fn check(links: &[Link], staple: Option<&[u8]>, now: i64) -> Result<(), String> {
    let cache = std::env::var("HOME")
        .ok()
        .map(|home| Path::new(&home).join(".cache/webclaw-rattle"));
    for (i, link) in links.iter().enumerate() {
        let staple = if i + 1 == links.len() { staple } else { None };
        match status(link, staple, now, cache.as_deref())? {
            Status::Good => {}
            Status::Revoked if link.is_ca => {
                return Err(String::from("an authority in the chain was revoked"));
            }
            Status::Revoked => return Err(String::from("certificate was revoked")),
        }
    }
    Ok(())
}

fn status(
    link: &Link,
    staple: Option<&[u8]>,
    now: i64,
    cache: Option<&Path>,
) -> Result<Status, String> {
    let mut failure = String::from("no source named");
    if let Some(staple) = staple {
        match read_answer(staple, link, now) {
            Ok(status) => return Ok(status),
            Err(reason) => failure = format!("stapled answer: {reason}"),
        }
    }
    for url in &link.lists {
        match obtain(url, None, link, now, cache) {
            Ok(status) => return Ok(status),
            Err(reason) => failure = format!("{url}: {reason}"),
        }
    }
    let question = question(link);
    for url in &link.responders {
        match obtain(url, Some(&question), link, now, cache) {
            Ok(status) => return Ok(status),
            Err(reason) => failure = format!("{url}: {reason}"),
        }
    }
    if link.lists.is_empty() && link.responders.is_empty() && link.lifetime <= SHORT_LIFE {
        return Ok(Status::Good);
    }
    Err(format!("cannot tell if it was revoked: {failure}"))
}

fn obtain(
    url: &str,
    question: Option<&[u8]>,
    link: &Link,
    now: i64,
    cache: Option<&Path>,
) -> Result<Status, String> {
    let file = cache.map(|folder| folder.join(file_name(url, question)));
    let mut kept = None;
    if let Some(old) = file.as_ref().and_then(|file| std::fs::read(file).ok()) {
        if old.len() > 8 {
            let mut stamp = [0u8; 8];
            stamp.copy_from_slice(&old[..8]);
            let age = now.saturating_sub(i64::from_be_bytes(stamp));
            kept = judge(&old[8..], question, link, now).ok();
            if let Some(status) = kept {
                if age >= 0 && age < REFRESH {
                    return Ok(status);
                }
            }
        }
    }
    let answer = http::download(url, question).or_else(|_| http::download(url, question));
    let now = roots::now()?;
    let fresh = match answer {
        Ok(bytes) => judge(&bytes, question, link, now)
            .map(|status| (status, bytes))
            .map_err(String::from),
        Err(error) => Err(error),
    };
    match (fresh, kept) {
        (Ok((status, bytes)), _) => {
            if let Some(file) = file {
                save(&file, now, &bytes);
            }
            Ok(status)
        }
        (Err(_), Some(status)) => Ok(status),
        (Err(error), None) => Err(error),
    }
}

fn save(file: &PathBuf, now: i64, bytes: &[u8]) {
    if let Some(folder) = file.parent() {
        let _ = std::fs::create_dir_all(folder);
    }
    let mut all = now.to_be_bytes().to_vec();
    all.extend_from_slice(bytes);
    let _ = std::fs::write(file, all);
}

fn file_name(url: &str, question: Option<&[u8]>) -> String {
    let mut key = url.as_bytes().to_vec();
    key.push(0);
    key.extend_from_slice(question.unwrap_or(&[]));
    let mut name = String::new();
    for byte in sha256::digest(&key) {
        name.push_str(&format!("{byte:02x}"));
    }
    name
}

fn judge(
    bytes: &[u8],
    question: Option<&[u8]>,
    link: &Link,
    now: i64,
) -> Result<Status, &'static str> {
    if question.is_some() {
        read_answer(bytes, link, now)
    } else {
        read_list(bytes, link, now)
    }
}

pub fn read_list(bytes: &[u8], link: &Link, now: i64) -> Result<Status, &'static str> {
    let list = split_list(bytes).ok_or(MALFORMED)?;
    if list.issuer != link.issuer {
        return Err("list is from another authority");
    }
    check_dates(list.from, list.until, now)?;
    if !has_usable_scope(list.extensions, link).ok_or(MALFORMED)? {
        return Err("list does not cover this certificate");
    }
    if !link.signs_lists || !list.signed.is_by(&link.key) {
        return Err("list is not signed by the authority");
    }
    find_serial(list.entries, &link.serial).ok_or(MALFORMED)
}

struct List<'a> {
    signed: crate::x509::Signed<'a>,
    issuer: &'a [u8],
    from: i64,
    until: Option<i64>,
    entries: &'a [u8],
    extensions: Option<&'a [u8]>,
}

fn split_list(bytes: &[u8]) -> Option<List<'_>> {
    let mut outer = Der::new(bytes);
    let mut parts = outer.inside(SEQUENCE)?;
    outer.finish()?;
    let signed = read_signed(&mut parts)?;
    parts.finish()?;
    let mut body = Der::new(signed.content);
    let has_version = body.has(INTEGER);
    if has_version && body.expect(INTEGER)? != [1] {
        return None;
    }
    if body.expect(SEQUENCE)? != signed.algorithm {
        return None;
    }
    let issuer = body.whole(SEQUENCE)?;
    let from = read_time(&mut body)?;
    let until = if body.has(0x17) || body.has(0x18) {
        Some(read_time(&mut body)?)
    } else {
        None
    };
    let entries = if body.has(SEQUENCE) {
        body.expect(SEQUENCE)?
    } else {
        &[]
    };
    let extensions = if has_version && body.has(0xa0) {
        let mut wrapper = body.inside(0xa0)?;
        let list = wrapper.expect(SEQUENCE)?;
        wrapper.finish()?;
        Some(list)
    } else {
        None
    };
    body.finish()?;
    Some(List {
        signed,
        issuer,
        from,
        until,
        entries,
        extensions,
    })
}

fn has_usable_scope(extensions: Option<&[u8]>, link: &Link) -> Option<bool> {
    let mut list = Der::new(extensions.unwrap_or(&[]));
    let mut is_usable = true;
    while !list.is_empty() {
        let extension = read_extension(&mut list)?;
        if extension.object != [0x55, 0x1d, 28] {
            is_usable &= !extension.is_critical;
            continue;
        }
        let mut wrapper = Der::new(extension.value);
        let mut scope = wrapper.inside(SEQUENCE)?;
        wrapper.finish()?;
        if scope.has(0xa0) {
            let mut names = Vec::new();
            read_uris(scope.expect(0xa0)?, &mut names)?;
            is_usable &= names.iter().any(|name| link.lists.contains(name));
        }
        while !scope.is_empty() {
            let limit = scope.next()?;
            let is_set = limit.content != [0];
            is_usable &= match limit.tag {
                0x81 => !is_set || !link.is_ca,
                0x82 => !is_set || link.is_ca,
                _ => !is_set,
            };
        }
    }
    Some(is_usable)
}

fn find_serial(entries: &[u8], serial: &[u8]) -> Option<Status> {
    let mut entries = Der::new(entries);
    let mut status = Status::Good;
    while !entries.is_empty() {
        let mut entry = entries.inside(SEQUENCE)?;
        if entry.expect(INTEGER)? == serial {
            status = Status::Revoked;
        }
        entry.next()?;
        if !entry.is_empty() {
            refuse_critical(entry.inside(SEQUENCE)?)?;
            entry.finish()?;
        }
    }
    Some(status)
}

fn refuse_critical(mut extensions: Der<'_>) -> Option<()> {
    while !extensions.is_empty() {
        if read_extension(&mut extensions)?.is_critical {
            return None;
        }
    }
    Some(())
}

fn check_dates(from: i64, until: Option<i64>, now: i64) -> Result<(), &'static str> {
    match until {
        Some(until) if from <= now && now <= until => Ok(()),
        _ => Err("revocation data is out of date"),
    }
}

fn question(link: &Link) -> Vec<u8> {
    let mut body = wrap(SEQUENCE, &[&wrap(OBJECT, SHA1)[..], &wrap(5, &[])].concat());
    body.extend_from_slice(&wrap(OCTET_STRING, &sha1::digest(&link.issuer)));
    let key = key_bits(&link.key).unwrap_or(&[]);
    body.extend_from_slice(&wrap(OCTET_STRING, &sha1::digest(key)));
    body.extend_from_slice(&wrap(INTEGER, &link.serial));
    for _ in 0..5 {
        body = wrap(SEQUENCE, &body);
    }
    body
}

pub fn read_answer(bytes: &[u8], link: &Link, now: i64) -> Result<Status, &'static str> {
    let basic = unwrap_answer(bytes).ok_or("the authority gave no answer")?;
    let mut parts = Der::new(basic);
    let signed = read_signed(&mut parts).ok_or(MALFORMED)?;
    if !signed.is_by(&link.key) && !is_by_delegate(&signed, parts, link, now).ok_or(MALFORMED)? {
        return Err("answer is not signed by the authority");
    }
    let (status, from, until) = find_answer(signed.content, link)
        .ok_or(MALFORMED)?
        .ok_or("answer is about another certificate")?;
    check_dates(from, until, now)?;
    status.ok_or("the authority does not know this certificate")
}

fn unwrap_answer(bytes: &[u8]) -> Option<&[u8]> {
    let mut outer = Der::new(bytes);
    let mut response = outer.inside(SEQUENCE)?;
    outer.finish()?;
    if response.expect(0x0a)? != [0] {
        return None;
    }
    let mut wrapper = response.inside(0xa0)?;
    let mut typed = wrapper.inside(SEQUENCE)?;
    if typed.expect(OBJECT)? != BASIC_ANSWER {
        return None;
    }
    let mut basic = Der::new(typed.expect(OCTET_STRING)?);
    let content = basic.expect(SEQUENCE)?;
    basic.finish()?;
    Some(content)
}

fn is_by_delegate(
    signed: &crate::x509::Signed<'_>,
    mut rest: Der<'_>,
    link: &Link,
    now: i64,
) -> Option<bool> {
    if rest.is_empty() {
        return Some(false);
    }
    let mut certificates = rest.inside(0xa0)?.inside(SEQUENCE)?;
    while !certificates.is_empty() {
        let Some(delegate) = parse(certificates.whole(SEQUENCE)?) else {
            continue;
        };
        if delegate.issuer == link.issuer
            && delegate.extensions.can_answer
            && delegate.extensions.can_sign
            && !delegate.extensions.has_unsupported
            && delegate.check_dates(now).is_ok()
            && delegate.signed.is_by(&link.key)
            && signed.is_by(delegate.key)
        {
            return Some(true);
        }
    }
    Some(false)
}

type Answer = (Option<Status>, i64, Option<i64>);

fn find_answer(content: &[u8], link: &Link) -> Option<Option<Answer>> {
    let mut body = Der::new(content);
    if body.has(0xa0) {
        body.next()?;
    }
    body.next()?;
    read_time(&mut body)?;
    let mut answers = body.inside(SEQUENCE)?;
    if !body.is_empty() {
        refuse_critical(body.inside(0xa1)?.inside(SEQUENCE)?)?;
        body.finish()?;
    }
    while !answers.is_empty() {
        let mut answer = answers.inside(SEQUENCE)?;
        let is_ours = names_link(&mut answer.inside(SEQUENCE)?, link)?;
        let status = match answer.next()?.tag {
            0x80 => Some(Status::Good),
            0xa1 => Some(Status::Revoked),
            _ => None,
        };
        let from = read_time(&mut answer)?;
        let until = if answer.has(0xa0) {
            Some(read_time(&mut answer.inside(0xa0)?)?)
        } else {
            None
        };
        if !answer.is_empty() {
            refuse_critical(answer.inside(0xa1)?.inside(SEQUENCE)?)?;
            answer.finish()?;
        }
        if is_ours {
            return Some(Some((status, from, until)));
        }
    }
    Some(None)
}

fn names_link(id: &mut Der<'_>, link: &Link) -> Option<bool> {
    let hash = id.inside(SEQUENCE)?.expect(OBJECT)?;
    let name = id.expect(OCTET_STRING)?;
    let key = id.expect(OCTET_STRING)?;
    let serial = id.expect(INTEGER)?;
    let bits = key_bits(&link.key)?;
    let is_same_authority = if hash == SHA1 {
        name == sha1::digest(&link.issuer) && key == sha1::digest(bits)
    } else if hash == SHA256 {
        name == sha256::digest(&link.issuer) && key == sha256::digest(bits)
    } else {
        false
    };
    Some(is_same_authority && serial == link.serial)
}

#[cfg(test)]
mod tests {
    use super::{Status, file_name, question, read_answer, read_list};
    use crate::testing::{hex, unhex};
    use crate::x509::Link;

    const KEY: &str = "301306072a8648ce3d020106082a8648ce3d03010703420004b3100b4c93a2ae9e4b1795a4fd396b5647\
        bd081bde68e9372fd242bae8706685c421af366da1a38b9d4be69515ed541d8f21e6ed5f678ec4d06609\
        af30b84421";
    const ANSWER: &str = "3081fb0a0100a081f53081f206092b06010505073001010481e43081e1308187a10e300c310a30080603\
        5504030c0161180f32303236313231383231353735335a30643062303a300906052b0e03021a05000414\
        8f126d039e5e8e8760faa22ee0ea0404962969a5041492b7106359f8bb8c2a003350ae6b52004b437b2e\
        0201058000180f32303236313231383231353735335aa011180f32303236313232333231353735335a30\
        0a06082a8648ce3d040302034900304602210085796479f3e54110913796a75efa8f82810a068f09b892\
        a9777bb624e6da4039022100a8e9a8651170f4137978e7ae241f0c9959c839c876748d1c197607d94a9b\
        7bf2";
    const LIST: &str = "3081b83061020101300a06082a8648ce3d040302300c310a300806035504030c0161170d323631323138\
        3231353735335a170d3236313232333231353735335a30143012020106170d3230303130313030303030\
        305aa00e300c300a0603551d140403020101300a06082a8648ce3d040302034700304402201452fcb01a\
        6d16ead2641ebaa6c24819078758d250d16bf37cd1d53f336936070220365d8d2104e3dbed518579e541\
        96e01803aacd14db1c7d69438fffb596ae0d61";
    const NOW: i64 = 1797631073;

    fn link(serial: u8) -> Link {
        Link {
            serial: vec![serial],
            is_ca: false,
            lifetime: 0,
            lists: Vec::new(),
            responders: Vec::new(),
            issuer: unhex("300c310a300806035504030c0161"),
            key: unhex(KEY),
            signs_lists: true,
        }
    }

    #[test]
    fn answers_count_only_for_their_certificate() {
        let answer = unhex(ANSWER);
        assert_eq!(read_answer(&answer, &link(5), NOW), Ok(Status::Good));
        assert!(read_answer(&answer, &link(6), NOW).is_err());
        let mut renamed = link(5);
        renamed.issuer[13] = b'b';
        assert!(read_answer(&answer, &renamed, NOW).is_err());
        for now in [NOW - 86400, NOW + 6 * 86400] {
            assert!(read_answer(&answer, &link(5), now).is_err());
        }
    }

    #[test]
    fn lists_count_only_for_their_authority() {
        let list = unhex(LIST);
        assert_eq!(read_list(&list, &link(5), NOW), Ok(Status::Good));
        assert_eq!(read_list(&list, &link(6), NOW), Ok(Status::Revoked));
        let mut renamed = link(5);
        renamed.issuer[13] = b'b';
        assert!(read_list(&list, &renamed, NOW).is_err());
    }

    #[test]
    fn damaged_evidence_is_refused() {
        let answer = unhex(ANSWER);
        let list = unhex(LIST);
        for i in 0..answer.len() {
            assert!(read_answer(&answer[..i], &link(5), NOW).is_err());
            let mut damaged = answer.clone();
            damaged[i] ^= 1;
            assert!(read_answer(&damaged, &link(5), NOW).is_err());
        }
        for i in 0..list.len() {
            assert!(read_list(&list[..i], &link(6), NOW).is_err());
            let mut damaged = list.clone();
            damaged[i] ^= 1;
            assert!(read_list(&damaged, &link(6), NOW).is_err());
        }
    }

    #[test]
    fn questions_are_kept_apart() {
        let five = question(&link(5));
        assert_eq!(hex(&five[five.len() - 3..]), "020105");
        let six = question(&link(6));
        assert!(file_name("http://a/", Some(&five)) != file_name("http://a/", Some(&six)));
        assert!(file_name("http://a/", None) != file_name("http://b/", None));
    }
}
