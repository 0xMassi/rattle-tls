use crate::x509::seconds;

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const MAX_COOKIES: usize = 200;
const MAX_COOKIE: usize = 4096;

struct Cookie {
    name: String,
    value: String,
    domain: String,
    path: String,
    is_shared: bool,
}

pub struct Jar {
    cookies: Vec<Cookie>,
}

impl Jar {
    pub fn new() -> Jar {
        Jar {
            cookies: Vec::new(),
        }
    }

    pub fn keep(&mut self, line: &str, host: &str, path: &str, now: i64) {
        let mut parts = line.split(';');
        let Some((name, value)) = parts.next().unwrap_or("").split_once('=') else {
            return;
        };
        let (name, value) = (name.trim(), value.trim());
        if name.is_empty() || line.len() > MAX_COOKIE || !is_printable(line) {
            return;
        }
        let host = host.to_ascii_lowercase();
        let mut cookie = Cookie {
            name: String::from(name),
            value: String::from(value),
            domain: host.clone(),
            path: String::from(folder(path)),
            is_shared: false,
        };
        let mut is_expired = false;
        let mut has_age = false;
        for part in parts {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            let (key, value) = (key.trim().to_ascii_lowercase(), value.trim());
            match key.as_str() {
                "domain" if !value.is_empty() => {
                    let domain = value.trim_start_matches('.').to_ascii_lowercase();
                    if !is_within(&host, &domain) || domain != host && !domain.contains('.') {
                        return;
                    }
                    cookie.domain = domain;
                    cookie.is_shared = true;
                }
                "path" if value.starts_with('/') => cookie.path = String::from(value),
                "max-age" => {
                    if let Ok(age) = value.parse::<i64>() {
                        is_expired = age <= 0;
                        has_age = true;
                    }
                }
                "expires" if !has_age => {
                    is_expired = read_date(value).is_some_and(|date| date <= now)
                }
                _ => {}
            }
        }
        self.cookies.retain(|old| {
            old.name != cookie.name || old.domain != cookie.domain || old.path != cookie.path
        });
        if !is_expired && self.cookies.len() < MAX_COOKIES {
            self.cookies.push(cookie);
        }
    }

    pub fn header(&self, host: &str, path: &str) -> String {
        let host = host.to_ascii_lowercase();
        let path = path.split('?').next().unwrap_or("/");
        let mut chosen: Vec<&Cookie> = Vec::new();
        for cookie in &self.cookies {
            let is_for_host = if cookie.is_shared {
                is_within(&host, &cookie.domain)
            } else {
                host == cookie.domain
            };
            if is_for_host && is_below(path, &cookie.path) {
                chosen.push(cookie);
            }
        }
        chosen.sort_by(|left, right| right.path.len().cmp(&left.path.len()));
        let mut out = String::new();
        for cookie in chosen {
            if !out.is_empty() {
                out.push_str("; ");
            }
            out.push_str(&format!("{}={}", cookie.name, cookie.value));
        }
        out
    }
}

fn read_date(text: &str) -> Option<i64> {
    let mut month = None;
    let mut numbers = Vec::new();
    for word in text.split([' ', ',', '-', ':']) {
        if let Ok(number) = word.parse::<i64>() {
            numbers.push(number);
        } else if let Some(at) = MONTHS
            .iter()
            .position(|name| word.eq_ignore_ascii_case(name))
        {
            month = Some(at as i64 + 1);
        }
    }
    let [day, year, hour, minute, second] = numbers[..] else {
        return None;
    };
    let year = match year {
        0..=69 => year + 2000,
        70..=99 => year + 1900,
        100..=9999 => year,
        _ => return None,
    };
    seconds(year, month?, day, hour, minute, second)
}

fn is_printable(text: &str) -> bool {
    for byte in text.as_bytes() {
        if *byte < 32 || *byte > 126 {
            return false;
        }
    }
    true
}

fn is_within(host: &str, domain: &str) -> bool {
    match host.strip_suffix(domain) {
        Some(rest) => rest.is_empty() || rest.ends_with('.'),
        None => false,
    }
}

fn is_below(path: &str, folder: &str) -> bool {
    match path.strip_prefix(folder) {
        Some(rest) => rest.is_empty() || rest.starts_with('/') || folder.ends_with('/'),
        None => false,
    }
}

fn folder(path: &str) -> &str {
    let path = path.split('?').next().unwrap_or("/");
    match path.rfind('/') {
        Some(at) if at > 0 => &path[..at],
        _ => "/",
    }
}

#[cfg(test)]
mod tests {
    use super::Jar;

    const NOW: i64 = 1_797_627_600;

    #[test]
    fn cookies_go_back_where_they_belong() {
        let mut jar = Jar::new();
        let keep = |jar: &mut Jar, line| jar.keep(line, "WWW.shop.com", "/a/page?x=/y/z", NOW);
        keep(&mut jar, "own=1; Secure; HttpOnly");
        keep(&mut jar, "all=2; Domain=.Shop.com; Path=/");
        keep(&mut jar, "deep=3=3; path=/a/b");
        for (host, path, expected) in [
            ("www.shop.com", "/a/b/c", "deep=3=3; own=1; all=2"),
            ("www.shop.com", "/a", "own=1; all=2"),
            ("www.shop.com", "/a/bc?/a/b/", "own=1; all=2"),
            ("www.shop.com", "/", "all=2"),
            ("shop.com", "/a/b", "all=2"),
            ("x.shop.com", "/a/b", "all=2"),
            ("x.www.shop.com", "/a/b", "all=2"),
            ("myshop.com", "/a/b", ""),
        ] {
            assert_eq!(jar.header(host, path), expected, "{host}{path}");
        }
        keep(&mut jar, "own=new");
        assert_eq!(jar.header("www.shop.com", "/a"), "own=new; all=2");
        keep(&mut jar, "own=; expires=Thu, 01 Jan 1970 00:00:00 GMT");
        keep(&mut jar, "all=x; Max-Age=0; Domain=shop.com; Path=/");
        assert_eq!(jar.header("www.shop.com", "/a"), "");
        keep(
            &mut jar,
            "long=1; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        );
        assert_eq!(jar.header("www.shop.com", "/a"), "long=1");
        for (date, is_kept) in [
            ("Thu, 17 Dec 2026 00:00:00 GMT", false),
            ("Thu, 17-Dec-26 00:00:00 GMT", false),
            ("Mon, 21 Dec 2026 00:00:00 GMT", true),
            ("Mon, 21-Dec-26 00:00:00 GMT", true),
            ("Mon, 01 Jan 70 00:00:00 GMT", false),
            ("Mon, 01 Jan 9223372036854775807 00:00:00 GMT", true),
            ("someday", true),
            ("99 Foo 99 99:99:99", true),
        ] {
            let mut jar = Jar::new();
            jar.keep(&format!("a=1; Expires={date}"), "a.b", "/", NOW);
            assert_eq!(!jar.header("a.b", "/").is_empty(), is_kept, "{date}");
        }
    }

    #[test]
    fn foreign_and_broken_cookies_are_dropped() {
        let mut jar = Jar::new();
        for line in [
            "a=1; Domain=other.com",
            "a=1; Domain=com",
            "a=1; Domain=hop.com",
            "a=1; Domain=deep.shop.com",
            "no value",
            "=1",
            "a=\r\nInjected: yes",
            "a=\u{e9}",
            &"a".repeat(5000),
            "",
        ] {
            jar.keep(line, "shop.com", "/", NOW);
        }
        assert_eq!(jar.header("shop.com", "/"), "");
        for i in 0..300 {
            jar.keep(&format!("c{i}=1"), "shop.com", "/", NOW);
        }
        assert_eq!(jar.header("shop.com", "/").split("; ").count(), 200);
    }
}
