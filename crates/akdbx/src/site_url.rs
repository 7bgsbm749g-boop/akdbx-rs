//! Exact site addresses. A credential goes only to an exact origin, so every module reads an address
//! through these functions: a second reading of the same text could name another host.

use crate::text;
use idna::punycode;
use idna_adapter::{Adapter, JoiningTypeMask};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Why a text is not a site address that can be used.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InvalidUrl {
    /// The text cannot be read as an address.
    Unreadable,
    /// The address has no usable site: another scheme, a user name, or a damaged host.
    Refused,
}

impl fmt::Display for InvalidUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid site URL")
    }
}

impl std::error::Error for InvalidUrl {}

use InvalidUrl::{Refused, Unreadable};

type Result<T> = std::result::Result<T, InvalidUrl>;

/// The five parts of an address, as typed. Nothing is decoded.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct UrlParts {
    pub scheme: String,
    pub netloc: String,
    pub path: String,
    pub query: String,
    pub fragment: String,
}

fn split_once_or(text: &str, mark: char) -> (&str, &str) {
    text.split_once(mark).unwrap_or((text, ""))
}

/// The text after the last `mark`, or all of it.
fn after_last(text: &str, mark: char) -> &str {
    text.rsplit_once(mark).map_or(text, |(_, rest)| rest)
}

fn check_brackets(netloc: &str) -> Result<()> {
    if netloc.contains('[') != netloc.contains(']') {
        return Err(Unreadable);
    }
    if !netloc.contains('[') {
        return Ok(());
    }
    let address = after_last(netloc, '@');
    let host = match address.split_once('[') {
        Some((before, bracketed)) => {
            let (host, port) = split_once_or(bracketed, ']');
            if !before.is_empty() || !(port.is_empty() || port.starts_with(':')) {
                return Err(Unreadable);
            }
            host
        }
        None => split_once_or(address, ':').0,
    };
    if let Some(future) = host.strip_prefix('v') {
        let (version, address) = future.split_once('.').ok_or(Unreadable)?;
        let hex = !version.is_empty() && version.bytes().all(|b| b.is_ascii_hexdigit());
        let address = !address.is_empty() && !address.contains('\n');
        return if hex && address { Ok(()) } else { Err(Unreadable) };
    }
    match parse_ip(host) {
        Some(Ip::V6(_)) => Ok(()),
        _ => Err(Unreadable),
    }
}

/// A character such as `℀` becomes `a/c` in a host name, and would then move the end of the host.
fn check_expansion(netloc: &str) -> Result<()> {
    if netloc.is_ascii() {
        return Ok(());
    }
    let plain: String = netloc.chars().filter(|c| !"@:#?".contains(*c)).collect();
    let expanded = text::nfkc(&plain);
    if plain != expanded && expanded.contains(['/', '?', '#', '@', ':']) {
        return Err(Unreadable);
    }
    Ok(())
}

impl UrlParts {
    pub fn parse(url: &str) -> Result<UrlParts> {
        let url: String = url
            .trim_start_matches(|c: char| c <= ' ')
            .chars()
            .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
            .collect();
        let mut parts = UrlParts::default();
        let mut rest = url.as_str();
        if let Some((scheme, after)) = rest.split_once(':')
            && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
        {
            parts.scheme = scheme.to_ascii_lowercase();
            rest = after;
        }
        if let Some(after) = rest.strip_prefix("//") {
            let end = after.find(['/', '?', '#']).unwrap_or(after.len());
            parts.netloc = after[..end].to_owned();
            rest = &after[end..];
            check_brackets(&parts.netloc)?;
        }
        let (rest, fragment) = split_once_or(rest, '#');
        let (path, query) = split_once_or(rest, '?');
        check_expansion(&parts.netloc)?;
        parts.path = path.to_owned();
        parts.query = query.to_owned();
        parts.fragment = fragment.to_owned();
        Ok(parts)
    }

    pub fn has_userinfo(&self) -> bool {
        self.netloc.contains('@')
    }

    fn host_and_port(&self) -> (&str, &str) {
        let address = after_last(&self.netloc, '@');
        match address.split_once('[') {
            Some((_, bracketed)) => {
                let (host, rest) = split_once_or(bracketed, ']');
                (host, split_once_or(rest, ':').1)
            }
            None => split_once_or(address, ':'),
        }
    }

    /// The host in lower case; the zone of an IPv6 address stays as typed.
    pub fn hostname(&self) -> Option<String> {
        let host = self.host_and_port().0;
        let (name, zone) = host.split_at(host.find('%').unwrap_or(host.len()));
        (!host.is_empty()).then(|| name.to_lowercase() + zone)
    }

    pub fn port(&self) -> Result<Option<u16>> {
        let port = self.host_and_port().1;
        if port.is_empty() {
            return Ok(None);
        }
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Unreadable);
        }
        port.trim_start_matches('0')
            .parse()
            .or(if port.bytes().all(|b| b == b'0') { Ok(0) } else { Err(Unreadable) })
            .map(Some)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Ip {
    V4(Ipv4Addr),
    /// The address, and its zone with the `%`.
    V6(String),
}

impl fmt::Display for Ip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ip::V4(address) => address.fmt(f),
            Ip::V6(address) => f.write_str(address),
        }
    }
}

/// A full IPv4 or IPv6 address. Short forms such as `127.1` are not addresses here.
pub fn parse_ip(host: &str) -> Option<Ip> {
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return Some(Ip::V4(address));
    }
    let (address, zone) = host.split_at(host.find('%').unwrap_or(host.len()));
    if zone == "%" || zone.matches('%').count() > 1 {
        return None;
    }
    Some(Ip::V6(format!("{}{zone}", address.parse::<Ipv6Addr>().ok()?)))
}

pub fn is_ip(host: &str) -> bool {
    parse_ip(host).is_some()
}

/// True when browsers read a host as an IPv4 address because its last label is a number (`127.1`, `0x7f.1`).
pub fn ends_in_number(host: &str) -> bool {
    let label = after_last(host, '.');
    let hex = label
        .strip_prefix("0x")
        .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    hex || !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit())
}

/// An exact web origin. Its host is an ASCII name in lower case, or an address without brackets.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Origin {
    pub secure: bool,
    pub host: String,
    pub port: u16,
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.secure { "https://" } else { "http://" })?;
        if self.host.contains(':') { write!(f, "[{}]", self.host) } else { f.write_str(&self.host) }?;
        if self.port == if self.secure { 443 } else { 80 } { Ok(()) } else { write!(f, ":{}", self.port) }
    }
}

const LONGEST_NAME: usize = 1024;

/// The joiners may stand only where they change how the letters around them look.
pub(crate) fn joiner_allowed(adapter: &Adapter, label: &[char], place: usize) -> bool {
    if place > 0 && adapter.is_virama(label[place - 1]) {
        return true;
    }
    if label[place] == '\u{200d}' {
        return false;
    }
    let joins = |mut around: Box<dyn Iterator<Item = &char> + '_>, wanted: JoiningTypeMask| {
        around
            .find(|c| !adapter.joining_type(**c).is_transparent())
            .is_some_and(|c| adapter.joining_type(*c).to_mask().intersects(wanted))
    };
    joins(Box::new(label[..place].iter().rev()), idna_adapter::LEFT_OR_DUAL_JOINING_MASK)
        && joins(Box::new(label[place + 1..].iter()), idna_adapter::RIGHT_OR_DUAL_JOINING_MASK)
}

/// One label of a host as ASCII. Underscores and symbols stay allowed, because local names use them.
fn ascii_label(adapter: &Adapter, label: &str) -> Result<String> {
    let decoded: Vec<char> = match label.strip_prefix("xn--") {
        Some(encoded) if encoded.is_ascii() => {
            // A leading delimiter means that the label has no ASCII characters of its own.
            let encoded = match encoded.strip_prefix('-') {
                Some(rest) if !rest.contains('-') => rest,
                _ => encoded,
            };
            punycode::decode(encoded).ok_or(Refused)?
        }
        Some(_) => return Err(Refused),
        None => label.chars().collect(),
    };
    let joined = |(place, c): (usize, &char)| {
        !matches!(c, '\u{200c}' | '\u{200d}') || joiner_allowed(adapter, &decoded, place)
    };
    if !decoded.iter().enumerate().all(joined) {
        return Err(Refused);
    }
    if label.is_ascii() {
        return Ok(label.to_owned());
    }
    Ok(format!("xn--{}", punycode::encode_str(label).ok_or(Refused)?))
}

/// The ASCII form of a host name. It keeps apart the names that older rules join, such as `faß` and `fass`.
fn ascii_host(host: &str) -> Result<String> {
    if host.chars().count() > LONGEST_NAME {
        return Err(Unreadable);
    }
    let adapter = Adapter::new();
    let mapped: String = if host.is_ascii() {
        host.to_ascii_lowercase()
    } else {
        adapter.map_normalize(host.chars()).collect()
    };
    if mapped.contains('\u{fffd}') {
        return Err(Unreadable);
    }
    let labels: Vec<String> =
        mapped.split('.').map(|label| ascii_label(&adapter, label)).collect::<Result<_>>()?;
    let checked = match labels.split_last() {
        Some((last, before)) if last.is_empty() => before,
        _ => &labels[..],
    };
    if checked.is_empty() || checked.iter().any(|label| label.is_empty() || label.len() > 63) {
        return Err(Refused);
    }
    Ok(labels.join(".").to_ascii_lowercase())
}

/// The origin of a web address, without a user name or password in it.
pub fn site_origin(url: &str) -> Result<Origin> {
    let parts = UrlParts::parse(url)?;
    let secure = match parts.scheme.as_str() {
        "https" => true,
        "http" => false,
        _ => return Err(Refused),
    };
    let host = parts.hostname().ok_or(Refused)?;
    if parts.has_userinfo() {
        return Err(Refused);
    }
    let port = parts.port()?;
    if port == Some(0) {
        return Err(Refused);
    }
    let host = match parse_ip(&host) {
        Some(address) => address.to_string(),
        None => ascii_host(&host)?,
    };
    Ok(Origin { secure, host, port: port.unwrap_or(if secure { 443 } else { 80 }) })
}

/// The origin of an HTTPS address in the ASCII spelling that a browser reports.
pub fn https_origin(url: &str) -> Result<Origin> {
    let plain = url.len() <= 4096 && url.bytes().all(|b| (0x21..0x7f).contains(&b) && b != b'\\');
    match site_origin(url) {
        Ok(origin) if plain && origin.secure => Ok(origin),
        _ => Err(Refused),
    }
}

/// The origin when the text is exactly its browser form: no path, query, fragment or default port.
pub fn canonical_origin(value: &str) -> Result<Origin> {
    if value.is_empty() || value.len() > 512 {
        return Err(Refused);
    }
    https_origin(value).and_then(|origin| if origin.to_string() == value { Ok(origin) } else { Err(Refused) })
}

const NOT_WEB: [&str; 14] = [
    "about",
    "blob",
    "chrome",
    "data",
    "file",
    "ftp",
    "javascript",
    "magnet",
    "mailto",
    "sftp",
    "sms",
    "ssh",
    "tel",
    "vbscript",
];

/// Percent-encode as a browser does: ASCII punctuation and existing escapes stay.
fn quoted(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || byte.is_ascii_punctuation() && byte != b'\\' {
            result.push(byte as char);
        } else {
            result.push_str(&format!("%{byte:02X}"));
        }
    }
    result
}

fn has_scheme(text: &str) -> bool {
    text.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
    })
}

/// The site URL to save for what a person typed.
///
/// `x.com`, `www.x.com/login`, `https://X.com` and `http://x.com` all become an exact `https://` URL with a
/// lower-case host and a path; the path, query and fragment stay as typed. The result is ASCII, the spelling
/// that a fill accepts. An empty text stays empty. Anything that is not a plain web address refuses:
/// `javascript:`, a user name in the address, or a number that browsers read as an address (`127.1`).
pub fn normalize_site_url(typed: &str) -> Result<String> {
    let typed = text::strip(typed);
    if typed.is_empty() {
        return Ok(String::new());
    }
    let value = if has_scheme(typed) {
        typed.to_owned()
    } else {
        // `javascript:1` would otherwise read as the host "javascript" with port 1.
        if let Some((scheme, _)) = typed.split_once(':')
            && NOT_WEB.contains(&scheme.to_lowercase().as_str())
        {
            return Err(Refused);
        }
        if typed.starts_with("//") { format!("https:{typed}") } else { format!("https://{typed}") }
    };
    let parts = UrlParts::parse(&value).or(Err(Refused))?;
    let mut host = parts.hostname().ok_or(Refused)?;
    let mut port = parts.port().or(Err(Refused))?;
    if !matches!(parts.scheme.as_str(), "http" | "https") || parts.has_userinfo() {
        return Err(Refused);
    }
    if parts.scheme == "http" && port == Some(80) {
        port = None;
    }
    if !is_ip(&host) {
        // A browser decodes an escape in the host into another spelling.
        if host.contains('%') {
            return Err(Refused);
        }
        if !host.is_ascii() {
            host = site_origin(&format!("https://{host}")).or(Err(Refused))?.host;
        }
        if ends_in_number(&host) {
            return Err(Refused);
        }
    }
    // Cut the rest from the typed text: the split parts lose an empty `?` or `#`.
    let after = &value[value.find("://").ok_or(Refused)? + 3..];
    let skipped = parts.netloc.chars().count();
    let rest = after.char_indices().nth(skipped).map_or("", |(start, _)| &after[start..]);
    let slash = if rest.starts_with('/') { "" } else { "/" };
    let host = if host.contains(':') { format!("[{host}]") } else { host };
    let port = port.map(|port| format!(":{port}")).unwrap_or_default();
    Ok(format!("https://{host}{port}{slash}{}", quoted(rest)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn https(url: &str) -> Option<String> {
        https_origin(url).ok().map(|origin| origin.to_string())
    }

    #[test]
    fn origins_are_exact() {
        assert_eq!(https("https://EXAMPLE.com:443/a?b#c").unwrap(), "https://example.com");
        assert_eq!(https("https://[2001:DB8::1]:8443").unwrap(), "https://[2001:db8::1]:8443");
        for refused in [
            "http://example.com",
            "https://u@example.com",
            "https://example.com:0",
            "https://example.com:65536",
            "https://a..b",
            "https://example.com\\@other.com",
            "https://b\u{fc}cher.de",
            "https:/example.com",
        ] {
            assert_eq!(https(refused), None, "{refused}");
        }
    }

    #[test]
    fn similar_names_stay_apart() {
        let host = |url| site_origin(url).unwrap().host;
        assert_eq!(host("https://fa\u{df}.test"), "xn--fa-hia.test");
        assert_ne!(host("https://fa\u{df}.test"), host("https://fass.test"));
        assert_eq!(host("https://a_b.local"), "a_b.local");
        assert!(site_origin("https://ex\u{2100}mple.com").is_err());
        assert!(site_origin("https://a\u{200c}b.com").is_err());
        assert!(site_origin("https://\u{915}\u{94d}\u{200d}\u{937}.in").is_ok());
    }

    #[test]
    fn a_canonical_origin_is_its_own_text() {
        assert!(canonical_origin("https://example.com:8443").is_ok());
        for other in
            ["https://example.com/", "https://example.com:443", "https://Example.com", "", "https://a?"]
        {
            assert!(canonical_origin(other).is_err(), "{other}");
        }
    }

    #[test]
    fn typed_addresses_become_https_urls() {
        for (typed, saved) in [
            ("", ""),
            (" x.com ", "https://x.com/"),
            ("http://X.com:80/Log in?q=\u{e9}#", "https://x.com/Log%20in?q=%C3%A9#"),
            ("//b\u{fc}cher.de", "https://xn--bcher-kva.de/"),
            ("https://x.com:8443?", "https://x.com:8443/?"),
        ] {
            assert_eq!(normalize_site_url(typed).as_deref(), Ok(saved), "{typed}");
        }
        for refused in
            ["javascript:1", "mailto:a@b.com", "https://u:p@x.com", "127.1", "0x7f.1", "https://%41.com"]
        {
            assert!(normalize_site_url(refused).is_err(), "{refused}");
        }
    }
}
