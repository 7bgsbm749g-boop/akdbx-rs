//! The parts of a URL as text.
//!
//! The checks of saved sites, webhooks and authenticator links depend on these exact rules: nothing is
//! normalized or percent-decoded, so an unusual spelling is refused and never repaired.

use std::net::{Ipv4Addr, Ipv6Addr};
use zeroize::Zeroizing;

pub(crate) struct SplitUrl<'a> {
    pub scheme: String,
    pub netloc: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub fragment: &'a str,
}

/// The text without leading control characters and spaces, and without any tab or line break, as browsers
/// read a URL.
pub(crate) fn cleaned(url: &str) -> Zeroizing<String> {
    let url = url.trim_start_matches(|c: char| c <= ' ');
    Zeroizing::new(url.chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect())
}

impl<'a> SplitUrl<'a> {
    /// `None` for brackets that do not hold an IPv6 address.
    pub fn new(url: &'a str) -> Option<SplitUrl<'a>> {
        let (scheme, rest) = match url.split_once(':') {
            Some((scheme, rest)) if is_scheme(scheme) => (scheme.to_ascii_lowercase(), rest),
            _ => (String::new(), url),
        };
        let (netloc, rest) = match rest.strip_prefix("//") {
            Some(rest) => rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len())),
            None => ("", rest),
        };
        if netloc.contains(['[', ']']) && !valid_brackets(netloc) {
            return None;
        }
        let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        Some(SplitUrl { scheme, netloc, path, query, fragment })
    }

    pub fn has_user_info(&self) -> bool {
        self.netloc.contains('@')
    }

    fn host_and_port(&self) -> (&'a str, &'a str) {
        let info = self.netloc.rsplit_once('@').map_or(self.netloc, |(_, info)| info);
        match info.split_once('[') {
            Some((_, bracketed)) => {
                let (host, rest) = bracketed.split_once(']').unwrap_or((bracketed, ""));
                (host, rest.split_once(':').map_or("", |(_, port)| port))
            }
            None => info.split_once(':').unwrap_or((info, "")),
        }
    }

    /// The host in lower case, without brackets; empty when there is none.
    pub fn host(&self) -> String {
        let (host, _) = self.host_and_port();
        // The zone of an IPv6 address keeps its case.
        match host.split_once('%') {
            Some((host, zone)) => format!("{}%{zone}", host.to_lowercase()),
            None => host.to_lowercase(),
        }
    }

    /// The outer `None` is an invalid port, the inner one no port.
    pub fn port(&self) -> Option<Option<u16>> {
        let (_, port) = self.host_and_port();
        if port.is_empty() {
            return Some(None);
        }
        if !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        match port.trim_start_matches('0') {
            "" => Some(Some(0)),
            digits => digits.parse().ok().map(Some),
        }
    }
}

fn is_scheme(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic())
        && text.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// One pair of brackets around an address, with nothing else than a port beside it.
fn valid_brackets(netloc: &str) -> bool {
    if !(netloc.contains('[') && netloc.contains(']')) {
        return false;
    }
    let info = netloc.rsplit_once('@').map_or(netloc, |(_, info)| info);
    let host = match info.split_once('[') {
        Some((before, bracketed)) => {
            let (host, port) = bracketed.split_once(']').unwrap_or((bracketed, ""));
            if !before.is_empty() || !(port.is_empty() || port.starts_with(':')) {
                return false;
            }
            host
        }
        None => info.split_once(':').map_or(info, |(host, _)| host),
    };
    match host.strip_prefix('v') {
        Some(future) => future.split_once('.').is_some_and(|(version, address)| {
            !version.is_empty()
                && version.bytes().all(|byte| byte.is_ascii_hexdigit())
                && !address.is_empty()
                && !address.contains('\n')
        }),
        None => ipv6(host).is_some(),
    }
}

/// The shortest text of an IPv6 address, with its zone.
fn ipv6(host: &str) -> Option<String> {
    let (address, zone) = match host.split_once('%') {
        Some((_, zone)) if zone.is_empty() || zone.contains('%') => return None,
        Some((address, zone)) => (address, Some(zone)),
        None => (host, None),
    };
    let address = address.parse::<Ipv6Addr>().ok()?;
    Some(zone.map_or_else(|| address.to_string(), |zone| format!("{address}%{zone}")))
}

/// The one spelling of an IP address, or `None` for a name.
pub(crate) fn ip_address(host: &str) -> Option<String> {
    host.parse::<Ipv4Addr>().ok().map(|address| address.to_string()).or_else(|| ipv6(host))
}

/// Decode percent escapes. An escape without two hex digits stays as it is; `None` when the bytes are not
/// UTF-8. Only the bytes between two other characters form a text of their own.
pub(crate) fn unquote(text: &str) -> Option<Zeroizing<String>> {
    let mut output = Zeroizing::new(String::with_capacity(text.len()));
    let mut run = Zeroizing::new(Vec::with_capacity(text.len()));
    let bytes = text.as_bytes();
    let hex = |byte: Option<&u8>| byte.and_then(|byte| char::from(*byte).to_digit(16));
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii() {
            match (byte, hex(bytes.get(index + 1)), hex(bytes.get(index + 2))) {
                (b'%', Some(high), Some(low)) => {
                    run.push((high * 16 + low) as u8);
                    index += 3;
                }
                _ => {
                    run.push(byte);
                    index += 1;
                }
            }
            continue;
        }
        output.push_str(std::str::from_utf8(&run).ok()?);
        run.clear();
        let length = text[index..].chars().next().map_or(1, char::len_utf8);
        output.push_str(&text[index..index + length]);
        index += length;
    }
    output.push_str(std::str::from_utf8(&run).ok()?);
    Some(output)
}

/// The names and values of a query. `None` for a part without `=` or with invalid escapes.
pub(crate) fn query_pairs(query: &str, keep_blank: bool) -> Option<Vec<(String, Zeroizing<String>)>> {
    let mut pairs = Vec::new();
    if query.is_empty() {
        return Some(pairs);
    }
    let decode = |text: &str| unquote(&Zeroizing::new(text.replace('+', " ")));
    for part in query.split('&') {
        let (name, value) = part.split_once('=')?;
        if keep_blank || !value.is_empty() {
            pairs.push((decode(name)?.to_string(), decode(value)?));
        }
    }
    Some(pairs)
}

/// Percent-encode everything except unreserved characters. In a query a space is `+`.
pub(crate) fn quote(text: &str, query: bool, output: &mut String) {
    use std::fmt::Write;
    for byte in text.bytes() {
        match byte {
            b' ' if query => output.push('+'),
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => output.push(byte.into()),
            _ => write!(output, "%{byte:02X}").expect("writing to a string"),
        }
    }
}
