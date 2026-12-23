//! Percent encoding and queries of authenticator links, in buffers that are wiped.

use crate::site_url::UrlParts;
use zeroize::Zeroizing;

/// The link up to its query, and the query. `None` for an invalid address or a link with a fragment. The
/// query holds the keys, so it never goes through the address parser, which does not wipe its text.
pub(crate) fn split_query(link: &str) -> Option<(UrlParts, Zeroizing<String>)> {
    let (address, query) = link.split_once('?').unwrap_or((link, ""));
    let (query, fragment) = query.split_once('#').unwrap_or((query, ""));
    if address.contains('#') || fragment.contains(|c| !matches!(c, '\t' | '\r' | '\n')) {
        return None;
    }
    let query = query.chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
    Some((UrlParts::parse(address).ok()?, Zeroizing::new(query)))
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
