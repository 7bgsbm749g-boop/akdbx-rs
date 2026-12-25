//! The strict reading of the forms that a page posts. Every text and file can be a secret, so all are wiped.

use super::request::Request;
use crate::text::strip;
use crate::unlock_keys::KEYFILE_LIMIT;
use indexmap::IndexMap;
use zeroize::Zeroizing;

/// The largest form of most pages.
pub const MAX_BODY: usize = 16 * 1024;
pub const URLENCODED: &str = "application/x-www-form-urlencoded";

pub type Text = Zeroizing<String>;
pub type Bytes = Zeroizing<Vec<u8>>;

/// A form that no page of the broker sends. It has no detail, which could hold what was typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

/// One value of a form.
pub enum Part {
    Text(Text),
    File(Bytes),
}

/// The values of a form by their names, in the order of the form.
#[derive(Default)]
pub struct Form(IndexMap<String, Vec<Part>>);

impl Form {
    /// Read the form of a page that takes the vault's keys, with or without files.
    pub fn read(content_type: &str, raw: &[u8]) -> Result<Form, Malformed> {
        if is_multipart(content_type) { parse_multipart(raw, content_type) } else { parse_form(raw, false) }
    }

    fn push(&mut self, name: &str, part: Part) {
        self.0.entry(name.to_owned()).or_default().push(part);
    }

    pub fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// Whether the form has no other name than these.
    pub fn is_within(&self, allowed: &[&str]) -> bool {
        self.names().all(|name| allowed.contains(&name))
    }

    /// Whether the form has exactly these names, each with one value.
    pub fn is_exactly(&self, names: &[&str]) -> bool {
        self.0.len() == names.len() && names.iter().all(|name| self.has(name)) && self.has_single_values()
    }

    pub fn has_single_values(&self) -> bool {
        self.0.values().all(|values| values.len() == 1)
    }

    pub fn all(&self, name: &str) -> &[Part] {
        self.0.get(name).map_or(&[], Vec::as_slice)
    }

    /// The first value, when it is a text.
    pub fn text(&self, name: &str) -> Option<&str> {
        match self.all(name).first() {
            Some(Part::Text(text)) => Some(text),
            _ => None,
        }
    }

    /// Remove a name that is there with exactly one text. `None` when it is not there.
    pub(crate) fn take_text(&mut self, name: &str) -> Result<Option<Text>, Malformed> {
        let Some(mut values) = self.0.shift_remove(name) else { return Ok(None) };
        match (values.pop(), values.is_empty()) {
            (Some(Part::Text(text)), true) => Ok(Some(text)),
            _ => Err(Malformed),
        }
    }
}

/// How a form with percent escapes is read.
#[derive(Clone, Copy, Default)]
pub(crate) struct Rules {
    /// Every part needs a `=`, and there is no empty part.
    pub strict: bool,
    /// Keep a name without a value.
    pub keep_blank: bool,
    /// Replace bytes that are no UTF-8. Without it they refuse the form.
    pub lossy: bool,
}

/// Decode percent escapes, and `+` as a space. A `%` without two digits stays.
fn decode(text: &str, lossy: bool) -> Option<Text> {
    let bytes = text.as_bytes();
    let digit = |at: usize| bytes.get(at).and_then(|byte| char::from(*byte).to_digit(16));
    let mut data = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut at = 0;
    while let Some(byte) = bytes.get(at) {
        match (byte, digit(at + 1), digit(at + 2)) {
            (b'%', Some(high), Some(low)) => {
                data.push((high * 16 + low) as u8);
                at += 2;
            }
            (b'+', ..) => data.push(b' '),
            _ => data.push(*byte),
        }
        at += 1;
    }
    if lossy {
        return Some(Zeroizing::new(String::from_utf8_lossy(&data).into_owned()));
    }
    String::from_utf8(std::mem::take(&mut *data)).ok().map(Zeroizing::new)
}

/// Read a form with percent escapes.
pub(crate) fn parse_pairs(raw: &[u8], rules: Rules) -> Result<Form, Malformed> {
    let text = std::str::from_utf8(raw).map_err(|_| Malformed)?;
    let mut form = Form::default();
    if text.is_empty() {
        return Ok(form);
    }
    for part in text.split('&') {
        let (name, value) = match part.split_once('=') {
            Some(pair) => pair,
            None if rules.strict => return Err(Malformed),
            None if part.is_empty() => continue,
            None => (part, ""),
        };
        if rules.keep_blank || !value.is_empty() {
            let name = decode(name, rules.lossy).ok_or(Malformed)?;
            form.push(&name, Part::Text(decode(value, rules.lossy).ok_or(Malformed)?));
        }
    }
    Ok(form)
}

/// Read a form with percent escapes, and refuse a `%` without two digits: the text around it would otherwise be
/// tried as a password that the user did not type.
pub(crate) fn parse_form(raw: &[u8], keep_blank: bool) -> Result<Form, Malformed> {
    let is_escape = |rest: &[u8]| rest.len() > 2 && rest[1..3].iter().all(u8::is_ascii_hexdigit);
    if raw.iter().enumerate().any(|(at, byte)| *byte == b'%' && !is_escape(&raw[at..])) {
        return Err(Malformed);
    }
    parse_pairs(raw, Rules { strict: true, keep_blank, lossy: false })
}

/// Whether the form came with files.
pub(crate) fn is_multipart(content_type: &str) -> bool {
    let kind = content_type.split(';').next().unwrap_or_default();
    strip(kind).eq_ignore_ascii_case("multipart/form-data")
}

/// The largest body of a form with the vault's keys. It can hold a key file.
pub(crate) fn body_limit(request: &Request) -> usize {
    if is_multipart(request.header("Content-Type")) { KEYFILE_LIMIT + MAX_BODY } else { MAX_BODY }
}

/// The boundary in a content type. Its value can stand in quotes.
fn boundary(content_type: &str) -> Option<&str> {
    let mut quoted = false;
    let mut escaped = false;
    let parts = content_type.split(|c| {
        quoted ^= c == '"' && !escaped;
        escaped = c == '\\';
        c == ';' && !quoted
    });
    let value = parts.skip(1).find_map(|part| {
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        strip(name).eq_ignore_ascii_case("boundary").then(|| strip(value))
    })?;
    let inside = |start, end| value.strip_prefix(start).and_then(|value: &str| value.strip_suffix(end));
    let value = inside('"', '"').or_else(|| inside('<', '>')).unwrap_or(value);
    let is_good = |b: u8| b.is_ascii_alphanumeric() || b"'()+_,./:=?-".contains(&b);
    ((1..=70).contains(&value.len()) && value.bytes().all(is_good)).then_some(value)
}

fn find(data: &[u8], part: &[u8]) -> Option<usize> {
    data.windows(part.len()).position(|window| window == part)
}

/// The field name of a part, and whether it is a file.
fn disposition(value: &str) -> Option<(&str, bool)> {
    let is_plain = |text: &str| !text.contains(['"', '\r', '\n']);
    let rest = value.strip_prefix("form-data; name=\"")?;
    let (name, rest) = rest.split_once('"')?;
    if !is_plain(name) {
        return None;
    }
    if rest.is_empty() {
        return Some((name, false));
    }
    let file = rest.strip_prefix("; filename=\"")?.strip_suffix('"')?;
    is_plain(file).then_some((name, true))
}

fn parse_part(part: &[u8], delimiter: &[u8], form: &mut Form) -> Option<()> {
    let end = find(part, b"\r\n\r\n")?;
    let (head, content) = (std::str::from_utf8(&part[..end]).ok()?, &part[end + 4..]);
    let mut field = None;
    for line in head.split("\r\n") {
        let (name, value) = line.split_once(':')?;
        match strip(name).to_lowercase().as_str() {
            "content-disposition" if field.is_none() => field = Some(disposition(strip(value))?),
            "content-type" => {}
            _ => return None,
        }
    }
    let (name, is_file) = field?;
    if find(content, delimiter).is_some() {
        return None;
    }
    let content = Zeroizing::new(content.to_vec());
    let part = if is_file {
        Part::File(content)
    } else {
        Part::Text(Zeroizing::new(std::str::from_utf8(&content).ok()?.to_owned()))
    };
    form.push(name, part);
    Some(())
}

/// Read a form with files, byte for byte as a browser writes it.
pub(crate) fn parse_multipart(raw: &[u8], content_type: &str) -> Result<Form, Malformed> {
    let read = || {
        let delimiter = [b"--", boundary(content_type)?.as_bytes()].concat();
        let close = [b"\r\n", &delimiter[..], b"--"].concat();
        let separator = [b"\r\n", &delimiter[..], b"\r\n"].concat();
        let body = raw.strip_prefix(&separator[2..])?;
        let last = body.windows(close.len()).rposition(|window| window == close)?;
        if !matches!(&body[last + close.len()..], b"" | b"\r\n") {
            return None;
        }
        let mut form = Form::default();
        let mut rest = &body[..last];
        while let Some(end) = find(rest, &separator) {
            parse_part(&rest[..end], &delimiter, &mut form)?;
            rest = &rest[end + separator.len()..];
        }
        parse_part(rest, &delimiter, &mut form)?;
        Some(form)
    };
    read().ok_or(Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(form: &Form) -> Vec<(String, String)> {
        let text = |part: &Part| match part {
            Part::Text(text) => text.to_string(),
            Part::File(data) => format!("file {data:?}"),
        };
        form.0.iter().flat_map(|(name, all)| all.iter().map(|part| (name.clone(), text(part)))).collect()
    }

    #[test]
    fn a_form_is_read_strictly() {
        let form = parse_form(b"a=1+2&b=%C3%A9&a=%26&empty=", false).unwrap();
        let expected = [("a", "1 2"), ("a", "&"), ("b", "é")].map(|(a, b)| (a.to_owned(), b.to_owned()));
        assert_eq!(pairs(&form), expected);
        assert!(parse_form(b"empty=", true).unwrap().is_exactly(&["empty"]));
        for bad in [&b"a"[..], b"a=1&", b"a=%", b"a=%4", b"a=%zz", b"a=%ff", b"a=\xff", b"%=1"] {
            assert_eq!(parse_form(bad, false).err(), Some(Malformed), "{bad:?}");
        }
    }

    #[test]
    fn a_multipart_form_is_read_byte_for_byte() {
        const TYPE: &str = "multipart/form-data; charset=\"a;b\"; boundary=\"xYz\"";
        let part = |head: &str, body: &str| {
            format!("--xYz\r\nContent-Disposition: form-data; {head}\r\n\r\n{body}\r\n")
        };
        let good = part("name=\"password\"", "p\r\nq")
            + &part("name=\"keyfile\"; filename=\"k\"\r\nContent-Type: x/y", "\0--xY")
            + "--xYz--\r\n";
        let form = parse_multipart(good.as_bytes(), TYPE).unwrap();
        assert_eq!(form.text("password"), Some("p\r\nq"));
        assert!(matches!(form.all("keyfile"), [Part::File(data)] if data.as_slice() == b"\0--xY"));
        assert_eq!(form.text("keyfile"), None);
        for bad in [
            good.replace("--xYz--\r\n", "--xYz--\r\nmore"),
            good.replace("--xYz--", "--xYz"),
            good.replace("\0--xY", "\0--xYz"),
            good.replace("Content-Type", "X-Type"),
            good.replace("form-data; name=\"password\"", "form-data; name=password"),
            good.replace("\r\nContent-Type: x/y", "\r\nContent-Disposition: form-data; name=\"b\""),
            format!("\r\n{good}"),
            "--xYz\r\n--xYz--\r\n".to_owned(),
            "--xYz--\r\n".to_owned(),
        ] {
            assert_eq!(parse_multipart(bad.as_bytes(), TYPE).err(), Some(Malformed), "{bad:?}");
        }
        for bad in
            ["multipart/form-data", "multipart/form-data; boundary=", "multipart/form-data; boundary=x y"]
        {
            assert_eq!(parse_multipart(good.as_bytes(), bad).err(), Some(Malformed));
        }
    }
}
