//! The WebSocket opening handshake, for a request head that the HTTP side has read already.

use crate::text::latin1;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use sha1::{Digest, Sha1};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// The longest line, with its line end.
const MAX_LINE: usize = 8192;

/// What to send instead of an acceptance.
#[derive(Debug, PartialEq)]
pub enum Refusal {
    /// A complete HTTP answer.
    Answer(Vec<u8>),
    /// The head is not one that a WebSocket client sends.
    Invalid,
}

fn date() -> String {
    Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

fn refuse<T>(status: &str, text: &str, more: &str) -> Result<T, Refusal> {
    let head = format!(
        "HTTP/1.1 {status}\r\nDate: {}\r\nConnection: close\r\nContent-Length: {}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n{more}\r\n{text}",
        date(),
        text.len()
    );
    Err(Refusal::Answer(head.into_bytes()))
}

fn bad_request<T>(problem: &str) -> Result<T, Refusal> {
    refuse("400 Bad Request", &format!("Failed to open a WebSocket connection: {problem}.\n"), "")
}

fn upgrade_required<T>(header: &str, found: &str) -> Result<T, Refusal> {
    let problem = match found {
        "" => format!("missing {header} header"),
        found => format!("invalid {header} header: {found}"),
    };
    let text = format!(
        "Failed to open a WebSocket connection: {problem}.\n\nYou cannot access a WebSocket server directly with a \
         browser. You need a WebSocket client.\n"
    );
    refuse("426 Upgrade Required", &text, "Upgrade: websocket\r\n")
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-!#$%&'*+.^_`|~".contains(&byte)
}

struct Head {
    version: String,
    headers: Vec<(String, String)>,
}

impl Head {
    fn parse(raw: &[u8]) -> Option<Self> {
        let mut lines = raw
            .split_inclusive(|&byte| byte == b'\n')
            .map(|line| line.strip_suffix(b"\r\n").filter(|_| line.len() <= MAX_LINE));
        let first = lines.next()??;
        let parts: Vec<&[u8]> = first.splitn(3, |&byte| byte == b' ').collect();
        let [_, path, version] = parts[..] else { return None };
        if !path.is_ascii() {
            return None;
        }
        let mut headers = Vec::new();
        for line in lines {
            let line = line?;
            if line.is_empty() {
                break;
            }
            let colon = line.iter().position(|&byte| byte == b':')?;
            let (name, value) = (&line[..colon], &line[colon + 1..]);
            let printable = |&byte: &u8| byte == b'\t' || (byte >= b' ' && byte != 0x7f);
            if name.is_empty() || !name.iter().all(|&byte| is_token(byte)) || !value.iter().all(printable) {
                return None;
            }
            headers.push((latin1(name).to_lowercase(), latin1(value).trim_matches([' ', '\t']).to_owned()));
        }
        let head = Head { version: latin1(version), headers };
        let has_body = head.all("transfer-encoding").next().is_some()
            || head.all("content-length").any(|length| length != "0");
        (!has_body).then_some(head)
    }

    fn all(&self, name: &str) -> impl Iterator<Item = &str> {
        self.headers.iter().filter(move |(known, _)| known == name).map(|(_, value)| value.as_str())
    }

    /// The items of a list header.
    fn list(&self, name: &str, header: &str, what: &str) -> Result<Vec<&str>, Refusal> {
        let mut items = Vec::new();
        for value in self.all(name) {
            read_list(value, what == "protocol", &mut items).or_else(|(at, expected)| {
                let expected = expected.unwrap_or(what);
                bad_request(&format!("invalid {header} header: expected {expected} at {at} in {value}"))
            })?;
        }
        Ok(items)
    }

    fn single(&self, name: &str, header: &str) -> Result<&str, Refusal> {
        let mut values = self.all(name);
        match (values.next(), values.next()) {
            (None, _) => bad_request(&format!("missing {header} header")),
            (Some(value), None) => Ok(value),
            _ => bad_request(&format!("invalid {header} header: multiple values")),
        }
    }
}

/// Split a list at its commas. An error has the number of characters before it, and what was expected if that is
/// not an item.
fn read_list<'a>(
    value: &'a str,
    slashes: bool,
    items: &mut Vec<&'a str>,
) -> Result<(), (usize, Option<&'static str>)> {
    let position = |at: usize| value[..at].chars().count();
    let token = |at: usize| value.as_bytes()[at..].iter().take_while(|&&byte| is_token(byte)).count();
    let skip = |mut at: usize, more: &[u8]| {
        while value.as_bytes().get(at).is_some_and(|byte| more.contains(byte)) {
            at += 1;
        }
        at
    };
    // White space is allowed only after a comma or an item.
    let commas = |at: usize| if value.as_bytes().get(at) == Some(&b',') { skip(at, b", \t") } else { at };
    let mut at = commas(0);
    loop {
        let start = at;
        at += token(at);
        if at == start {
            return Err((position(at), None));
        }
        if slashes && value.as_bytes().get(at) == Some(&b'/') && token(at + 1) > 0 {
            at += 1 + token(at + 1);
        }
        items.push(&value[start..at]);
        at = skip(at, b" \t");
        if at == value.len() {
            return Ok(());
        }
        if value.as_bytes()[at] != b',' {
            return Err((position(at), Some("comma")));
        }
        at = commas(at);
        if at == value.len() {
            return Ok(());
        }
    }
}

/// What is wrong with a base64 text, or `None` when it is good.
fn base64_fault(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let (mut data, mut pads) = (0, 0);
    for (at, &byte) in bytes.iter().enumerate() {
        let fault = if byte == b'=' {
            match data % 4 {
                0 if at == 0 => "Leading padding not allowed",
                0 => "Excess padding not allowed",
                1 => break,
                part => {
                    pads += 1;
                    if part + pads < 4 {
                        continue;
                    }
                    match bytes.get(at + 1) {
                        None => return None,
                        Some(b'=') => "Excess padding not allowed",
                        Some(_) => "Excess data after padding",
                    }
                }
            }
        } else if !(byte.is_ascii_alphanumeric() || b"+/".contains(&byte)) {
            "Only base64 data is allowed"
        } else if pads > 0 {
            "Discontinuous padding not allowed"
        } else {
            data += 1;
            continue;
        };
        return Some(fault.into());
    }
    match data % 4 {
        0 => None,
        1 => Some(format!(
            "Invalid base64-encoded string: number of data characters ({data}) cannot be 1 more than a multiple of 4"
        )),
        _ => Some("Incorrect padding".into()),
    }
}

/// The head of the answer that accepts the WebSocket.
pub fn accept(raw_head: &[u8]) -> Result<Vec<u8>, Refusal> {
    let head = Head::parse(raw_head).ok_or(Refusal::Invalid)?;
    if head.version != "HTTP/1.1" {
        let text =
            format!("Failed to open a WebSocket connection: unsupported HTTP version: {}.\n", head.version);
        return refuse("505 HTTP Version Not Supported", &text, "");
    }
    let connection = head.list("connection", "Connection", "token")?;
    if !connection.iter().any(|option| option.eq_ignore_ascii_case("upgrade")) {
        return upgrade_required("Connection", &connection.join(", "));
    }
    let upgrade = head.list("upgrade", "Upgrade", "protocol")?;
    if !matches!(upgrade[..], [protocol] if protocol.eq_ignore_ascii_case("websocket")) {
        return upgrade_required("Upgrade", &upgrade.join(", "));
    }
    let wrong = |header: &str, value: &str, cause: String| match value {
        "" => bad_request(&format!("empty {header} header{cause}")),
        value => bad_request(&format!("invalid {header} header: {value}{cause}")),
    };
    let key = head.single("sec-websocket-key", "Sec-WebSocket-Key")?;
    if let Some(fault) = base64_fault(key) {
        return wrong("Sec-WebSocket-Key", key, format!("; {fault}"));
    }
    // 16 bytes are 22 characters and the padding.
    if key.len() != 24 || !key.ends_with("==") {
        return wrong("Sec-WebSocket-Key", key, String::new());
    }
    let version = head.single("sec-websocket-version", "Sec-WebSocket-Version")?;
    if version != "13" {
        return wrong("Sec-WebSocket-Version", version, String::new());
    }
    if head.all("origin").count() > 1 {
        return bad_request("invalid Origin header: multiple values");
    }
    head.list("sec-websocket-protocol", "Sec-WebSocket-Protocol", "token")?;
    let accept = STANDARD.encode(Sha1::digest(format!("{key}{GUID}")));
    Ok(format!(
        "HTTP/1.1 101 Switching Protocols\r\nDate: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n",
        date()
    )
    .into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: [&str; 4] = [
        "Upgrade: websocket",
        "Connection: keep-alive, Upgrade",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        "Sec-WebSocket-Version: 13",
    ];

    fn request(headers: &[&str]) -> Vec<u8> {
        let lines: String = headers.iter().map(|line| format!("{line}\r\n")).collect();
        format!("GET / HTTP/1.1\r\n{lines}\r\n").into_bytes()
    }

    /// The good request with one line replaced.
    fn with(line: usize, text: &str) -> Vec<u8> {
        let mut headers = GOOD;
        headers[line] = text;
        request(&headers)
    }

    fn refusal(head: &[u8]) -> (String, String) {
        let Err(Refusal::Answer(answer)) = accept(head) else { panic!("{:?}", accept(head)) };
        let answer = String::from_utf8(answer).unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        (head.lines().next().unwrap()[9..12].to_owned(), body.lines().next().unwrap().to_owned())
    }

    #[test]
    fn a_good_request_is_accepted() {
        let answer = String::from_utf8(accept(&request(&GOOD)).unwrap()).unwrap();
        assert!(answer.starts_with("HTTP/1.1 101 Switching Protocols\r\nDate: "));
        assert!(answer.ends_with(
            " GMT\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
        ));
        accept(&with(1, "Connection: ,, x ,\tupgrade,")).unwrap();
        accept(&with(1, "Connection: x\r\nconnection: upgrade")).unwrap();
        accept(&with(1, "Connection: upgrade\r\nContent-Length: 0")).unwrap();
    }

    #[test]
    fn wrong_requests_are_refused() {
        let text = |text: &str| format!("Failed to open a WebSocket connection: {text}.");
        for (line, header, status, body) in [
            (1, "X: y", "426", "missing Connection header"),
            (1, "Connection: close", "426", "invalid Connection header: close"),
            (0, "Upgrade: h2c/1, websocket", "426", "invalid Upgrade header: h2c/1, websocket"),
            (1, "Connection: a b", "400", "invalid Connection header: expected comma at 2 in a b"),
            (1, "Connection: ", "400", "invalid Connection header: expected token at 0 in "),
            (0, "Upgrade: é", "400", "invalid Upgrade header: expected protocol at 0 in Ã©"),
            (2, "X: y", "400", "missing Sec-WebSocket-Key header"),
            (2, "Sec-WebSocket-Key: AAAA", "400", "invalid Sec-WebSocket-Key header: AAAA"),
            (2, "Sec-WebSocket-Key:", "400", "empty Sec-WebSocket-Key header"),
            (
                2,
                "Sec-WebSocket-Key: *",
                "400",
                "invalid Sec-WebSocket-Key header: *; Only base64 data is allowed",
            ),
            (3, "X: y", "400", "missing Sec-WebSocket-Version header"),
            (3, "Sec-WebSocket-Version: 12", "400", "invalid Sec-WebSocket-Version header: 12"),
            (
                3,
                "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Version: 13",
                "400",
                "invalid Sec-WebSocket-Version header: multiple values",
            ),
            (
                3,
                "Sec-WebSocket-Version: 13\r\nOrigin: a\r\nOrigin: b",
                "400",
                "invalid Origin header: multiple values",
            ),
        ] {
            assert_eq!(refusal(&with(line, header)), (status.to_owned(), text(body)), "{header}");
        }
        let old = String::from_utf8(request(&GOOD)).unwrap().replace("HTTP/1.1", "HTTP/1.0");
        assert_eq!(refusal(old.as_bytes()), ("505".into(), text("unsupported HTTP version: HTTP/1.0")));
    }

    #[test]
    fn heads_that_no_client_sends_are_refused() {
        for header in
            ["X\x01: y", "X: a\x7fb", "X: a\nY: b", "Transfer-Encoding: x", "Content-Length: 1", "(a): b"]
        {
            assert_eq!(accept(&with(1, header)), Err(Refusal::Invalid), "{header:?}");
        }
        let line = |length: usize| format!("X: {}", "a".repeat(length - 5));
        assert_eq!(accept(&with(1, &line(MAX_LINE + 1))), Err(Refusal::Invalid));
        assert_eq!(refusal(&with(1, &line(MAX_LINE))).0, "426");
    }

    #[test]
    fn base64_faults() {
        for (text, fault) in [
            ("", None),
            ("AB==", None),
            ("QUJ=", None),
            ("AA", Some("Incorrect padding")),
            ("AAAA=", Some("Excess padding not allowed")),
            ("=", Some("Leading padding not allowed")),
            ("AA=A", Some("Discontinuous padding not allowed")),
            ("AA==AA==", Some("Excess data after padding")),
            ("AA===", Some("Excess padding not allowed")),
            ("A A=", Some("Only base64 data is allowed")),
        ] {
            assert_eq!(base64_fault(text).as_deref(), fault, "{text}");
        }
        assert!(base64_fault("AAAAA").unwrap().contains("data characters (5) cannot"));
    }
}
