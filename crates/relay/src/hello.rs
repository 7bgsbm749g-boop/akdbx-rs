//! Read a TLS ClientHello without ending TLS, and find the server name in it.
//!
//! The relay does not decrypt what it forwards. It only keeps the first bytes of a client (the ClientHello, which
//! is plain text in TLS 1.2 and 1.3), reads the server_name extension to choose the broker, and later sends the
//! same bytes to the broker unchanged.

use crate::names::is_hostname;

const CONTENT_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const EXTENSION_SERVER_NAME: u16 = 0;
const NAME_TYPE_HOST: u8 = 0;
const MAX_RECORD: usize = 1 << 14;
/// Most TLS records that one ClientHello may span. Real clients use one or two.
const MAX_RECORDS: usize = 8;

/// The bytes are not a well-formed ClientHello.
#[derive(Debug, PartialEq, Eq)]
pub struct Malformed(&'static str);

fn malformed<T>(why: &'static str) -> Result<T, Malformed> {
    Err(Malformed(why))
}

/// Collects a ClientHello. Record headers and payloads are used up as they arrive, so each byte is looked at once,
/// however small the records are.
pub struct ClientHello {
    max: usize,
    /// All bytes of the connection so far.
    bytes: Vec<u8>,
    /// The bytes in front of this position are read.
    at: usize,
    records: usize,
    /// Bytes of the current record that are not read.
    record_left: usize,
    /// The joined payloads of the records.
    message: Vec<u8>,
    /// The length of the whole handshake message.
    needed: Option<usize>,
}

impl ClientHello {
    pub fn new(max: usize) -> Self {
        ClientHello {
            max,
            bytes: Vec::new(),
            at: 0,
            records: 0,
            record_left: 0,
            message: Vec::new(),
            needed: None,
        }
    }

    /// The most bytes that may be added now.
    pub fn room(&self) -> usize {
        self.max.saturating_sub(self.bytes.len())
    }

    /// Everything that the client has sent, to pass it on.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Add the next bytes. `Some` is the end of the ClientHello, with its server name if it has one.
    pub fn feed(&mut self, data: &[u8]) -> Result<Option<Option<String>>, Malformed> {
        self.bytes.extend_from_slice(data);
        loop {
            let unread = &self.bytes[self.at..];
            if self.record_left == 0 {
                let &[content, major, _, high, low, ..] = unread else { break };
                if content != CONTENT_HANDSHAKE {
                    return malformed("not a TLS handshake record");
                }
                if major != 3 {
                    return malformed("unsupported record version");
                }
                let length = usize::from(u16::from_be_bytes([high, low]));
                if length == 0 || length > MAX_RECORD {
                    return malformed("bad record length");
                }
                self.at += 5;
                self.records += 1;
                if self.records > MAX_RECORDS {
                    return malformed("ClientHello split into too many records");
                }
                if self.at + length > self.max {
                    return malformed("ClientHello too large");
                }
                self.record_left = length;
                continue;
            }
            let part = &unread[..unread.len().min(self.record_left)];
            if part.is_empty() {
                break;
            }
            self.message.extend_from_slice(part);
            self.at += part.len();
            self.record_left -= part.len();
            if self.needed.is_none()
                && let &[kind, high, middle, low, ..] = &self.message[..]
            {
                if kind != HANDSHAKE_CLIENT_HELLO {
                    return malformed("first handshake message is not ClientHello");
                }
                let needed = 4 + u32::from_be_bytes([0, high, middle, low]) as usize;
                if needed > self.max {
                    return malformed("ClientHello too large");
                }
                self.needed = Some(needed);
            }
            if let Some(message) = self.needed.and_then(|needed| self.message.get(4..needed)) {
                let name = server_name(message)?;
                self.message = Vec::new();
                return Ok(Some(name));
            }
        }
        if self.bytes.len() >= self.max {
            return malformed("ClientHello too large");
        }
        Ok(None)
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Malformed> {
        let (taken, rest) = self.0.split_at_checked(length).ok_or(Malformed("truncated field"))?;
        self.0 = rest;
        Ok(taken)
    }

    fn number(&mut self, bytes: usize) -> Result<usize, Malformed> {
        Ok(self.take(bytes)?.iter().fold(0, |number, &byte| number << 8 | usize::from(byte)))
    }

    /// A field with its length, in a number of this many bytes, in front of it.
    fn vector(&mut self, bytes: usize) -> Result<Cursor<'a>, Malformed> {
        let length = self.number(bytes)?;
        self.take(length).map(Cursor)
    }
}

/// The server name in the body of a ClientHello message, in lower case.
fn server_name(message: &[u8]) -> Result<Option<String>, Malformed> {
    let mut body = Cursor(message);
    if body.take(2)?[0] != 3 {
        return malformed("unsupported ClientHello version");
    }
    body.take(32)?; // random
    if body.vector(1)?.0.len() > 32 {
        return malformed("bad session id");
    }
    let suites = body.vector(2)?.0.len();
    if suites < 2 || suites % 2 != 0 {
        return malformed("bad cipher suites");
    }
    if body.vector(1)?.0.is_empty() {
        return malformed("bad compression methods");
    }
    if body.0.is_empty() {
        return Ok(None);
    }
    let mut extensions = body.vector(2)?;
    if !body.0.is_empty() {
        return malformed("trailing bytes after extensions");
    }
    // At most 4096 extensions fit in a message of 16 KiB, and 16384 in the largest one that a setting allows.
    let mut seen = std::collections::HashSet::new();
    let mut found = None;
    while !extensions.0.is_empty() {
        let kind = extensions.number(2)? as u16;
        let mut extension = extensions.vector(2)?;
        if !seen.insert(kind) {
            return malformed("duplicate extension");
        }
        if kind != EXTENSION_SERVER_NAME {
            continue;
        }
        let mut names = extension.vector(2)?;
        if !extension.0.is_empty() {
            return malformed("trailing bytes in server_name");
        }
        if names.0.is_empty() {
            return malformed("empty server_name list");
        }
        while !names.0.is_empty() {
            let kind = names.take(1)?[0];
            let name = names.vector(2)?.0;
            if kind != NAME_TYPE_HOST {
                continue;
            }
            if found.is_some() {
                return malformed("more than one host name");
            }
            found = Some(host_name(name)?);
        }
    }
    Ok(found)
}

fn host_name(name: &[u8]) -> Result<String, Malformed> {
    let name = std::str::from_utf8(name).ok().filter(|name| name.is_ascii());
    let name = name.ok_or(Malformed("non-ASCII server name"))?.to_lowercase();
    let name = name.strip_suffix('.').unwrap_or(&name);
    if !is_hostname(name) {
        return malformed("bad server name");
    }
    Ok(name.to_owned())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn vector(length_bytes: usize, data: &[u8]) -> Vec<u8> {
        let length = (data.len() as u32).to_be_bytes();
        [&length[4 - length_bytes..], data].concat()
    }

    fn extension(kind: u16, data: &[u8]) -> Vec<u8> {
        [&kind.to_be_bytes()[..], &vector(2, data)].concat()
    }

    fn names(names: &[(u8, &[u8])]) -> Vec<u8> {
        let list: Vec<u8> =
            names.iter().flat_map(|(kind, name)| [vec![*kind], vector(2, name)].concat()).collect();
        extension(0, &vector(2, &list))
    }

    /// A ClientHello handshake message with these extensions.
    fn message(extensions: Option<&[u8]>) -> Vec<u8> {
        let mut body =
            [&[3, 3][..], &[7; 32], &vector(1, &[9; 32]), &vector(2, &[0x13, 1]), &[1, 0]].concat();
        if let Some(extensions) = extensions {
            body.extend(vector(2, extensions));
        }
        [vec![1], vector(3, &body)].concat()
    }

    fn records(message: &[u8], size: usize) -> Vec<u8> {
        message.chunks(size).flat_map(|part| [vec![22, 3, 1], vector(2, part)].concat()).collect()
    }

    /// A ClientHello for the name, in one record.
    pub fn client_hello(name: &str) -> Vec<u8> {
        let extensions = [names(&[(0, name.as_bytes())]), extension(43, &[2, 3, 4])].concat();
        records(&message(Some(&extensions)), 1 << 14)
    }

    fn parse(data: &[u8]) -> Result<Option<Option<String>>, Malformed> {
        ClientHello::new(16384).feed(data)
    }

    fn with_extensions(extensions: &[u8]) -> Result<Option<Option<String>>, Malformed> {
        parse(&records(&message(Some(extensions)), 1 << 14))
    }

    #[test]
    fn the_name_is_found_however_the_bytes_are_split() {
        let data = client_hello("AbC.Example.Org.");
        let name = Ok(Some(Some("abc.example.org".to_owned())));
        assert_eq!(parse(&data), name);
        let mut hello = ClientHello::new(16384);
        for byte in &data[..data.len() - 1] {
            assert_eq!(hello.feed(&[*byte]), Ok(None));
        }
        assert_eq!(hello.feed(&data[data.len() - 1..]), name);
        assert_eq!(hello.into_bytes(), data);
        let whole = message(Some(&names(&[(0, b"a.b")])));
        let split = records(&whole, whole.len().div_ceil(8));
        assert_eq!(parse(&split), Ok(Some(Some("a.b".into()))));
        assert_eq!(
            parse(&records(&whole, whole.len() / 9)),
            malformed("ClientHello split into too many records")
        );
    }

    #[test]
    fn bytes_after_the_message_are_kept() {
        let mut data = client_hello("a.example");
        data.extend_from_slice(b"early data");
        let mut hello = ClientHello::new(16384);
        assert_eq!(hello.feed(&data), Ok(Some(Some("a.example".into()))));
        assert_eq!(hello.into_bytes(), data);
    }

    #[test]
    fn a_hello_may_have_no_name() {
        assert_eq!(parse(&records(&message(None), 1 << 14)), Ok(Some(None)));
        assert_eq!(with_extensions(&[]), Ok(Some(None)));
        assert_eq!(with_extensions(&names(&[(5, b"a.b")])), Ok(Some(None)));
        assert_eq!(with_extensions(&names(&[(5, b"x"), (0, b"a.b")])), Ok(Some(Some("a.b".into()))));
    }

    #[test]
    fn other_bytes_are_refused() {
        for (data, why) in [
            (&b"GET / HTTP/1.1\r\n"[..], "not a TLS handshake record"),
            (&[22, 2, 0, 0, 1, 0], "unsupported record version"),
            (&[22, 3, 1, 0, 0], "bad record length"),
            (&[22, 3, 1, 0x40, 1], "bad record length"),
            (&[22, 3, 1, 0, 4, 2, 0, 0, 1], "first handshake message is not ClientHello"),
            (&[22, 3, 1, 0, 4, 1, 1, 0, 0], "ClientHello too large"),
        ] {
            assert_eq!(parse(data), malformed(why), "{data:?}");
        }
        for (extensions, why) in [
            (names(&[(0, b"")]), "bad server name"),
            (names(&[(0, b"a_b.c")]), "bad server name"),
            (names(&[(0, b"a..b")]), "bad server name"),
            (names(&[(0, "é.b".as_bytes())]), "non-ASCII server name"),
            (names(&[(0, &[b'a'; 64])]), "bad server name"),
            (names(&[(0, b"a.b"), (0, b"c.d")]), "more than one host name"),
            (names(&[]), "empty server_name list"),
            (extension(0, &[0, 1, 0, 0]), "trailing bytes in server_name"),
            ([names(&[(0, b"a.b")]), names(&[(0, b"a.b")])].concat(), "duplicate extension"),
            (vec![0, 0, 0, 9, 1], "truncated field"),
        ] {
            assert_eq!(with_extensions(&extensions), malformed(why), "{extensions:?}");
        }
    }

    #[test]
    fn the_size_is_limited() {
        let long = [names(&[(0, b"a.b")]), extension(21, &[0; 600])].concat();
        let data = records(&message(Some(&long)), 1 << 14);
        assert_eq!(ClientHello::new(512).feed(&data[..100]), malformed("ClientHello too large"));
        assert!(matches!(ClientHello::new(data.len()).feed(&data), Ok(Some(Some(_)))));
        assert_eq!(ClientHello::new(data.len() - 1).feed(&data[..50]), malformed("ClientHello too large"));
    }

    #[test]
    fn changed_and_cut_bytes_do_no_harm() {
        let data = client_hello("abcdefghijkl.akdbx.link");
        for length in 0..data.len() {
            assert_eq!(parse(&data[..length]), Ok(None));
        }
        for at in 0..data.len() {
            for value in [0, 1, 0x7f, 0xff] {
                let mut changed = data.clone();
                changed[at] = value;
                let _ = parse(&changed);
            }
        }
    }
}
