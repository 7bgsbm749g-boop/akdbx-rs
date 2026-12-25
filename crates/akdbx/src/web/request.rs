//! One HTTP request of a page connection. A connection serves one request and closes, also when the client asks
//! for more, so bytes that the broker did not read can never become a second request.

use super::connection::Connection;
use super::response::Response;
use crate::percent;
use crate::site_access::quoted;
use crate::site_access_server::headers::{
    Headers, LONGEST_LINE, MOST_HEADERS, Problem, latin1, read_line, whole_number,
};
use crate::site_url::UrlParts;
use crate::text::words;
use std::io::{self, BufRead, Read};
use zeroize::Zeroizing;

/// A connection with the bytes that were read and not used yet. They can hold a password, so they are wiped.
pub(crate) struct Buffered<'a> {
    pub(crate) connection: &'a mut dyn Connection,
    buffer: Zeroizing<Vec<u8>>,
    start: usize,
    end: usize,
}

impl<'a> Buffered<'a> {
    pub(crate) fn new(connection: &'a mut dyn Connection) -> Self {
        Buffered { connection, buffer: Zeroizing::new(vec![0; 8192]), start: 0, end: 0 }
    }
}

impl Read for Buffered<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.fill_buf()?.read(output)?;
        self.consume(count);
        Ok(count)
    }
}

impl BufRead for Buffered<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            self.end = self.connection.read(&mut self.buffer)?;
        }
        Ok(&self.buffer[self.start..self.end])
    }

    fn consume(&mut self, count: usize) {
        self.start = (self.start + count).min(self.end);
    }
}

/// The first line and the headers of a request.
#[derive(Debug, Default)]
pub struct Request {
    pub method: String,
    /// The address as sent.
    pub target: String,
    pub(crate) url: UrlParts,
    /// The client named no version, or 0.9: an answer has no status and no headers.
    pub(crate) bare: bool,
    /// The client sent no headers, because its request line has no version.
    pub(crate) no_headers: bool,
    headers: Headers,
}

/// What came on a connection.
pub(crate) enum Input {
    Request(Request),
    /// The request cannot be served.
    Refused(Request, Response),
    /// Nothing to answer.
    Nothing,
}

/// The major version of `HTTP/x.y`, and the text after `HTTP/`.
fn version(text: &str) -> Option<(u64, &str)> {
    let version = text.strip_prefix("HTTP/")?;
    let (major, minor) = version.split_once('.')?;
    let number = |text: &str| (1..=10).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
    (number(major) && number(minor)).then(|| Some((major.parse().ok()?, version))).flatten()
}

const BAD_REQUEST: &str = "Bad request syntax or unsupported method";

impl Request {
    pub(crate) fn read(stream: &mut impl BufRead) -> io::Result<Input> {
        let line = read_line(stream)?;
        let mut request = Request::default();
        if line.len() > LONGEST_LINE {
            return Ok(Input::Refused(request, Response::error(414, "URI Too Long", "URI is too long")));
        }
        let line = latin1(&line);
        let line = line.trim_end_matches(['\r', '\n']);
        let words: Vec<&str> = words(line).collect();
        request.bare = true;
        if let [_, _, .., last] = words[..] {
            match version(last) {
                None => {
                    let reason = format!("Bad request version ({})", quoted(last));
                    return Ok(Input::Refused(request, Response::error(400, &reason, BAD_REQUEST)));
                }
                Some((2.., version)) => {
                    let reason = format!("Invalid HTTP version ({version})");
                    let answer = Response::error(505, &reason, "Cannot fulfill request");
                    return Ok(Input::Refused(request, answer));
                }
                Some(_) => request.bare = last == "HTTP/0.9",
            }
        }
        let (method, target) = match words[..] {
            [] => return Ok(Input::Nothing),
            [method, target] if method == "GET" => {
                request.no_headers = true;
                (method, target)
            }
            [method, _] => {
                let reason = format!("Bad HTTP/0.9 request type ({})", quoted(method));
                return Ok(Input::Refused(request, Response::error(400, &reason, BAD_REQUEST)));
            }
            [method, target, _] => (method, target),
            _ => {
                let reason = format!("Bad request syntax ({})", quoted(line));
                return Ok(Input::Refused(request, Response::error(400, &reason, BAD_REQUEST)));
            }
        };
        method.clone_into(&mut request.method);
        // An address that starts with `//` would name another host.
        request.target = match target.strip_prefix("//") {
            Some(rest) => format!("/{}", rest.trim_start_matches('/')),
            None => target.to_owned(),
        };
        if !request.no_headers {
            request.headers = match Headers::read(stream)? {
                Ok(headers) => headers,
                Err(problem) => {
                    let (reason, explanation) = match problem {
                        Problem::LongLine => (
                            "Line too long",
                            format!("got more than {LONGEST_LINE} bytes when reading header line"),
                        ),
                        Problem::TooMany => {
                            ("Too many headers", format!("got more than {MOST_HEADERS} headers"))
                        }
                    };
                    return Ok(Input::Refused(request, Response::error(431, reason, &explanation)));
                }
            };
        }
        Ok(Input::Request(request))
    }

    pub fn path(&self) -> &str {
        &self.url.path
    }

    /// The first header of this name, or an empty text.
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name)
    }

    /// Every header of this name.
    pub fn headers(&self, name: &str) -> Vec<&str> {
        self.headers.all(name).collect()
    }

    /// The length that the client gives for the body: 0 without one, `None` when it is no number.
    pub fn content_length(&self) -> Option<i64> {
        match self.headers.all("Content-Length").next() {
            Some(text) => whole_number(text),
            None => Some(0),
        }
    }

    /// The content type without its parameters, as sent.
    pub fn content_type(&self) -> &str {
        self.header("Content-Type").split(';').next().unwrap_or_default()
    }

    /// The parts of the query that have a value.
    pub(crate) fn query(&self) -> impl Iterator<Item = (String, String)> + '_ {
        self.url
            .query
            .split('&')
            .filter_map(|part| part.split_once('='))
            .filter(|(_, value)| !value.is_empty())
            .map(|(name, value)| (percent::decode(name), percent::decode(value)))
    }

    /// The first value of this name in the query, or an empty text.
    pub fn query_value(&self, name: &str) -> String {
        self.query().find(|(known, _)| known == name).map(|(_, value)| value).unwrap_or_default()
    }

    /// The address holds no names and values.
    pub(crate) fn has_no_query(&self) -> bool {
        self.url.query.bytes().all(|byte| byte == b'&')
    }

    /// The whole query is this one token. An empty value counts too.
    pub(crate) fn has_only_token(&self, token: &str) -> bool {
        let mut parts = self.url.query.split('&').filter(|part| !part.is_empty());
        let (Some(part), None) = (parts.next(), parts.next()) else { return false };
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        percent::decode(name) == "token" && percent::decode(value) == token
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(data: &[u8]) -> Input {
        Request::read(&mut &*data).unwrap()
    }

    fn request(data: &[u8]) -> Request {
        match read(data) {
            Input::Request(mut request) => {
                request.url = UrlParts::parse(&request.target).unwrap();
                request
            }
            _ => panic!("no request"),
        }
    }

    #[test]
    fn a_request_line_and_its_headers_are_read() {
        let found = request(
            b"GET //x?token=a%2Bb&token=c&e=&n=1+2 HTTP/1.1\r\nHost: a\r\nhost: b\r\nContent-Length: 1_0\r\n\r\n",
        );
        assert_eq!((found.method.as_str(), found.path(), found.bare), ("GET", "/x", false));
        assert_eq!(found.query_value("token"), "a+b");
        assert_eq!((found.query_value("e"), found.query_value("n")), (String::new(), "1 2".to_owned()));
        assert_eq!(found.headers("HOST"), ["a", "b"]);
        assert_eq!(found.content_length(), Some(10));
        assert!(!found.has_only_token("a+b"));
        assert!(request(b"GET /?&token=x& HTTP/1.0\r\n\r\n").has_only_token("x"));
        assert!(request(b"GET /\r\n").no_headers);
    }

    #[test]
    fn a_request_that_is_not_http_1_is_refused() {
        for (line, status, bare) in [
            ("GET / HTTP/x", 400, true),
            ("GET / HTTP/2.0", 505, true),
            ("GET", 400, true),
            ("POST /", 400, true),
            ("GET / more HTTP/1.1", 400, false),
        ] {
            let Input::Refused(request, answer) = read(format!("{line}\r\n\r\n").as_bytes()) else {
                panic!("{line}")
            };
            assert_eq!((answer.status, request.bare), (status, bare), "{line}");
        }
        assert!(matches!(read(b""), Input::Nothing));
        assert!(matches!(read(b"\r\n"), Input::Nothing));
        let long = [b"GET /".as_slice(), &[b'a'; LONGEST_LINE], b" HTTP/1.1\r\n\r\n"].concat();
        assert!(matches!(read(&long), Input::Refused(_, Response { status: 414, .. })));
        let many = format!("GET / HTTP/1.1\r\n{}\r\n", "a: b\r\n".repeat(MOST_HEADERS));
        assert!(matches!(read(many.as_bytes()), Input::Refused(_, Response { status: 431, .. })));
    }
}
