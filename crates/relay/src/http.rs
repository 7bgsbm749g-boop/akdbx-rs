//! A small HTTP/1.1 server side for the control API: one request for each connection.
//!
//! It reads only what the API needs, and limits the size and the time of the head and of the body.

use crate::text::{self, latin1, strip};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use zeroize::Zeroizing;

pub const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
/// For the end of a connection: the last bytes, and the end of the TLS session.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// How long the client may then take to close its side.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// An error answer of the API.
#[derive(Debug)]
pub struct HttpError {
    pub status: u16,
    pub code: &'static str,
    pub message: Cow<'static, str>,
    pub retry_after: Option<i64>,
}

impl HttpError {
    pub fn new(status: u16, code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        HttpError { status, code, message: message.into(), retry_after: None }
    }

    /// An error whose message is its code.
    pub fn plain(status: u16, code: &'static str) -> Self {
        Self::new(status, code, code.replace('_', " "))
    }

    pub fn retry_after(self, seconds: i64) -> Self {
        HttpError { retry_after: Some(seconds), ..self }
    }

    fn bad(message: &'static str) -> Self {
        Self::new(400, "bad_request", message)
    }

    pub fn internal() -> Self {
        Self::plain(500, "internal_error")
    }
}

/// An error that no client causes. The text is for the log.
impl From<rusqlite::Error> for HttpError {
    fn from(error: rusqlite::Error) -> Self {
        crate::log::error!("akdbx_relay.http", "unhandled error in control API: {error}");
        Self::internal()
    }
}

pub struct Response {
    status: u16,
    body: Value,
    retry_after: Option<i64>,
}

impl Response {
    pub fn new(status: u16, body: Value) -> Self {
        Response { status, body, retry_after: None }
    }

    pub fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        let reason = match self.status {
            200 => "OK",
            201 => "Created",
            400 => "Bad Request",
            401 => "Unauthorized",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            413 => "Content Too Large",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            _ => "Status",
        };
        let body = Zeroizing::new(self.body.to_string());
        let retry = self.retry_after.map(|seconds| format!("Retry-After: {seconds}\r\n")).unwrap_or_default();
        Zeroizing::new(
            format!(
                "HTTP/1.1 {} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n{retry}\r\n{}",
                self.status,
                body.len(),
                *body
            )
            .into_bytes(),
        )
    }
}

impl From<HttpError> for Response {
    fn from(error: HttpError) -> Self {
        let mut body = json!({ "error": error.code, "message": error.message });
        if let Some(seconds) = error.retry_after {
            body["retry_after"] = seconds.into();
        }
        Response { status: error.status, body, retry_after: error.retry_after }
    }
}

/// The request line and the headers.
#[derive(Debug)]
struct Head {
    method: String,
    path: String,
    /// Names in lower case. The values of a repeated header are joined.
    headers: Vec<(String, Zeroizing<String>)>,
}

impl Head {
    fn parse(raw: &[u8]) -> Result<Self, HttpError> {
        let text = Zeroizing::new(latin1(raw));
        let mut lines = text.split("\r\n");
        let first: Vec<&str> = lines.next().unwrap_or("").split(' ').collect();
        let [method, target, "HTTP/1.1" | "HTTP/1.0"] = first[..] else {
            return Err(HttpError::bad("bad request line"));
        };
        if !target.starts_with('/') {
            return Err(HttpError::bad("bad request target"));
        }
        let mut headers: Vec<(String, Zeroizing<String>)> = Vec::new();
        for (index, line) in lines.filter(|line| !line.is_empty()).enumerate() {
            if index == MAX_HEADERS {
                return Err(HttpError::plain(431, "headers_too_large"));
            }
            let (name, value) = line.split_once(':').unwrap_or_default();
            if name.is_empty() || name != strip(name) || name.contains([' ', '\t']) {
                return Err(HttpError::bad("bad header"));
            }
            let (name, value) = (name.to_lowercase(), strip(value));
            match headers.iter_mut().find(|(known, _)| *known == name) {
                None => headers.push((name, Zeroizing::new(value.to_owned()))),
                Some(_)
                    if ["content-length", "authorization", "host", "transfer-encoding"].contains(&&*name) =>
                {
                    return Err(HttpError::bad("duplicate header"));
                }
                Some((_, joined)) => *joined = Zeroizing::new(format!("{}, {value}", **joined)),
            }
        }
        let path = target.split('?').next().unwrap_or(target).to_owned();
        Ok(Head { method: method.to_owned(), path, headers })
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(known, _)| known == name).map(|(_, value)| value.as_str())
    }
}

#[derive(Debug)]
pub struct Request<R> {
    pub route: R,
    head: Head,
    /// The bytes of the head, with the blank line at its end.
    pub raw_head: Zeroizing<Vec<u8>>,
    pub body: Vec<u8>,
}

impl<R> Request<R> {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head.header(name)
    }

    pub fn is_websocket(&self) -> bool {
        self.header("upgrade").is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
    }
}

/// Why the awaited bytes are not there.
#[derive(Debug, PartialEq)]
enum Missing {
    /// The client has closed its side, or the connection is broken.
    Ended,
    TooLong,
}

/// An error answer for a body that is not complete.
impl From<Missing> for HttpError {
    fn from(_: Missing) -> Self {
        HttpError::plain(400, "bad_request")
    }
}

/// A connection with the bytes that have arrived and are not used.
pub struct Connection<S> {
    pub stream: S,
    pub input: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    pub fn new(stream: S) -> Self {
        Connection { stream, input: Vec::new() }
    }

    async fn fill(&mut self) -> Result<(), Missing> {
        self.input.reserve(4096);
        match self.stream.read_buf(&mut self.input).await {
            Ok(1..) => Ok(()),
            _ => Err(Missing::Ended),
        }
    }

    /// The bytes up to the end of the separator, which must start within the first 16 KiB.
    async fn until(&mut self, separator: &[u8]) -> Result<Zeroizing<Vec<u8>>, Missing> {
        let mut searched = 0;
        loop {
            let found = self.input[searched..].windows(separator.len()).position(|part| part == separator);
            if let Some(at) = found.map(|at| searched + at) {
                if at > MAX_HEAD {
                    return Err(Missing::TooLong);
                }
                return Ok(self.take(at + separator.len()));
            }
            searched = (self.input.len() + 1).saturating_sub(separator.len());
            if searched > MAX_HEAD {
                return Err(Missing::TooLong);
            }
            self.fill().await?;
        }
    }

    async fn exactly(&mut self, length: usize) -> Result<Zeroizing<Vec<u8>>, Missing> {
        while self.input.len() < length {
            self.fill().await?;
        }
        Ok(self.take(length))
    }

    fn take(&mut self, length: usize) -> Zeroizing<Vec<u8>> {
        let rest = self.input.split_off(length);
        Zeroizing::new(std::mem::replace(&mut self.input, rest))
    }

    /// Read a request. `route` gives the route of a method and path with the limit of its body. `None` means that
    /// the client went away before the end of the head.
    pub async fn request<R>(
        &mut self,
        route: impl FnOnce(&str, &str) -> Option<(R, usize)>,
    ) -> Result<Option<Request<R>>, HttpError> {
        let raw_head = match timeout(HEAD_TIMEOUT, self.until(b"\r\n\r\n")).await {
            Ok(Ok(head)) => head,
            Ok(Err(Missing::Ended)) => return Ok(None),
            Ok(Err(Missing::TooLong)) => return Err(HttpError::plain(431, "headers_too_large")),
            Err(_) => return Err(HttpError::plain(408, "timeout")),
        };
        let head = Head::parse(&raw_head)?;
        let (route, max_body) = route(&head.method, &head.path).ok_or(HttpError::plain(404, "not_found"))?;
        let mut body = Vec::new();
        if head.method == "POST" && max_body > 0 {
            let read = timeout(BODY_TIMEOUT, self.body(&head, max_body)).await;
            body = read.unwrap_or_else(|_| Err(HttpError::plain(408, "timeout")))?;
        }
        Ok(Some(Request { route, head, raw_head, body }))
    }

    async fn body(&mut self, head: &Head, max: usize) -> Result<Vec<u8>, HttpError> {
        let too_large = || HttpError::plain(413, "body_too_large");
        let length = head.header("content-length");
        let coding = head.header("transfer-encoding").unwrap_or("");
        if !coding.is_empty() {
            if !coding.eq_ignore_ascii_case("chunked") {
                return Err(HttpError::bad("unsupported transfer encoding"));
            }
            if length.is_some() {
                return Err(HttpError::bad("both content-length and chunked"));
            }
            return self.chunks(max).await;
        }
        let Some(length) = length else { return Ok(Vec::new()) };
        // The superscript digits count as digits here, but they make no number.
        if length.is_empty() || !length.chars().all(|c| c.is_ascii_digit() || "²³¹".contains(c)) {
            return Err(HttpError::bad("bad content-length"));
        }
        let length = text::integer(length, 10).ok_or(HttpError::plain(400, "bad_request"))?;
        let length = usize::try_from(length).ok().filter(|&length| length <= max).ok_or_else(too_large)?;
        Ok(std::mem::take(&mut *self.exactly(length).await?))
    }

    async fn chunks(&mut self, max: usize) -> Result<Vec<u8>, HttpError> {
        let mut body = Vec::new();
        loop {
            let line = self.until(b"\r\n").await?;
            let size = line[..line.len() - 2].split(|&byte| byte == b';').next().unwrap_or(&[]);
            let size = std::str::from_utf8(size).ok().filter(|size| size.is_ascii());
            let size = size.and_then(|size| text::integer(size, 16));
            let size = size.ok_or(HttpError::bad("bad chunk size"))?;
            let size = usize::try_from(size).ok().filter(|&size| size <= max - body.len());
            let size = size.ok_or_else(|| HttpError::plain(413, "body_too_large"))?;
            if size == 0 {
                while *self.until(b"\r\n").await? != b"\r\n" {}
                return Ok(body);
            }
            body.extend_from_slice(&self.exactly(size).await?);
            if *self.exactly(2).await? != b"\r\n" {
                return Err(HttpError::bad("bad chunk"));
            }
        }
    }

    /// Send the last bytes and close.
    pub async fn answer(mut self, bytes: &[u8]) {
        let _ = timeout(CLOSE_TIMEOUT, self.stream.write_all(bytes)).await;
        finish(self.stream).await;
    }
}

/// End the sending side, and read until the client has ended its side too: a connection that is closed with unread
/// bytes is reset, which can destroy the last answer on its way.
pub async fn finish(mut stream: impl AsyncRead + AsyncWrite + Unpin) {
    if !matches!(timeout(CLOSE_TIMEOUT, stream.shutdown()).await, Ok(Ok(()))) {
        return;
    }
    let drain = async {
        let mut unread = [0; 1024];
        while matches!(stream.read(&mut unread).await, Ok(1..)) {}
    };
    let _ = timeout(DRAIN_TIMEOUT, drain).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;
    use tokio::time::Instant;

    type Outcome = Result<Option<Request<()>>, HttpError>;

    async fn receive(input: &[u8], max_body: usize) -> Outcome {
        let (mut client, server) = duplex(100_000);
        client.write_all(input).await.unwrap();
        client.shutdown().await.unwrap();
        Connection::new(server).request(|_, path| (path != "/none").then_some(((), max_body))).await
    }

    fn post(headers: &str, body: &str) -> Vec<u8> {
        format!("POST /a?b HTTP/1.1\r\nHost: x\r\n{headers}\r\n{body}").into_bytes()
    }

    async fn error(input: &[u8]) -> (u16, String) {
        let error = receive(input, 100).await.unwrap_err();
        (error.status, error.message.into_owned())
    }

    #[tokio::test]
    async fn a_request_is_read_with_its_body() {
        let request = receive(&post("X: 1\r\nx:  2 \r\nContent-Length: 4\r\n", "bodyrest"), 100).await;
        let request = request.unwrap().unwrap();
        assert_eq!((request.head.path.as_str(), request.body.as_slice()), ("/a", &b"body"[..]));
        assert_eq!((request.header("x"), request.header("y")), (Some("1, 2"), None));
        let chunked = post("Transfer-Encoding: Chunked\r\n", "3;a=b\r\nbod\r\n0x1\r\ny\r\n0\r\nT: 1\r\n\r\n");
        assert_eq!(receive(&chunked, 4).await.unwrap().unwrap().body, b"body");
        assert_eq!(receive(&post("Content-Length: 4\r\n", "body"), 0).await.unwrap().unwrap().body, b"");
        assert!(receive(b"GET / HTTP/1.1\r\n", 0).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn wrong_requests_are_answered() {
        for (input, status, message) in [
            (&b"GET /\r\n\r\n"[..], 400, "bad request line"),
            (b"GET / HTTP/2.0\r\n\r\n", 400, "bad request line"),
            (b"GET http://a/ HTTP/1.1\r\n\r\n", 400, "bad request target"),
            (b"GET / HTTP/1.1\r\nNo colon\r\n\r\n", 400, "bad header"),
            (b"GET / HTTP/1.1\r\nA : b\r\n\r\n", 400, "bad header"),
            (b"GET / HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n", 400, "duplicate header"),
            (b"GET /none HTTP/1.1\r\n\r\n", 404, "not found"),
            (&post("Content-Length: x\r\n", ""), 400, "bad content-length"),
            (&post("Content-Length: -1\r\n", ""), 400, "bad content-length"),
            (b"POST / HTTP/1.1\r\nContent-Length: \xb2\r\n\r\n", 400, "bad request"),
            (&post("Content-Length: 101\r\n", ""), 413, "body too large"),
            (&post("Content-Length: 9\r\n", "cut"), 400, "bad request"),
            (&post("Transfer-Encoding: gzip\r\n", ""), 400, "unsupported transfer encoding"),
            (
                &post("Transfer-Encoding: chunked\r\nContent-Length: 1\r\n", ""),
                400,
                "both content-length and chunked",
            ),
            (&post("Transfer-Encoding: chunked\r\n", "x\r\n"), 400, "bad chunk size"),
            (&post("Transfer-Encoding: chunked\r\n", "-1\r\n"), 413, "body too large"),
            (&post("Transfer-Encoding: chunked\r\n", "ffffffffffffffffffff\r\n"), 413, "body too large"),
            (&post("Transfer-Encoding: chunked\r\n", "1\r\nabc"), 400, "bad chunk"),
        ] {
            assert_eq!(error(input).await, (status, message.to_owned()), "{}", latin1(input));
        }
    }

    #[tokio::test]
    async fn the_head_is_limited() {
        let many = |count| format!("GET / HTTP/1.1\r\n{}\r\n", "A: b\r\n".repeat(count)).into_bytes();
        assert!(receive(&many(100), 0).await.is_ok());
        assert_eq!(error(&many(101)).await.0, 431);
        let long = |length: usize| {
            let start = "GET / HTTP/1.1\r\nA: ";
            format!("{start}{}\r\n\r\n", "b".repeat(length - start.len())).into_bytes()
        };
        assert!(receive(&long(MAX_HEAD), 0).await.is_ok());
        assert_eq!(error(&long(MAX_HEAD + 1)).await, (431, "headers too large".into()));
        assert_eq!(error(&[b'a'; 20_000]).await.0, 431);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_clients_get_a_timeout() {
        for (input, seconds) in [(&b"GET / HTTP/1.1\r\n"[..], 10), (&post("Content-Length: 9\r\n", "x"), 30)]
        {
            let (mut client, server) = duplex(1000);
            client.write_all(input).await.unwrap();
            let started = Instant::now();
            let error = Connection::new(server).request(|_, _| Some(((), 100))).await.unwrap_err();
            assert_eq!((error.status, error.code), (408, "timeout"));
            assert_eq!(started.elapsed().as_secs(), seconds);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_read_or_close_is_dropped() {
        for (size, seconds) in [(10, 2), (100_000, 5)] {
            let (client, server) = duplex(size);
            let started = Instant::now();
            Connection::new(server).answer(b"more than ten bytes").await;
            assert!(started.elapsed().as_secs() >= seconds && started.elapsed().as_secs() <= 7);
            drop(client);
        }
    }

    #[test]
    fn answers() {
        let error = HttpError::new(503, "issuance_paused", "wait").retry_after(60);
        let text = String::from_utf8(Response::from(error).into_bytes().to_vec()).unwrap();
        assert_eq!(
            text,
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 61\r\n\
             Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\nRetry-After: 60\r\n\
             \r\n{\"error\":\"issuance_paused\",\"message\":\"wait\",\"retry_after\":60}"
        );
    }
}
