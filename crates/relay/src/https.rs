//! A small HTTPS client for the certificate authority and the DNS service: one connection for each request, a
//! limit on the answer, and one deadline for everything.

use crate::text;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_HEAD: usize = 64 * 1024;
const MAX_HEADERS: usize = 100;

/// Why there is no answer, as a text without any part of the request.
pub type Fault = &'static str;

const CUT: Fault = "the connection ended too early";
const WRONG: Fault = "the answer is not valid HTTP";
const BIG: Fault = "the answer is too large";
const URL: Fault = "the address is not a valid URL";

#[derive(Default)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }
}

pub struct Request<'a> {
    pub method: &'static str,
    pub url: &'a str,
    pub headers: &'a [(&'static str, &'a str)],
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
}

#[derive(Clone)]
pub struct Client {
    tls: Arc<ClientConfig>,
}

struct Target<'a> {
    tls: bool,
    /// The host, with the port when it is not the usual one.
    authority: &'a str,
    host: &'a str,
    port: u16,
    path: &'a str,
}

fn target(url: &str) -> Option<Target<'_>> {
    let (tls, rest) = match url.strip_prefix("https://") {
        Some(rest) => (true, rest),
        None => (false, url.strip_prefix("http://")?),
    };
    let rest = rest.split('#').next()?;
    let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => rest.split_once(']')?,
        None => authority.split_at(authority.find(':').unwrap_or(authority.len())),
    };
    let port = match port.strip_prefix(':') {
        Some(port) => port.parse().ok()?,
        None if port.is_empty() => {
            if tls {
                443
            } else {
                80
            }
        }
        None => return None,
    };
    let plain = |text: &str| text.bytes().all(|b| b.is_ascii_graphic());
    if host.is_empty() || authority.contains('@') || !plain(url) {
        return None;
    }
    Some(Target { tls, authority, host, port, path })
}

impl Client {
    /// Trust the certificates of the system, or only those in the file or folder.
    pub fn new(roots: Option<&Path>) -> Result<Self, String> {
        let mut trusted = RootCertStore::empty();
        let loaded = match roots {
            Some(path) if path.is_dir() => rustls_native_certs::load_certs_from_paths(None, Some(path)),
            Some(path) => rustls_native_certs::load_certs_from_paths(Some(path), None),
            None => rustls_native_certs::load_native_certs(),
        };
        trusted.add_parsable_certificates(loaded.certs);
        if trusted.is_empty() {
            let place =
                roots.map_or_else(|| "of the system".to_owned(), |path| format!("in {}", path.display()));
            return Err(format!("there are no trusted certificates {place}"));
        }
        let config = ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .map_err(|error| error.to_string())?
            .with_root_certificates(trusted)
            .with_no_client_auth();
        Ok(Client { tls: Arc::new(config) })
    }

    pub async fn send(&self, request: Request<'_>) -> Result<Reply, Fault> {
        let limit = request.timeout;
        tokio::time::timeout(limit, self.exchange(request))
            .await
            .unwrap_or(Err("there was no answer in time"))
    }

    async fn exchange(&self, request: Request<'_>) -> Result<Reply, Fault> {
        let target = target(request.url).ok_or(URL)?;
        let tcp =
            TcpStream::connect((target.host, target.port)).await.map_err(|_| "there is no connection")?;
        let _ = tcp.set_nodelay(true);
        let slash = if target.path.starts_with('/') { "" } else { "/" };
        let mut head =
            format!("{} {slash}{} HTTP/1.1\r\nHost: {}\r\n", request.method, target.path, target.authority);
        for (name, value) in request.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        if let Some(body) = &request.body {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
        let mut message = zeroize::Zeroizing::new(head.into_bytes());
        message.extend(request.body.unwrap_or_default());
        let has_body = request.method != "HEAD";
        if !target.tls {
            return converse(tcp, &message, has_body).await;
        }
        let name = ServerName::try_from(target.host.to_owned()).map_err(|_| URL)?;
        let connector = TlsConnector::from(self.tls.clone());
        let stream = connector.connect(name, tcp).await.map_err(|_| "the TLS connection failed")?;
        converse(stream, &message, has_body).await
    }
}

async fn converse(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    message: &[u8],
    has_body: bool,
) -> Result<Reply, Fault> {
    // A server may answer and close before it has read everything, so only the answer counts.
    let _ = stream.write_all(message).await;
    let _ = stream.flush().await;
    let mut input = Input { stream, data: Vec::new(), ended: false };
    loop {
        let (length, mut reply) = input.head().await?;
        input.data.drain(..length);
        if (100..200).contains(&reply.status) {
            continue;
        }
        if has_body && !matches!(reply.status, 204 | 304) {
            reply.body = input.body(&reply).await?;
        }
        return Ok(reply);
    }
}

struct Input<S> {
    stream: S,
    /// What has arrived and is not used.
    data: Vec<u8>,
    ended: bool,
}

impl<S: AsyncRead + Unpin> Input<S> {
    /// Wait for more data. `false` at the end.
    async fn more(&mut self) -> bool {
        // A server that closes without a TLS close alert ends its answer too; the length shows if it is whole.
        self.ended = self.ended || !matches!(self.stream.read_buf(&mut self.data).await, Ok(1..));
        !self.ended
    }

    /// The first bytes, when that many have arrived.
    async fn take(&mut self, length: usize) -> Result<Vec<u8>, Fault> {
        while self.data.len() < length {
            if !self.more().await {
                return Err(CUT);
            }
        }
        Ok(self.data.drain(..length).collect())
    }

    /// The length of the answer's head and the answer without its body.
    async fn head(&mut self) -> Result<(usize, Reply), Fault> {
        loop {
            let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
            let mut head = httparse::Response::new(&mut headers);
            if let httparse::Status::Complete(length) = head.parse(&self.data).map_err(|_| WRONG)? {
                let header = |header: &httparse::Header| (header.name.to_owned(), text::latin1(header.value));
                let headers = head.headers.iter().map(header).collect();
                return Ok((length, Reply { status: head.code.ok_or(WRONG)?, headers, body: Vec::new() }));
            }
            if self.data.len() > MAX_HEAD {
                return Err(BIG);
            }
            if !self.more().await {
                return Err(CUT);
            }
        }
    }

    async fn body(&mut self, reply: &Reply) -> Result<Vec<u8>, Fault> {
        if reply.header("Transfer-Encoding").is_some_and(|coding| coding.eq_ignore_ascii_case("chunked")) {
            return self.chunks().await;
        }
        if let Some(length) = reply.header("Content-Length") {
            let length: usize = length.trim().parse().map_err(|_| WRONG)?;
            if length > MAX_BODY {
                return Err(BIG);
            }
            return self.take(length).await;
        }
        while self.data.len() <= MAX_BODY {
            if !self.more().await {
                return Ok(std::mem::take(&mut self.data));
            }
        }
        Err(BIG)
    }

    async fn chunks(&mut self) -> Result<Vec<u8>, Fault> {
        let mut body = Vec::new();
        loop {
            let (used, size) = loop {
                match httparse::parse_chunk_size(&self.data).map_err(|_| WRONG)? {
                    httparse::Status::Complete(found) => break found,
                    httparse::Status::Partial if self.data.len() > MAX_HEAD => return Err(BIG),
                    httparse::Status::Partial => {}
                }
                if !self.more().await {
                    return Err(CUT);
                }
            };
            self.data.drain(..used);
            if size == 0 {
                return Ok(body); // the connection is not used again, so trailers do not matter
            }
            if size > (MAX_BODY - body.len()) as u64 {
                return Err(BIG);
            }
            body.extend(self.take(size as usize).await?);
            if self.take(2).await? != b"\r\n" {
                return Err(WRONG);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// The reply to one request, with everything that the server got.
    async fn exchange(method: &'static str, answer: &'static [u8]) -> (Result<Reply, Fault>, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/a?b=c", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut got = vec![0; 4096];
            let count = stream.read(&mut got).await.unwrap();
            for part in answer.chunks(7) {
                stream.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
            String::from_utf8(got[..count].to_vec()).unwrap()
        });
        let client = Client { tls: Arc::new(no_roots()) };
        let body = (method == "POST").then(|| b"data".to_vec());
        let timeout = Duration::from_secs(5);
        let reply = client.send(Request { method, url: &url, headers: &[("X-A", "1")], body, timeout }).await;
        (reply, server.await.unwrap())
    }

    fn no_roots() -> ClientConfig {
        let builder = ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap();
        builder.with_root_certificates(RootCertStore::empty()).with_no_client_auth()
    }

    #[tokio::test]
    async fn answers_of_each_form() {
        for (answer, body) in [
            (&b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX: y\r\n\r\nhello"[..], "hello"),
            (b"HTTP/1.1 200 OK\r\n\r\nto the end", "to the end"),
            (b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx", "x"),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n1;a=b\r\n!\r\n0\r\n\r\n",
                "hello!",
            ),
        ] {
            let (reply, request) = exchange("POST", answer).await;
            let reply = reply.unwrap();
            assert_eq!((reply.status, reply.body.as_slice()), (200, body.as_bytes()));
            assert!(request.starts_with("POST /a?b=c HTTP/1.1\r\nHost: 127.0.0.1:"), "{request}");
            assert!(request.contains("X-A: 1\r\nContent-Length: 4\r\n") && request.ends_with("\r\n\r\ndata"));
        }
        let (reply, _) =
            exchange("HEAD", b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nReplay-Nonce: n\r\n\r\n").await;
        assert_eq!(reply.unwrap().header("replay-nonce"), Some("n"));
    }

    #[tokio::test]
    async fn wrong_answers_are_faults() {
        for (answer, fault) in [
            (&b""[..], CUT),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", CUT),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n", BIG),
            (b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n", WRONG),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffff\r\n", BIG),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nabc\r\n", WRONG),
            (b"SSH-2.0-x\r\n\r\n", WRONG),
        ] {
            assert_eq!(exchange("GET", answer).await.0.err(), Some(fault));
        }
    }

    #[test]
    fn addresses() {
        let parts = |url| target(url).map(|t| (t.tls, t.host, t.port, t.path));
        assert_eq!(parts("https://a.example/b?c"), Some((true, "a.example", 443, "/b?c")));
        assert_eq!(parts("http://[::1]:81"), Some((false, "::1", 81, "")));
        assert_eq!(parts("https://a.example?x#y"), Some((true, "a.example", 443, "?x")));
        for url in
            ["", "ftp://a/", "https://", "https://a b/", "http://u@a/", "http://a:x/", "http://a/\r\nX: y"]
        {
            assert!(parts(url).is_none(), "{url}");
        }
    }
}
