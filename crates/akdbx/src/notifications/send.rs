//! One webhook request over verified HTTPS.
//!
//! The request goes straight to the host of the URL: a redirect or a proxy of the environment would carry
//! the private token of the URL elsewhere.

use super::{DELIVERY_TIMEOUT, valid_webhook_url};
use crate::json::{self, Value, json};
use crate::site_url::UrlParts;
use crate::totp::query::unquote;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const MAX_DELIVERY_INPUT: usize = 16 * 1024;
const MAX_LINE: u64 = 64 * 1024;
const MAX_HEADERS: usize = 100;

fn failed() -> io::Error {
    io::Error::other("notification delivery failed")
}

/// Send one event and wait for a 2xx answer. The error is always the same and has no detail.
pub fn post_event(url: &str, payload: &Value) -> io::Result<()> {
    post_within(url, payload, DELIVERY_TIMEOUT, None)
}

/// The socket has a deadline for all its reads and writes together, but a name lookup cannot be ended. So one
/// thread makes the attempt, and this call leaves it behind at the deadline. A lookup that ends later opens
/// no connection, because its time is over.
pub(super) fn post_within(
    url: &str,
    payload: &Value,
    timeout: Duration,
    roots: Option<Arc<RootCertStore>>,
) -> io::Result<()> {
    let input = Zeroizing::new(json::spaced(&json!({"url": url, "payload": payload})));
    if input.len() > MAX_DELIVERY_INPUT || !valid_webhook_url(url) {
        return Err(failed());
    }
    let deadline = Instant::now() + timeout;
    let (url, body) = (Zeroizing::new(url.to_owned()), json::spaced(payload));
    let (sender, receiver) = mpsc::channel();
    let attempt = move || {
        // The receiver is gone when the time ended first.
        let _ = sender.send(post(&url, &body, deadline, roots).is_some());
    };
    thread::Builder::new().name("akdbx-webhook".into()).spawn(attempt).map_err(|_| failed())?;
    match receiver.recv_timeout(timeout) {
        Ok(true) => Ok(()),
        _ => Err(failed()),
    }
}

/// A connection whose every read and write ends at one time.
struct Timed {
    stream: TcpStream,
    deadline: Instant,
}

/// The time left, or `None` when it is over.
fn left(deadline: Instant) -> Option<Duration> {
    deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())
}

impl Timed {
    fn left(&self) -> io::Result<Option<Duration>> {
        left(self.deadline).map(Some).ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.left()?)?;
        self.stream.read(buffer)
    }
}

impl Write for Timed {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(self.left()?)?;
        self.stream.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn connect(host: &str, port: u16, deadline: Instant) -> Option<Timed> {
    (host, port).to_socket_addrs().ok()?.find_map(|address| {
        let stream = TcpStream::connect_timeout(&address, left(deadline)?).ok()?;
        let _ = stream.set_nodelay(true);
        Some(Timed { stream, deadline })
    })
}

/// The certificate authorities of this computer.
fn system_roots() -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    Arc::new(roots)
}

/// Where a valid webhook URL points: its host name, port, `Host` header and request target.
struct Target {
    name: String,
    port: u16,
    host: String,
    path: Zeroizing<String>,
}

fn target(url: &str) -> Option<Target> {
    let mut parts = UrlParts::parse(url).ok()?;
    let port = parts.port().ok()?.unwrap_or(443);
    // An escape in the host stands for its character; the URL as text still has the escape.
    let start = url.find("//")? + 2 + parts.netloc.len();
    let host = unquote(&parts.netloc)?.to_string();
    parts.netloc.clone_from(&host);
    let name = parts.hostname()?;
    if !host.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    let path = url[start..].trim_end_matches('#');
    let slash = if path.starts_with('/') { "" } else { "/" };
    Some(Target { name, port, host, path: Zeroizing::new(format!("{slash}{path}")) })
}

/// The cryptography of the connections. It is marked as deprecated because it has no post-quantum key exchange;
/// callback servers do not need one.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn post(url: &str, body: &str, deadline: Instant, roots: Option<Arc<RootCertStore>>) -> Option<()> {
    let target = target(url)?;
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots.unwrap_or_else(system_roots))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = ServerName::try_from(target.name.clone()).ok()?;
    let connection = ClientConnection::new(Arc::new(config), name).ok()?;
    let mut stream = StreamOwned::new(connection, connect(&target.name, target.port, deadline)?);
    let request = Zeroizing::new(format!(
        "POST {} HTTP/1.1\r\nAccept-Encoding: identity\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nHost: {}\r\nUser-Agent: akdbx-unlock-notifier/1\r\nConnection: close\r\n\r\n{body}",
        *target.path,
        body.len(),
        target.host,
    ));
    stream.write_all(request.as_bytes()).ok()?;
    stream.flush().ok()?;
    let status = read_status(&mut BufReader::new(stream))?;
    // The body of the answer does not matter and may hold untrusted data.
    (200..300).contains(&status).then_some(())
}

fn read_line(reader: &mut impl BufRead) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    reader.take(MAX_LINE + 1).read_until(b'\n', &mut line).ok()?;
    (line.last() == Some(&b'\n') && line.len() as u64 <= MAX_LINE).then_some(line)
}

/// The status of the final answer, after its complete headers.
fn read_status(reader: &mut impl BufRead) -> Option<u16> {
    loop {
        let line = String::from_utf8_lossy(&read_line(reader)?).into_owned();
        let mut words = line.split_ascii_whitespace();
        words.next()?.strip_prefix("HTTP/1.")?;
        let status: u16 = words.next()?.parse().ok()?;
        let mut headers = 0;
        while !matches!(read_line(reader)?.as_slice(), b"\r\n" | b"\n") {
            headers += 1;
            if headers > MAX_HEADERS {
                return None;
            }
        }
        // 100 only says that the request may continue.
        if status != 100 {
            return Some(status);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection};
    use std::net::TcpListener;

    struct Server {
        port: u16,
        roots: Arc<RootCertStore>,
        requests: mpsc::Receiver<(String, String)>,
    }

    /// A local server that gives one answer per connection, in pieces with a pause before each.
    fn serve(answers: Vec<Vec<&'static str>>, pause: Duration) -> Server {
        let mut authority = CertificateParams::new(Vec::new()).unwrap();
        authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let authority_key = KeyPair::generate().unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(authority.self_signed(&authority_key).unwrap().der().clone()).unwrap();
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".into()]).unwrap();
        let leaf = leaf.signed_by(&key, &Issuer::new(authority, authority_key)).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], key)
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sender, requests) = mpsc::channel();
        thread::spawn(move || {
            for answer in answers {
                let Ok((stream, _)) = listener.accept() else { return };
                let mut stream =
                    BufReader::new(StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), stream));
                let Some(request) = read_request(&mut stream) else { continue };
                sender.send(request).unwrap();
                for piece in answer {
                    thread::sleep(pause);
                    if stream.get_mut().write_all(piece.as_bytes()).is_err() {
                        break;
                    }
                }
                stream.get_mut().conn.send_close_notify();
                let _ = stream.get_mut().flush();
            }
        });
        Server { port, roots: Arc::new(roots), requests }
    }

    fn read_request(stream: &mut impl BufRead) -> Option<(String, String)> {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            head.push_str(std::str::from_utf8(&read_line(stream)?).ok()?);
        }
        let size = head.split("Content-Length: ").nth(1)?.split("\r\n").next()?.parse().ok()?;
        let mut body = vec![0; size];
        stream.read_exact(&mut body).ok()?;
        Some((head, String::from_utf8(body).ok()?))
    }

    const OK: &str = "HTTP/1.1 204 No Content\r\n\r\n";
    const TIME: Duration = Duration::from_secs(5);

    #[test]
    fn a_verified_server_gets_one_request_and_a_redirect_is_a_failure() {
        let redirect = "HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n";
        let server = serve(vec![vec!["HTTP/1.1 100 Continue\r\n\r\n", OK], vec![redirect]], Duration::ZERO);
        let payload = json!({"event": "akdbx.unlocked", "locked": false});
        let send = |path: &str| {
            let url = format!("https://localhost:{}{path}", server.port);
            post_within(&url, &payload, TIME, Some(server.roots.clone()))
        };
        send("?token=private").unwrap();
        let (head, body) = server.requests.recv_timeout(TIME).unwrap();
        assert!(head.starts_with("POST /?token=private HTTP/1.1\r\n"));
        assert!(head.contains(&format!("\r\nHost: localhost:{}\r\n", server.port)));
        assert_eq!(body, r#"{"event": "akdbx.unlocked", "locked": false}"#);
        assert_eq!(send("/redirect").unwrap_err().to_string(), "notification delivery failed");
        assert!(server.requests.recv_timeout(TIME).unwrap().0.starts_with("POST /redirect "));
        // The server ended after two connections: the redirect was not followed.
        assert!(server.requests.recv_timeout(TIME).is_err());
    }

    #[test]
    fn an_unknown_authority_and_another_name_get_nothing() {
        let server = serve(vec![vec![OK], vec![OK]], Duration::ZERO);
        let unknown = Some(Arc::new(RootCertStore::empty()));
        let url = |host| format!("https://{host}:{}/", server.port);
        assert!(post_within(&url("localhost"), &json!({}), TIME, unknown).is_err());
        assert!(post_within(&url("127.0.0.1"), &json!({}), TIME, Some(server.roots.clone())).is_err());
        assert!(server.requests.recv_timeout(Duration::from_millis(200)).is_err());
    }

    #[test]
    fn a_slow_answer_ends_at_the_deadline() {
        let mut slow = vec!["HTTP/1.1 200 OK\r\nX-Delay: "];
        slow.resize(200, "a");
        let server = serve(vec![slow], Duration::from_millis(30));
        let url = format!("https://localhost:{}/", server.port);
        let started = Instant::now();
        let time = Duration::from_millis(400);
        assert!(post_within(&url, &json!({}), time, Some(server.roots.clone())).is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn oversized_events_and_invalid_urls_are_not_sent() {
        let payload = json!({"text": "a".repeat(MAX_DELIVERY_INPUT)});
        assert!(post_event("https://127.0.0.1:1/", &payload).is_err());
        assert!(post_event("http://127.0.0.1:1/", &json!({})).is_err());
        assert!(target("https://a%0d%0ab/").is_none());
        let found = target("https://EX%41mple.com:8443/a?b#").unwrap();
        assert_eq!((found.name.as_str(), found.port), ("example.com", 8443));
        assert_eq!((found.host.as_str(), found.path.as_str()), ("EXAmple.com:8443", "/a?b"));
    }
}
