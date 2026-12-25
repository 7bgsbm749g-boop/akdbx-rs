//! A small HTTP client for the services that a command uses. It follows no redirect, so nothing that is sent
//! reaches another host.

use crate::relay::{crypto_provider, os_error_text};
use crate::site_url::UrlParts;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

const MAX_LINE: u64 = 64 * 1024;
const MAX_HEADERS: usize = 100;
const NO_ANSWER: &str = "Remote end closed connection without response";

/// Why there is no answer. The text is for the user.
pub type Failure = String;

/// How far the body of an answer goes.
enum Length {
    Bytes(u64),
    /// The bytes that are left of the current part; `None` before the first part.
    Parts(Option<u64>),
    /// Up to the end of the connection.
    Open,
}

/// An answer whose body is still on its way.
pub struct Response {
    pub status: u16,
    stream: BufReader<Box<dyn Stream>>,
    length: Length,
}

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

fn describe(error: &io::Error) -> Failure {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => "timed out".into(),
        _ => os_error_text(error),
    }
}

/// Certificates that this computer trusts, for TLS 1.2 or newer.
fn tls() -> Result<ClientConfig, rustls::Error> {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    let builder =
        ClientConfig::builder_with_provider(crypto_provider()).with_safe_default_protocol_versions()?;
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

fn connect(url: &UrlParts, timeout: Duration) -> Result<Box<dyn Stream>, Failure> {
    let secure = url.scheme == "https";
    let host = url.hostname().filter(|_| !url.has_userinfo()).ok_or("no host given")?;
    let port = url.port().map_err(|_| "nonnumeric port")?.unwrap_or(if secure { 443 } else { 80 });
    let addresses =
        (host.as_str(), port).to_socket_addrs().map_err(|_| "[Errno -2] Name or service not known")?;
    let mut last = "[Errno -2] Name or service not known".to_owned();
    for address in addresses {
        let tcp = match TcpStream::connect_timeout(&address, timeout) {
            Ok(tcp) => tcp,
            Err(error) => {
                last = describe(&error);
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let limited = tcp.set_read_timeout(Some(timeout)).and_then(|()| tcp.set_write_timeout(Some(timeout)));
        limited.map_err(|error| describe(&error))?;
        if !secure {
            return Ok(Box::new(tcp));
        }
        let name = ServerName::try_from(host).map_err(|_| "invalid host name")?;
        let config = Arc::new(tls().map_err(|error| error.to_string())?);
        let connection = ClientConnection::new(config, name).map_err(|error| error.to_string())?;
        return Ok(Box::new(StreamOwned::new(connection, tcp)));
    }
    Err(last)
}

/// Send one request. `json` is the body, if the request has one.
pub fn send(method: &str, url: &str, json: Option<&str>, timeout: Duration) -> Result<Response, Failure> {
    let plain = url.bytes().all(|byte| byte.is_ascii_graphic());
    let parts = UrlParts::parse(url).ok().filter(|_| plain).ok_or("the address is not valid")?;
    let mut stream = connect(&parts, timeout)?;
    let start = url.find("//").map_or(0, |place| place + 2) + parts.netloc.len();
    let target = url.get(start..).unwrap_or_default().split('#').next().unwrap_or_default();
    let slash = if target.starts_with('/') { "" } else { "/" };
    let mut request = format!(
        "{method} {slash}{target} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nAccept-Encoding: \
         identity\r\nUser-Agent: akdbx/{}\r\nConnection: close\r\n",
        parts.netloc,
        crate::VERSION
    );
    if let Some(json) = json {
        request += &format!("Content-Type: application/json\r\nContent-Length: {}\r\n", json.len());
    }
    request += "\r\n";
    request += json.unwrap_or_default();
    let sent = stream.write_all(request.as_bytes()).and_then(|()| stream.flush());
    sent.map_err(|error| describe(&error))?;
    read_head(BufReader::new(stream))
}

fn read_line(stream: &mut impl BufRead) -> Result<String, Failure> {
    let mut line = Vec::new();
    stream.take(MAX_LINE).read_until(b'\n', &mut line).map_err(|error| describe(&error))?;
    if !line.ends_with(b"\n") {
        return Err(if line.is_empty() { NO_ANSWER } else { "the answer has no valid header" }.into());
    }
    Ok(String::from_utf8_lossy(&line).trim_end().to_owned())
}

fn read_head(mut stream: BufReader<Box<dyn Stream>>) -> Result<Response, Failure> {
    loop {
        let line = read_line(&mut stream)?;
        let mut words = line.split_ascii_whitespace();
        let version = words.next().is_some_and(|word| word.starts_with("HTTP/1."));
        let status = words.next().and_then(|word| word.parse().ok()).filter(|_| version);
        let status: u16 = status.ok_or("the answer has no valid status")?;
        let mut length = Length::Open;
        for count in 0.. {
            let line = read_line(&mut stream)?;
            if line.is_empty() {
                break;
            }
            if count == MAX_HEADERS {
                return Err("the answer has too many headers".into());
            }
            let Some((name, value)) = line.split_once(':') else { continue };
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked") {
                length = Length::Parts(None);
            } else if name.eq_ignore_ascii_case("content-length") && matches!(length, Length::Open) {
                length = Length::Bytes(value.parse().map_err(|_| "the answer has no valid length")?);
            }
        }
        // 100 only says that the request may continue.
        if status != 100 {
            let length = if matches!(status, 101..=199 | 204 | 304) { Length::Bytes(0) } else { length };
            return Ok(Response { status, stream, length });
        }
    }
}

impl Read for Response {
    /// An error of the kind `UnexpectedEof` shows an answer that broke off.
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let broken = || io::Error::new(io::ErrorKind::UnexpectedEof, "the answer broke off");
        if let Length::Parts(left @ (None | Some(0))) = &mut self.length {
            let mut line = || read_line(&mut self.stream).map_err(|_| broken());
            if left.is_some() {
                // The line end of the part before.
                line()?;
            }
            let size = line()?;
            let size = size.split(';').next().unwrap_or_default().trim();
            let size = u64::from_str_radix(size, 16).map_err(|_| broken())?;
            if size == 0 {
                while !line()?.is_empty() {}
                self.length = Length::Bytes(0);
            } else {
                *left = Some(size);
            }
        }
        let left = match &mut self.length {
            Length::Open => {
                return match self.stream.read(buffer) {
                    // Many servers close the connection without the message of TLS.
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
                    result => result,
                };
            }
            Length::Bytes(left) | Length::Parts(Some(left)) => left,
            Length::Parts(None) => return Err(broken()),
        };
        let most = usize::try_from(*left).unwrap_or(usize::MAX).min(buffer.len());
        if most == 0 {
            return Ok(0);
        }
        let count = self.stream.read(&mut buffer[..most])?;
        if count == 0 {
            return Err(broken());
        }
        *left -= count as u64;
        Ok(count)
    }
}

impl Response {
    /// The body, cut after `limit` bytes.
    pub fn body(&mut self, limit: u64) -> Result<Vec<u8>, Failure> {
        let mut data = Vec::new();
        self.take(limit).read_to_end(&mut data).map_err(|error| describe(&error))?;
        Ok(data)
    }
}
