//! The relay's control API. Nothing that the relay answers is trusted without a check.

use super::store::RelayConfig;
use super::tls::{self, NetError, TlsSocket};
use super::{DEFAULT_RELAY, is_bare_origin, is_dns_name};
use crate::json::{self, Object, Value, json};
use crate::site_url::UrlParts;
use rustls::ClientConfig;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

pub const PROTOCOL: u64 = 1;
pub const API_TIMEOUT: Duration = Duration::from_secs(30);
/// The relay answers a certificate request within its 90 s deadline; wait longer than that.
pub const CERTIFICATE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RESPONSE: usize = 1024 * 1024;
const MAX_LINE: usize = 65536;
const MAX_HEADERS: usize = 100;
const LONGEST_RETRY: u64 = 366 * 86400;

/// A relay call failed. The message is fixed text and never holds the secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayError {
    message: String,
    /// No answer was read: a connection or TLS failure.
    pub unreachable: bool,
    pub status: Option<u16>,
    pub code: Option<&'static str>,
    pub retry_after: Option<u64>,
}

impl RelayError {
    pub fn new(message: impl Into<String>) -> Self {
        RelayError { message: message.into(), ..Default::default() }
    }
}

impl fmt::Display for RelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RelayError {}

/// "about N minutes" for a wait in seconds.
pub fn wait_text(seconds: f64) -> String {
    if seconds < 90.0 {
        format!("about {} seconds", (seconds as i64).max(1))
    } else if seconds < 90.0 * 60.0 {
        format!("about {} minutes", (seconds / 60.0).round_ties_even())
    } else if seconds < 48.0 * 3600.0 {
        format!("about {} hours", (seconds / 3600.0).round_ties_even())
    } else {
        format!("about {} days", (seconds / 86400.0).round_ties_even())
    }
}

/// The text is not an HTTPS origin of a relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidEndpoint;

impl fmt::Display for InvalidEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the relay URL must be an HTTPS origin such as {DEFAULT_RELAY}")
    }
}

impl std::error::Error for InvalidEndpoint {}

/// The base URL of a relay's control API.
#[derive(Clone)]
pub struct Endpoint {
    pub url: String,
    pub host: String,
    pub port: u16,
    /// Certificates to trust instead of the system's, for a private relay.
    pub tls: Option<Arc<ClientConfig>>,
    /// An address to dial, while TLS and the `Host` header keep the URL's name.
    pub connect_host: Option<String>,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Endpoint({})", self.url)
    }
}

impl Endpoint {
    pub fn parse(url: &str) -> Result<Self, InvalidEndpoint> {
        let parts = UrlParts::parse(crate::text::strip(url)).map_err(|_| InvalidEndpoint)?;
        let port = parts.port().map_err(|_| InvalidEndpoint)?.unwrap_or(443);
        let host = parts.hostname().unwrap_or_default().to_lowercase();
        let valid = parts.scheme == "https"
            && is_bare_origin(&parts)
            && port != 0
            && is_dns_name(&host)
            && host.matches('.').count() >= 2;
        if !valid {
            return Err(InvalidEndpoint);
        }
        Ok(Endpoint { url: origin_text(&host, port), host, port, tls: None, connect_host: None })
    }

    /// Broker names are `ID.DOMAIN`, where the control host is `relay.DOMAIN`.
    pub fn domain(&self) -> &str {
        self.host.split_once('.').map_or("", |parts| parts.1)
    }

    /// The `Host` header: no default port.
    pub(super) fn authority(&self) -> &str {
        self.url.trim_start_matches("https://")
    }

    /// A TLS connection whose certificate is valid for the control host name.
    pub fn open_socket(&self, timeout: Duration) -> Result<TlsSocket, NetError> {
        let tcp = tls::connect(self.connect_host.as_deref().unwrap_or(&self.host), self.port, timeout)?;
        let config = self.tls.clone().unwrap_or_else(|| Arc::new(tls::system_client_config()));
        TlsSocket::connect(tcp, config, &self.host, timeout)
    }
}

/// `https://host[:port]` as a browser writes it: no port 443.
pub(super) fn origin_text(host: &str, port: u16) -> String {
    if port == 443 { format!("https://{host}") } else { format!("https://{host}:{port}") }
}

/// Makes the endpoint for a saved or given relay URL.
pub type EndpointFactory<'a> = &'a dyn Fn(&str) -> Result<Endpoint, InvalidEndpoint>;

/// True when two URLs name the same control host. Only the port may differ.
pub fn same_relay(first: &str, second: &str) -> bool {
    match (Endpoint::parse(first), Endpoint::parse(second)) {
        (Ok(first), Ok(second)) => first.host == second.host,
        _ => false,
    }
}

/// A saved or received number equals `wanted`, also when it was written as `1.0` or `true`.
pub(crate) fn equals(value: Option<&Value>, wanted: u64) -> bool {
    match value {
        Some(Value::Number(number)) => number.as_f64() == Some(wanted as f64),
        Some(Value::Bool(flag)) => u64::from(*flag) == wanted,
        _ => false,
    }
}

/// An integer port of 1 to 65535.
pub(super) fn port(value: Option<&Value>) -> Option<u16> {
    value.and_then(Value::as_u64).and_then(|port| u16::try_from(port).ok()).filter(|port| *port > 0)
}

/// Take a text out of an object without a copy, so that a secret can be wiped later.
pub(crate) fn take_text(object: &mut Object, key: &str) -> Option<Zeroizing<String>> {
    match object.remove(key) {
        Some(Value::String(text)) => Some(Zeroizing::new(text)),
        _ => None,
    }
}

const ERROR_TEXT: &[(&str, &str)] = &[
    ("rate_limited", "the relay limits how often this can be done"),
    ("registrations_paused", "the relay is not accepting new registrations now"),
    ("issuance_paused", "the relay cannot issue certificates now"),
    ("acme_failed", "the certificate authority did not issue the certificate"),
    (
        "unauthorized",
        "the relay did not accept this broker's secret; run 'akdbx relay disable --forget' and then 'akdbx relay \
         enable' for a new name",
    ),
    ("unknown_stream", "the relay does not know this stream"),
];

fn retry_after(body: Option<&Value>, header: Option<&str>) -> Option<u64> {
    let digits = |text: &str| {
        let plain = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        plain.then(|| text.parse().ok()).flatten()
    };
    let body = body.and_then(|value| value.as_u64().or_else(|| value.as_str().and_then(digits)));
    [body, header.and_then(digits)].into_iter().flatten().find(|seconds| *seconds <= LONGEST_RETRY)
}

/// The names of the ways in which an HTTP exchange fails.
type Failure = &'static str;

impl From<NetError> for Failure {
    fn from(error: NetError) -> Self {
        error.name()
    }
}

/// Buffered reads of one answer.
struct Reader<'a> {
    socket: &'a TlsSocket,
    data: Zeroizing<Vec<u8>>,
    start: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    fn new(socket: &'a TlsSocket) -> Self {
        Reader { socket, data: Zeroizing::new(vec![0; 16384]), start: 0, end: 0 }
    }

    /// Bytes that are ready; empty at the end of the connection.
    fn ready(&mut self) -> Result<&[u8], Failure> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            self.end = self.socket.recv(&mut self.data)?;
        }
        Ok(&self.data[self.start..self.end])
    }

    /// At most `limit` more bytes. Fewer when the connection ends.
    fn read(&mut self, limit: usize, output: &mut Vec<u8>) -> Result<usize, Failure> {
        let mut done = 0;
        while done < limit {
            let ready = self.ready()?;
            if ready.is_empty() {
                break;
            }
            let count = ready.len().min(limit - done);
            output.extend_from_slice(&ready[..count]);
            self.start += count;
            done += count;
        }
        Ok(done)
    }

    /// One line with its end; empty at the end of the connection.
    fn line(&mut self) -> Result<Vec<u8>, Failure> {
        let mut line = Vec::new();
        loop {
            let ready = self.ready()?;
            if ready.is_empty() {
                return Ok(line);
            }
            let end = ready.iter().position(|b| *b == b'\n').map(|end| end + 1);
            let count = end.unwrap_or(ready.len());
            line.extend_from_slice(&ready[..count]);
            self.start += count;
            if line.len() > MAX_LINE {
                return Err("LineTooLong");
            }
            if end.is_some() {
                return Ok(line);
            }
        }
    }

    fn status(&mut self) -> Result<u16, Failure> {
        let line = self.line()?;
        if line.is_empty() {
            return Err("RemoteDisconnected");
        }
        let line = String::from_utf8_lossy(&line);
        let mut words = line.split_ascii_whitespace();
        let (version, status) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
        if !version.starts_with("HTTP/") {
            return Err("BadStatusLine");
        }
        let status = status.parse().ok().filter(|status| (100..=999).contains(status));
        let status = status.ok_or("BadStatusLine")?;
        if version.starts_with("HTTP/1.") || version == "HTTP/0.9" {
            Ok(status)
        } else {
            Err("UnknownProtocol")
        }
    }

    fn headers(&mut self) -> Result<Vec<(String, String)>, Failure> {
        let mut headers = Vec::new();
        for _ in 0..=MAX_HEADERS {
            let line = self.line()?;
            if matches!(line.as_slice(), b"" | b"\n" | b"\r\n") {
                return Ok(headers);
            }
            let line = String::from_utf8_lossy(&line);
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
            }
        }
        Err("HTTPException")
    }

    fn chunks(&mut self, limit: usize, body: &mut Vec<u8>) -> Result<(), Failure> {
        while body.len() < limit {
            let line = self.line()?;
            let size = line.split(|b| *b == b';').next().unwrap_or_default();
            let size = std::str::from_utf8(size).ok().map(str::trim);
            let size = size.and_then(|size| usize::from_str_radix(size, 16).ok()).ok_or("IncompleteRead")?;
            if size == 0 {
                while !matches!(self.line()?.as_slice(), b"" | b"\n" | b"\r\n") {}
                return Ok(());
            }
            let wanted = size.min(limit - body.len());
            let complete = self.read(wanted, body)? == wanted;
            if !complete || wanted == size && self.read(2, &mut Vec::new())? != 2 {
                return Err("IncompleteRead");
            }
        }
        Ok(())
    }
}

struct Answer {
    status: u16,
    retry_after: Option<String>,
    /// At most one byte more than the limit.
    data: Zeroizing<Vec<u8>>,
}

fn exchange(socket: &TlsSocket, request: &[u8]) -> Result<Answer, Failure> {
    socket.send(request)?;
    let mut reader = Reader::new(socket);
    let status = loop {
        match reader.status()? {
            100 => drop(reader.headers()?),
            status => break status,
        }
    };
    let headers = reader.headers()?;
    let header = |name: &str| headers.iter().find(|header| header.0 == name).map(|header| header.1.as_str());
    let mut data = Zeroizing::new(Vec::with_capacity(16384));
    let limit = MAX_RESPONSE + 1;
    if status < 200 || matches!(status, 204 | 304) {
        // These answers have no body.
    } else if header("transfer-encoding").is_some_and(|value| value.eq_ignore_ascii_case("chunked")) {
        reader.chunks(limit, &mut data)?;
    } else {
        let length = header("content-length").and_then(|length| length.parse::<u64>().ok());
        reader.read(length.map_or(limit, |length| length.min(limit as u64) as usize), &mut data)?;
    }
    Ok(Answer { status, retry_after: header("retry-after").map(str::to_owned), data })
}

/// One call. A `body` makes it a POST.
fn call(
    endpoint: &Endpoint,
    path: &str,
    body: Option<&Value>,
    secret: Option<&str>,
    timeout: Duration,
) -> Result<Object, RelayError> {
    let method = if body.is_some() { "POST" } else { "GET" };
    // Room for the whole request, so that no copy of the secret stays in a smaller buffer.
    let mut request = Zeroizing::new(String::with_capacity(16384));
    request.push_str(&format!(
        "{method} /api/v1/{path} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\n",
        endpoint.authority()
    ));
    let body = body.map(json::spaced);
    if let Some(body) = &body {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str(&format!("Accept: application/json\r\nUser-Agent: akdbx/{}\r\n", crate::VERSION));
    if body.is_some() {
        request.push_str("Content-Type: application/json\r\n");
    }
    if let Some(secret) = secret {
        for part in ["Authorization: Bearer ", secret, "\r\n"] {
            request.push_str(part);
        }
    }
    request.push_str("\r\n");
    request.push_str(body.as_deref().unwrap_or(""));

    let answer = endpoint.open_socket(timeout).map_err(Failure::from).and_then(|socket| {
        let answer = exchange(&socket, request.as_bytes());
        socket.abort();
        answer
    });
    // The name of the failure only: never a request, header or body.
    let answer = answer.map_err(|failure| RelayError {
        unreachable: true,
        ..RelayError::new(format!("could not reach the relay at {} ({failure})", endpoint.url))
    })?;
    if answer.data.len() > MAX_RESPONSE {
        return Err(RelayError::new("the relay sent a response that is too large"));
    }
    let status = answer.status;
    if (300..400).contains(&status) {
        // Never followed: a redirect would send the bearer secret to another address.
        return Err(RelayError {
            status: Some(status),
            ..RelayError::new(format!("the relay answered HTTP {status} (a redirect, not followed)"))
        });
    }
    let payload = match serde_json::from_slice(&answer.data) {
        Ok(Value::Object(payload)) => Some(payload),
        _ => None,
    };
    if status >= 400 {
        let payload = payload.unwrap_or_default();
        let code = payload.get("error").and_then(Value::as_str);
        // Only fixed text: a code from the relay could echo the bearer secret.
        let known = ERROR_TEXT.iter().find(|known| Some(known.0) == code);
        let retry = retry_after(payload.get("retry_after"), answer.retry_after.as_deref());
        let mut message =
            known.map_or_else(|| format!("the relay answered HTTP {status}"), |known| known.1.to_owned());
        if let Some(seconds) = retry {
            message += &format!("; try again in {}", wait_text(seconds as f64));
        }
        return Err(RelayError {
            message,
            unreachable: false,
            status: Some(status),
            code: known.map(|known| known.0),
            retry_after: retry,
        });
    }
    payload.ok_or_else(|| RelayError::new("the relay sent an invalid response"))
}

fn protocol_matches(payload: &Object) -> bool {
    !payload.contains_key("protocol") || equals(payload.get("protocol"), PROTOCOL)
}

/// Register a new broker name. The configuration is not enabled yet.
pub fn register(endpoint: &Endpoint) -> Result<RelayConfig, RelayError> {
    let body = json!({"protocol": PROTOCOL, "client": format!("akdbx/{}", crate::VERSION)});
    let mut payload = call(endpoint, "register", Some(&body), None, API_TIMEOUT)?;
    let secret = take_text(&mut payload, "secret");
    let text = |key| payload.get(key).and_then(Value::as_str);
    let config = match (text("broker_id"), text("name"), secret, port(payload.get("public_port"))) {
        (Some(id), Some(name), Some(secret), Some(port)) if protocol_matches(&payload) => {
            RelayConfig::new(endpoint, name, id, port, false, secret)
        }
        _ => None,
    };
    config.ok_or_else(|| RelayError::new("the relay sent an invalid registration"))
}

/// What the relay says about this broker now: its public port and, if it moved, its control URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerInfo {
    pub public_port: u16,
    pub relay_url: Option<String>,
}

/// Ask the relay about this broker.
///
/// The relay is not trusted to move this broker to another name or host: the answer must name this broker
/// exactly, give a port and, if it gives a control URL, an HTTPS origin on the saved host, where only the port
/// may differ. Older relays answer 404.
pub fn broker_info(
    endpoint: &Endpoint,
    config: &RelayConfig,
    timeout: Duration,
) -> Result<BrokerInfo, RelayError> {
    let payload = call(endpoint, "broker", None, Some(&config.secret), timeout)?;
    let named = payload.get("name").and_then(Value::as_str) == Some(&config.name);
    let public_port = port(payload.get("public_port")).filter(|_| named && protocol_matches(&payload));
    let public_port =
        public_port.ok_or_else(|| RelayError::new("the relay sent an invalid broker description"))?;
    let given = match payload.get("relay_url") {
        None | Some(Value::Null) => return Ok(BrokerInfo { public_port, relay_url: None }),
        Some(url) => url.as_str().and_then(|url| Endpoint::parse(url).ok()),
    };
    let given = given.ok_or_else(|| RelayError::new("the relay sent an invalid control URL"))?;
    if !same_relay(&given.url, &config.relay) {
        return Err(RelayError::new("the relay sent a control URL on another host"));
    }
    Ok(BrokerInfo { public_port, relay_url: Some(given.url) })
}

/// Send a signing request; return the text that the relay gives as the chain.
pub(super) fn certificate(
    endpoint: &Endpoint,
    config: &RelayConfig,
    request: &str,
) -> Result<Option<String>, RelayError> {
    let body = json!({"csr": request});
    let mut payload = call(endpoint, "certificate", Some(&body), Some(&config.secret), CERTIFICATE_TIMEOUT)?;
    Ok(match payload.remove("certificate") {
        Some(Value::String(chain)) => Some(chain),
        _ => None,
    })
}
