//! One HTTPS request to the add-on service, in a child process of the signing step.
//!
//! The signing step starts the child for each request, sends one JSON object to its standard input and ends it at a
//! fixed time, so a slow name lookup, handshake or server never holds the run longer than that.
//!
//! The input names the method, the URL, an optional request body (Base64) with its content type, and a JSON Web
//! Token that expires within a minute. The secret of the API never reaches the child: the signing step signs the
//! token. The token goes only into the `Authorization` header of this one request. The child ignores proxy
//! variables and follows no redirect, so the header never goes to another host. The output is one JSON object: the
//! HTTP status, the `Location` header and the body (Base64), or `{"error": "network"}`. Nothing is logged.

use super::{ISSUER_ENV, SECRET_ENV, names_user};
use crate::json::{self, Object, Value, json};
use crate::site_url::UrlParts;
use base64::prelude::{BASE64_STANDARD, Engine};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_INPUT: u64 = 16 * 1024 * 1024;
const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_LINE: u64 = 64 * 1024;
const MAX_HEADERS: usize = 100;
const METHODS: [&str; 4] = ["GET", "POST", "PUT", "PATCH"];
const USER_AGENT: &str = "akdbx-release-sign/1";

pub struct Body {
    pub data: Vec<u8>,
    pub content_type: String,
}

pub struct Request {
    pub method: String,
    pub url: String,
    /// Seconds for each step of the connection.
    pub timeout: f64,
    pub body: Option<Body>,
    /// The only certificate authorities to trust, instead of those of this computer.
    pub ca_file: Option<PathBuf>,
    pub token: Option<Zeroizing<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: i64,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn json(&self) -> Zeroizing<String> {
        let mut request = json!({"method": self.method, "url": self.url, "timeout": self.timeout});
        if let Some(body) = &self.body {
            request["body"] = json!(BASE64_STANDARD.encode(&body.data));
            request["content_type"] = json!(body.content_type);
        }
        if let Some(path) = &self.ca_file {
            request["ca_file"] = json!(path.to_string_lossy());
        }
        if let Some(token) = &self.token {
            request["token"] = json!(token.as_str());
        }
        Zeroizing::new(json::spaced(&request))
    }

    fn from_json(request: &Object) -> Option<Request> {
        let text = |key: &str| match request.get(key) {
            None | Some(Value::Null) => Some(None),
            Some(value) => value.as_str().map(|text| Some(text.to_owned())),
        };
        let body = match text("body")? {
            Some(data) => {
                Some(Body { data: BASE64_STANDARD.decode(data).ok()?, content_type: text("content_type")?? })
            }
            None => None,
        };
        Some(Request {
            method: text("method")??,
            url: text("url")??,
            timeout: request.get("timeout").map_or(Some(30.0), Value::as_f64)?,
            body,
            ca_file: text("ca_file")?.map(PathBuf::from),
            token: text("token")?.filter(|token| !token.is_empty()).map(Zeroizing::new),
        })
    }
}

impl Response {
    fn json(&self) -> Value {
        json!({"status": self.status, "location": self.location, "body": BASE64_STANDARD.encode(&self.body)})
    }

    fn from_json(data: &[u8]) -> Option<Response> {
        let result: Object = serde_json::from_slice(data).ok()?;
        if result.contains_key("error") {
            return None;
        }
        let body = match result.get("body") {
            None | Some(Value::Null) => "",
            Some(body) => body.as_str()?,
        };
        Some(Response {
            status: result.get("status")?.as_i64()?,
            location: result.get("location").and_then(Value::as_str).map(str::to_owned),
            body: BASE64_STANDARD.decode(body).ok()?,
        })
    }
}

/// How to start this program as the child, which must then call [`child_main`].
#[derive(Debug, Clone)]
pub struct ChildCommand {
    pub program: PathBuf,
    pub arguments: Vec<String>,
}

/// Send one request from a child process that ends after `timeout` seconds. `None` for a network failure.
///
/// The child has the environment of this process without the API key: it gets only the token.
pub fn run_child(command: &ChildCommand, request: &Request, timeout: f64) -> Option<Response> {
    let deadline = Instant::now() + Duration::try_from_secs_f64(timeout).ok()?;
    let mut process = Command::new(&command.program);
    process
        .args(&command.arguments)
        .env_remove(ISSUER_ENV)
        .env_remove(SECRET_ENV)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        process.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = process.spawn().ok()?;
    let output = exchange(&mut child, request.json(), deadline);
    if output.is_none() {
        // It ended already, or it ends now.
        let _ = child.kill();
    }
    child.wait().ok()?;
    Response::from_json(&output?)
}

/// Send the input and read the complete output. `None` when the child does not end in time.
fn exchange(child: &mut Child, input: Zeroizing<String>, deadline: Instant) -> Option<Vec<u8>> {
    let (mut stdin, mut stdout) = (child.stdin.take()?, child.stdout.take()?);
    // Both threads end with the child, because it holds the other ends.
    let start = |work: Box<dyn FnOnce() + Send>| thread::Builder::new().spawn(work).ok();
    // The answer tells whether the child read all of its input.
    start(Box::new(move || drop(stdin.write_all(input.as_bytes()))))?;
    let (sender, receiver) = mpsc::channel();
    start(Box::new(move || {
        let mut output = Vec::new();
        let complete = stdout.read_to_end(&mut output).is_ok();
        // The receiver is gone when the time ended first.
        let _ = sender.send(complete.then_some(output));
    }))?;
    let output = receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())).ok()??;
    while child.try_wait().ok()?.is_none() {
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(5));
    }
    Some(output)
}

/// The child: one request from standard input, and its result to standard output.
pub fn child_main() -> i32 {
    let answer = answer(&mut io::stdin().lock());
    let mut output = io::stdout().lock();
    // The parent reads a missing answer as a network failure.
    let _ = output.write_all(answer.as_bytes()).and_then(|()| output.flush());
    0
}

fn answer(input: &mut dyn Read) -> String {
    let mut data = Zeroizing::new(Vec::new());
    let request = input.take(MAX_INPUT + 1).read_to_end(&mut data).ok();
    let request = request.and_then(|_| serde_json::from_slice::<Object>(&data).ok());
    let response = request.and_then(|request| perform(&Request::from_json(&request)?));
    json::spaced(&response.map_or_else(|| json!({"error": "network"}), |response| response.json()))
}

/// The cryptography of the connection. It is marked as deprecated because it has no post-quantum key exchange;
/// the add-on service does not need one.
#[allow(deprecated)]
pub(super) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn roots(ca_file: Option<&Path>) -> Option<RootCertStore> {
    let mut roots = RootCertStore::empty();
    match ca_file {
        Some(path) => {
            for certificate in CertificateDer::pem_file_iter(path).ok()? {
                roots.add(certificate.ok()?).ok()?;
            }
        }
        None => {
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        }
    }
    (!roots.is_empty()).then_some(roots)
}

/// An encrypted connection to the host of a URL, with a time limit for each step.
fn connect(
    parts: &UrlParts,
    timeout: Duration,
    ca_file: Option<&Path>,
) -> Option<StreamOwned<ClientConnection, TcpStream>> {
    let host = parts.hostname()?;
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots(ca_file)?)
        .with_no_client_auth();
    let name = ServerName::try_from(host.clone()).ok()?;
    let connection = ClientConnection::new(Arc::new(config), name).ok()?;
    let port = parts.port().ok()?.unwrap_or(443);
    let stream = (host.as_str(), port)
        .to_socket_addrs()
        .ok()?
        .find_map(|address| TcpStream::connect_timeout(&address, timeout).ok())?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    Some(StreamOwned::new(connection, stream))
}

/// The answer to one plain GET request without credentials, with a body of at most `limit` bytes. A redirect is
/// given back, not followed.
pub(crate) fn get(url: &str, timeout: Duration, limit: usize) -> Option<Response> {
    let parts = UrlParts::parse(url).ok()?;
    let usable = parts.scheme == "https"
        && !parts.netloc.contains(['%', '@'])
        && url.bytes().all(|byte| byte.is_ascii_graphic());
    if !usable {
        return None;
    }
    let head = format!(
        "GET {} HTTP/1.1\r\nAccept-Encoding: identity\r\nHost: {}\r\nAccept: */*\r\nUser-Agent: akdbx\r\n\
         Connection: close\r\n\r\n",
        target(url, &parts)?,
        parts.netloc
    );
    let mut stream = connect(&parts, timeout, None)?;
    stream.write_all(head.as_bytes()).ok()?;
    stream.flush().ok()?;
    read_response(&mut BufReader::new(Lenient(stream)), limit)
}

/// The path and the query of a URL, as the request line names them.
fn target(url: &str, parts: &UrlParts) -> Option<String> {
    let start = url.find("//")? + 2 + parts.netloc.len();
    let target = url[start..].split('#').next()?;
    Some(if target.starts_with('/') { target.to_owned() } else { format!("/{target}") })
}

/// Send one request and read the answer, whatever its status is. `None` for a failure of any kind.
pub fn perform(request: &Request) -> Option<Response> {
    let parts = UrlParts::parse(&request.url).ok()?;
    let usable = METHODS.contains(&request.method.as_str())
        && parts.scheme == "https"
        && !names_user(&parts)
        && !parts.netloc.contains(['%', '@'])
        && request.url.bytes().all(|byte| byte.is_ascii_graphic());
    if !usable {
        return None;
    }
    let timeout = Duration::try_from_secs_f64(request.timeout).ok().filter(|timeout| !timeout.is_zero())?;
    let mut stream = connect(&parts, timeout, request.ca_file.as_deref())?;
    stream.write_all(&head(request, &parts)?).ok()?;
    if let Some(body) = &request.body {
        stream.write_all(&body.data).ok()?;
    }
    stream.flush().ok()?;
    read_response(&mut BufReader::new(Lenient(stream)), MAX_BODY)
}

/// The request line and the headers.
fn head(request: &Request, parts: &UrlParts) -> Option<Zeroizing<Vec<u8>>> {
    let mut head = Zeroizing::new(format!(
        "{} {} HTTP/1.1\r\nAccept-Encoding: identity\r\n",
        request.method,
        target(&request.url, parts)?
    ));
    let mut add = |name: &str, value: &str| {
        // A line end in a value would start another header.
        let plain = !value.contains(['\r', '\n']);
        [name, ": ", value, "\r\n"].iter().for_each(|part| head.push_str(part));
        plain.then_some(())
    };
    if request.body.is_some() || request.method != "GET" {
        let length = request.body.as_ref().map_or(0, |body| body.data.len());
        add("Content-Length", &length.to_string())?;
    }
    add("Host", &parts.netloc)?;
    add("Accept", "application/json")?;
    add("User-Agent", USER_AGENT)?;
    if let Some(token) = &request.token {
        add("Authorization", &Zeroizing::new(format!("JWT {}", token.as_str())))?;
    }
    if let Some(body) = &request.body {
        add("Content-Type", &body.content_type)?;
    }
    add("Connection", "close")?;
    head.push_str("\r\n");
    Some(Zeroizing::new(head.as_bytes().to_vec()))
}

/// A stream that ends also when the server closes the connection without the closing message of TLS. The length
/// or the hash of the content shows a loss.
struct Lenient<T>(T);

impl<T: Read> Read for Lenient<T> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
            result => result,
        }
    }
}

fn read_line(reader: &mut impl BufRead) -> Option<String> {
    let mut line = Vec::new();
    reader.take(MAX_LINE + 1).read_until(b'\n', &mut line).ok()?;
    if line.len() as u64 > MAX_LINE {
        return None;
    }
    let line: String = line.into_iter().map(char::from).collect();
    Some(line.trim_end_matches(['\r', '\n']).to_owned())
}

/// The headers up to the empty line, the names in lower case. A line that cannot be a header ends them early.
fn read_headers(reader: &mut impl BufRead) -> Option<Vec<(String, String)>> {
    let mut headers: Vec<(String, String)> = Vec::new();
    let (mut ended, mut can_continue) = (false, false);
    for _ in 0..MAX_HEADERS {
        let line = read_line(reader)?;
        if line.is_empty() {
            return Some(headers);
        }
        if ended {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = headers.last_mut().filter(|_| can_continue) {
                if value.is_empty() {
                    *value += line.trim_start();
                } else {
                    *value += "\r\n";
                    *value += &line;
                }
            }
            continue;
        }
        let (name, value) = line.split_once(':').unwrap_or((" ", ""));
        can_continue = !name.is_empty() && !line.starts_with("From ");
        if !can_continue {
            continue;
        }
        if name.bytes().all(|byte| byte.is_ascii_graphic()) {
            headers.push((name.to_ascii_lowercase(), value.trim_start_matches([' ', '\t']).to_owned()));
        } else {
            ended = true;
        }
    }
    None
}

/// Read the status, the headers and a body of at most `limit` bytes. A refusal counts also when its body is damaged
/// or too large; its body is then empty.
pub(crate) fn read_response(reader: &mut impl BufRead, limit: usize) -> Option<Response> {
    let (status, headers) = loop {
        let line = read_line(reader)?;
        let mut words = line.split_ascii_whitespace();
        words.next()?.strip_prefix("HTTP/1.")?;
        let status: i64 = words.next()?.parse().ok().filter(|status| (100..1000).contains(status))?;
        let headers = read_headers(reader)?;
        // 100 only says that the request may continue.
        if status != 100 {
            break (status, headers);
        }
    };
    let header = |name: &str| headers.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str());
    let body = if header("transfer-encoding").is_some_and(|value| value.eq_ignore_ascii_case("chunked")) {
        read_chunks(reader, limit)
    } else {
        let no_body = matches!(status, 101..=199 | 204 | 304);
        let length = if no_body {
            Some(0)
        } else {
            header("content-length").and_then(|value| value.trim().parse().ok())
        };
        read_up_to(reader, length.unwrap_or(u64::MAX), limit)
    };
    let body = body.filter(|body| body.len() <= limit);
    let body = if (200..300).contains(&status) { body? } else { body.unwrap_or_default() };
    let location = header("location").map(str::to_owned);
    Some(Response { status, location, body })
}

/// Read a part of the body; one that is too large is cut after the limit.
fn read_up_to(reader: &mut impl BufRead, length: u64, limit: usize) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(length.min(limit as u64 + 1)).read_to_end(&mut data).ok()?;
    Some(data)
}

fn read_chunks(reader: &mut impl BufRead, limit: usize) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = read_line(reader)?;
        let size = u64::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            // More headers can follow the last chunk.
            while !read_line(reader)?.is_empty() {}
            return Some(body);
        }
        let chunk = read_up_to(reader, size, limit)?;
        body.extend_from_slice(&chunk);
        if chunk.len() as u64 != size || body.len() > limit || !read_line(reader)?.is_empty() {
            return None;
        }
    }
}
