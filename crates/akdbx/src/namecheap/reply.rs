//! One request to the Namecheap API and the count in its reply.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use akdbx_kdbx::xml::{Document, NodeId};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use zeroize::Zeroizing;

use super::{ApiFailure, COMMAND};
use crate::site_access_server::headers::{Headers, latin1, read_line};

pub(super) const MAX_BODY: usize = 256 * 1024;
const HOST: &str = "api.namecheap.com";
const TIMEOUT: Duration = Duration::from_secs(6);
const NAMESPACE: &str = "http://api.namecheap.com/xml.response";
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";

/// A client for direct TLS with the certificates of the system: no proxy and no log of session keys.
pub(super) fn tls() -> Option<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    tls_with(roots)
}

pub(super) fn tls_with(roots: RootCertStore) -> Option<ClientConfig> {
    #[expect(
        deprecated,
        reason = "the program has no other provider; the API needs no post-quantum key exchange"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().ok()?;
    Some(config.with_root_certificates(roots).with_no_client_auth())
}

const NETWORK: ApiFailure = ApiFailure::new("api-network");
const FORMAT: ApiFailure = ApiFailure::new("api-reply-format");

impl From<io::Error> for ApiFailure {
    fn from(error: io::Error) -> ApiFailure {
        match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ApiFailure::new("api-timeout"),
            _ => NETWORK,
        }
    }
}

/// Send the form to the API, over IPv4, and read the number of domains. After a failure the request may have
/// arrived.
pub(super) fn call(config: ClientConfig, form: &str) -> Result<u64, ApiFailure> {
    let mut failure = NETWORK;
    for address in (HOST, 443).to_socket_addrs()?.filter(SocketAddr::is_ipv4) {
        match TcpStream::connect_timeout(&address, TIMEOUT) {
            Ok(stream) => return secured(config, stream, form),
            Err(error) => failure = error.into(),
        }
    }
    Err(failure)
}

/// Prove the server's name, then send the form.
pub(super) fn secured(config: ClientConfig, stream: TcpStream, form: &str) -> Result<u64, ApiFailure> {
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let name = ServerName::try_from(HOST).map_err(|_| NETWORK)?;
    let connection = ClientConnection::new(Arc::new(config), name).map_err(|_| NETWORK)?;
    exchange(StreamOwned::new(connection, stream), form)
}

/// The end of the data also when the server ends the connection without a TLS close message.
struct RaggedEnd<S>(S);

impl<S: Read> Read for RaggedEnd<S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
            result => result,
        }
    }
}

/// Send the form and read the number of domains. A redirect is not followed.
pub fn exchange(mut stream: impl Read + Write, form: &str) -> Result<u64, ApiFailure> {
    let request = Zeroizing::new(format!(
        "POST /xml.response HTTP/1.1\r\nHost: {HOST}\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\r\n{form}",
        form.len()
    ));
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    total(&read_reply(&mut BufReader::new(RaggedEnd(stream)))?)
}

/// The body of a reply with status 200, at most one byte above the largest body.
fn read_reply(stream: &mut impl BufRead) -> Result<Vec<u8>, ApiFailure> {
    let status = loop {
        let line = latin1(&read_line(stream)?);
        let mut words = line.split_ascii_whitespace();
        let version = words.next().ok_or(NETWORK)?;
        if !version.starts_with("HTTP/1.") && version != "HTTP/0.9" {
            return Err(NETWORK);
        }
        let status = words.next().ok_or(NETWORK)?.to_owned();
        if status != "100" {
            break status;
        }
        Headers::read(stream)?.map_err(|_| NETWORK)?;
    };
    let headers = Headers::read(stream)?.map_err(|_| NETWORK)?;
    if status != "200" {
        let number = status.parse().ok().filter(|status| (100..1000).contains(status));
        return Err(number.map_or(NETWORK, |_| ApiFailure { reason: "api-http-status", number }));
    }
    let limit = MAX_BODY + 1;
    let mut body = Vec::new();
    if headers.get("Transfer-Encoding").eq_ignore_ascii_case("chunked") {
        loop {
            let line = latin1(&read_line(stream)?);
            let size = line.split(';').next().unwrap_or_default().trim();
            let size = usize::from_str_radix(size, 16).map_err(|_| NETWORK)?;
            if size == 0 {
                return Ok(body);
            }
            let part = size.min(limit - body.len());
            let start = body.len();
            stream.take(part as u64).read_to_end(&mut body)?;
            if body.len() - start < part {
                return Err(NETWORK);
            } else if body.len() == limit {
                return Ok(body);
            }
            stream.read_exact(&mut [0; 2])?;
        }
    }
    let length = headers.get("Content-Length").trim().parse().unwrap_or(limit);
    stream.take(length.min(limit) as u64).read_to_end(&mut body)?;
    Ok(body)
}

/// The namespace and the local part of a name. `None` for a prefix without a declaration.
fn expanded<'a>(document: &'a Document, node: NodeId, name: &'a str) -> Option<(&'a str, &'a str)> {
    let (prefix, local) = name.split_once(':').unwrap_or(("", name));
    if !local.starts_with(|c: char| c.is_alphabetic() || c == '_') || local.contains(':') {
        return None;
    }
    let declaration = if prefix.is_empty() { "xmlns".to_owned() } else { format!("xmlns:{prefix}") };
    let mut place = Some(node);
    while let Some(node) = place {
        if let Some(uri) = document.attribute(node, &declaration) {
            return (prefix.is_empty() || !uri.is_empty()).then_some((uri, local));
        }
        place = document.parent(node);
    }
    match prefix {
        "" => Some(("", local)),
        "xml" => Some((XML_NAMESPACE, local)),
        _ => None,
    }
}

/// The text before the first element inside a node.
fn leading_text(document: &Document, node: NodeId) -> String {
    let mut text = document.text(node).unwrap_or_default().to_owned();
    for child in document.children(node).iter().take_while(|child| !document.is_element(**child)) {
        text.push_str(document.tail(*child).unwrap_or_default());
    }
    text
}

/// Read a reply that is only UTF-8, without declarations or entities from the server.
fn parse(raw: &[u8]) -> Option<Document> {
    if raw.len() > MAX_BODY || raw.windows(2).any(|pair| pair == b"<!") || raw.contains(&0) {
        return None;
    }
    let raw = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    let document = Document::parse_exact(std::str::from_utf8(raw).ok()?).ok()?;
    let root = document.root();
    let all = document.descendants(root);
    for node in all.iter().chain([&root]).filter(|node| document.is_element(**node)) {
        expanded(&document, *node, document.tag(*node))?;
        for (name, _) in document.attributes(*node) {
            expanded(&document, *node, name.strip_prefix("xmlns:").unwrap_or(name))?;
        }
    }
    Some(document)
}

/// The number of an error, when it has at most nine digits.
fn small_number(text: &str) -> Option<u64> {
    let is_small = (1..=9).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
    text.parse().ok().filter(|_| is_small)
}

/// The number of domains in the reply to the one command that is sent.
pub fn total(raw: &[u8]) -> Result<u64, ApiFailure> {
    let document = parse(raw).ok_or(FORMAT)?;
    let root = document.root();
    let is = |node: NodeId, name: &str| {
        document.is_element(node) && expanded(&document, node, document.tag(node)) == Some((NAMESPACE, name))
    };
    let children = |parent: NodeId, name: &'static str| {
        document.children(parent).iter().copied().filter(move |node| is(*node, name))
    };
    if !is(root, "ApiResponse") {
        return Err(FORMAT);
    }
    let error = document.descendants(root).into_iter().find(|node| is(*node, "Error"));
    if error.is_some() || document.attribute(root, "Status") != Some("OK") {
        let number = error.and_then(|error| small_number(document.attribute(error, "Number")?));
        return Err(ApiFailure { reason: "api-error", number });
    }
    // Namecheap writes the name of the command in lower case in some replies.
    let is_command = |name: &str| name.to_lowercase() == COMMAND.to_lowercase();
    let command = children(root, "RequestedCommand").next().map(|node| leading_text(&document, node));
    let results: Vec<NodeId> = children(root, "CommandResponse").collect();
    let result = match results[..] {
        [result]
            if children(result, "DomainGetListResult").count() == 1
                && command.is_some_and(|name| is_command(&name))
                && document.attribute(result, "Type").is_some_and(is_command) =>
        {
            result
        }
        _ => return Err(ApiFailure::new("api-reply-command")),
    };
    let totals: Vec<NodeId> =
        children(result, "Paging").flat_map(|paging| children(paging, "TotalItems")).collect();
    let total = if let [total] = totals[..] { small_number(&leading_text(&document, total)) } else { None };
    total.ok_or(ApiFailure::new("api-reply-total"))
}
