//! Digital Asset Links: the file in which a site names the apps that may use its logins.

use crate::json::Value;
use crate::site_url::Origin;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

const PATH: &str = "/.well-known/assetlinks.json";
const RELATION: &str = "delegate_permission/common.get_login_creds";
const MAX_STATEMENTS: usize = 256;
const MAX_FILE: usize = 256 * 1024;
const MAX_LINE: usize = 64 * 1024;
const MAX_HEADERS: usize = 100;
/// The time for the connection and for each read and write.
const TIMEOUT: Duration = Duration::from_secs(8);

/// Reads the Digital Asset Links file of a site.
pub type Fetch = dyn Fn(&Origin) -> io::Result<Vec<u8>> + Send + Sync;

/// True when the site's Digital Asset Links file names this app and signing certificate.
pub fn asset_link_allows(site: &Origin, package: &str, signer: &str, fetch: &Fetch) -> bool {
    let statements = fetch(site).ok().and_then(|data| serde_json::from_slice(&data).ok());
    let Some(Value::Array(statements)) = statements else { return false };
    let wanted = signer.to_uppercase();
    statements.iter().take(MAX_STATEMENTS).any(|statement| {
        let target = &statement["target"];
        let has_relation =
            statement["relation"].as_array().is_some_and(|all| all.iter().any(|item| item == RELATION));
        let prints = target["sha256_cert_fingerprints"].as_array();
        has_relation
            && target["namespace"] == "android_app"
            && target["package_name"] == package
            && prints.is_some_and(|prints| {
                prints
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|print| print.replace(':', "").to_uppercase() == wanted)
            })
    })
}

/// Read the file from the site itself: over HTTPS, without a redirect, and only with status 200.
pub(super) fn fetch(site: &Origin) -> io::Result<Vec<u8>> {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    fetch_with(site, roots)
}

pub(super) fn fetch_with(site: &Origin, roots: RootCertStore) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    if !site.secure {
        return Err(invalid());
    }
    #[allow(deprecated)] // It has no post-quantum key exchange, which a public file does not need.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(site.host.clone()).map_err(|_| invalid())?;
    let session = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
    let mut stream = StreamOwned::new(session, connect(site)?);
    let url = site.to_string();
    let authority = url.strip_prefix("https://").ok_or_else(invalid)?;
    let request = format!(
        "GET {PATH} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\n\
         User-Agent: akdbx\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    read_response(&mut BufReader::new(stream))
}

fn connect(site: &Origin) -> io::Result<TcpStream> {
    let mut last = io::Error::from(io::ErrorKind::NotFound);
    for address in (site.host.as_str(), site.port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, TIMEOUT) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                stream.set_read_timeout(Some(TIMEOUT))?;
                stream.set_write_timeout(Some(TIMEOUT))?;
                return Ok(stream);
            }
            Err(error) => last = error,
        }
    }
    Err(last)
}

fn malformed() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// One line without its end.
fn read_line(reader: &mut impl BufRead) -> io::Result<String> {
    let mut line = Vec::new();
    reader.take(MAX_LINE as u64).read_until(b'\n', &mut line)?;
    if line.pop() != Some(b'\n') {
        return Err(malformed());
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| malformed())
}

/// The body of an answer with status 200.
pub(super) fn read_response(reader: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let status = read_line(reader)?;
    let mut parts = status.split(' ');
    if !parts.next().is_some_and(|version| version.starts_with("HTTP/1.")) || parts.next() != Some("200") {
        return Err(malformed());
    }
    let (mut length, mut chunked) = (None, false);
    for count in 0.. {
        let line = read_line(reader)?;
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').filter(|_| count < MAX_HEADERS).ok_or_else(malformed)?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value.eq_ignore_ascii_case("chunked");
        } else if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.parse::<u64>().map_err(|_| malformed())?);
        }
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            let line = read_line(reader)?;
            let size = line.split(';').next().unwrap_or_default().trim();
            let size = usize::from_str_radix(size, 16).map_err(|_| malformed())?;
            if size == 0 {
                break;
            }
            if size > MAX_FILE - body.len() {
                return Err(malformed());
            }
            let end = body.len() + size;
            reader.take(size as u64).read_to_end(&mut body)?;
            if body.len() != end || !read_line(reader)?.is_empty() {
                return Err(malformed());
            }
        }
        return Ok(body);
    }
    let most = MAX_FILE as u64 + 1;
    match reader.take(length.unwrap_or(most).min(most)).read_to_end(&mut body) {
        // A server that closes without the TLS end mark cut the file at worst, and then it is not valid JSON.
        Err(error) if length.is_some() || error.kind() != io::ErrorKind::UnexpectedEof => return Err(error),
        _ => {}
    }
    if body.len() > MAX_FILE { Err(malformed()) } else { Ok(body) }
}
