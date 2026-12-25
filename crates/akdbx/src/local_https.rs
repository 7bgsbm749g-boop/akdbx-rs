//! The private pages over HTTPS on this computer's loopback address.
//!
//! The broker ends TLS itself on 127.0.0.1. The page checks `Host` and `Origin` against one configured origin
//! and trusts no identity header of a proxy.

use crate::relay::{is_bare_origin, is_dns_name};
use crate::site_url::{UrlParts, is_ip};
pub use crate::web::{Connection, ConnectionHandler, MAX_CONNECTIONS, REQUEST_IO_TIMEOUT};
use crate::web::{Deadline, Gate, end_connection};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use parking_lot::Mutex;
use rustls::crypto::CryptoProvider;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use rustls::server::{AcceptedAlert, Acceptor};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{InconsistentKeys, NamedGroup, ServerConfig, ServerConnection, StreamOwned};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

const LOWEST_PORT: i64 = 1024;

/// The private page cannot be served.
#[derive(Debug)]
pub enum LocalPageError {
    /// The origin, the port or a missing option.
    Invalid(&'static str),
    /// A certificate file was refused, or the port is not free.
    Io(io::Error),
    /// The socket for captured setups cannot be served.
    #[cfg(unix)]
    Runtime(crate::runtime::RuntimeError),
}

impl fmt::Display for LocalPageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LocalPageError::Invalid(message) => f.write_str(message),
            LocalPageError::Io(error) => error.fmt(f),
            #[cfg(unix)]
            LocalPageError::Runtime(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for LocalPageError {}

impl From<io::Error> for LocalPageError {
    fn from(error: io::Error) -> Self {
        LocalPageError::Io(error)
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1")
}

pub fn is_loopback_origin(value: &str) -> bool {
    UrlParts::parse(value).ok().and_then(|parts| parts.hostname()).is_some_and(|host| is_loopback_host(&host))
}

/// Where a private page is: its origin for links and checks, and the port that listens on 127.0.0.1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalOrigin {
    pub origin: String,
    pub port: u16,
}

/// Check the configured origin.
///
/// `https://localhost:PORT` and `https://127.0.0.1:PORT` are served on their own port. Any other origin is a
/// remote one, such as the Tailscale Serve name of this computer: a proxy forwards it to the listener on
/// `local_port`, so that other devices can unlock.
pub fn local_origin(value: &str, local_port: Option<i64>) -> Result<LocalOrigin, &'static str> {
    const NOT_AN_ORIGIN: &str = "unlock origin must be an HTTPS origin without path, query or credentials";
    let parts = UrlParts::parse(value).map_err(|_| NOT_AN_ORIGIN)?;
    let port = parts.port().map_err(|_| NOT_AN_ORIGIN)?;
    let host = parts.hostname().filter(|host| !host.is_empty()).ok_or(NOT_AN_ORIGIN)?;
    if parts.scheme != "https" || !is_bare_origin(&parts) {
        return Err(NOT_AN_ORIGIN);
    }
    let listens = |port: i64| u16::try_from(port).ok().filter(|_| port >= LOWEST_PORT);
    if is_loopback_host(&host) {
        // One exact spelling of the origin for the Host and Origin checks and all links.
        return port
            .and_then(|port| listens(port.into()))
            .filter(|port| local_port.is_none_or(|local| local == i64::from(*port)))
            .map(|port| LocalOrigin { origin: format!("https://{host}:{port}"), port })
            .ok_or(
                "loopback unlock origin must be https://localhost:PORT or https://127.0.0.1:PORT (1024-65535)",
            );
    }
    if !is_dns_name(&host) || is_ip(&host) {
        return Err("a remote unlock origin needs a DNS name, such as the Tailscale Serve name");
    }
    let listener = local_port
        .and_then(listens)
        .ok_or("a remote unlock origin needs --local-port (1024-65535) for the loopback listener")?;
    let origin = match port {
        None | Some(443) => format!("https://{host}"),
        Some(port) => format!("https://{host}:{port}"),
    };
    Ok(LocalOrigin { origin, port: listener })
}

/// Read one PEM file without following a symbolic link at its end.
///
/// The key must be a regular file of this user that no other user can read or write, because only the key proves
/// the page to a browser or a proxy. The certificate is public.
#[cfg(unix)]
fn checked_file(path: &Path, private: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    use rustix::fs::{FileType, Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = rustix::fs::open(path, flags, Mode::empty())?;
    let info = rustix::fs::fstat(&file)?;
    let refused = |message| Err(io::Error::new(io::ErrorKind::PermissionDenied, message));
    if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile {
        return refused("TLS certificate and key must be regular files");
    }
    if private && (info.st_uid != crate::runtime::own_uid() || info.st_mode & 0o7777 & !0o600 != 0) {
        return refused("TLS key must be this user's file with mode 0600");
    }
    if private {
        crate::macos_acl::require_private_acl(std::os::fd::AsFd::as_fd(&file))?;
    }
    // Room for the whole file, so that no part of a key stays in a smaller buffer.
    let mut data = Zeroizing::new(Vec::with_capacity(info.st_size as usize + 1));
    std::fs::File::from(file).read_to_end(&mut data)?;
    Ok(data)
}

/// Read one PEM file that only this user and the system can open, below folders that nobody else can replace.
#[cfg(windows)]
fn checked_file(path: &Path, _private: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    use crate::windows::files::{Checked, checked, parent, trusted_folder};
    let path = std::path::absolute(path)?;
    let _folder = trusted_folder(parent(&path))?;
    let mut file = std::fs::File::from(checked(&path, Checked::default())?);
    // Room for the whole file, so that no part of a key stays in a smaller buffer.
    let mut data = Zeroizing::new(Vec::with_capacity(file.metadata()?.len() as usize + 1));
    file.read_to_end(&mut data)?;
    Ok(data)
}

/// The access lists of the files and of their folders cannot be read here, so no file passes.
#[cfg(not(any(unix, windows)))]
fn checked_file(_path: &Path, _private: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "TLS certificate and key files cannot be checked here",
    ))
}

/// How the bytes of a private key are written.
type KeyKind = fn(&[u8]) -> PrivateKeyDer<'_>;

/// The first private key of a PEM file. No buffer grows here, because the old memory would keep a part of the key.
fn first_private_key(pem: &[u8]) -> Option<(KeyKind, Zeroizing<Vec<u8>>)> {
    let mut lines = pem.split(|byte| matches!(byte, b'\n' | b'\r')).map(<[u8]>::trim_ascii_end);
    let kind: KeyKind = lines.find_map(|line| match line {
        b"-----BEGIN PRIVATE KEY-----" => Some((|der| PrivatePkcs8KeyDer::from(der).into()) as KeyKind),
        b"-----BEGIN RSA PRIVATE KEY-----" => Some(|der| PrivatePkcs1KeyDer::from(der).into()),
        b"-----BEGIN EC PRIVATE KEY-----" => Some(|der| PrivateSec1KeyDer::from(der).into()),
        _ => None,
    })?;
    let mut text = Zeroizing::new(Vec::with_capacity(pem.len()));
    let end = lines.find(|line| {
        let end = line.starts_with(b"-----END ");
        if !end {
            text.extend(line.iter().filter(|byte| !byte.is_ascii_whitespace()));
        }
        end
    });
    end?;
    let mut key = Zeroizing::new(vec![0; text.len()]);
    let length = STANDARD.decode_slice(&text, &mut key).ok()?;
    key.truncate(length);
    Some((kind, key))
}

/// A certificate and its key, ready to serve.
pub struct TlsContext {
    /// For most clients. It has no P-384, because the TLS library prefers that slow curve to the one that a client
    /// has sent its share for, and then the handshake takes another round trip.
    usual: Arc<ServerConfig>,
    /// For clients whose first choice is P-384.
    p384: Arc<ServerConfig>,
    /// The certificate's public key (DER). A phone's pairing code names it.
    pub public_key: Vec<u8>,
}

impl TlsContext {
    /// TLS 1.2 or newer with the checked PEM files. No error holds a part of the key.
    pub fn load(certificate: &Path, private_key: &Path) -> io::Result<Self> {
        let invalid = |error: rustls::Error| io::Error::new(io::ErrorKind::InvalidData, error);
        let bad = |message: &str| invalid(rustls::Error::General(message.to_owned()));
        let chain = checked_file(certificate, false)?;
        let key = checked_file(private_key, true)?;
        let chain: Vec<_> = CertificateDer::pem_slice_iter(&chain)
            .collect::<Result<_, _>>()
            .map_err(|_| bad("the TLS certificate cannot be read"))?;
        let (kind, key) = first_private_key(&key).ok_or_else(|| bad("the TLS key cannot be read"))?;
        let public_key = chain
            .first()
            .and_then(|leaf| X509Certificate::from_der(leaf).ok())
            .map(|(_, leaf)| leaf.public_key().raw.to_vec())
            .ok_or_else(|| bad("the TLS certificate cannot be read"))?;
        // One signing key for both settings.
        let certified = CertifiedKey::new(chain, any_supported_type(&kind(&key)).map_err(invalid)?);
        match certified.keys_match() {
            Ok(()) | Err(rustls::Error::InconsistentKeys(InconsistentKeys::Unknown)) => {}
            Err(error) => return Err(invalid(error)),
        }
        let resolver = Arc::new(SingleCertAndKey::from(certified));
        let provider = crate::relay::crypto_provider();
        let mut fast = CryptoProvider::clone(&provider);
        fast.kx_groups.retain(|group| group.name() != NamedGroup::secp384r1);
        let config = |provider: Arc<CryptoProvider>| {
            let versions =
                ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions();
            versions
                .map(|builder| builder.with_no_client_auth().with_cert_resolver(resolver.clone()))
                .map(Arc::new)
        };
        let usual = config(Arc::new(fast)).map_err(invalid)?;
        let p384 = config(provider).map_err(invalid)?;
        Ok(TlsContext { usual, p384, public_key })
    }

    /// The settings for a client with these key exchange groups.
    fn choose(&self, groups: Option<&[NamedGroup]>) -> Arc<ServerConfig> {
        let known = [NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1];
        let first = groups.and_then(|groups| groups.iter().find(|group| known.contains(group)));
        if first == Some(&NamedGroup::secp384r1) { self.p384.clone() } else { self.usual.clone() }
    }

    /// Read the first message of a client and choose the settings for it.
    fn accept<S: Read + Write>(&self, socket: &mut S) -> io::Result<ServerConnection> {
        let refused = |(error, mut alert): (rustls::Error, AcceptedAlert), socket: &mut S| {
            let _ = alert.write_all(socket);
            io::Error::new(io::ErrorKind::InvalidData, error)
        };
        let mut acceptor = Acceptor::default();
        loop {
            match acceptor.read_tls(socket) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                read => _ = read?,
            }
            if let Some(accepted) = acceptor.accept().map_err(|error| refused(error, socket))? {
                let config = self.choose(accepted.client_hello().named_groups());
                return accepted.into_connection(config).map_err(|error| refused(error, socket));
            }
        }
    }
}

/// One connection to the page, after its TLS handshake.
/// One socket for the connection and for those that end it.
///
/// They share it and make no copy: on Windows the copy of a socket opens this process by its number, which the access
/// list of a protected broker refuses.
#[derive(Clone)]
struct Socket(Arc<TcpStream>);

impl Read for Socket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buffer)
    }
}

impl Write for Socket {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        (&*self.0).write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

struct TlsConnection {
    stream: StreamOwned<ServerConnection, Socket>,
    context: Arc<TlsContext>,
    deadline: Arc<Deadline>,
}

impl Connection for TlsConnection {
    fn extend(&self, time: Duration) {
        self.deadline.extend(time);
    }

    fn expired(&self) -> bool {
        self.deadline.expired()
    }

    fn public_key(&self) -> Option<&[u8]> {
        Some(&self.context.public_key)
    }
}

impl Read for TlsConnection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buffer)
    }
}

impl Write for TlsConnection {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.stream.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

struct Shared {
    context: Mutex<Arc<TlsContext>>,
    gate: Arc<Gate>,
}

/// Serves the private pages with TLS on 127.0.0.1. It stops when it is dropped.
pub struct LoopbackHttpsServer {
    /// The one origin of the pages, as a browser writes it.
    pub origin: String,
    address: SocketAddr,
    listener: Option<TcpListener>,
    accepting: Option<thread::JoinHandle<()>>,
    shared: Arc<Shared>,
    on_shutdown: Option<Box<dyn FnOnce() + Send + Sync>>,
}

#[cfg(unix)]
fn listen(port: u16) -> io::Result<TcpListener> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))?;
    // A second call only sets the length of the queue.
    rustix::net::listen(&listener, MAX_CONNECTIONS as i32)?;
    Ok(listener)
}

#[cfg(windows)]
fn listen(port: u16) -> io::Result<TcpListener> {
    crate::windows::socket::listen_exclusive(port, MAX_CONNECTIONS as i32)
}

impl LoopbackHttpsServer {
    /// Listen on the port. Connections wait until [`LoopbackHttpsServer::start`].
    ///
    /// An address of closed connections can be used again at once, but never one with a listener.
    pub fn bind(origin: LocalOrigin, context: TlsContext) -> io::Result<Self> {
        let listener = listen(origin.port)?;
        Ok(LoopbackHttpsServer {
            origin: origin.origin,
            address: listener.local_addr()?,
            listener: Some(listener),
            accepting: None,
            shared: Arc::new(Shared { context: Mutex::new(Arc::new(context)), gate: Arc::default() }),
            on_shutdown: None,
        })
    }

    pub fn port(&self) -> u16 {
        self.address.port()
    }

    /// Run this after the last connection was accepted, for example to close another listener of the same pages.
    pub fn on_shutdown(&mut self, close: impl FnOnce() + Send + Sync + 'static) {
        self.on_shutdown = Some(Box::new(close));
    }

    /// Serve connections on background threads.
    pub fn start(&mut self, handler: Arc<dyn ConnectionHandler>) -> io::Result<()> {
        let Some(listener) = self.listener.take() else { return Ok(()) };
        let (shared, tended) = (self.shared.clone(), handler.clone());
        self.accepting = Some(
            thread::Builder::new()
                .name("akdbx-web-unlock".to_owned())
                .spawn(move || accept_connections(&listener, &shared, &handler))?,
        );
        self.shared.gate.tend(tended)
    }

    /// Serve a renewed certificate without a restart.
    ///
    /// Open connections keep their TLS session. A pair of files that fails the checks leaves the old one in use.
    pub fn reload_certificate(&self, certificate: &Path, private_key: &Path) -> io::Result<()> {
        self.reloader()(certificate, private_key)
    }

    /// [`LoopbackHttpsServer::reload_certificate`] for a caller that must not own the server.
    pub fn reloader(&self) -> impl Fn(&Path, &Path) -> io::Result<()> + Send + Sync + 'static {
        let shared = self.shared.clone();
        move |certificate, private_key| {
            let context = Arc::new(TlsContext::load(certificate, private_key)?);
            *shared.context.lock() = context;
            Ok(())
        }
    }

    /// Accept no more connections and free the port. The open ones finish on their own threads.
    pub fn shutdown(&mut self) {
        self.shared.gate.stop();
        self.listener = None;
        if let Some(thread) = self.accepting.take() {
            // A connection of its own wakes a thread that waits for one.
            let _ = TcpStream::connect_timeout(&self.address, Duration::from_secs(1));
            let _ = thread.join();
        }
        if let Some(close) = self.on_shutdown.take() {
            close();
        }
    }
}

impl Drop for LoopbackHttpsServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn accept_connections(listener: &TcpListener, shared: &Arc<Shared>, handler: &Arc<dyn ConnectionHandler>) {
    while let Some(slot) = shared.gate.slot() {
        let tcp = match listener.accept() {
            _ if shared.gate.stopped() => break,
            Ok((tcp, _)) => tcp,
            Err(_) => {
                drop(slot);
                shared.gate.pause();
                continue;
            }
        };
        let (context, handler) = (shared.context.lock().clone(), handler.clone());
        Gate::serve(slot, move || {
            // An abandoned or expired connection is normal, and an error could hold data of an untrusted peer.
            let _ = serve(tcp, context, &*handler);
        });
    }
}

/// The handshake runs here and not in the accepting thread, so a slow peer holds up only its own slot.
fn serve(tcp: TcpStream, context: Arc<TlsContext>, handler: &dyn ConnectionHandler) -> io::Result<()> {
    /// Ends the connection, also after a panic.
    struct End(Socket);
    impl Drop for End {
        fn drop(&mut self) {
            let _ = self.0.0.shutdown(Shutdown::Write);
        }
    }

    // A page goes out in several writes. Without this, each one could wait for the answer to the one before.
    let _ = tcp.set_nodelay(true);
    let socket = Socket(Arc::new(tcp));
    let _end = End(socket.clone());
    let watched = {
        let socket = socket.clone();
        Deadline::watch(move || {
            end_connection(&socket.0);
        })?
    };
    socket.0.set_read_timeout(Some(REQUEST_IO_TIMEOUT))?;
    socket.0.set_write_timeout(Some(REQUEST_IO_TIMEOUT))?;
    let tls = context.accept(&mut socket.clone())?;
    let mut stream = StreamOwned::new(tls, socket);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    let mut connection = TlsConnection { stream, context, deadline: watched.0.clone() };
    handler.handle(&mut connection);
    connection.stream.conn.send_close_notify();
    connection.stream.flush()
}

/// Check the options of the private page and listen on its port.
///
/// The caller then makes the pages for [`LoopbackHttpsServer::origin`] and starts them.
pub fn bind_local_page(
    public_base_url: &str,
    certificate: Option<&Path>,
    private_key: Option<&Path>,
    local_port: Option<i64>,
) -> Result<LoopbackHttpsServer, LocalPageError> {
    let origin = local_origin(public_base_url, local_port).map_err(LocalPageError::Invalid)?;
    let (Some(certificate), Some(private_key)) = (certificate, private_key) else {
        return Err(LocalPageError::Invalid("the private HTTPS page requires --tls-cert and --tls-key"));
    };
    let context = TlsContext::load(certificate, private_key)?;
    Ok(LoopbackHttpsServer::bind(origin, context)?)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::relay::fakes::{Authority, wait_until};
    use crate::testing::private_folder;
    use rustls::ClientConnection;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Instant;
    use tempfile::TempDir;

    #[test]
    fn the_origin_decides_the_port_and_its_spelling() {
        let ok =
            |value: &str, local| local_origin(value, local).map(|found| (found.origin, found.port)).unwrap();
        let own = |origin: &str, port| (origin.to_owned(), port);
        assert_eq!(ok("https://LOCALHOST:9443/", None), own("https://localhost:9443", 9443));
        assert_eq!(ok("https://127.0.0.1:1024", Some(1024)), own("https://127.0.0.1:1024", 1024));
        assert_eq!(ok("https://node.tailnet.ts.net", Some(9443)), own("https://node.tailnet.ts.net", 9443));
        assert_eq!(
            ok("https://Node.tailnet.ts.net:443", Some(9443)),
            own("https://node.tailnet.ts.net", 9443)
        );
        assert_eq!(ok("https://node.ts.net:8443", Some(65535)), own("https://node.ts.net:8443", 65535));
        for (value, port, start) in [
            ("http://localhost:9443", None, "unlock origin must be"),
            ("https://localhost:9443/x", None, "unlock origin must be"),
            ("https://localhost:9443?x", None, "unlock origin must be"),
            ("https://a@localhost:9443", None, "unlock origin must be"),
            ("https://localhost:x", None, "unlock origin must be"),
            ("https://", None, "unlock origin must be"),
            ("https://localhost", None, "loopback unlock origin must be"),
            ("https://localhost:1023", None, "loopback unlock origin must be"),
            ("https://localhost:9443", Some(9444), "loopback unlock origin must be"),
            ("https://node", Some(9443), "a remote unlock origin needs a DNS name"),
            ("https://192.0.2.1", Some(9443), "a remote unlock origin needs a DNS name"),
            ("https://[::1]:9443", Some(9443), "a remote unlock origin needs a DNS name"),
            ("https://node.ts.net", None, "a remote unlock origin needs --local-port"),
            ("https://node.ts.net", Some(1023), "a remote unlock origin needs --local-port"),
            ("https://node.ts.net", Some(-1), "a remote unlock origin needs --local-port"),
            ("https://node.ts.net", Some(65536), "a remote unlock origin needs --local-port"),
        ] {
            let error = local_origin(value, port).unwrap_err();
            assert!(error.starts_with(start), "{value} {error}");
        }
        assert!(is_loopback_origin("https://localhost:1") && !is_loopback_origin("https://localhost.test"));
    }

    struct Files {
        authority: Authority,
        certificate: PathBuf,
        key: PathBuf,
        folder: PathBuf,
        _folder: TempDir,
    }

    fn write(path: &Path, text: &str, mode: u32) {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    }

    fn files() -> Files {
        let (guard, folder) = private_folder();
        let authority = Authority::new("page test");
        let (key, chain) = authority.pair("localhost");
        let files = Files {
            authority,
            certificate: folder.join("cert.pem"),
            key: folder.join("key.pem"),
            folder,
            _folder: guard,
        };
        write(&files.certificate, &chain, 0o664);
        write(&files.key, &key, 0o600);
        files
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_key_that_an_access_list_opens_is_refused() {
        let files = files();
        TlsContext::load(&files.certificate, &files.key).unwrap();
        let chmod = |entry: &str, path: &Path| {
            let status = std::process::Command::new("/bin/chmod").args(["+a", entry]).arg(path).status();
            assert!(status.unwrap().success());
        };
        // The certificate is public.
        chmod("everyone allow read", &files.certificate);
        TlsContext::load(&files.certificate, &files.key).unwrap();
        chmod("everyone allow read", &files.key);
        let error = TlsContext::load(&files.certificate, &files.key).err().unwrap();
        assert_eq!(error.to_string(), "extended allow ACLs are not supported on private macOS paths");
    }

    impl Files {
        /// The server on a free port of this computer.
        fn server(&self) -> LoopbackHttpsServer {
            let context = TlsContext::load(&self.certificate, &self.key).unwrap();
            LoopbackHttpsServer::bind(LocalOrigin { origin: "https://localhost".into(), port: 0 }, context)
                .unwrap()
        }

        fn client(&self, port: u16) -> StreamOwned<ClientConnection, TcpStream> {
            let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            tcp.set_nodelay(true).unwrap();
            let name = "localhost".try_into().unwrap();
            StreamOwned::new(ClientConnection::new(self.authority.client_config(), name).unwrap(), tcp)
        }

        fn ask(&self, port: u16) -> io::Result<Vec<u8>> {
            let mut client = self.client(port);
            client.write_all(b"x")?;
            let mut answer = Vec::new();
            client.read_to_end(&mut answer)?;
            Ok(answer)
        }
    }

    /// Answers one byte and counts the connections that wait for it.
    #[derive(Default)]
    struct Echo {
        waiting: AtomicUsize,
        tended: AtomicUsize,
    }

    impl ConnectionHandler for Echo {
        fn handle(&self, connection: &mut dyn Connection) {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            let mut byte = [0];
            if connection.read_exact(&mut byte).is_ok() {
                let _ = connection.write_all(&byte);
            }
            self.waiting.fetch_sub(1, Ordering::SeqCst);
        }

        fn tend(&self, stopped: &dyn Fn() -> bool) {
            while !stopped() {
                thread::park();
            }
            self.tended.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Answers one byte with several writes, as a page with its head and its body.
    struct Parts;

    impl ConnectionHandler for Parts {
        fn handle(&self, connection: &mut dyn Connection) {
            if connection.read_exact(&mut [0]).is_ok() {
                for _ in 0..4 {
                    let _ = connection.write_all(b"x").and_then(|()| connection.flush());
                }
                // The end of the connection would send everything at once.
                let _ = connection.read_exact(&mut [0]);
            }
        }
    }

    #[test]
    fn a_handshake_takes_one_round_trip_with_every_first_choice() {
        use rustls::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
        use rustls::{ClientConfig, HandshakeKind};
        let files = files();
        let mut server = files.server();
        server.start(Arc::new(Parts)).unwrap();
        for (groups, expected) in [
            (vec![X25519, SECP256R1, SECP384R1], NamedGroup::X25519),
            (vec![SECP256R1, SECP384R1, X25519], NamedGroup::secp256r1),
            (vec![SECP384R1, X25519, SECP256R1], NamedGroup::secp384r1),
            (vec![SECP384R1], NamedGroup::secp384r1),
        ] {
            let mut provider = CryptoProvider::clone(&crate::relay::crypto_provider());
            provider.kx_groups = groups;
            let config = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(files.authority.roots())
                .with_no_client_auth();
            let config = Arc::new(config);
            for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
                let mut client = files.client(server.port());
                client.conn = ClientConnection::new(config.clone(), "localhost".try_into().unwrap()).unwrap();
                client.write_all(b"x").unwrap();
                // The answer brings the session tickets.
                client.read_exact(&mut [0; 4]).unwrap();
                assert_eq!(client.conn.handshake_kind(), Some(kind), "{expected:?}");
                let group = client.conn.negotiated_key_exchange_group();
                assert_eq!(group.map(|group| group.name()), Some(expected));
            }
        }
    }

    #[test]
    fn a_client_without_a_usable_first_message_gets_an_alert() {
        let files = files();
        let mut server = files.server();
        server.start(Arc::new(Echo::default())).unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", server.port())).unwrap();
        client.write_all(b"\x16\x03\x01\x00\x04\x01\x00\x00\x00").unwrap();
        let mut answer = Vec::new();
        let _ = client.read_to_end(&mut answer);
        assert_eq!((answer.first(), answer.get(5)), (Some(&21), Some(&2)), "{answer:?}");
    }

    /// Gives a few bytes at a time, each after a signal that ends the first try.
    struct Interrupted(io::Cursor<Vec<u8>>, bool);

    impl Read for Interrupted {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.1 = !self.1;
            if self.1 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let count = buffer.len().min(100);
            self.0.read(&mut buffer[..count])
        }
    }

    impl Write for Interrupted {
        fn write(&mut self, _data: &[u8]) -> io::Result<usize> {
            panic!("an alert")
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_interrupted_read_does_not_end_a_handshake() {
        let files = files();
        let context = TlsContext::load(&files.certificate, &files.key).unwrap();
        let name = "localhost".try_into().unwrap();
        let mut client = ClientConnection::new(files.authority.client_config(), name).unwrap();
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        assert!(hello.len() > 100);
        assert!(context.accept(&mut Interrupted(io::Cursor::new(hello), false)).is_ok());
    }

    #[test]
    fn an_answer_does_not_wait_for_the_other_end() {
        let files = files();
        let mut server = files.server();
        server.start(Arc::new(Parts)).unwrap();
        // A held packet leaves only after 40 milliseconds. The fastest of several answers is free of other delays.
        let fastest = (0..8).map(|_| {
            let mut client = files.client(server.port());
            client.write_all(b"x").unwrap();
            let start = std::time::Instant::now();
            client.read_exact(&mut [0; 4]).unwrap();
            start.elapsed()
        });
        assert!(fastest.min().unwrap() < Duration::from_millis(30));
    }

    #[test]
    fn unsafe_certificate_files_are_refused() {
        let files = files();
        let refusal = |certificate: &Path, key: &Path| {
            let result = bind_local_page("https://localhost:9443", Some(certificate), Some(key), None);
            result.err().unwrap().to_string()
        };
        for mode in [0o644, 0o640, 0o700, 0o4600] {
            std::fs::set_permissions(&files.key, PermissionsExt::from_mode(mode)).unwrap();
            assert_eq!(
                refusal(&files.certificate, &files.key),
                "TLS key must be this user's file with mode 0600"
            );
        }
        std::fs::set_permissions(&files.key, PermissionsExt::from_mode(0o600)).unwrap();
        assert_eq!(refusal(&files.folder, &files.key), "TLS certificate and key must be regular files");
        let link = files.folder.join("link.pem");
        std::os::unix::fs::symlink(&files.key, &link).unwrap();
        assert!(refusal(&files.certificate, &link).contains("symbolic links"));
        assert!(refusal(&files.certificate, &files.folder.join("missing")).contains("No such file"));
        // The key of another certificate, and files without a key or a certificate.
        let other = files.folder.join("other.pem");
        write(&other, &files.authority.pair("localhost").0, 0o600);
        for (certificate, key) in
            [(&files.certificate, &other), (&files.certificate, &files.certificate), (&files.key, &files.key)]
        {
            std::fs::set_permissions(key, PermissionsExt::from_mode(0o600)).unwrap();
            let error = TlsContext::load(certificate, key).err().unwrap();
            assert_eq!(crate::relay::os_error_name(&error), "SSLError");
            assert!(!error.to_string().contains("BEGIN"));
        }
        let missing = bind_local_page("https://localhost:9443", Some(&files.certificate), None, None);
        assert_eq!(
            missing.err().unwrap().to_string(),
            "the private HTTPS page requires --tls-cert and --tls-key"
        );
    }

    #[test]
    fn the_page_is_on_the_loopback_address_with_tls_only() {
        let files = files();
        let mut server = files.server();
        let echo = Arc::new(Echo::default());
        server.start(echo.clone()).unwrap();
        let port = server.port();
        assert_eq!(server.address.ip(), std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(files.ask(port).unwrap(), b"x");
        let mut plain = TcpStream::connect(("127.0.0.1", port)).unwrap();
        plain.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut answer = Vec::new();
        let _ = plain.read_to_end(&mut answer);
        assert!(!answer.windows(5).any(|part| part == b"HTTP/"));
        // Another listener cannot share the port, and a restart can use it at once.
        let origin = LocalOrigin { origin: "https://localhost".into(), port };
        let context = || TlsContext::load(&files.certificate, &files.key).unwrap();
        assert!(LoopbackHttpsServer::bind(origin.clone(), context()).is_err());
        let closed = Arc::new(AtomicBool::new(false));
        let hook = closed.clone();
        server.on_shutdown(move || hook.store(true, Ordering::SeqCst));
        assert_eq!(echo.tended.load(Ordering::SeqCst), 0);
        server.shutdown();
        assert!(closed.load(Ordering::SeqCst));
        wait_until("end of the other work", || echo.tended.load(Ordering::SeqCst) == 1);
        // A process that another test starts can hold a copy of the listener until it runs.
        wait_until("closed port", || TcpStream::connect(("127.0.0.1", port)).is_err());
        let mut server = LoopbackHttpsServer::bind(origin, context()).unwrap();
        server.start(Arc::new(Echo::default())).unwrap();
        assert_eq!(files.ask(port).unwrap(), b"x");
    }

    #[test]
    fn only_eight_connections_are_open_at_one_time() {
        let files = files();
        let mut server = files.server();
        let echo = Arc::new(Echo::default());
        server.start(echo.clone()).unwrap();
        let mut clients: Vec<_> = (0..MAX_CONNECTIONS + 1).map(|_| files.client(server.port())).collect();
        for client in &mut clients[..MAX_CONNECTIONS] {
            client.conn.complete_io(&mut client.sock).unwrap();
        }
        wait_until("eight connections", || echo.waiting.load(Ordering::SeqCst) == MAX_CONNECTIONS);
        let last = clients.last_mut().unwrap();
        last.sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        assert!(last.conn.complete_io(&mut last.sock).is_err());
        // One that ends makes room for the next.
        drop(clients.remove(0));
        let last = clients.last_mut().unwrap();
        last.sock.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        last.write_all(b"y").unwrap();
        let mut answer = [0];
        last.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"y");
        // A stop does not wait for the open connections.
        let start = Instant::now();
        server.shutdown();
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
