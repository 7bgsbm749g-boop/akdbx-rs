//! The private pages over HTTPS on this computer's loopback address.
//!
//! The broker ends TLS itself on 127.0.0.1. The page checks `Host` and `Origin` against one configured origin
//! and trusts no identity header of a proxy.

use crate::relay::{Event, is_bare_origin, is_dns_name};
use crate::site_url::{UrlParts, is_ip};
use parking_lot::{Condvar, Mutex};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

/// Connections that are served at one time. As many more wait in the system's queue.
pub const MAX_CONNECTIONS: usize = 8;
/// The longest wait of one read or write.
pub const REQUEST_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// The life of a connection, unless its handler extends it. A peer that sends one byte before each read timeout
/// cannot hold a connection longer.
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_INTERVAL: Duration = Duration::from_millis(500);
const LOWEST_PORT: i64 = 1024;

/// The private page cannot be served.
#[derive(Debug)]
pub enum LocalPageError {
    /// The origin, the port or a missing option.
    Invalid(&'static str),
    /// A certificate file was refused, or the port is not free.
    Io(io::Error),
}

impl fmt::Display for LocalPageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LocalPageError::Invalid(message) => f.write_str(message),
            LocalPageError::Io(error) => error.fmt(f),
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
#[cfg(any(target_os = "linux", target_os = "android"))]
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
#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
fn checked_file(_path: &Path, _private: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "TLS certificate and key files cannot be checked here",
    ))
}

/// A certificate and its key, ready to serve.
pub struct TlsContext {
    config: Arc<ServerConfig>,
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
        let key = PrivateKeyDer::from_pem_slice(&key).map_err(|_| bad("the TLS key cannot be read"))?;
        let public_key = chain
            .first()
            .and_then(|leaf| X509Certificate::from_der(leaf).ok())
            .map(|(_, leaf)| leaf.public_key().raw.to_vec())
            .ok_or_else(|| bad("the TLS certificate cannot be read"))?;
        let config = ServerConfig::builder_with_provider(crate::relay::crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(invalid)?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(invalid)?;
        Ok(TlsContext { config: Arc::new(config), public_key })
    }
}

/// The end of one connection's life. Its handler can only move it later.
#[derive(Debug)]
struct Deadline {
    /// `None` after the connection ended.
    end: Mutex<Option<Instant>>,
    ended: Condvar,
}

impl Deadline {
    fn finish(&self) {
        *self.end.lock() = None;
        self.ended.notify_all();
    }

    /// Wait until the end. False when the connection ended earlier.
    fn passed(&self) -> bool {
        let mut end = self.end.lock();
        while let Some(until) = *end {
            if Instant::now() >= until {
                *end = None;
                return true;
            }
            self.ended.wait_until(&mut end, until);
        }
        false
    }

    fn extend(&self, time: Duration) {
        if let Some(end) = &mut *self.end.lock() {
            let now = Instant::now();
            if now < *end {
                *end = (*end).max(now + time);
            }
        }
    }

    fn expired(&self) -> bool {
        self.end.lock().is_none_or(|end| Instant::now() >= end)
    }
}

/// One connection to the page, after its TLS handshake.
pub struct Connection {
    stream: StreamOwned<ServerConnection, TcpStream>,
    context: Arc<TlsContext>,
    deadline: Arc<Deadline>,
}

impl Connection {
    /// The public key (DER) of the certificate that this connection uses.
    pub fn public_key(&self) -> &[u8] {
        &self.context.public_key
    }

    /// Give the handler at least this much more time. An expired connection stays expired.
    pub fn extend(&self, time: Duration) {
        self.deadline.extend(time);
    }

    pub fn expired(&self) -> bool {
        self.deadline.expired()
    }
}

impl Read for Connection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buffer)
    }
}

impl Write for Connection {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.stream.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Serves the pages on the connections of a [`LoopbackHttpsServer`].
pub trait ConnectionHandler: Send + Sync + 'static {
    /// Serve one connection. It closes after the call. Each connection has its own thread.
    fn handle(&self, connection: &mut Connection);

    /// Called every half second, to discard what has expired also when no request arrives.
    fn idle(&self) {}
}

/// Reserved before a connection is accepted, so that no more than [`MAX_CONNECTIONS`] are open.
struct Slot(Arc<Shared>);

impl Drop for Slot {
    fn drop(&mut self) {
        *self.0.active.lock() -= 1;
        self.0.freed.notify_one();
    }
}

struct Shared {
    context: Mutex<Arc<TlsContext>>,
    active: Mutex<usize>,
    freed: Condvar,
    stopped: AtomicBool,
    stop: Event,
}

impl Shared {
    fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// `None` after the stop.
    fn slot(self: &Arc<Self>) -> Option<Slot> {
        let mut active = self.active.lock();
        while *active >= MAX_CONNECTIONS && !self.stopped() {
            self.freed.wait(&mut active);
        }
        if self.stopped() {
            return None;
        }
        *active += 1;
        Some(Slot(self.clone()))
    }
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
            shared: Arc::new(Shared {
                context: Mutex::new(Arc::new(context)),
                active: Mutex::new(0),
                freed: Condvar::new(),
                stopped: AtomicBool::new(false),
                stop: Event::default(),
            }),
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
        let (shared, idle) = (self.shared.clone(), handler.clone());
        self.accepting = Some(
            thread::Builder::new()
                .name("akdbx-web-unlock".to_owned())
                .spawn(move || accept_connections(&listener, &shared, &handler))?,
        );
        let shared = self.shared.clone();
        thread::Builder::new().name("akdbx-web-idle".to_owned()).spawn(move || {
            while !shared.stop.wait(IDLE_INTERVAL) {
                idle.idle();
            }
        })?;
        Ok(())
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
        {
            // The lock keeps the change from falling between a check and the wait of `Shared::slot`.
            let _active = self.shared.active.lock();
            self.shared.stopped.store(true, Ordering::SeqCst);
            self.shared.freed.notify_all();
        }
        self.shared.stop.set();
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
    while let Some(slot) = shared.slot() {
        let tcp = match listener.accept() {
            _ if shared.stopped() => break,
            Ok((tcp, _)) => tcp,
            Err(_) => {
                // Without free file descriptors the next call fails at once too.
                drop(slot);
                shared.stop.wait(Duration::from_millis(50));
                continue;
            }
        };
        let (context, handler) = (shared.context.lock().clone(), handler.clone());
        // Without a thread the connection and its slot are dropped.
        let _ = thread::Builder::new().name("akdbx-web-request".to_owned()).spawn(move || {
            let _slot = slot;
            // An abandoned or expired connection is normal, and an error could hold data of an untrusted peer.
            let _ = serve(tcp, context, &*handler);
        });
    }
}

/// The handshake runs here and not in the accepting thread, so a slow peer holds up only its own slot.
fn serve(tcp: TcpStream, context: Arc<TlsContext>, handler: &dyn ConnectionHandler) -> io::Result<()> {
    /// Ends the watch and the connection, also after a panic.
    struct End(Arc<Deadline>, TcpStream);
    impl Drop for End {
        fn drop(&mut self) {
            self.0.finish();
            let _ = self.1.shutdown(Shutdown::Write);
        }
    }

    let deadline = Arc::new(Deadline {
        end: Mutex::new(Some(Instant::now() + CONNECTION_TIMEOUT)),
        ended: Condvar::new(),
    });
    let _end = End(deadline.clone(), tcp.try_clone()?);
    let (watched, socket) = (deadline.clone(), tcp.try_clone()?);
    thread::Builder::new().name("akdbx-web-deadline".to_owned()).spawn(move || {
        if watched.passed() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    })?;
    tcp.set_read_timeout(Some(REQUEST_IO_TIMEOUT))?;
    tcp.set_write_timeout(Some(REQUEST_IO_TIMEOUT))?;
    let tls = ServerConnection::new(context.config.clone()).map_err(io::Error::other)?;
    let mut stream = StreamOwned::new(tls, tcp);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    let mut connection = Connection { stream, context, deadline };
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::relay::fakes::{Authority, wait_until};
    use crate::testing::private_folder;
    use rustls::ClientConnection;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;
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
        idle: AtomicUsize,
    }

    impl ConnectionHandler for Echo {
        fn handle(&self, connection: &mut Connection) {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            let mut byte = [0];
            if connection.read_exact(&mut byte).is_ok() {
                let _ = connection.write_all(&byte);
            }
            self.waiting.fetch_sub(1, Ordering::SeqCst);
        }

        fn idle(&self) {
            self.idle.fetch_add(1, Ordering::SeqCst);
        }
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
        wait_until("idle call", || echo.idle.load(Ordering::SeqCst) > 0);
        let closed = Arc::new(AtomicBool::new(false));
        let hook = closed.clone();
        server.on_shutdown(move || hook.store(true, Ordering::SeqCst));
        server.shutdown();
        assert!(closed.load(Ordering::SeqCst));
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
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

    #[test]
    fn a_deadline_only_moves_later_and_never_comes_back() {
        let deadline = Arc::new(Deadline {
            end: Mutex::new(Some(Instant::now() + Duration::from_millis(100))),
            ended: Condvar::new(),
        });
        let start = Instant::now();
        let watch = {
            let deadline = deadline.clone();
            thread::spawn(move || (deadline.passed(), start.elapsed()))
        };
        deadline.extend(Duration::from_millis(1));
        deadline.extend(Duration::from_millis(300));
        assert!(!deadline.expired());
        let (passed, waited) = watch.join().unwrap();
        assert!(passed && waited >= Duration::from_millis(300), "{waited:?}");
        deadline.extend(Duration::from_secs(60));
        assert!(deadline.expired());
        let finished =
            Deadline { end: Mutex::new(Some(start + Duration::from_secs(60))), ended: Condvar::new() };
        finished.finish();
        assert!(!finished.passed() && finished.expired());
    }
}
