//! A TLS connection that one thread reads while others write.
//!
//! No thread waits for the network while it holds the TLS state, so an idle read never blocks a write.

use super::folder::os_error_name;
use parking_lot::Mutex;
use rustls::crypto::CryptoProvider;
use rustls::crypto::ring::kx_group;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, Connection, RootCertStore};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How much one read takes from the network. The TLS state accepts this much at once.
const NETWORK_READ: usize = 4096;
/// The content of one TLS record.
const RECORD: usize = 16 * 1024;

#[derive(Debug)]
pub enum NetError {
    /// The host name has no address.
    Resolve,
    TimedOut,
    /// The peer closed the connection during the handshake.
    HandshakeEnded,
    Tls(rustls::Error),
    Io(io::Error),
}

impl NetError {
    /// The stable name that logs and messages show. The details stay out of them.
    pub fn name(&self) -> &'static str {
        match self {
            NetError::Resolve => "gaierror",
            NetError::TimedOut => "TimeoutError",
            NetError::HandshakeEnded => "SSLEOFError",
            NetError::Tls(rustls::Error::InvalidCertificate(_)) => "SSLCertVerificationError",
            NetError::Tls(_) => "SSLError",
            NetError::Io(error) => os_error_name(error),
        }
    }
}

impl From<io::Error> for NetError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => NetError::TimedOut,
            _ => NetError::Io(error),
        }
    }
}

impl From<rustls::Error> for NetError {
    fn from(error: rustls::Error) -> Self {
        NetError::Tls(error)
    }
}

/// TLS 1.2 or newer with the certificates that this computer trusts.
pub fn system_client_config() -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    client_config(roots)
}

/// The cryptography of every TLS connection of the broker. X25519 comes first: it is the fastest, and
/// nearly every peer sends its share for it, so that no second round trip is needed.
#[allow(deprecated)] // The replacement needs another cryptography library.
pub(crate) fn crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    Arc::new(provider)
}

pub fn client_config(roots: RootCertStore) -> ClientConfig {
    ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("the provider supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// Connect to the first address of the host that answers.
pub fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, NetError> {
    let mut last = NetError::Resolve;
    for address in (host, port).to_socket_addrs().map_err(|_| NetError::Resolve)? {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(tcp) => return Ok(tcp),
            Err(error) => last = error.into(),
        }
    }
    Err(last)
}

/// Bytes from the network that the TLS state has not taken yet.
struct Incoming {
    data: [u8; NETWORK_READ],
    start: usize,
    end: usize,
}

pub struct TlsSocket {
    tcp: TcpStream,
    tls: Mutex<Connection>,
    /// Held for one whole write, so that the records of two writers do not mix. Taken before `tls`.
    writing: Mutex<()>,
    /// Held by the one reader. Taken before `tls`.
    incoming: Mutex<Incoming>,
    timeout: Mutex<Duration>,
}

impl TlsSocket {
    /// A connection whose certificate is valid for `name`.
    pub fn connect(
        tcp: TcpStream,
        config: Arc<ClientConfig>,
        name: &str,
        timeout: Duration,
    ) -> Result<Self, NetError> {
        let name = ServerName::try_from(name.to_owned())
            .map_err(|_| NetError::Tls(rustls::Error::General("invalid server name".into())))?;
        Self::handshake(tcp, ClientConnection::new(config, name)?.into(), timeout)
    }

    pub fn handshake(tcp: TcpStream, tls: Connection, timeout: Duration) -> Result<Self, NetError> {
        let _ = tcp.set_nodelay(true);
        let socket = TlsSocket {
            tcp,
            tls: Mutex::new(tls),
            writing: Mutex::new(()),
            incoming: Mutex::new(Incoming { data: [0; NETWORK_READ], start: 0, end: 0 }),
            timeout: Mutex::new(timeout),
        };
        socket.tcp.set_write_timeout(Some(timeout))?;
        let deadline = Instant::now() + timeout;
        loop {
            socket.flush()?;
            if !socket.tls.lock().is_handshaking() {
                return Ok(socket);
            }
            if !socket.fill(deadline)? {
                return Err(NetError::HandshakeEnded);
            }
        }
    }

    /// The longest wait of one read or write.
    pub fn set_timeout(&self, timeout: Duration) -> Result<(), NetError> {
        *self.timeout.lock() = timeout;
        Ok(self.tcp.set_write_timeout(Some(timeout))?)
    }

    /// Some content, or 0 at the end. The deadline covers the whole call, however many records arrive in it.
    pub fn recv(&self, buffer: &mut [u8]) -> Result<usize, NetError> {
        let deadline = Instant::now() + *self.timeout.lock();
        loop {
            match self.tls.lock().reader().read(buffer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                // Many peers close the connection without the TLS notice.
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                result => return Ok(result?),
            }
            self.fill(deadline)?;
        }
    }

    /// Take the next bytes from the network. False at the end of the connection.
    fn fill(&self, deadline: Instant) -> Result<bool, NetError> {
        let mut incoming = self.incoming.lock();
        let Incoming { data, start, end } = &mut *incoming;
        while start == end {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(NetError::TimedOut);
            }
            self.tcp.set_read_timeout(Some(left))?;
            match (&self.tcp).read(data) {
                Ok(count) => {
                    (*start, *end) = (0, count);
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        let ended = start == end;
        let mut tls = self.tls.lock();
        *start += tls.read_tls(&mut &data[*start..*end])?;
        let result = tls.process_new_packets().map(|_| ());
        let answer = tls.wants_write() && !tls.is_handshaking();
        drop(tls);
        // A key update wants an answer before the next content. A writer that is active now, or the next one,
        // sends it, so the reader never waits for a peer that does not read.
        if answer && let Some(guard) = self.writing.try_lock() {
            self.send_records(&guard)?;
        }
        if result.is_err() {
            let _ = self.flush();
        }
        result?;
        Ok(!ended)
    }

    fn send_records(&self, _writing: &parking_lot::MutexGuard<'_, ()>) -> Result<(), NetError> {
        let mut records = Vec::new();
        {
            let mut tls = self.tls.lock();
            while tls.wants_write() {
                tls.write_tls(&mut records)?;
            }
        }
        Ok((&self.tcp).write_all(&records)?)
    }

    fn flush(&self) -> Result<(), NetError> {
        self.send_records(&self.writing.lock())
    }

    pub fn send(&self, data: &[u8]) -> Result<(), NetError> {
        let guard = self.writing.lock();
        for part in data.chunks(RECORD) {
            self.tls.lock().writer().write_all(part)?;
            self.send_records(&guard)?;
        }
        Ok(())
    }

    /// End the connection now and wake each thread that waits on it.
    pub fn abort(&self) {
        let _ = self.tcp.shutdown(Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::super::fakes::Authority;
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn pair(timeout: Duration) -> (Arc<TlsSocket>, TlsSocket) {
        let authority = Authority::new("socket test");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = authority.server_config("relay.example.test");
        let port = listener.local_addr().unwrap().port();
        let client = {
            let config = authority.client_config();
            thread::spawn(move || {
                let tcp = connect("127.0.0.1", port, timeout).unwrap();
                TlsSocket::connect(tcp, config, "relay.example.test", timeout).unwrap()
            })
        };
        let tcp = listener.accept().unwrap().0;
        let server = rustls::ServerConnection::new(server).unwrap().into();
        let server = TlsSocket::handshake(tcp, server, Duration::from_secs(5)).unwrap();
        (Arc::new(client.join().unwrap()), server)
    }

    #[test]
    fn a_waiting_read_does_not_hold_up_a_write() {
        let (near, far) = pair(Duration::from_secs(5));
        let reader = {
            let near = near.clone();
            thread::spawn(move || {
                let mut data = [0; 8];
                let count = near.recv(&mut data).unwrap();
                data[..count].to_vec()
            })
        };
        thread::sleep(Duration::from_millis(50));
        let start = Instant::now();
        near.send(b"reply").unwrap();
        let mut data = [0; 8];
        assert_eq!(far.recv(&mut data).unwrap(), 5);
        assert!(start.elapsed() < Duration::from_secs(1));
        far.send(b"x").unwrap();
        assert_eq!(reader.join().unwrap(), b"x");
    }

    #[test]
    fn large_content_passes_both_ways_at_once() {
        let (near, far) = pair(Duration::from_secs(10));
        let far = Arc::new(far);
        let content: Vec<u8> = (0..2_000_000u32).map(|n| (n % 251) as u8).collect();
        let exchange = |socket: Arc<TlsSocket>, content: Vec<u8>| {
            let writer = {
                let (socket, content) = (socket.clone(), content.clone());
                thread::spawn(move || socket.send(&content).unwrap())
            };
            thread::spawn(move || {
                let (mut found, mut data) = (Vec::new(), vec![0; 50_000]);
                while found.len() < content.len() {
                    let count = socket.recv(&mut data).unwrap();
                    assert!(count > 0);
                    found.extend_from_slice(&data[..count]);
                }
                writer.join().unwrap();
                assert!(found == content);
            })
        };
        let threads = [exchange(near, content.clone()), exchange(far, content)];
        for thread in threads {
            thread.join().unwrap();
        }
    }

    #[test]
    fn a_slow_record_does_not_restart_the_deadline() {
        let (near, far) = pair(Duration::from_millis(300));
        let record = {
            let mut tls = far.tls.lock();
            tls.writer().write_all(&[7; 64]).unwrap();
            let mut record = Vec::new();
            tls.write_tls(&mut record).unwrap();
            record
        };
        let sender = thread::spawn(move || {
            for byte in record {
                thread::sleep(Duration::from_millis(50));
                if (&far.tcp).write_all(&[byte]).is_err() {
                    break;
                }
            }
        });
        let start = Instant::now();
        assert!(matches!(near.recv(&mut [0; 8]), Err(NetError::TimedOut)));
        assert!(start.elapsed() < Duration::from_millis(600));
        near.abort();
        sender.join().unwrap();
    }

    #[test]
    fn an_abort_wakes_a_reader_and_a_writer() {
        #[cfg(windows)]
        if crate::testing::is_wine() {
            return;
        }
        let (near, far) = pair(Duration::from_secs(60));
        let reader = {
            let near = near.clone();
            thread::spawn(move || near.recv(&mut [0; 8]))
        };
        let writer = {
            let near = near.clone();
            // The peer does not read: the network buffers fill up.
            thread::spawn(move || near.send(&vec![0; 64 << 20]))
        };
        thread::sleep(Duration::from_millis(300));
        assert!(!writer.is_finished());
        let start = Instant::now();
        near.abort();
        assert!(matches!(reader.join().unwrap(), Ok(0) | Err(_)));
        assert!(writer.join().unwrap().is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(far);
    }

    #[test]
    fn another_authority_or_name_is_refused() {
        let (trusted, other) = (Authority::new("trusted"), Authority::new("other"));
        for (server, name) in [(&other, "relay.example.test"), (&trusted, "other.example.test")] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let config = server.server_config("relay.example.test");
            let server = thread::spawn(move || {
                let tls = rustls::ServerConnection::new(config).unwrap().into();
                TlsSocket::handshake(listener.accept().unwrap().0, tls, Duration::from_secs(5)).is_err()
            });
            let tcp = connect("127.0.0.1", port, Duration::from_secs(5)).unwrap();
            let result = TlsSocket::connect(tcp, trusted.client_config(), name, Duration::from_secs(5));
            assert_eq!(result.err().unwrap().name(), "SSLCertVerificationError");
            assert!(server.join().unwrap());
        }
    }
}
