//! The relay as a program of its own, on this computer and with a temporary state.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const HOST: &str = "relay.akdbx.link";
const LONG: Duration = Duration::from_secs(20);

pub fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < LONG, "still waiting: {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// A port of 127.0.0.1 that is free. It is below the range that systems use for outgoing connections, and each
/// process looks from another place.
pub fn free_port() -> u16 {
    static CALLS: AtomicU32 = AtomicU32::new(0);
    let calls = CALLS.fetch_add(1, Ordering::Relaxed);
    let first = std::process::id().wrapping_mul(7).wrapping_add(calls);
    let mut ports = (0..10_000).map(|step| 20_000 + (first.wrapping_add(step) % 10_000) as u16);
    ports.find(|port| TcpListener::bind(("127.0.0.1", *port)).is_ok()).unwrap()
}

pub fn command(settings: &[(&str, &str)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_akdbx-relay"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("AKDBX_RELAY_") {
            command.env_remove(name);
        }
    }
    command.envs(settings.iter().map(|(name, value)| (format!("AKDBX_RELAY_{name}"), value)));
    command
}

pub struct Program {
    child: Child,
    log: Arc<Mutex<String>>,
    /// Collects the log until the program has ended.
    reader: Option<thread::JoinHandle<()>>,
}

impl Program {
    /// Start a relay whose state is in the folder.
    pub fn start(folder: &Path, port: u16, settings: &[(&str, &str)]) -> Self {
        let path = |name: &str| folder.join(name).to_str().unwrap().to_owned();
        let (port, state, account) = (port.to_string(), path("relay.sqlite3"), path("acme-account.pem"));
        let mut all = vec![
            ("PUBLIC_HOSTS", "127.0.0.1"),
            ("PUBLIC_PORT", port.as_str()),
            ("ADVERTISED_PORT", port.as_str()),
            ("HEALTH_HOST", ""),
            ("STATE_PATH", state.as_str()),
            ("ACME_ACCOUNT_KEY_FILE", account.as_str()),
            ("DNS_PROPAGATION_SECONDS", "0"),
            ("LOG_LEVEL", "DEBUG"),
        ];
        all.extend_from_slice(settings);
        let mut child = command(&all).stderr(Stdio::piped()).spawn().unwrap();
        let log = Arc::new(Mutex::new(String::new()));
        let (lines, written) = (BufReader::new(child.stderr.take().unwrap()).lines(), log.clone());
        let reader = thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                *written.lock().unwrap() += &(line + "\n");
            }
        });
        let mut program = Program { child, log, reader: Some(reader) };
        wait_until("the start of the relay", || {
            assert_eq!(program.child.try_wait().unwrap(), None, "{}", program.log());
            program.log().contains(" listening: ")
        });
        program
    }

    pub fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    /// Ask the relay to end, and wait for it.
    #[cfg(unix)]
    pub fn stop(mut self, signal: rustix::process::Signal) -> (std::process::ExitStatus, String) {
        let id = rustix::process::Pid::from_child(&self.child);
        rustix::process::kill_process(id, signal).unwrap();
        let status = self.child.wait().unwrap();
        self.reader.take().unwrap().join().unwrap();
        (status, self.log())
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A TLS connection to a name on the port.
pub fn connect(
    port: u16,
    name: &str,
    tls: Arc<rustls::ClientConfig>,
) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    let tcp = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
    tcp.set_read_timeout(Some(LONG)).unwrap();
    let name = name.to_owned().try_into().unwrap();
    rustls::StreamOwned::new(rustls::ClientConnection::new(tls, name).unwrap(), tcp)
}

/// Send and read until the other side closes.
pub fn exchange(mut stream: impl Read + Write, data: &[u8]) -> std::io::Result<Vec<u8>> {
    stream.write_all(data)?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer)?;
    Ok(answer)
}
