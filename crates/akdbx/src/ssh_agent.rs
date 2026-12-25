//! The broker's ssh-agent endpoint: SSH clients and Git sign with vault keys.
//!
//! It speaks the ssh-agent protocol (draft-ietf-sshm-ssh-agent) on a private Unix socket beside the broker's
//! socket. It answers only two requests: list keys and sign. A client cannot add, remove or lock keys: the
//! vault decides which keys exist, and the broker's lock decides when they are usable. While the vault is
//! locked, the agent lists no keys and signs nothing.
//!
//! The private keys stay in the broker. Like any ssh-agent, the endpoint signs for every process of the same
//! user that can reach it. The socket and its folder are private to that user, and each peer's user is checked.

use crate::broker::Broker;
use crate::json::{Value, json};
use crate::ssh_keys::wire::{Reader, put, strings};
use crate::threads;
use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

pub const PROTOCOL: i64 = 1;
pub const MAX_MESSAGE: usize = 256 * 1024;
const MAX_CONNECTIONS: usize = 16;
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;

/// A socket path on macOS has little room, so the name is short there.
const SOCKET_NAME: &str = if cfg!(target_os = "macos") { "ssh" } else { "akdbx-ssh.sock" };

/// The agent endpoint beside the broker's socket; on Windows a pipe with the name of the broker's and an ending.
pub fn default_endpoint(broker_socket: &Path) -> PathBuf {
    if cfg!(windows) {
        let pipe = crate::windows::names::agent_pipe(broker_socket.to_str().unwrap_or_default());
        // A name that is no broker pipe is refused when the agent starts.
        return pipe.map_or_else(|_| broker_socket.to_owned(), PathBuf::from);
    }
    broker_socket.with_file_name(SOCKET_NAME)
}

pub fn capabilities(endpoint: Option<&OsStr>) -> Value {
    let mut answer = json!({"ssh_agent_protocol": PROTOCOL, "ssh_agent": endpoint.is_some()});
    if let Some(endpoint) = endpoint {
        answer["ssh_auth_sock"] = json!(endpoint.to_string_lossy());
    }
    answer
}

fn reply(kind: u8, body: &[u8]) -> Vec<u8> {
    strings(&[&[&[kind], body].concat()])
}

fn identities(broker: &Broker) -> Option<Vec<u8>> {
    // A locked vault has no keys, but keys that cannot be read are a failure. A list is no use of the vault.
    let keys = broker.use_vault(false, || Some(broker.ssh.identities(broker)));
    let keys = keys.unwrap_or(Ok(Vec::new())).ok()?;
    let mut body = (keys.len() as u32).to_be_bytes().to_vec();
    for (blob, comment) in keys {
        put(&mut body, &blob);
        put(&mut body, comment.as_bytes());
    }
    Some(reply(IDENTITIES_ANSWER, &body))
}

fn signature(broker: &Broker, request: &[u8]) -> Option<Vec<u8>> {
    let mut request = Reader(request);
    let (blob, data, flags) = (request.string()?, request.string()?, request.number()?);
    if !request.is_empty() {
        return None;
    }
    let signature = broker.use_vault(true, || broker.ssh.sign(broker, blob, data, flags).ok().flatten())?;
    Some(reply(SIGN_RESPONSE, &strings(&[&signature])))
}

/// The reply to one message, with its length. Every refusal is the protocol's plain failure.
pub fn answer(broker: &Broker, message: &[u8]) -> Vec<u8> {
    let answer = match message.split_first() {
        Some((&REQUEST_IDENTITIES, [])) => identities(broker),
        Some((&SIGN_REQUEST, request)) => signature(broker, request),
        _ => None,
    };
    answer.unwrap_or_else(|| reply(FAILURE, b""))
}

/// The endpoint did not start.
#[derive(Debug)]
pub struct AgentError(pub Option<String>);

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SSH agent endpoint did not start")?;
        match &self.0 {
            Some(cause) => write!(f, ": {cause}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for AgentError {}

/// The end of a connection's slot, also when its thread panics.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(used: &Arc<AtomicUsize>) -> Option<Slot> {
        let slot = Slot(used.clone());
        // The guard returns the slot also when there was none.
        (used.fetch_add(1, Ordering::SeqCst) < MAX_CONNECTIONS).then_some(slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Answer the requests of one client until it closes the connection or is idle for too long.
fn converse(mut connection: impl Read + Write, broker: &Broker, stopped: &AtomicBool) -> io::Result<()> {
    while !stopped.load(Ordering::SeqCst) {
        let mut length = [0; 4];
        connection.read_exact(&mut length)?;
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 || length > MAX_MESSAGE {
            break;
        }
        let mut message = vec![0; length];
        connection.read_exact(&mut message)?;
        // A client can stay for minutes after a signature.
        let Ok(reply) = threads::cleared(|| answer(broker, &message)) else { break };
        connection.write_all(&reply)?;
    }
    Ok(())
}

/// Serve a client on another thread. Beyond the limit the connection closes.
fn start_client(
    connection: impl Read + Write + Send + 'static,
    broker: &Arc<Broker>,
    stopped: &Arc<AtomicBool>,
    used: &Arc<AtomicUsize>,
) {
    let Some(slot) = Slot::take(used) else { return };
    let (broker, stopped) = (broker.clone(), stopped.clone());
    let run = move || {
        let _slot = slot;
        // The end of a connection is no error of the agent.
        let _ = converse(connection, &broker, &stopped);
    };
    // Without a thread the closure ends here: it closes the connection and frees the slot.
    let _ = threads::start(run);
}

#[cfg(unix)]
const START_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg(unix)]
pub use server::AgentServer;

#[cfg(unix)]
mod server {
    use super::*;
    use crate::runtime::{
        RuntimeError, RuntimeFolder, absolute, acquire_lifecycle_lock, anchored_socket_path, listener_mode,
        open_runtime_folder, peer_allowed, peer_uid, remove_stale_socket, socket_identity,
        unlink_socket_if_same,
    };
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::fs::{AtFlags, Mode, chmodat};
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::mpsc::SyncSender;

    /// The listening socket with its folder and its lock. The end of it removes the socket.
    struct Endpoint {
        listener: UnixListener,
        folder: OwnedFd,
        name: String,
        identity: (u64, u64),
        _lock: OwnedFd,
    }

    impl Endpoint {
        fn open(endpoint: &Path) -> Result<Endpoint, RuntimeError> {
            let path = absolute(endpoint)?;
            let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
            let name = path.file_name().and_then(OsStr::to_str).ok_or_else(invalid)?.to_owned();
            let parent = path.parent().ok_or_else(invalid)?;
            let how = RuntimeFolder { create: true, listeners: true, ..Default::default() };
            let (folder_path, folder) = open_runtime_folder(parent, how)?;
            let lock = acquire_lifecycle_lock(folder.as_fd(), &name)?;
            remove_stale_socket(&folder_path.join(&name), folder.as_fd(), &name)?;
            let listener = UnixListener::bind(anchored_socket_path(folder.as_fd(), &name)?)?;
            let identity = socket_identity(folder.as_fd(), &name)?;
            let endpoint = Endpoint { listener, folder, name, identity, _lock: lock };
            let mode = Mode::from_raw_mode(listener_mode() as _);
            chmodat(&endpoint.folder, &endpoint.name, mode, AtFlags::empty())?;
            endpoint.listener.set_nonblocking(true)?;
            Ok(endpoint)
        }
    }

    impl Drop for Endpoint {
        fn drop(&mut self) {
            let _ = unlink_socket_if_same(self.folder.as_fd(), &self.name, self.identity);
        }
    }

    fn accept(endpoint: &Endpoint, broker: &Arc<Broker>, stopped: &Arc<AtomicBool>, used: &Arc<AtomicUsize>) {
        let Ok((connection, _)) = endpoint.listener.accept() else {
            // A client that left already, or no free descriptor: give the system a moment.
            return thread::sleep(Duration::from_millis(50));
        };
        if !peer_uid(&connection).is_ok_and(peer_allowed) || connection.set_nonblocking(false).is_err() {
            return;
        }
        if connection.set_read_timeout(Some(IDLE_TIMEOUT)).is_ok()
            && connection.set_write_timeout(Some(IDLE_TIMEOUT)).is_ok()
        {
            start_client(connection, broker, stopped, used);
        }
    }

    /// Runs the agent endpoint on a thread until [`AgentServer::stop`].
    pub struct AgentServer {
        stopped: Arc<AtomicBool>,
        /// Closing it wakes the thread.
        wake: Option<UnixStream>,
        done: Receiver<()>,
    }

    impl AgentServer {
        pub fn start(endpoint: &Path, broker: Arc<Broker>) -> Result<AgentServer, AgentError> {
            let failed = |error: io::Error| AgentError(Some(error.to_string()));
            let (wake, woken) = UnixStream::pair().map_err(failed)?;
            let stopped = Arc::new(AtomicBool::new(false));
            let (ready, started) = mpsc::sync_channel(1);
            let (ended, done) = mpsc::sync_channel::<()>(1);
            let (path, stop) = (endpoint.to_owned(), stopped.clone());
            thread::Builder::new()
                .name("akdbx-ssh-agent".into())
                .spawn(move || run(&path, &broker, &stop, &woken, &ready, ended))
                .map_err(failed)?;
            let mut server = AgentServer { stopped, wake: Some(wake), done };
            match started.recv_timeout(START_TIMEOUT) {
                Ok(Ok(())) => Ok(server),
                Ok(Err(error)) => Err(AgentError(Some(error.to_string()))),
                Err(_) => {
                    server.stop();
                    Err(AgentError(None))
                }
            }
        }

        /// Close the endpoint. A client that is connected gets at most the reply to its present request.
        pub fn stop(&mut self) {
            self.stopped.store(true, Ordering::SeqCst);
            if self.wake.take().is_some() {
                // The thread sends nothing: its end closes the channel.
                let _ = self.done.recv_timeout(STOP_TIMEOUT);
            }
        }
    }

    impl Drop for AgentServer {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn run(
        path: &Path,
        broker: &Arc<Broker>,
        stopped: &Arc<AtomicBool>,
        woken: &UnixStream,
        ready: &SyncSender<Result<(), RuntimeError>>,
        _ended: SyncSender<()>,
    ) {
        let endpoint = match Endpoint::open(path) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                let _ = ready.send(Err(error));
                return;
            }
        };
        let _ = ready.send(Ok(()));
        let used = Arc::new(AtomicUsize::new(0));
        while !stopped.load(Ordering::SeqCst) {
            let mut events =
                [PollFd::new(&endpoint.listener, PollFlags::IN), PollFd::new(woken, PollFlags::IN)];
            // The timeout only guards against a wake that got lost.
            let _ = poll(&mut events, Some(&Timespec { tv_sec: 60, tv_nsec: 0 }));
            if !events[0].revents().is_empty() && !stopped.load(Ordering::SeqCst) {
                accept(&endpoint, broker, stopped, &used);
            }
        }
    }
}

#[cfg(windows)]
pub use pipe_server::AgentServer;

#[cfg(windows)]
mod pipe_server {
    use super::*;
    use crate::runtime::client_sid;
    use crate::windows::handle::Event;
    use crate::windows::names::pipe_name;
    use crate::windows::pipe::Listener;
    use crate::windows::rules::AGENT_CLIENT_ACCESS;

    /// Runs the agent endpoint on a thread until [`AgentServer::stop`].
    pub struct AgentServer {
        stopped: Arc<AtomicBool>,
        /// Ends the wait for a client.
        stop: Arc<Event>,
        done: Receiver<()>,
        running: bool,
    }

    impl AgentServer {
        pub fn start(endpoint: &Path, broker: Arc<Broker>) -> Result<AgentServer, AgentError> {
            let failed = |error: io::Error| AgentError(Some(error.to_string()));
            let name = pipe_name(endpoint.to_str().unwrap_or_default())
                .map_err(|message| AgentError(Some(message.to_owned())))?;
            // The desktop user of a broker in its own account gets the rights that an SSH client asks for.
            let listener = Listener::with(name, client_sid(), AGENT_CLIENT_ACCESS).map_err(failed)?;
            let stop = Arc::new(Event::new().map_err(failed)?);
            let stopped = Arc::new(AtomicBool::new(false));
            let (ended, done) = mpsc::sync_channel::<()>(1);
            let server = AgentServer { stopped: stopped.clone(), stop: stop.clone(), done, running: true };
            let run = move || {
                let _ended = ended;
                let used = Arc::new(AtomicUsize::new(0));
                let _ = listener.accept(Some(&stop), |connection| {
                    connection.set_timeout(Some(IDLE_TIMEOUT));
                    start_client(connection, &broker, &stopped, &used);
                });
            };
            thread::Builder::new().name("akdbx-ssh-agent".into()).spawn(run).map_err(failed)?;
            Ok(server)
        }

        /// Close the endpoint. A client that is connected gets at most the reply to its present request.
        pub fn stop(&mut self) {
            self.stopped.store(true, Ordering::SeqCst);
            self.stop.set();
            if std::mem::take(&mut self.running) {
                // The thread sends nothing: its end closes the channel.
                let _ = self.done.recv_timeout(STOP_TIMEOUT);
            }
        }
    }

    impl Drop for AgentServer {
        fn drop(&mut self) {
            self.stop();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::testing::{Bench, is_wine};
        use crate::windows::pipe::connect;
        use std::io::{Read, Write};

        #[test]
        fn the_pipe_offers_the_keys_until_it_stops() {
            let test = Bench::with(crate::ssh_keys::tests::vault_with_keys);
            let name = format!(r"\\.\pipe\akdbx-test-{}", crate::random::hex(16));
            let mut server = AgentServer::start(Path::new(&name), test.broker.clone()).unwrap();
            assert!(is_wine() || AgentServer::start(Path::new(&name), test.broker.clone()).is_err());
            let mut client = connect(&name, None).unwrap();
            for _ in 0..2 {
                client.write_all(&[0, 0, 0, 1, REQUEST_IDENTITIES]).unwrap();
                let mut size = [0; 4];
                client.read_exact(&mut size).unwrap();
                let mut reply = vec![0; u32::from_be_bytes(size) as usize];
                client.read_exact(&mut reply).unwrap();
                assert_eq!(reply[..5], [IDENTITIES_ANSWER, 0, 0, 0, 3]);
            }
            server.stop();
            assert!(connect(&name, None).is_err());
        }
    }
}

#[cfg(all(test, unix))]
mod tests;
