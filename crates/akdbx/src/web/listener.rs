//! The page server on a Unix socket below a private folder.

use super::connection::{Connection, ConnectionHandler, Deadline, Gate, MAX_CONNECTIONS, REQUEST_IO_TIMEOUT};
use crate::runtime::{
    RuntimeError, RuntimeFolder, absolute, acquire_lifecycle_lock, anchored_socket_path, listener_mode,
    open_runtime_folder, peer_allowed, peer_uid, remove_stale_socket, serves_another_user, socket_identity,
    unlink_socket_if_same,
};
use crate::unix_wait::readable;
use rustix::fs::{AtFlags, Mode, chmodat};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// The longest wait for a connection. The end of the server wakes it earlier.
const ACCEPT_WAIT: Duration = Duration::from_secs(60);

struct UnixConnection {
    stream: UnixStream,
    deadline: Arc<Deadline>,
    peer: Option<u32>,
}

impl Connection for UnixConnection {
    fn extend(&self, time: Duration) {
        self.deadline.extend(time);
    }

    fn expired(&self) -> bool {
        self.deadline.expired()
    }

    fn peer_uid(&self) -> Option<u32> {
        self.peer
    }
}

impl Read for UnixConnection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buffer)
    }
}

impl Write for UnixConnection {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.stream.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// The socket in its folder. A drop removes it, and then ends the lock that keeps a second server away.
struct Socket {
    folder: OwnedFd,
    name: String,
    identity: Option<(u64, u64)>,
    _lifecycle: OwnedFd,
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let Some(identity) = self.identity {
            let _ = unlink_socket_if_same(self.folder.as_fd(), &self.name, identity);
        }
    }
}

/// Serves pages on a Unix socket. It stops when it is dropped.
pub struct UnixPageServer {
    listener: Option<UnixListener>,
    socket: Option<Socket>,
    admit_root: bool,
    gate: Arc<Gate>,
    /// Closing this end wakes the thread that waits for a connection.
    stop: Option<UnixStream>,
    accepting: Option<thread::JoinHandle<()>>,
    on_shutdown: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl UnixPageServer {
    /// Listen on the socket. Connections wait until [`UnixPageServer::start`]. `admit_root`: also when the broker
    /// serves another user, the root account may connect.
    pub(super) fn bind(path: &Path, admit_root: bool) -> Result<Self, RuntimeError> {
        let path = absolute(path)?;
        let (Some(folder), Some(name)) = (path.parent(), path.file_name().and_then(|name| name.to_str()))
        else {
            return Err(RuntimeError::Refused("invalid socket path".to_owned()));
        };
        let access = RuntimeFolder { create: true, listeners: true, ..RuntimeFolder::default() };
        let (folder_path, folder) = open_runtime_folder(folder, access)?;
        let lifecycle = acquire_lifecycle_lock(folder.as_fd(), name)?;
        remove_stale_socket(&folder_path.join(name), folder.as_fd(), name)?;
        let listener = UnixListener::bind(anchored_socket_path(folder.as_fd(), name)?)?;
        let mut socket = Socket { folder, name: name.to_owned(), identity: None, _lifecycle: lifecycle };
        // A second call only sets the length of the queue.
        rustix::net::listen(&listener, MAX_CONNECTIONS as i32).map_err(io::Error::from)?;
        listener.set_nonblocking(true)?;
        socket.identity = Some(socket_identity(socket.folder.as_fd(), name)?);
        let mode = Mode::from_raw_mode(listener_mode() as _);
        chmodat(&socket.folder, name, mode, AtFlags::empty()).map_err(io::Error::from)?;
        Ok(UnixPageServer {
            listener: Some(listener),
            socket: Some(socket),
            admit_root,
            gate: Arc::default(),
            stop: None,
            accepting: None,
            on_shutdown: None,
        })
    }

    /// Run this after the last connection was accepted.
    pub(super) fn on_shutdown(&mut self, close: impl FnOnce() + Send + Sync + 'static) {
        self.on_shutdown = Some(Box::new(close));
    }

    pub(super) fn start(&mut self, name: &str, handler: Arc<dyn ConnectionHandler>) -> io::Result<()> {
        let Some(listener) = self.listener.take() else { return Ok(()) };
        let (stop, stopped) = UnixStream::pair()?;
        let (gate, tended, admit_root) = (self.gate.clone(), handler.clone(), self.admit_root);
        self.accepting = Some(
            thread::Builder::new()
                .name(name.to_owned())
                .spawn(move || accept_connections(&listener, &stopped, &gate, &handler, admit_root))?,
        );
        self.stop = Some(stop);
        self.gate.tend(tended)
    }

    /// Accept no more connections and remove the socket. The open ones finish on their own threads.
    pub fn shutdown(&mut self) {
        self.gate.stop();
        self.stop = None;
        self.listener = None;
        if let Some(thread) = self.accepting.take() {
            let _ = thread.join();
        }
        if let Some(close) = self.on_shutdown.take() {
            close();
        }
        self.socket = None;
    }
}

impl Drop for UnixPageServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn accept_connections(
    listener: &UnixListener,
    stopped: &UnixStream,
    gate: &Arc<Gate>,
    handler: &Arc<dyn ConnectionHandler>,
    admit_root: bool,
) {
    // The place is taken before the connection, so the ones beyond the limit wait in the queue of the socket.
    while let Some(slot) = gate.slot() {
        let stream = loop {
            match readable(&[listener, stopped], ACCEPT_WAIT) {
                _ if gate.stopped() => return,
                Ok(ready) if !ready.contains(&true) => continue,
                Ok(_) => {}
                Err(_) => gate.pause(),
            }
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                // Without a free descriptor the connection stays in the queue: do not spin.
                Err(_) => gate.pause(),
            }
        };
        let handler = handler.clone();
        Gate::serve(slot, move || {
            // An abandoned or expired connection is normal, and an error could hold data of an untrusted peer.
            let _ = serve(stream, &*handler, admit_root);
        });
    }
}

fn serve(stream: UnixStream, handler: &dyn ConnectionHandler, admit_root: bool) -> io::Result<()> {
    /// Ends the connection, also after a panic.
    struct End(UnixStream);
    impl Drop for End {
        fn drop(&mut self) {
            let _ = self.0.shutdown(Shutdown::Write);
        }
    }

    stream.set_nonblocking(false)?;
    let peer = peer_uid(&stream).ok();
    // Any local user can reach the socket of a broker in its own account. Only the user that it serves, its own
    // account and the forwarding process get a byte read.
    let is_admitted = peer.is_some_and(|uid| admit_root && uid == 0 || peer_allowed(uid));
    if serves_another_user() && !is_admitted {
        return Ok(());
    }
    let _end = End(stream.try_clone()?);
    let socket = stream.try_clone()?;
    let watched = Deadline::watch(move || {
        let _ = socket.shutdown(Shutdown::Both);
    })?;
    stream.set_read_timeout(Some(REQUEST_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(REQUEST_IO_TIMEOUT))?;
    handler.handle(&mut UnixConnection { stream, deadline: watched.0.clone(), peer });
    Ok(())
}
