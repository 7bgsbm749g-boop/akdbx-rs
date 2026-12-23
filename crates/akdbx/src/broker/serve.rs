//! The broker's local socket: one request and one answer for each connection.

use super::Broker;
use crate::devtools_handoff::{self, PassedDevTools};
use crate::extension_route::SocketHost;
use crate::json::{Object, Value, refused};
use crate::lock_watch;
use crate::protocol::{ProtocolError, receive_message, receive_message_with_fds, send_message};
use crate::runtime::{
    RuntimeError, RuntimeFolder, acquire_lifecycle_lock, anchored_socket_path, listener_mode,
    open_runtime_folder, peer_allowed, peer_uid, remove_stale_socket, serves_another_user, socket_identity,
    unlink_socket_if_same,
};
use parking_lot::{Condvar, Mutex};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{AtFlags, Mode, chmodat};
use rustix::io::Errno;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_WORKERS: usize = 16;

/// A request brings at most one browser connection.
const MAX_PASSED: usize = 1;

fn has_action(request: &Object, action: &str) -> bool {
    request.get("action").is_some_and(|found| found == action)
}

fn connection_error() -> Value {
    refused("request failed")
}

/// Wait until something can be read from one of these, or the time is over. Return which one it is.
fn wait_readable(sources: &[BorrowedFd<'_>], timeout: Option<Duration>) -> Result<Option<usize>, Errno> {
    let timeout = timeout.and_then(|timeout| Timespec::try_from(timeout).ok());
    loop {
        let mut watched: Vec<_> =
            sources.iter().map(|source| PollFd::from_borrowed_fd(*source, PollFlags::IN)).collect();
        match poll(&mut watched, timeout.as_ref()) {
            Err(Errno::INTR) => {}
            Err(error) => return Err(error),
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(watched.iter().position(|source| !source.revents().is_empty())),
        }
    }
}

/// Whether the caller still waits. After its one request, anything to read is the end of the stream or more
/// bytes than the protocol allows, and neither may start a delivery.
fn is_waiting(connection: &UnixStream) -> bool {
    matches!(wait_readable(&[connection.as_fd()], Some(Duration::ZERO)), Ok(None))
}

/// Read one request, with the browser connection that the desktop user of a broker in its own account may pass.
fn receive(
    connection: &mut UnixStream,
    takes_connection: bool,
    default_route: &str,
) -> Option<(Object, Option<PassedDevTools>)> {
    let deadline = Some(Instant::now() + CONNECTION_TIMEOUT);
    if !takes_connection {
        return Some((receive_message(connection, deadline).ok()?, None));
    }
    let (request, mut sockets) = receive_message_with_fds(connection, deadline, MAX_PASSED).ok()?;
    devtools_handoff::accept(request, &mut sockets, default_route).ok()
}

/// Answer one connection. A failure here never stops the listener.
fn answer(mut connection: UnixStream, broker: &Arc<Broker>) {
    // Any local user can reach the socket of a broker in its own account. Only the user that it serves and
    // its own account get a byte read.
    let mut takes_connection = false;
    if cfg!(target_os = "macos") || serves_another_user() {
        let Some(peer) = peer_uid(&connection).ok().filter(|uid| peer_allowed(*uid)) else { return };
        takes_connection = devtools_handoff::accepts_from(peer);
    }
    if connection.set_read_timeout(Some(CONNECTION_TIMEOUT)).is_err()
        || connection.set_write_timeout(Some(CONNECTION_TIMEOUT)).is_err()
    {
        return;
    }
    let response = match receive(&mut connection, takes_connection, broker.default_route()) {
        None => connection_error(),
        // The host of a browser extension keeps its connection, and the route sends its own answers.
        Some((request, None)) if has_action(&request, "extension-attach") => {
            if let Ok(connection) = SocketHost::new(connection) {
                broker.extension.attach(broker, Box::new(connection), &request);
            }
            return;
        }
        // The desktop user's session reports its screen locks over one long connection.
        Some((request, None)) if has_action(&request, lock_watch::ACTION) => {
            return lock_watch::serve(&mut connection, &request, &**broker);
        }
        Some((request, devtools)) => {
            let ready = || is_waiting(&connection);
            let serve = || devtools_handoff::offer(devtools, || broker.dispatch(&request, Some(&ready)));
            catch_unwind(AssertUnwindSafe(serve)).unwrap_or_else(|_| connection_error())
        }
    };
    if let Err(ProtocolError::Refused(_)) = send_message(&mut connection, &response) {
        let _ = send_message(&mut connection, &connection_error());
    }
}

/// The running connections.
#[derive(Default)]
struct Workers {
    count: Mutex<usize>,
    ended: Condvar,
}

/// One place among the workers, free again when the worker ends in any way.
struct Place(Arc<Workers>);

impl Workers {
    fn enter(self: &Arc<Self>) -> Option<Place> {
        let mut count = self.count.lock();
        (*count < MAX_WORKERS).then(|| {
            *count += 1;
            Place(self.clone())
        })
    }

    /// Let the running connections end, for a limited time.
    fn wait(&self) {
        let deadline = Instant::now() + CONNECTION_TIMEOUT + Duration::from_millis(200);
        let mut count = self.count.lock();
        while *count > 0 && !self.ended.wait_until(&mut count, deadline).timed_out() {}
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        *self.0.count.lock() -= 1;
        self.0.ended.notify_all();
    }
}

/// Listen on a socket below a private folder until `stop` can be read or its other end closes.
pub fn serve(path: &Path, broker: &Arc<Broker>, stop: Option<BorrowedFd<'_>>) -> Result<(), RuntimeError> {
    let path = crate::runtime::absolute(path)?;
    let (Some(folder), Some(name)) = (path.parent(), path.file_name().and_then(|name| name.to_str())) else {
        return Err(RuntimeError::Refused("invalid socket path".to_owned()));
    };
    let access = RuntimeFolder { create: true, listeners: true, ..RuntimeFolder::default() };
    let (folder_path, folder) = open_runtime_folder(folder, access)?;
    let folder = folder.as_fd();
    // Held until this function returns: a second broker cannot take the socket meanwhile.
    let _lifecycle = acquire_lifecycle_lock(folder, name)?;
    remove_stale_socket(&folder_path.join(name), folder, name)?;
    let listener = UnixListener::bind(anchored_socket_path(folder, name)?)?;
    let identity = socket_identity(folder, name)?;
    let workers = Arc::new(Workers::default());
    let result = chmodat(folder, name, Mode::from_raw_mode(listener_mode() as _), AtFlags::empty())
        .map_err(RuntimeError::from)
        .and_then(|()| {
            broker.resume_notifications();
            accept_all(&listener, broker, stop, &workers)
        });
    drop(listener);
    // A connection of a browser extension has no end of its own.
    broker.extension.close();
    broker.native.close();
    broker.close_notifications();
    workers.wait();
    unlink_socket_if_same(folder, name, identity)?;
    result
}

fn accept_all(
    listener: &UnixListener,
    broker: &Arc<Broker>,
    stop: Option<BorrowedFd<'_>>,
    workers: &Arc<Workers>,
) -> Result<(), RuntimeError> {
    // A connection can end between the wait and the accept, so the accept itself must not wait.
    listener.set_nonblocking(true)?;
    let sources: Vec<BorrowedFd> = std::iter::once(listener.as_fd()).chain(stop).collect();
    loop {
        if wait_readable(&sources, None)? == Some(1) {
            return Ok(());
        }
        let Ok((connection, _)) = listener.accept() else {
            // Without a free descriptor the connection stays in the queue: do not spin.
            if stop.is_some_and(|stop| wait_readable(&[stop], Some(Duration::from_millis(20))) == Ok(Some(0)))
            {
                return Ok(());
            }
            continue;
        };
        // Beyond the limit a connection is closed without an answer.
        let Some(place) = workers.enter() else { continue };
        if connection.set_nonblocking(false).is_err() {
            continue;
        }
        let broker = broker.clone();
        let work = move || {
            let _place = place;
            answer(connection, &broker);
        };
        // A thread that cannot start drops the connection and its place.
        let _ = std::thread::Builder::new().name("request".to_owned()).spawn(work);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::Clock;
    use crate::json::json;
    use crate::testing::private_folder;
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    struct Running {
        path: PathBuf,
        stop: UnixStream,
        thread: std::thread::JoinHandle<Result<(), RuntimeError>>,
        _folder: tempfile::TempDir,
    }

    fn start() -> Running {
        let (folder, base) = private_folder();
        let path = base.join("run/s");
        let broker = Broker::new(None, 3600, Clock::monotonic(), Clock::wall());
        let (stop, stopped) = UnixStream::pair().unwrap();
        let thread = std::thread::spawn({
            let path = path.clone();
            move || serve(&path, &broker, Some(stopped.as_fd()))
        });
        let limit = Instant::now() + Duration::from_secs(5);
        while UnixStream::connect(&path).is_err() {
            assert!(Instant::now() < limit);
            std::thread::sleep(Duration::from_millis(5));
        }
        Running { path, stop, thread, _folder: folder }
    }

    fn ask(path: &Path, request: &Value) -> Value {
        let mut client = UnixStream::connect(path).unwrap();
        send_message(&mut client, request).unwrap();
        Value::Object(receive_message(&mut client, None).unwrap())
    }

    #[test]
    fn a_request_gets_one_answer_and_the_socket_goes_at_the_end() {
        let running = start();
        let mode = std::fs::metadata(&running.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let pong = ask(&running.path, &json!({"action": "ping"}));
        assert_eq!((&pong["ok"], &pong["locked"]), (&json!(true), &json!(true)));
        let locked = ask(&running.path, &json!({"action": "search"}));
        assert_eq!(locked, json!({"ok": false, "error": "vault locked"}));
        // A second listener on the same socket is refused.
        let broker = Broker::new(None, 3600, Clock::monotonic(), Clock::wall());
        assert!(serve(&running.path, &broker, None).is_err());
        let mut client = UnixStream::connect(&running.path).unwrap();
        client.write_all(b"\0\0\0\x02[]").unwrap();
        assert_eq!(Value::Object(receive_message(&mut client, None).unwrap()), connection_error());
        drop(running.stop);
        running.thread.join().unwrap().unwrap();
        assert!(!running.path.exists());
    }

    #[test]
    fn idle_connections_meet_the_worker_limit_and_the_deadline() {
        let running = start();
        // The probe of `start` can still hold a place.
        std::thread::sleep(Duration::from_millis(100));
        let begin = Instant::now();
        let mut idle: Vec<UnixStream> =
            (0..MAX_WORKERS).map(|_| UnixStream::connect(&running.path).unwrap()).collect();
        std::thread::sleep(Duration::from_millis(100));
        let mut refused = UnixStream::connect(&running.path).unwrap();
        assert_eq!(refused.read(&mut [0]).unwrap(), 0);
        for client in &mut idle {
            assert_eq!(Value::Object(receive_message(client, None).unwrap()), connection_error());
        }
        assert!(begin.elapsed() >= Duration::from_millis(900) && begin.elapsed() < Duration::from_secs(4));
        assert_eq!(ask(&running.path, &json!({"action": "ping"}))["ok"], true);
    }
}
