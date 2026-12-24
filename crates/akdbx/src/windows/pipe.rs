//! Local named pipes with bounded waits.
//!
//! A broker of the desktop user serves only that user in its own logon session. A broker in its own account lets its
//! desktop user use the pipe through the access list, which is then the identity check, and that user's command
//! line checks that the broker account owns the pipe.

use super::files::{Open, create_file};
use super::handle::{Event, denied, is_code, os_error, own, pcwstr, raw, wait_any, wide};
use super::names::{capture_name, default_pipe, pipe_name};
use super::process::{Process, copy_lent, own_identity};
use super::rules::{PIPE_CLIENT_ACCESS, pipe_sddl};
use super::security::{Descriptor, pipe_owner};
use super::socket::from_handle;
use crate::protocol::Timed;
use crate::runtime::client_sid;
use parking_lot::Mutex;
use std::io::{self, Read, Write};
use std::os::windows::io::{OwnedHandle, OwnedSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_SHARE_MODE, FILE_WRITE_DATA, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, PeekNamedPipe,
};

const INSTANCES: u32 = 18;
const BUFFER: u32 = 65540;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// The pipe of this user's own broker in this logon session.
pub fn own_pipe() -> io::Result<PathBuf> {
    let own = own_identity()?;
    Ok(default_pipe(&own.sid, own.session).into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Server,
    Client,
}

/// The process at one end of a pipe, as the kernel names it.
fn peer_pid(pipe: &OwnedHandle, end: End) -> io::Result<u32> {
    let mut pid = 0;
    // SAFETY: the handle is open and `pid` is a valid place.
    let found = unsafe {
        match end {
            End::Server => GetNamedPipeServerProcessId(raw(pipe), &mut pid),
            End::Client => GetNamedPipeClientProcessId(raw(pipe), &mut pid),
        }
    };
    found.map(|()| pid).map_err(|_| denied("Windows pipe peer could not be verified"))
}

/// The process at the other end has this user and logon session.
fn verify_peer(pipe: &OwnedHandle, end: End) -> io::Result<Process> {
    Process::verify(peer_pid(pipe, end)?)
        .map_err(|_| denied("Windows pipe peer identity could not be verified"))
}

/// One read, write or accept that the system works on. The system uses the memory of this value and of the buffer until
/// it ends, so [`Running::finish`] always waits for that.
struct Running<'a> {
    pipe: &'a OwnedHandle,
    event: Event,
    state: Box<OVERLAPPED>,
}

impl<'a> Running<'a> {
    fn new(pipe: &'a OwnedHandle) -> io::Result<Running<'a>> {
        let event = Event::new()?;
        let state = Box::new(OVERLAPPED { hEvent: event.handle(), ..Default::default() });
        Ok(Running { pipe, event, state })
    }

    /// Wait for the end of the operation, and cancel it when the time is over or `stop` is set.
    fn finish(self, timeout: Option<Duration>, stop: Option<&Event>) -> io::Result<Option<usize>> {
        let mut handles = vec![self.event.handle()];
        handles.extend(stop.map(Event::handle));
        let waited = wait_any(&handles, timeout);
        let ended = matches!(waited, Ok(Some(0)));
        if !ended {
            // SAFETY: the pipe is open and the state is that of the running operation.
            let _ = unsafe { CancelIoEx(raw(self.pipe), Some(&raw const *self.state)) };
        }
        let mut count = 0;
        // Also after the cancellation: the memory is free only when the operation ended. It can still succeed.
        // SAFETY: as above, and `count` is a valid place.
        let result = unsafe { GetOverlappedResult(raw(self.pipe), &raw const *self.state, &mut count, true) };
        match result.map_err(os_error) {
            Ok(()) if ended => Ok(Some(count as usize)),
            Err(error) if ended => Err(error),
            _ => Ok(None),
        }
    }
}

/// The result of the call that started an operation: whether it runs or already ended.
fn started(result: windows::core::Result<()>) -> io::Result<()> {
    match result.map_err(os_error) {
        Err(error) if !is_code(&error, ERROR_IO_PENDING) => Err(error),
        _ => Ok(()),
    }
}

/// One end of an open pipe. Reads and writes end after the timeout.
#[derive(Debug)]
pub struct PipeConnection {
    pipe: OwnedHandle,
    /// Keeps the number of the process at the other end in use. `None` for another account.
    peer: Option<Process>,
    timeout: Mutex<Option<Duration>>,
    /// Ends each read and write once it is set.
    stop: Option<Arc<Event>>,
}

impl PipeConnection {
    fn new(pipe: OwnedHandle, peer: Option<Process>) -> PipeConnection {
        PipeConnection { pipe, peer, timeout: Mutex::new(Some(DEFAULT_TIMEOUT)), stop: None }
    }

    /// The same end of the pipe with a time limit of its own. Its reads and writes fail once `stop` is set. The other
    /// end sees the end of the pipe when both are closed.
    pub fn split(&self, stop: Arc<Event>) -> io::Result<PipeConnection> {
        let pipe = self.pipe.try_clone()?;
        Ok(PipeConnection { stop: Some(stop), ..PipeConnection::new(pipe, None) })
    }

    /// The process at the other end, when it has this account.
    pub fn peer(&self) -> Option<&Process> {
        self.peer.as_ref()
    }

    /// How long one read or write may take; without a limit it waits for the other end.
    pub fn set_timeout(&self, timeout: Option<Duration>) {
        *self.timeout.lock() = timeout;
    }

    /// How many bytes wait to be read. The error of a closed pipe is the end of the stream.
    pub fn available(&self) -> io::Result<usize> {
        let mut available = 0;
        // SAFETY: the pipe is open and `available` is a valid place.
        unsafe { PeekNamedPipe(raw(&self.pipe), None, 0, None, Some(&mut available), None) }
            .map_err(os_error)?;
        Ok(available as usize)
    }

    /// The other end still waits: it is open and sent nothing more.
    pub fn is_waiting(&self) -> bool {
        matches!(self.available(), Ok(0))
    }

    fn finish(&self, running: Running<'_>) -> io::Result<usize> {
        let timeout = *self.timeout.lock();
        running
            .finish(timeout, self.stop.as_deref())?
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "Windows pipe operation timed out"))
    }

    fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut running = Running::new(&self.pipe)?;
        // SAFETY: the buffer and the state stay in place until `finish` returns.
        let begun =
            started(unsafe { ReadFile(raw(&self.pipe), Some(buffer), None, Some(&raw mut *running.state)) });
        begun.and_then(|()| self.finish(running))
    }

    fn send(&self, data: &[u8]) -> io::Result<usize> {
        let mut running = Running::new(&self.pipe)?;
        // SAFETY: the buffer and the state stay in place until `finish` returns.
        let begun =
            started(unsafe { WriteFile(raw(&self.pipe), Some(data), None, Some(&raw mut *running.state)) });
        begun.and_then(|()| self.finish(running))
    }

    /// Copy the socket `value` of the process at the other end, which lent its handles to this account.
    pub fn copy_socket(&self, value: u32) -> io::Result<OwnedSocket> {
        from_handle(copy_lent(peer_pid(&self.pipe, End::Client)?, value)?)
    }
}

impl Read for &PipeConnection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.receive(buffer) {
            Err(error)
                if [ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED]
                    .iter()
                    .any(|code| is_code(&error, *code)) =>
            {
                Ok(0)
            }
            result => result,
        }
    }
}

impl Write for &PipeConnection {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.send(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for PipeConnection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buffer)
    }
}

impl Write for PipeConnection {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        (&*self).write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Timed for PipeConnection {
    fn read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_timeout(timeout);
        Ok(())
    }
}

/// Connect to a broker pipe of this user and logon session, or to one that the account `broker` owns.
pub fn connect(name: &str, broker: Option<&str>) -> io::Result<PipeConnection> {
    let name = pipe_name(name).map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    connect_to(name, broker)
}

/// Connect to an authenticator capture pipe.
pub fn connect_capture(name: &str, broker: Option<&str>) -> io::Result<PipeConnection> {
    let name = capture_name(name).map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    connect_to(name, broker)
}

fn connect_to(name: &str, broker: Option<&str>) -> io::Result<PipeConnection> {
    // Generic write also asks for the right to add an instance, which a broker in its own account does not give.
    let write = if broker.is_none() { GENERIC_WRITE.0 } else { FILE_WRITE_DATA.0 };
    let how = Open {
        access: GENERIC_READ.0 | write,
        share: FILE_SHARE_MODE(0),
        creation: OPEN_EXISTING,
        // With the identification level a program that took the name of the pipe cannot act as this user.
        flags: FILE_FLAG_OVERLAPPED.0 | SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0,
        descriptor: None,
    };
    let pipe = create_file(name, &how).map_err(|error| {
        if is_code(&error, ERROR_FILE_NOT_FOUND) {
            io::Error::new(io::ErrorKind::NotFound, "Windows broker pipe not found")
        } else {
            io::Error::other("Windows broker pipe busy or unavailable")
        }
    })?;
    let Some(broker) = broker else {
        let peer = verify_peer(&pipe, End::Server)?;
        return Ok(PipeConnection::new(pipe, Some(peer)));
    };
    // This user cannot open the process of another account. A pipe that a program of this user made while the
    // broker was stopped belongs to this user.
    if pipe_owner(&pipe)? != broker {
        return Err(denied("the broker pipe does not belong to the broker account"));
    }
    Ok(PipeConnection::new(pipe, None))
}

/// The server side of a pipe name. One instance always waits, so nobody can take the name meanwhile.
#[derive(Debug)]
pub struct Listener {
    name: String,
    access: u32,
    /// The account of the clients, when it is not this one.
    client: Option<String>,
    pending: OwnedHandle,
}

impl Listener {
    /// Listen for this user, or for the desktop user of a broker in its own account. An existing pipe of this name
    /// is refused.
    pub fn new(name: &str) -> io::Result<Listener> {
        Listener::with(name, client_sid(), PIPE_CLIENT_ACCESS)
    }

    /// Listen for another account, which gets the rights `access`.
    pub fn with(name: &str, client: Option<String>, access: u32) -> io::Result<Listener> {
        let name =
            capture_name(name).map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
        let pending = new_pipe(name, true, client.as_deref(), access)?;
        Ok(Listener { name: name.to_owned(), access, client, pending })
    }

    fn next(&self) -> io::Result<OwnedHandle> {
        new_pipe(&self.name, false, self.client.as_deref(), self.access)
    }

    /// Give each checked connection to `on_connection`, until `stop` is set.
    pub fn accept(
        mut self,
        stop: Option<&Event>,
        mut on_connection: impl FnMut(PipeConnection),
    ) -> io::Result<()> {
        loop {
            if stop.is_some_and(Event::is_set) {
                return Ok(());
            }
            let mut running = Running::new(&self.pending)?;
            // SAFETY: the state stays in place until `finish` returns.
            let begun =
                started(unsafe { ConnectNamedPipe(raw(&self.pending), Some(&raw mut *running.state)) });
            match begun {
                // A client connected before the call.
                Err(error) if is_code(&error, ERROR_PIPE_CONNECTED) => {}
                // A client connected and closed before the call: this instance is used up.
                Err(error) if is_code(&error, ERROR_NO_DATA) => {
                    self.pending = self.next()?;
                    continue;
                }
                Err(error) => return Err(error),
                Ok(()) => {
                    if running.finish(None, stop)?.is_none() {
                        return Ok(());
                    }
                }
            }
            let fresh = self.next()?;
            let pipe = std::mem::replace(&mut self.pending, fresh);
            let peer = if self.client.is_none() {
                match verify_peer(&pipe, End::Client) {
                    Ok(peer) => Some(peer),
                    Err(_) => continue,
                }
            } else {
                // The access list let in only that account and this one.
                None
            };
            on_connection(PipeConnection::new(pipe, peer));
        }
    }
}

fn new_pipe(name: &str, first: bool, client: Option<&str>, access: u32) -> io::Result<OwnedHandle> {
    let descriptor = Descriptor::parse(&pipe_sddl(&own_identity()?.sid, client, access))?;
    let name = wide(name)?;
    let mut mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        // Refuses a name that another program already serves.
        mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: the name has its end mark, and the attributes and their descriptor live during the call.
    let pipe: HANDLE = unsafe {
        CreateNamedPipeW(
            pcwstr(&name),
            mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            INSTANCES,
            BUFFER,
            BUFFER,
            1000,
            Some(&descriptor.attributes()),
        )
    };
    if pipe == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful call gives a new handle.
    Ok(unsafe { own(pipe) })
}

/// Wait until something can be read or the other end closes. Return false when the time is over. No byte is taken.
pub fn wait_readable(connection: &PipeConnection, timeout: Duration) -> bool {
    // The system has no wait for this that leaves the bytes in the pipe.
    const STEP: Duration = Duration::from_millis(10);
    let deadline = Instant::now() + timeout;
    loop {
        if !connection.is_waiting() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(STEP);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::is_wine;
    use std::net::{TcpListener, TcpStream};
    use std::os::windows::io::{AsRawHandle, AsRawSocket};
    use std::thread;

    fn new_name() -> String {
        format!(r"\\.\pipe\akdbx-test-{}", crate::random::hex(16))
    }

    #[test]
    fn both_ends_check_each_other_and_one_server_has_the_name() {
        let name = new_name();
        assert_eq!(connect(&name, None).unwrap_err().kind(), io::ErrorKind::NotFound);
        let listener = Listener::new(&name).unwrap();
        assert!(is_wine() || Listener::new(&name).is_err());
        let stop = Arc::new(Event::new().unwrap());
        let ending = stop.clone();
        let server = thread::spawn(move || {
            listener.accept(Some(&ending), |mut connection| {
                assert!(connection.peer().unwrap().is_running());
                let mut request = [0; 5];
                connection.read_exact(&mut request).unwrap();
                assert!(connection.is_waiting());
                connection.write_all(&request).unwrap();
            })
        });
        for _ in 0..3 {
            let mut client = connect(&name, None).unwrap();
            client.write_all(b"hello").unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).unwrap();
            assert_eq!(reply, b"hello");
        }
        stop.set();
        server.join().unwrap().unwrap();
        // The name is free again.
        Listener::new(&name).unwrap();
    }

    #[test]
    fn a_silent_end_meets_the_time_limit() {
        let name = new_name();
        let listener = Listener::new(&name).unwrap();
        let client = connect(&name, None).unwrap();
        client.set_timeout(Some(Duration::from_millis(50)));
        assert_eq!((&client).read(&mut [0]).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(!wait_readable(&client, Duration::from_millis(30)));
        // The only instance has a client.
        let busy = connect(&name, None).unwrap_err();
        assert_eq!(
            (busy.kind(), busy.to_string()),
            (io::ErrorKind::Other, "Windows broker pipe busy or unavailable".to_owned())
        );
        drop(listener);
        assert!(wait_readable(&client, Duration::from_secs(5)));
        assert_eq!((&client).read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn a_server_copies_a_socket_of_its_client() {
        let name = new_name();
        let listener = Listener::new(&name).unwrap();
        let stop = Arc::new(Event::new().unwrap());
        let ending = stop.clone();
        let server = thread::spawn(move || {
            listener.accept(Some(&ending), |mut connection| {
                let mut value = [0; 4];
                connection.read_exact(&mut value).unwrap();
                let copy = connection.copy_socket(u32::from_le_bytes(value));
                if let Ok(socket) = copy {
                    TcpStream::from(socket).write_all(b"copied").unwrap();
                }
                connection.write_all(b"done").unwrap();
            })
        });
        let service = TcpListener::bind("127.0.0.1:0").unwrap();
        let lent = TcpStream::connect(service.local_addr().unwrap()).unwrap();
        let (mut other, _) = service.accept().unwrap();
        let file = tempfile::tempfile().unwrap();
        // A file is no socket: nothing is copied.
        for value in [file.as_raw_handle() as usize, lent.as_raw_socket() as usize] {
            let mut client = connect(&name, None).unwrap();
            client.write_all(&u32::try_from(value).unwrap().to_le_bytes()).unwrap();
            client.read_exact(&mut [0; 4]).unwrap();
        }
        drop(lent);
        let mut text = String::new();
        other.read_to_string(&mut text).unwrap();
        assert_eq!(text, if is_wine() { "" } else { "copied" });
        stop.set();
        server.join().unwrap().unwrap();
    }

    #[test]
    fn a_pipe_of_the_wrong_account_is_refused() {
        let name = new_name();
        let _listener = Listener::new(&name).unwrap();
        let error = connect(&name, Some("S-1-5-21-1-2-3-1001")).unwrap_err();
        assert_eq!(error.to_string(), "the broker pipe does not belong to the broker account");
    }
}
