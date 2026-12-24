//! One attached native host, bound to the extension of one browser profile.

use super::refusals::{self, ExtensionError, Result};
use super::seal::{ChannelKeys, POINT};
use super::versions::{self, Status, Version, version_parts, version_status};
use super::{ALREADY_CLOSED, MAX_POPUP_REQUESTS};
use crate::browser_slots::SlotError;
use crate::json::{Object, SecretObject, Value, json};
use crate::protocol::ProtocolError;
use crate::random;
use p256::PublicKey;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::time::Duration;

/// The time for one message to or from the host.
const MESSAGE_TIME: Duration = Duration::from_secs(5);

/// The connection to one native host. Its reader is one thread; any thread can send.
pub trait HostConnection: Send + Sync {
    /// Send one whole message. Only one call runs at a time.
    fn send(&self, message: &Value, timeout: Duration) -> std::result::Result<(), ProtocolError>;

    /// True when a byte or the end of the stream is ready. It takes nothing.
    fn wait_readable(&self, timeout: Duration) -> bool;

    fn receive(&self, timeout: Duration) -> std::result::Result<Object, ProtocolError>;

    /// End the connection, also for a thread that waits on it.
    fn close(&self);
}

#[cfg(unix)]
mod unix {
    use super::*;
    use crate::protocol::{receive_message, send_message};
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    /// A Unix socket with separate ends for the reader and the senders.
    pub struct SocketHost {
        reader: Mutex<UnixStream>,
        writer: Mutex<UnixStream>,
        control: UnixStream,
    }

    impl SocketHost {
        pub fn new(connection: UnixStream) -> std::io::Result<Self> {
            Ok(SocketHost {
                reader: Mutex::new(connection.try_clone()?),
                writer: Mutex::new(connection.try_clone()?),
                control: connection,
            })
        }
    }

    impl HostConnection for SocketHost {
        fn send(&self, message: &Value, timeout: Duration) -> std::result::Result<(), ProtocolError> {
            let mut writer = self.writer.lock();
            writer.set_write_timeout(Some(timeout))?;
            send_message(&mut *writer, message)
        }

        fn wait_readable(&self, timeout: Duration) -> bool {
            let timeout = Timespec::try_from(timeout).ok();
            let mut watched = [PollFd::new(&self.control, PollFlags::IN)];
            // After an error the read reports the end of the connection.
            !matches!(poll(&mut watched, timeout.as_ref()), Ok(0) | Err(rustix::io::Errno::INTR))
        }

        fn receive(&self, timeout: Duration) -> std::result::Result<Object, ProtocolError> {
            receive_message(&mut *self.reader.lock(), Some(Instant::now() + timeout))
        }

        fn close(&self) {
            let _ = self.control.shutdown(Shutdown::Both);
        }
    }
}

#[cfg(unix)]
pub use unix::SocketHost;

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::protocol::{receive_message, send_message};
    use crate::windows::handle::Event;
    use crate::windows::pipe::PipeConnection;
    use std::io::ErrorKind::BrokenPipe;
    use std::time::Instant;

    /// The system has no wait for a pipe that leaves the bytes in it.
    const STEP: Duration = Duration::from_millis(10);

    /// A named pipe with separate ends for the reader and the senders.
    pub struct PipeHost {
        reader: Mutex<Option<PipeConnection>>,
        writer: Mutex<Option<PipeConnection>>,
        closed: Arc<Event>,
    }

    impl PipeHost {
        pub fn new(connection: &PipeConnection) -> std::io::Result<Self> {
            let closed = Arc::new(Event::new()?);
            let end = || connection.split(closed.clone()).map(|end| Mutex::new(Some(end)));
            Ok(PipeHost { reader: end()?, writer: end()?, closed: closed.clone() })
        }

        fn is_waiting(&self) -> bool {
            self.reader.lock().as_ref().is_some_and(PipeConnection::is_waiting)
        }
    }

    impl HostConnection for PipeHost {
        fn send(&self, message: &Value, timeout: Duration) -> std::result::Result<(), ProtocolError> {
            let mut writer = self.writer.lock();
            let writer = writer.as_mut().ok_or(std::io::Error::from(BrokenPipe))?;
            writer.set_timeout(Some(timeout));
            send_message(writer, message)
        }

        fn wait_readable(&self, timeout: Duration) -> bool {
            let deadline = Instant::now() + timeout;
            while self.is_waiting() {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return false;
                }
                self.closed.wait(STEP.min(left));
            }
            // After an error the read reports the end of the connection.
            true
        }

        fn receive(&self, timeout: Duration) -> std::result::Result<Object, ProtocolError> {
            let mut reader = self.reader.lock();
            let reader = reader.as_mut().ok_or(std::io::Error::from(BrokenPipe))?;
            receive_message(reader, Some(Instant::now() + timeout))
        }

        fn close(&self) {
            // A thread that reads or writes stops at once and frees its end. A disconnect of the pipe would discard
            // what the host has not read yet; the end of the last handle does not.
            self.closed.set();
            *self.reader.lock() = None;
            *self.writer.lock() = None;
        }
    }
}

#[cfg(windows)]
pub use windows::PipeHost;

/// A limited number of requests that run at the same time.
#[derive(Default)]
pub(super) struct Slots(Arc<AtomicUsize>);

/// One running request. Dropping it frees its place.
pub(super) struct Slot(Arc<AtomicUsize>);

impl Slots {
    pub fn take(&self) -> Option<Slot> {
        let more = |count| (count < MAX_POPUP_REQUESTS).then_some(count + 1);
        let taken = self.0.try_update(Ordering::AcqRel, Ordering::Acquire, more);
        taken.ok().map(|_| Slot(self.0.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
struct Calls {
    counter: u64,
    waiting: HashMap<u64, SyncSender<Object>>,
    closed: bool,
}

pub struct Channel {
    pub id: String,
    pub browser: &'static str,
    /// The version that the extension reported; the oldest ones report none.
    pub version: Option<String>,
    pub public_key: [u8; POINT],
    /// The hash of the public key, which names the pairing.
    pub digest: [u8; 32],
    keys: ChannelKeys,
    stale: AtomicBool,
    connection: Box<dyn HostConnection>,
    sending: Mutex<()>,
    calls: Mutex<Calls>,
    pub(super) requests: Slots,
    /// A passkey window waits for a person's click, so it must not take the places of the popup's requests.
    pub(super) passkey_waits: Slots,
}

impl Channel {
    pub fn new(
        connection: Box<dyn HostConnection>,
        browser: &'static str,
        public_key: (&PublicKey, [u8; POINT]),
        version: Option<&str>,
        stale: bool,
    ) -> Self {
        let (key, raw) = public_key;
        Channel {
            id: random::hex(4),
            browser,
            version: version.map(str::to_owned),
            public_key: raw,
            digest: Sha256::digest(raw).into(),
            keys: ChannelKeys::agree(key, &raw, version),
            stale: AtomicBool::new(stale),
            connection,
            sending: Mutex::new(()),
            calls: Mutex::default(),
            requests: Slots::default(),
            passkey_waits: Slots::default(),
        }
    }

    pub fn broker_public_key(&self) -> &[u8; POINT] {
        &self.keys.broker_public_key
    }

    /// Encrypt values for the paired extension only, bound to one pin or selection.
    pub fn seal(&self, values: SecretObject, facts: &Value, context: &str) -> Value {
        self.keys.seal(values, facts, context)
    }

    /// Decrypt what the paired extension sealed for the broker.
    pub fn open(&self, sealed: Option<&Value>, context: &str) -> Option<Object> {
        self.keys.open(sealed, context)
    }

    pub fn supports(&self, version: Version) -> bool {
        self.version.as_deref().and_then(version_parts) >= Some(version)
    }

    pub fn supports_capture(&self) -> bool {
        self.supports(versions::CAPTURE)
    }

    pub fn status(&self) -> Status {
        version_status(self.version.as_deref(), self.stale.load(Ordering::Acquire))
    }

    pub(super) fn set_stale(&self) {
        self.stale.store(true, Ordering::Release);
    }

    pub fn is_closed(&self) -> bool {
        self.calls.lock().closed
    }

    pub fn send(&self, message: &Value) -> std::result::Result<(), ProtocolError> {
        let _sending = self.sending.lock();
        if self.is_closed() {
            return Err(ProtocolError::Refused(ALREADY_CLOSED));
        }
        self.connection.send(message, MESSAGE_TIME)
    }

    pub(super) fn wait_readable(&self, timeout: Duration) -> bool {
        self.connection.wait_readable(timeout)
    }

    pub(super) fn receive(&self) -> std::result::Result<Object, ProtocolError> {
        self.connection.receive(MESSAGE_TIME)
    }

    /// The refusal for a build that the broker knows to be another one than its own.
    pub fn refusal(&self) -> Option<SlotError> {
        match self.status() {
            Status::Stale => Some(SlotError(refusals::STALE.to_owned())),
            Status::Mismatch => Some(refusals::mismatch(self.version.as_deref().unwrap_or_default())),
            _ => None,
        }
    }

    /// A call that a worker of another build must not get. The worker also checks the files on disk before such a
    /// call, and answers `stale` when they are newer than itself.
    pub fn checked_call(&self, op: &str, timeout: f64, payload: Value) -> Result<Object> {
        if let Some(refusal) = self.refusal() {
            return Err(ExtensionError::Build(refusal));
        }
        let result = self.call(op, timeout, payload)?;
        if is_stale(&result) {
            self.set_stale();
            return Err(ExtensionError::Build(SlotError(refusals::STALE.to_owned())));
        }
        Ok(result)
    }

    /// The number of a new call, with a place for its reply when one is wanted.
    fn number(&self, reply: Option<SyncSender<Object>>) -> u64 {
        let mut calls = self.calls.lock();
        calls.counter += 1;
        let number = calls.counter;
        if let Some(reply) = reply {
            calls.waiting.insert(number, reply);
        }
        number
    }

    /// Send one request to the extension and wait for its reply, for `timeout` seconds.
    pub fn call(&self, op: &str, timeout: f64, payload: Value) -> Result<Object> {
        const CLOSED: ExtensionError = ExtensionError::Reason("channel-closed");
        let (reply, answer) = sync_channel(1);
        let number = self.number(Some(reply));
        let result = match self.send(&message(number, op, payload)) {
            Err(_) => Err(CLOSED),
            Ok(()) => {
                let timeout = Duration::try_from_secs_f64(timeout.max(0.01)).unwrap_or(Duration::MAX);
                answer.recv_timeout(timeout).map_err(|error| match error {
                    RecvTimeoutError::Timeout if !self.is_closed() => ExtensionError::Reason("timeout"),
                    // The browser's connection closed during the call.
                    _ => CLOSED,
                })
            }
        };
        self.calls.lock().waiting.remove(&number);
        result
    }

    /// Send a request whose reply nobody needs, such as the release of a pin.
    pub fn notify(&self, op: &str, payload: Value) {
        let number = self.number(None);
        let _ = self.send(&message(number, op, payload));
    }

    /// Give a reply of the extension to the call that waits for it.
    pub fn resolve(&self, mut message: Object) {
        let Some(number) = message.get("id").and_then(Value::as_u64) else { return };
        let Some(Value::Object(result)) = message.remove("result") else { return };
        if let Some(reply) = self.calls.lock().waiting.get(&number) {
            let _ = reply.try_send(result);
        }
    }

    pub fn close(&self) {
        {
            let mut calls = self.calls.lock();
            calls.closed = true;
            // Without its sender, each waiting call ends.
            calls.waiting.clear();
        }
        self.connection.close();
    }
}

fn message(number: u64, op: &str, payload: Value) -> Value {
    let mut message = json!({"type": "call", "id": number, "op": op});
    if let (Value::Object(message), Value::Object(payload)) = (&mut message, payload) {
        message.extend(payload);
    }
    message
}

pub(super) fn is_stale(result: &Object) -> bool {
    result.get("ok") == Some(&Value::Bool(false)) && result.get("error").is_some_and(|error| error == "stale")
}
