//! The limits that every listener of the private pages has: how many connections are open, and how long one lives.

use crate::relay::Event;
use crate::threads;
use parking_lot::{Condvar, Mutex};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

/// Connections that are served at one time. As many more wait in the system's queue.
pub const MAX_CONNECTIONS: usize = 8;
/// The longest wait of one read or write.
pub const REQUEST_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// The life of a connection, unless its handler extends it. A peer that sends one byte before each read timeout
/// cannot hold a connection longer.
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(15);

/// One connection to a page.
pub trait Connection: Read + Write {
    /// Give the handler at least this much more time. An expired connection stays expired.
    fn extend(&self, time: Duration);

    fn expired(&self) -> bool;

    /// The public key (DER) of the certificate that this connection uses.
    fn public_key(&self) -> Option<&[u8]> {
        None
    }

    /// The user at the other end of a local socket.
    fn peer_uid(&self) -> Option<u32> {
        None
    }
}

/// Serves the pages on the connections of a listener.
pub trait ConnectionHandler: Send + Sync + 'static {
    /// Serve one connection. It closes after the call. Each connection has its own thread.
    fn handle(&self, connection: &mut dyn Connection);

    /// Work beside the connections, on a thread of its own, until `stopped`. The stop unparks the thread.
    fn tend(&self, _stopped: &dyn Fn() -> bool) {}
}

/// The end of one connection's life. Its handler can only move it later.
#[derive(Debug)]
pub(crate) struct Deadline {
    /// `None` after the connection ended.
    end: Mutex<Option<Instant>>,
    ended: Condvar,
}

impl Deadline {
    pub(crate) fn new(time: Duration) -> Self {
        Deadline { end: Mutex::new(Some(Instant::now() + time)), ended: Condvar::new() }
    }

    /// Start the time of a connection. `close` ends the connection when the time is over.
    pub(crate) fn watch(close: impl FnOnce() + Send + 'static) -> io::Result<Watched> {
        let deadline = Arc::new(Deadline::new(CONNECTION_TIMEOUT));
        let watched = deadline.clone();
        threads::start(move || {
            if watched.passed() {
                close();
            }
        })?;
        Ok(Watched(deadline))
    }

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

    pub(crate) fn extend(&self, time: Duration) {
        if let Some(end) = &mut *self.end.lock() {
            let now = Instant::now();
            if now < *end {
                *end = (*end).max(now + time);
            }
        }
    }

    pub(crate) fn expired(&self) -> bool {
        self.end.lock().is_none_or(|end| Instant::now() >= end)
    }
}

/// The running time of a connection. The watch ends with it, also after a panic.
pub(crate) struct Watched(pub(crate) Arc<Deadline>);

impl Drop for Watched {
    fn drop(&mut self) {
        self.0.finish();
    }
}

/// Counts the open connections of one listener, and ends it.
#[derive(Default)]
pub(crate) struct Gate {
    active: Mutex<usize>,
    freed: Condvar,
    stopped: AtomicBool,
    stop: Event,
    tending: OnceLock<Thread>,
}

/// Reserved before a connection is accepted, so that no more than [`MAX_CONNECTIONS`] are open.
pub(crate) struct Slot(Arc<Gate>);

impl Drop for Slot {
    fn drop(&mut self) {
        *self.0.active.lock() -= 1;
        self.0.freed.notify_one();
    }
}

impl Gate {
    pub(crate) fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Wait for a free place. `None` after the stop.
    pub(crate) fn slot(self: &Arc<Self>) -> Option<Slot> {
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

    pub(crate) fn stop(&self) {
        {
            // The lock keeps the change from falling between a check and the wait of `slot`.
            let _active = self.active.lock();
            self.stopped.store(true, Ordering::SeqCst);
            self.freed.notify_all();
        }
        self.stop.set();
        if let Some(thread) = self.tending.get() {
            thread.unpark();
        }
    }

    /// Wait before another try, after an accept failed. Without free file descriptors the next one fails at once.
    pub(crate) fn pause(&self) {
        self.stop.wait(Duration::from_millis(50));
    }

    /// Run the handler's `tend` until the stop.
    pub(crate) fn tend(self: &Arc<Self>, handler: Arc<dyn ConnectionHandler>) -> io::Result<()> {
        let gate = self.clone();
        let thread = thread::Builder::new()
            .name("akdbx-web-idle".to_owned())
            .spawn(move || handler.tend(&|| gate.stopped()))?;
        let _ = self.tending.set(thread.thread().clone());
        Ok(())
    }

    /// Serve one accepted connection on another thread, which holds the slot. Without a thread the
    /// connection and its slot are dropped.
    pub(crate) fn serve(slot: Slot, serve: impl FnOnce() + Send + 'static) {
        let _ = threads::start(move || {
            let _slot = slot;
            serve();
        });
    }
}

/// End a connection in both directions, and wake each thread that waits on it.
pub(crate) fn end_connection(tcp: &TcpStream) {
    let _ = tcp.shutdown(Shutdown::Both);
    #[cfg(windows)]
    crate::windows::socket::cancel(tcp);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deadline_only_moves_later_and_never_comes_back() {
        let deadline = Arc::new(Deadline::new(Duration::from_millis(100)));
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
        let finished = Deadline::new(Duration::from_secs(60));
        finished.finish();
        assert!(!finished.passed() && finished.expired());
    }
}
