//! Locks the vault when the desktop session locks, sleeps or wakes, from notifications and without polling.
//!
//! A source that ends locks the vault, because the next event could be missed, and then starts again.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "macos", all(test, unix)))]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use crate::unix_wait::readable;
use crate::vault_lock::VaultSession;
use parking_lot::{Condvar, Mutex};
use std::io;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
#[cfg(unix)]
use std::{net::Shutdown, os::fd::AsFd, os::unix::net::UnixStream, sync::OnceLock};

/// The request with which the desktop session of a macOS broker in its own account reports its locks.
pub const WATCH_ACTION: &str = "lock-watch";
pub const WATCH_REFUSAL: &str =
    "lock watch refused: only a macOS broker in its own account takes a lock watch";
const RETRY: Duration = Duration::from_secs(5);
/// The time for each thread to end when the broker stops.
const JOIN: Duration = Duration::from_secs(4);
/// The longest wait for an event. The stop ends it earlier.
#[cfg(unix)]
pub(crate) const EVENT_WAIT: Duration = Duration::from_secs(60 * 60);

/// Whether the broker hears the events of one source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchState {
    Starting,
    Listening,
    /// Events arrive, but the system does not wait for the lock before it sleeps.
    SignalsOnly,
    Unavailable,
}

impl WatchState {
    /// The text in the broker's status.
    pub fn as_str(self) -> &'static str {
        match self {
            WatchState::Starting => "starting",
            WatchState::Listening => "listening",
            WatchState::SignalsOnly => "signals-only",
            WatchState::Unavailable => "unavailable",
        }
    }

    pub fn is_heard(self) -> bool {
        matches!(self, WatchState::Listening | WatchState::SignalsOnly)
    }
}

/// The state of each source, by its name, and the number of attached lock watches.
#[derive(Debug, Default)]
pub struct LockEvents(Mutex<Sources>);

#[derive(Debug, Default)]
struct Sources {
    states: Vec<(&'static str, WatchState)>,
    watches: usize,
}

impl Sources {
    fn set(&mut self, name: &'static str, state: WatchState) -> Option<WatchState> {
        if let Some(source) = self.states.iter_mut().find(|source| source.0 == name) {
            return Some(std::mem::replace(&mut source.1, state));
        }
        self.states.push((name, state));
        None
    }
}

impl LockEvents {
    pub fn states(&self) -> Vec<(&'static str, WatchState)> {
        self.0.lock().states.clone()
    }

    pub fn watches(&self) -> usize {
        self.0.lock().watches
    }

    fn set(&self, name: &'static str, state: WatchState) -> Option<WatchState> {
        self.0.lock().set(name, state)
    }

    /// Count one more watch of `name`, unless there are `limit` already.
    #[cfg(unix)]
    pub(crate) fn attach(&self, name: &'static str, limit: usize) -> bool {
        let mut sources = self.0.lock();
        if sources.watches >= limit {
            return false;
        }
        sources.watches += 1;
        sources.set(name, WatchState::Listening);
        true
    }

    #[cfg(unix)]
    pub(crate) fn detach(&self, name: &'static str) {
        let mut sources = self.0.lock();
        sources.watches -= 1;
        if sources.watches == 0 {
            sources.set(name, WatchState::Unavailable);
        }
    }
}

/// The parts of a broker that the lock notifications use.
pub trait Lockable: Send + Sync {
    /// Lock the vault now.
    fn lock(&self);
    /// Lock the vault if its idle time is still over.
    fn lock_if_due(&self);
    fn session(&self) -> &VaultSession;
    fn lock_events(&self) -> &LockEvents;
}

/// A request to stop, which wakes the threads that wait for it.
#[derive(Default)]
pub struct Stop {
    set: Mutex<bool>,
    changed: Condvar,
    /// For a thread that waits for a descriptor: the second end can be read after the stop.
    #[cfg(unix)]
    ends: OnceLock<Option<(UnixStream, UnixStream)>>,
    /// Another way to wake a thread that waits.
    #[cfg(windows)]
    wake: Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl Stop {
    pub fn set(&self) {
        *self.set.lock() = true;
        self.changed.notify_all();
        #[cfg(unix)]
        if let Some(Some((end, _))) = self.ends.get() {
            let _ = end.shutdown(Shutdown::Both);
        }
        #[cfg(windows)]
        if let Some(wake) = &*self.wake.lock() {
            wake();
        }
    }

    /// Wait until one of the descriptors has data or its end, and tell which do. All are false after `time` and
    /// after the stop.
    #[cfg(unix)]
    pub fn wait_readable(&self, descriptors: &[&dyn AsFd], time: Duration) -> io::Result<Vec<bool>> {
        let Some((_, stopped)) = self.ends.get_or_init(|| UnixStream::pair().ok()) else {
            // Without a free descriptor only short waits see the stop.
            return readable(descriptors, time.min(Duration::from_millis(500)));
        };
        // The stop can have come before there was a descriptor to end.
        if self.is_set() {
            return Ok(vec![false; descriptors.len()]);
        }
        let mut ready = readable(&[descriptors, &[stopped]].concat(), time)?;
        if ready.pop() == Some(true) {
            ready.fill(false);
        }
        Ok(ready)
    }

    /// Call this at the stop, or at once when it already came.
    #[cfg(windows)]
    pub fn wake_with(&self, wake: impl Fn() + Send + 'static) {
        *self.wake.lock() = Some(Box::new(wake));
        if self.is_set()
            && let Some(wake) = &*self.wake.lock()
        {
            wake();
        }
    }

    pub fn is_set(&self) -> bool {
        *self.set.lock()
    }

    /// Wait until the stop or the end of `time`, and return whether it stopped.
    pub fn wait(&self, time: Duration) -> bool {
        let deadline = Instant::now() + time;
        let mut set = self.set.lock();
        while !*set && !self.changed.wait_until(&mut set, deadline).timed_out() {}
        *set
    }
}

/// What a source reports to.
struct Listener<'a> {
    lock: &'a dyn Fn(),
    ready: &'a dyn Fn(WatchState),
    stop: &'a Stop,
}

/// Reports events until the stop, or until it cannot hear them any more.
type Listen = dyn Fn(&Listener<'_>) -> io::Result<()> + Send;

struct Source {
    name: &'static str,
    listen: Box<Listen>,
}

/// True for a broker that the desktop user's `akdbx lock-watch` tells about the session's locks.
#[cfg(unix)]
fn has_lock_watch() -> bool {
    crate::lock_watch::applies()
}

#[cfg(target_os = "linux")]
fn sources() -> Vec<Source> {
    linux::sources()
}

#[cfg(windows)]
fn sources() -> Vec<Source> {
    windows::sources()
}

/// A broker in its own account runs outside the login session and hears nothing itself.
#[cfg(target_os = "macos")]
fn sources() -> Vec<Source> {
    if has_lock_watch() { Vec::new() } else { vec![macos::source()] }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn sources() -> Vec<Source> {
    if has_lock_watch() {
        return Vec::new();
    }
    vec![Source { name: "macos", listen: Box::new(|_| Err(io::ErrorKind::Unsupported.into())) }]
}

fn run(source: &Source, broker: &dyn Lockable, stop: &Stop, retry: Duration) {
    let events = broker.lock_events();
    let ready = |state| {
        events.set(source.name, state);
    };
    let listener = Listener { lock: &|| broker.lock(), ready: &ready, stop };
    while !stop.is_set() {
        // The text of an error could hold the content of an event, so it is not shown.
        let _ = (source.listen)(&listener);
        if stop.is_set() {
            return;
        }
        let previous = events.set(source.name, WatchState::Unavailable);
        if previous.is_some_and(WatchState::is_heard) {
            broker.lock();
        }
        if previous != Some(WatchState::Unavailable) {
            eprintln!("akdbx: {} lock notifications unavailable; retrying in 5 seconds", source.name);
        }
        stop.wait(retry);
    }
}

/// The threads that lock an idle vault and that listen for lock events.
pub struct LockWatcher {
    broker: Arc<dyn Lockable>,
    stop: Arc<Stop>,
    threads: Vec<JoinHandle<()>>,
}

/// Start to lock the broker with its desktop session and at its idle deadline.
pub fn watch_locks(broker: Arc<dyn Lockable>) -> io::Result<LockWatcher> {
    start(broker, sources(), RETRY)
}

fn start(broker: Arc<dyn Lockable>, sources: Vec<Source>, retry: Duration) -> io::Result<LockWatcher> {
    {
        let mut events = broker.lock_events().0.lock();
        events.states = sources.iter().map(|source| (source.name, WatchState::Starting)).collect();
        #[cfg(unix)]
        if has_lock_watch() {
            let attached = events.watches > 0;
            let state = if attached { WatchState::Listening } else { WatchState::Unavailable };
            events.set(crate::lock_watch::SOURCE, state);
        }
    }
    let mut watcher = LockWatcher { broker: broker.clone(), stop: Arc::default(), threads: Vec::new() };
    let thread = |name: &str| std::thread::Builder::new().name(name.to_owned());
    let idle = broker.clone();
    watcher.threads.push(thread("akdbx-idle-lock").spawn(move || {
        while idle.session().wait_until_due() {
            idle.lock_if_due();
        }
    })?);
    for source in sources {
        let (broker, stop) = (broker.clone(), watcher.stop.clone());
        let name = format!("akdbx-lock-{}", source.name);
        watcher.threads.push(thread(&name).spawn(move || run(&source, &*broker, &stop, retry))?);
    }
    Ok(watcher)
}

impl LockWatcher {
    /// Stop every thread. The result is false when one still runs: it could lock the broker later.
    pub fn stop(mut self) -> bool {
        self.end()
    }

    fn end(&mut self) -> bool {
        self.stop.set();
        self.broker.session().stop();
        let mut stopped = true;
        for thread in self.threads.drain(..) {
            let deadline = Instant::now() + JOIN;
            while !thread.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            stopped &= thread.is_finished();
        }
        stopped
    }
}

impl Drop for LockWatcher {
    fn drop(&mut self) {
        self.end();
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A broker that counts its locks.
    pub(crate) struct Locks {
        pub(crate) count: AtomicUsize,
        due: AtomicUsize,
        session: VaultSession,
        events: LockEvents,
    }

    impl Locks {
        pub(crate) fn new() -> Arc<Self> {
            let session = VaultSession::new(100, false);
            let (count, due) = Default::default();
            Arc::new(Locks { count, due, session, events: LockEvents::default() })
        }

        pub(crate) fn count(&self) -> usize {
            self.count.load(Ordering::SeqCst)
        }
    }

    impl Lockable for Locks {
        fn lock(&self) {
            self.count.fetch_add(1, Ordering::SeqCst);
        }

        fn lock_if_due(&self) {
            self.due.fetch_add(1, Ordering::SeqCst);
            self.session.closed();
        }

        fn session(&self) -> &VaultSession {
            &self.session
        }

        fn lock_events(&self) -> &LockEvents {
            &self.events
        }
    }

    pub(crate) fn until(condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !condition() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_stop_ends_a_wait_for_a_descriptor() {
        let (other, mut own) = UnixStream::pair().unwrap();
        let stop = Arc::new(Stop::default());
        let begin = Instant::now();
        assert_eq!(stop.wait_readable(&[&other], Duration::from_millis(5)).unwrap(), [false]);
        std::io::Write::write_all(&mut own, b"x").unwrap();
        assert_eq!(stop.wait_readable(&[&own, &other], EVENT_WAIT).unwrap(), [false, true]);
        let late = stop.clone();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            late.set();
        });
        assert_eq!(stop.wait_readable(&[&own], EVENT_WAIT).unwrap(), [false]);
        thread.join().unwrap();
        // The stop counts more than data, also when it came before the first wait.
        assert_eq!(stop.wait_readable(&[&other], EVENT_WAIT).unwrap(), [false]);
        let early = Stop::default();
        early.set();
        assert_eq!(early.wait_readable(&[&other], EVENT_WAIT).unwrap(), [false]);
        assert!(begin.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn a_source_that_ends_locks_and_starts_again() {
        let broker = Locks::new();
        let runs = Arc::new(AtomicUsize::new(0));
        let started = runs.clone();
        let heard = Source {
            name: "heard",
            listen: Box::new(move |listener| {
                if started.fetch_add(1, Ordering::SeqCst) < 2 {
                    (listener.ready)(WatchState::SignalsOnly);
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                (listener.ready)(WatchState::Listening);
                (listener.lock)();
                listener.stop.wait(Duration::from_secs(30));
                Ok(())
            }),
        };
        // A source that never listened has nothing to miss, so its end does not lock.
        let absent = Source { name: "absent", listen: Box::new(|_| Ok(())) };
        let watcher = start(broker.clone(), vec![heard, absent], Duration::from_millis(5)).unwrap();
        until(|| broker.count() == 3);
        let states = [("heard", WatchState::Listening), ("absent", WatchState::Unavailable)];
        until(|| broker.events.states() == states);
        assert!(watcher.stop());
        assert_eq!((broker.count(), runs.load(Ordering::SeqCst)), (3, 3));
    }

    #[test]
    fn an_idle_vault_locks_at_its_deadline() {
        let broker = Locks::new();
        let watcher = start(broker.clone(), Vec::new(), RETRY).unwrap();
        for count in 1..3 {
            broker.session.opened(Some(Duration::from_millis(20)));
            until(|| broker.due.load(Ordering::SeqCst) == count);
        }
        assert!(watcher.stop());
        assert_eq!(broker.count(), 0);
    }
}
