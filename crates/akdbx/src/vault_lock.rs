//! Admission and idle deadline for one unlocked broker session.

use parking_lot::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub const MAX_TIMEOUT: i64 = 2_147_483_647;

pub fn timeout_seconds(value: i64) -> Result<u64, &'static str> {
    if (1..=MAX_TIMEOUT).contains(&value) {
        Ok(value as u64)
    } else {
        Err("lock timeout must be 1 to 2147483647 seconds")
    }
}

#[derive(Debug, Default)]
pub struct Session {
    /// Every admitted operation, and those that count as use of the vault.
    pub active: usize,
    pub active_work: usize,
    pub closing: bool,
    pub stopped: bool,
    /// Set while the vault is open.
    pub deadline: Option<Instant>,
}

impl Session {
    pub fn due(&self) -> bool {
        self.deadline.is_some_and(|deadline| Instant::now() >= deadline)
    }
}

pub struct VaultSession {
    pub timeout: u64,
    session: Mutex<Session>,
    changed: Condvar,
}

/// Counts an admitted operation until it ends, also when it panics.
struct Admitted<'a> {
    owner: &'a VaultSession,
    activity: bool,
    succeeded: bool,
}

impl Drop for Admitted<'_> {
    fn drop(&mut self) {
        let mut session = self.owner.session.lock();
        // Only a lock that waits for this operation needs to know its end. A later deadline needs no wake: the timer
        // finds it when the earlier one comes.
        let awaited = session.closing || session.due();
        session.active -= 1;
        if self.activity {
            session.active_work -= 1;
            if !session.closing && self.succeeded {
                session.deadline = Some(Instant::now() + Duration::from_secs(self.owner.timeout));
            }
        }
        if awaited {
            self.owner.changed.notify_all();
        }
    }
}

impl VaultSession {
    pub fn new(timeout: u64, unlocked: bool) -> Self {
        let deadline = unlocked.then(|| Instant::now() + Duration::from_secs(timeout));
        VaultSession {
            timeout,
            session: Mutex::new(Session { deadline, ..Default::default() }),
            changed: Condvar::new(),
        }
    }

    pub fn state(&self) -> MutexGuard<'_, Session> {
        self.session.lock()
    }

    /// Whether a lock waits for the running operations to end.
    pub fn is_closing(&self) -> bool {
        self.session.lock().closing
    }

    pub fn notify(&self) {
        self.changed.notify_all();
    }

    /// Start the idle timer: the full timeout, or the time that a restarted broker had left.
    pub fn opened(&self, remaining: Option<Duration>) {
        let full = Duration::from_secs(self.timeout);
        self.session.lock().deadline = Some(Instant::now() + remaining.map_or(full, |left| left.min(full)));
        self.changed.notify_all();
    }

    /// Run an operation while the vault is open. `succeeded` tells whether the result restarts the idle
    /// timer; without `activity` the operation neither restarts nor holds it.
    pub fn run<T>(
        &self,
        activity: bool,
        succeeded: impl FnOnce(&T) -> bool,
        operation: impl FnOnce() -> T,
        refused: impl FnOnce() -> T,
    ) -> T {
        {
            let mut session = self.session.lock();
            if session.closing || session.deadline.is_none() || session.due() {
                drop(session);
                return refused();
            }
            session.active += 1;
            session.active_work += usize::from(activity);
        }
        let mut admitted = Admitted { owner: self, activity, succeeded: false };
        let result = operation();
        admitted.succeeded = succeeded(&result);
        result
    }

    /// Stop new admissions and wait until the running operations end.
    pub fn drain(&self, session: &mut MutexGuard<'_, Session>) {
        session.closing = true;
        self.changed.notify_all();
        while session.active > 0 {
            self.changed.wait(session);
        }
    }

    /// The vault is closed: admit nothing until the next unlock.
    pub fn closed(&self) {
        let mut session = self.session.lock();
        session.deadline = None;
        session.closing = false;
        self.changed.notify_all();
    }

    /// Wait for the idle deadline. Return true when it came, false after [`VaultSession::stop`].
    /// The caller locks the vault, because that takes the unlock lock before this one.
    pub fn wait_until_due(&self) -> bool {
        let mut session = self.session.lock();
        loop {
            if session.stopped {
                return false;
            }
            // One reading of the clock: a deadline that passes between two readings would get a wait without an end.
            let now = Instant::now();
            match session.deadline {
                Some(deadline) if now < deadline => {
                    self.changed.wait_until(&mut session, deadline);
                }
                Some(_) if session.active_work == 0 => return true,
                _ => self.changed.wait(&mut session),
            }
        }
    }

    pub fn stop(&self) {
        self.session.lock().stopped = true;
        self.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    fn run(session: &VaultSession, result: bool) -> Option<bool> {
        session.run(true, |value| *value == Some(true), || Some(result), || None)
    }

    #[test]
    fn a_closed_or_overdue_session_admits_nothing() {
        let session = VaultSession::new(1, false);
        assert_eq!(run(&session, true), None);
        session.opened(None);
        assert_eq!(run(&session, true), Some(true));
        session.opened(Some(Duration::ZERO));
        assert_eq!(run(&session, true), None);
        session.opened(None);
        session.closed();
        assert_eq!(run(&session, true), None);
    }

    #[test]
    fn only_successful_activity_restarts_the_timer() {
        let session = VaultSession::new(100, false);
        session.opened(Some(Duration::from_secs(10)));
        let first = session.state().deadline;
        run(&session, false);
        session.run(false, |_| true, || (), || ());
        assert_eq!(session.state().deadline, first);
        run(&session, true);
        assert!(session.state().deadline > first);
    }

    #[test]
    fn a_later_deadline_holds_for_a_thread_that_waits_for_the_earlier_one() {
        let session = Arc::new(VaultSession::new(1, false));
        let start = Instant::now();
        session.opened(Some(Duration::from_millis(100)));
        let timer = {
            let session = session.clone();
            thread::spawn(move || (session.wait_until_due(), Instant::now()))
        };
        thread::sleep(Duration::from_millis(20));
        run(&session, true);
        let (due, end) = timer.join().unwrap();
        assert!(due && end - start >= Duration::from_secs(1), "{:?}", end - start);
    }

    #[test]
    fn a_lock_waits_for_the_end_of_running_work() {
        let session = Arc::new(VaultSession::new(100, false));
        session.opened(None);
        let (begin, begun) = std::sync::mpsc::channel();
        let ended = Arc::new(AtomicBool::new(false));
        let worker = {
            let (session, ended) = (session.clone(), ended.clone());
            thread::spawn(move || {
                let work = || {
                    begin.send(()).unwrap();
                    thread::sleep(Duration::from_millis(50));
                    ended.store(true, Ordering::SeqCst);
                };
                session.run(true, |()| true, work, || ())
            })
        };
        begun.recv().unwrap();
        session.drain(&mut session.state());
        assert!(ended.load(Ordering::SeqCst));
        worker.join().unwrap();
        assert_eq!(run(&session, true), None);
    }

    #[test]
    fn the_deadline_waits_for_running_work_and_a_panic_releases_it() {
        let session = Arc::new(VaultSession::new(100, false));
        session.opened(None);
        let (begin, begun) = std::sync::mpsc::channel();
        let ended = Arc::new(AtomicBool::new(false));
        let worker = {
            let (session, ended) = (session.clone(), ended.clone());
            thread::spawn(move || {
                session.run(
                    true,
                    |_: &()| false,
                    || {
                        begin.send(()).unwrap();
                        thread::sleep(Duration::from_millis(120));
                        ended.store(true, Ordering::SeqCst);
                        panic!("synthetic")
                    },
                    || (),
                )
            })
        };
        begun.recv().unwrap();
        session.state().deadline = Some(Instant::now() + Duration::from_millis(30));
        assert!(session.wait_until_due());
        assert!(ended.load(Ordering::SeqCst));
        assert!(worker.join().is_err());
        let state = session.state();
        assert_eq!((state.active, state.active_work), (0, 0));
        drop(state);
        session.stop();
        assert!(!session.wait_until_due());
    }
}
