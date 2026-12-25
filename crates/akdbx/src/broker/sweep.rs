//! Discards what the broker holds only for a time, also when nobody asks again: open saves, pinned fields and
//! the texts of a phone.

use super::Broker;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, Thread};
use std::time::Duration;

/// The time between two looks while something is held.
const HOLDING: Duration = Duration::from_millis(500);
/// The time between two looks while nothing is held. The first thing that is held ends it earlier.
const EMPTY: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Sweeper {
    thread: Mutex<Option<Thread>>,
    /// Nothing was held at the last look, so the thread sleeps long.
    resting: AtomicBool,
}

impl Broker {
    fn holds_for_a_time(&self) -> bool {
        self.writes.is_holding()
            || self.cards.targets.is_holding()
            || self.identities.targets.is_holding()
            || self.sms.is_holding()
    }

    /// Discard what has expired until `stopped`. [`Thread::unpark`] ends a wait of this thread. Only one thread
    /// of a broker does this: a request wakes the last one that began.
    pub(crate) fn sweep(&self, stopped: &dyn Fn() -> bool) {
        *self.sweeper.thread.lock() = Some(thread::current());
        while !stopped() {
            if let Some(_vault) = self.try_lock_vault() {
                self.writes.prune(self);
                self.cards.targets.prune();
                self.identities.targets.prune();
            }
            self.sms.prune();
            // Set before the look: a request that comes after the look finds it set.
            self.sweeper.resting.store(true, Ordering::SeqCst);
            let holding = self.holds_for_a_time();
            self.sweeper.resting.store(!holding, Ordering::SeqCst);
            thread::park_timeout(if holding { HOLDING } else { EMPTY });
        }
    }

    /// Call this after each work that can have left something that expires.
    pub(crate) fn wake_sweeper(&self) {
        if self.sweeper.resting.load(Ordering::SeqCst)
            && self.holds_for_a_time()
            && let Some(thread) = &*self.sweeper.thread.lock()
        {
            thread.unpark();
        }
    }

    #[cfg(test)]
    pub(crate) fn is_sweeper_resting(&self) -> bool {
        self.sweeper.resting.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;
    use crate::testing::Bench;
    use std::sync::Arc;
    use std::time::Instant;

    fn until(what: &str, condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !condition() {
            assert!(Instant::now() < deadline, "{what}");
            thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn a_request_wakes_the_thread_that_ends_what_it_left() {
        let bench = Bench::new();
        let broker = bench.broker.clone();
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = stopped.clone();
        let sweeper = broker.clone();
        let thread = thread::spawn(move || sweeper.sweep(&|| stop.load(Ordering::SeqCst)));
        let resting = || broker.is_sweeper_resting();
        until("rest at the start", resting);
        // A request that leaves nothing does not wake it.
        assert_eq!(bench.ask(json!({"action": "ping"}))["ok"], true);
        assert!(resting() && !broker.holds_for_a_time());

        let answer = bench.ask(json!({"action": "create-entry"}));
        assert_eq!(answer["ok"], true, "{answer}");
        until("work after a request", || !resting());
        assert!(broker.writes.is_holding());
        bench.wait(24.0 * 3600.0);
        // No other request comes, and the wait is shorter than one of a thread that rests.
        let start = Instant::now();
        until("the end of the save", || !broker.writes.is_holding());
        until("rest at the end", resting);
        assert!(start.elapsed() < EMPTY / 2);

        stopped.store(true, Ordering::SeqCst);
        thread.thread().unpark();
        thread.join().unwrap();
    }

    #[test]
    fn a_thread_that_holds_the_vault_is_not_waited_for() {
        let bench = Bench::new();
        assert_eq!(bench.ask(json!({"action": "create-entry"}))["ok"], true);
        bench.wait(24.0 * 3600.0);
        let broker = bench.broker.clone();
        let stopped = Arc::new(AtomicBool::new(false));
        let thread = {
            let _vault = bench.broker.lock_vault();
            let stop = stopped.clone();
            let thread = thread::spawn(move || broker.sweep(&|| stop.load(Ordering::SeqCst)));
            until("a first look", || bench.broker.sweeper.thread.lock().is_some());
            thread::sleep(Duration::from_millis(20));
            assert!(bench.broker.writes.is_holding());
            thread
        };
        until("a later look", || !bench.broker.writes.is_holding());
        stopped.store(true, Ordering::SeqCst);
        thread.thread().unpark();
        thread.join().unwrap();
    }
}
