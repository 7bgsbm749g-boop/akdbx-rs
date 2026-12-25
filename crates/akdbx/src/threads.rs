//! Threads for the work of one connection or request.
//!
//! A new thread takes more time than a short answer, so a thread that finished waits a moment for the next work.

use parking_lot::{Condvar, Mutex};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

/// The threads that wait at one time. A request to a private page has a second thread for its deadline.
const IDLE_THREADS: usize = 3;
/// After this time without work a thread ends, so a broker that nobody uses has none of them.
const IDLE_TIME: Duration = Duration::from_secs(30);

type Work = Box<dyn FnOnce() + Send>;

struct Threads {
    state: Mutex<State>,
    work: Condvar,
}

struct State {
    /// The threads that wait, without the ones that the items of `next` are for.
    idle: usize,
    next: Vec<Work>,
}

static THREADS: Threads =
    Threads { state: Mutex::new(State { idle: 0, next: Vec::new() }), work: Condvar::new() };

/// Do this work on another thread. A failure in it ends only this work. The error means that no thread can start; the
/// work is dropped then.
pub fn start(work: impl FnOnce() + Send + 'static) -> io::Result<()> {
    THREADS.start(Box::new(work), IDLE_TIME)
}

impl Threads {
    fn start(&'static self, work: Work, idle_time: Duration) -> io::Result<()> {
        let mut state = self.state.lock();
        if state.idle > 0 {
            state.idle -= 1;
            state.next.push(work);
            drop(state);
            self.work.notify_one();
            return Ok(());
        }
        drop(state);
        let run = move || self.run(work, idle_time);
        std::thread::Builder::new().name("akdbx-request".to_owned()).spawn(run).map(drop)
    }

    fn run(&self, mut work: Work, idle_time: Duration) {
        loop {
            let _ = catch_unwind(AssertUnwindSafe(work));
            let mut state = self.state.lock();
            if state.idle >= IDLE_THREADS {
                return;
            }
            state.idle += 1;
            let end = Instant::now() + idle_time;
            work = loop {
                if let Some(work) = state.next.pop() {
                    break work;
                }
                // Work that came at the last moment is still in `next`, and `idle` counts this thread only without it.
                if self.work.wait_until(&mut state, end).timed_out() && state.next.is_empty() {
                    state.idle -= 1;
                    return;
                }
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
    use std::thread::{ThreadId, current};

    fn threads() -> &'static Threads {
        Box::leak(Box::new(Threads {
            state: Mutex::new(State { idle: 0, next: Vec::new() }),
            work: Condvar::new(),
        }))
    }

    fn wait_for_idle(threads: &Threads, count: usize) {
        let limit = Instant::now() + Duration::from_secs(10);
        while threads.state.lock().idle != count {
            assert!(Instant::now() < limit);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn a_thread_does_the_next_work_also_after_a_failure() {
        let threads = threads();
        let (sender, ids) = channel::<ThreadId>();
        let ask = |fails: bool| {
            let sender = sender.clone();
            let work = move || {
                sender.send(current().id()).unwrap();
                assert!(!fails, "an expected failure");
            };
            threads.start(Box::new(work), IDLE_TIME).unwrap();
            wait_for_idle(threads, 1);
            ids.recv().unwrap()
        };
        let first = ask(true);
        assert!((0..5).all(|_| ask(false) == first));
    }

    #[test]
    fn work_at_the_same_time_has_its_own_threads_and_few_of_them_stay() {
        let threads = threads();
        let (sender, started) = channel();
        let block = || -> Vec<_> {
            let one = || {
                let (sender, (go, wait)) = (sender.clone(), channel::<()>());
                let work = move || {
                    sender.send(current().id()).unwrap();
                    let _ = wait.recv();
                };
                threads.start(Box::new(work), IDLE_TIME).unwrap();
                go
            };
            (0..10).map(|_| one()).collect()
        };
        let names = |started: &Receiver<ThreadId>| {
            let mut names: Vec<_> = (0..10).map(|_| started.recv().unwrap()).collect();
            names.dedup();
            names.len()
        };
        for _ in 0..3 {
            let running = block();
            assert_eq!(names(&started), 10);
            drop(running);
            wait_for_idle(threads, IDLE_THREADS);
        }
    }

    #[test]
    fn a_thread_without_work_ends() {
        let threads = threads();
        let (sender, ended) = channel::<()>();
        thread_local!(static END: RefCell<Option<Sender<()>>> = const { RefCell::new(None) });
        threads.start(Box::new(move || END.set(Some(sender))), Duration::from_millis(20)).unwrap();
        // The value of the thread, and so the sender, ends with it.
        assert_eq!(ended.recv_timeout(Duration::from_secs(10)), Err(RecvTimeoutError::Disconnected));
        assert_eq!(threads.state.lock().idle, 0);
    }
}
