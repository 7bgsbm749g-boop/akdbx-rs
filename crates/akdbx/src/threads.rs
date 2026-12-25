//! Threads for the work of one connection or request.
//!
//! A new thread takes more time than a short answer, so a thread that finished waits a moment for the next work.

use parking_lot::{Condvar, Mutex};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The threads that wait at one time. A request to a private page has a second thread for its deadline.
const IDLE_THREADS: usize = 3;
/// After this time without work a thread ends, so a broker that nobody uses has none of them.
const IDLE_TIME: Duration = Duration::from_secs(30);
/// The part of the stack that is cleared after each work. A request uses less.
const STACK: usize = 128 * 1024;

type Work = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct Waiter {
    next: Mutex<Option<Work>>,
    ready: Condvar,
}

/// The threads that wait, in the order in which they began to.
struct Threads(Mutex<Vec<Arc<Waiter>>>);

static THREADS: Threads = Threads(Mutex::new(Vec::new()));

/// Do this work on another thread. A failure in it ends only this work. The error means that no thread can start; the
/// work is dropped then.
pub fn start(work: impl FnOnce() + Send + 'static) -> io::Result<()> {
    THREADS.start(Box::new(work), IDLE_TIME)
}

/// Do a work that can leave copies of a secret on the stack, and clear them. The error is a panic of the work: it does
/// not go on, because Windows writes the registers of the processor to the stack for each panic.
pub fn cleared<T>(work: impl FnOnce() -> T) -> std::thread::Result<T> {
    // Not inline, so that the stack of the work is below the one of this function.
    #[inline(never)]
    fn below<T>(work: impl FnOnce() -> T) -> T {
        work()
    }
    let result = catch_unwind(AssertUnwindSafe(|| below(work)));
    zeroize::zeroize_stack::<STACK>();
    result
}

fn run_one(work: Work) {
    #[cfg(target_os = "macos")]
    let _pool = objects::Pool::new();
    let _ = catch_unwind(AssertUnwindSafe(work));
}

impl Threads {
    fn start(&'static self, work: Work, idle_time: Duration) -> io::Result<()> {
        // The one that waits for the shortest time: with little work the others come to their end.
        let waiter = self.0.lock().pop();
        if let Some(waiter) = waiter {
            *waiter.next.lock() = Some(work);
            waiter.ready.notify_one();
            return Ok(());
        }
        let run = move || self.run(work, idle_time);
        std::thread::Builder::new().name("akdbx-request".to_owned()).spawn(run).map(drop)
    }

    fn run(&self, mut work: Work, idle_time: Duration) {
        let waiter = Arc::new(Waiter::default());
        loop {
            // A thread that waits would keep what the work left on its stack.
            let _ = cleared(|| run_one(work));
            {
                let mut waiting = self.0.lock();
                if waiting.len() >= IDLE_THREADS {
                    return;
                }
                waiting.push(waiter.clone());
            }
            let Some(next) = self.next(&waiter, Instant::now() + idle_time) else {
                // The end of a busy time.
                return_free_memory();
                return;
            };
            work = next;
        }
    }

    /// Wait for work until `end`.
    fn next(&self, waiter: &Arc<Waiter>, end: Instant) -> Option<Work> {
        let mut next = waiter.next.lock();
        while next.is_none() && !waiter.ready.wait_until(&mut next, end).timed_out() {}
        if next.is_none() {
            // `start` holds only one lock at a time, so this order cannot block it.
            let mut waiting = self.0.lock();
            if let Some(place) = waiting.iter().position(|other| Arc::ptr_eq(other, waiter)) {
                waiting.remove(place);
                return None;
            }
            drop(waiting);
            // `start` has chosen this thread at the last moment.
            while next.is_none() {
                waiter.ready.wait(&mut next);
            }
        }
        next.take()
    }
}

/// Give memory that nobody uses back to the system. The allocator keeps most of what many threads have freed. After
/// this it can still keep the free end of the area of a thread.
fn return_free_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: other threads can use the allocator at the same time.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// System libraries leave objects to the end of a thread, or to the end of a pool.
#[cfg(target_os = "macos")]
mod objects {
    use std::ffi::c_void;

    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    pub struct Pool(*mut c_void);

    impl Pool {
        pub fn new() -> Self {
            // SAFETY: each thread can start a pool at any time.
            Pool(unsafe { objc_autoreleasePoolPush() })
        }
    }

    impl Drop for Pool {
        fn drop(&mut self) {
            // SAFETY: this is the pool of this thread that started last.
            unsafe { objc_autoreleasePoolPop(self.0) };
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
        Box::leak(Box::new(Threads(Mutex::default())))
    }

    fn wait_for_idle(threads: &Threads, count: usize) {
        let limit = Instant::now() + Duration::from_secs(10);
        while threads.0.lock().len() != count {
            assert!(Instant::now() < limit);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    const MARK: u64 = 0x5a17_e6b2_90cd_f43b;

    /// Leaves a mark in many places on the stack.
    #[inline(never)]
    fn leave_marks(fails: bool) {
        let marks = std::hint::black_box([MARK; 1000]);
        assert!(!fails && marks[0] == MARK, "an expected failure");
    }

    /// The marks on the stack below the caller.
    #[inline(never)]
    fn marks_below() -> usize {
        let here = 0u64;
        let here = std::hint::black_box(&raw const here);
        // SAFETY: a thread has a larger stack than this part, and the functions before used it.
        let is_mark = |place: &usize| unsafe { here.wrapping_sub(*place).read_volatile() } == MARK;
        (1..64 * 1024 / 8).filter(is_mark).count()
    }

    #[test]
    fn a_work_leaves_nothing_on_the_stack() {
        // On a thread of its own, because an unused place in the frame of `cleared` would keep a mark from before.
        let without = std::thread::spawn(|| {
            leave_marks(false);
            marks_below()
        });
        assert!(without.join().unwrap() > 500);
        assert!(cleared(|| leave_marks(false)).is_ok());
        assert_eq!(marks_below(), 0);
        assert!(cleared(|| leave_marks(true)).is_err());
        assert_eq!(marks_below(), 0);

        let threads = threads();
        let (sender, found) = channel();
        for fails in [false, true] {
            threads.start(Box::new(move || leave_marks(fails)), IDLE_TIME).unwrap();
            wait_for_idle(threads, 1);
            let sender = sender.clone();
            threads.start(Box::new(move || sender.send(marks_below()).unwrap()), IDLE_TIME).unwrap();
            assert_eq!(found.recv().unwrap(), 0);
            wait_for_idle(threads, 1);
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
    fn little_work_keeps_only_one_thread() {
        let threads = threads();
        let idle_time = Duration::from_millis(400);
        let (sender, ids) = channel::<ThreadId>();
        let ask = |count: usize| {
            let wait = Arc::new(std::sync::Barrier::new(count));
            for _ in 0..count {
                let (sender, wait) = (sender.clone(), wait.clone());
                let work = move || {
                    wait.wait();
                    sender.send(current().id()).unwrap();
                };
                threads.start(Box::new(work), idle_time).unwrap();
            }
            (0..count).for_each(|_| _ = ids.recv().unwrap());
        };
        ask(3);
        wait_for_idle(threads, 3);
        let start = Instant::now();
        while threads.0.lock().len() != 1 {
            assert!(start.elapsed() < Duration::from_secs(10));
            ask(1);
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn work_that_comes_as_a_thread_ends_is_done() {
        let threads = threads();
        let (sender, done) = channel::<usize>();
        for index in 0..5000 {
            let sender = sender.clone();
            let idle_time = Duration::from_micros(index % 200);
            threads.start(Box::new(move || sender.send(1).unwrap()), idle_time).unwrap();
            if index % 3 == 0 {
                std::thread::sleep(Duration::from_micros(index % 100));
            }
        }
        drop(sender);
        assert_eq!(done.iter().sum::<usize>(), 5000);
        wait_for_idle(threads, 0);
    }

    #[test]
    fn a_thread_without_work_ends() {
        let threads = threads();
        let (sender, ended) = channel::<()>();
        thread_local!(static END: RefCell<Option<Sender<()>>> = const { RefCell::new(None) });
        threads.start(Box::new(move || END.set(Some(sender))), Duration::from_millis(20)).unwrap();
        // The value of the thread, and so the sender, ends with it.
        assert_eq!(ended.recv_timeout(Duration::from_secs(10)), Err(RecvTimeoutError::Disconnected));
        assert!(threads.0.lock().is_empty());
    }
}
