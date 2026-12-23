//! The threads that answer the connections of the broker's socket or pipe.

use crate::json::{Value, refused};
use parking_lot::{Condvar, Mutex};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(1);
pub const MAX_WORKERS: usize = 16;

pub fn connection_error() -> Value {
    refused("request failed")
}

/// The running connections.
#[derive(Default)]
pub struct Workers {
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

    /// Answer a connection on its own thread. Beyond the limit, and when no thread can start, the connection closes
    /// without an answer.
    pub fn start(self: &Arc<Self>, answer: impl FnOnce() + Send + 'static) {
        let Some(place) = self.enter() else { return };
        let work = move || {
            let _place = place;
            answer();
        };
        let _ = std::thread::Builder::new().name("request".to_owned()).spawn(work);
    }

    /// Let the running connections end, for a limited time.
    pub fn wait(&self) {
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
