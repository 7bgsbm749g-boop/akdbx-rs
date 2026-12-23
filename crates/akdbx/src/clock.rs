//! Time in seconds, as the wire protocol and saved state use it.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// The system's monotonic clock. Every process of this computer reads the same value, so a request can name
/// a deadline.
#[cfg(unix)]
pub fn monotonic() -> f64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    now.tv_sec as f64 + now.tv_nsec as f64 / 1e9
}

#[cfg(windows)]
pub fn monotonic() -> f64 {
    crate::windows::process::uptime()
}

/// Seconds since 1970.
pub fn wall() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |time| time.as_secs_f64())
}

/// A clock that a test can replace.
#[derive(Clone)]
pub struct Clock(Arc<dyn Fn() -> f64 + Send + Sync>);

impl Clock {
    pub fn new(read: impl Fn() -> f64 + Send + Sync + 'static) -> Self {
        Clock(Arc::new(read))
    }

    pub fn monotonic() -> Self {
        Clock::new(monotonic)
    }

    pub fn wall() -> Self {
        Clock::new(wall)
    }

    pub fn now(&self) -> f64 {
        (self.0)()
    }
}

impl fmt::Debug for Clock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Clock({})", self.now())
    }
}
