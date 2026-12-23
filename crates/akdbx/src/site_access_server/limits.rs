//! Sliding-window counters in memory. Their keys are salted hashes, never stored.

use std::collections::HashMap;

use parking_lot::Mutex;

use super::{Fault, refused};
use crate::clock::Clock;
use crate::random;
use crate::versions::sha256_hex;

/// How many requests of one kind a caller may send in a number of seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub read: (usize, u32),
    pub write_ip: (usize, u32),
    pub write_key: (usize, u32),
    pub new_key_ip: (usize, u32),
}

pub const LIMITS: Limits =
    Limits { read: (240, 60), write_ip: (60, 3600), write_key: (200, 86400), new_key_ip: (5, 86400) };

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Kind {
    Read,
    WriteIp,
    WriteKey,
    NewKeyIp,
}

impl Limits {
    fn of(&self, kind: Kind) -> (usize, u32) {
        match kind {
            Kind::Read => self.read,
            Kind::WriteIp => self.write_ip,
            Kind::WriteKey => self.write_key,
            Kind::NewKeyIp => self.new_key_ip,
        }
    }
}

/// Above this number of callers, the counters without a recent request are dropped.
const MOST_CALLERS: usize = 50_000;

pub struct RateLimiter {
    limits: Limits,
    clock: Clock,
    salt: [u8; 16],
    hits: Mutex<HashMap<(Kind, String), Vec<f64>>>,
}

impl RateLimiter {
    pub fn new(limits: Limits, clock: Clock) -> Self {
        RateLimiter { limits, clock, salt: random::bytes(), hits: Mutex::default() }
    }

    fn key(&self, value: &str) -> String {
        let mut key = sha256_hex(&[&self.salt, value.as_bytes()].concat());
        key.truncate(24);
        key
    }

    /// Count a request, or refuse it above the limit.
    pub(super) fn check(&self, kind: Kind, value: &str) -> Result<(), Fault> {
        let (limit, window) = self.limits.of(kind);
        let now = self.clock.now();
        let mut hits = self.hits.lock();
        if hits.len() > MOST_CALLERS {
            hits.retain(|(kind, _), times| {
                let window = f64::from(self.limits.of(*kind).1);
                times.retain(|time| now - time < window);
                !times.is_empty()
            });
        }
        let recent = hits.entry((kind, self.key(value))).or_default();
        recent.retain(|time| now - time < f64::from(window));
        if recent.len() >= limit {
            return refused(429, format!("rate limit: at most {limit} per {window} s"));
        }
        recent.push(now);
        Ok(())
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        RateLimiter::new(LIMITS, Clock::monotonic())
    }
}
