//! The retained targets of one browser route: each works once, until its time, and their number has a limit.
//!
//! No browser call runs while the map is locked. A target that leaves the map ends after the lock is free,
//! because its end talks to the browser.

use super::cdp::Result;
use crate::clock::Clock;
use crate::random;
use crate::target_error::TargetError;
use parking_lot::Mutex;
use std::collections::HashMap;

/// How long a target can be used, in seconds.
pub const TTL: f64 = 30.0;
pub const MAX_PINS: usize = 16;

struct State<P> {
    /// Each target with the time when it ends.
    kept: HashMap<String, (f64, P)>,
    creating: usize,
    closed: bool,
}

pub struct Pins<P> {
    clock: Clock,
    state: Mutex<State<P>>,
}

/// A place for one target that is being made. Dropping it frees the place.
pub struct Place<'a, P>(&'a Pins<P>);

impl<P> Drop for Place<'_, P> {
    fn drop(&mut self) {
        self.0.state.lock().creating -= 1;
    }
}

impl<P> Place<'_, P> {
    /// Keep a target and return its token. After `Pins::close` the target ends instead.
    pub fn keep(&self, ends: f64, pin: P) -> Result<String> {
        let token = random::hex(32);
        let mut state = self.0.state.lock();
        if state.closed {
            drop(state);
            return Err(TargetError::Unavailable);
        }
        state.kept.insert(token.clone(), (ends, pin));
        Ok(token)
    }
}

impl<P> Pins<P> {
    pub fn new(clock: Clock) -> Self {
        Pins { clock, state: Mutex::new(State { kept: HashMap::new(), creating: 0, closed: false }) }
    }

    /// Take a place, or refuse when every place is taken.
    pub fn reserve(&self) -> Result<Place<'_, P>> {
        let mut state = self.state.lock();
        if state.closed || state.kept.len() + state.creating >= MAX_PINS {
            return Err(TargetError::Unavailable);
        }
        state.creating += 1;
        Ok(Place(self))
    }

    /// End the targets whose time is over.
    pub fn prune(&self) {
        let now = self.clock.now();
        let ended: Vec<_> = self.state.lock().kept.extract_if(|_, (ends, _)| *ends <= now).collect();
        drop(ended);
    }

    /// Take one target. The others stay as they are, so a fill never waits for their end.
    pub fn consume(&self, token: &str) -> Result<P> {
        let found = self.state.lock().kept.remove(token);
        let (ends, pin) = found.ok_or(TargetError::Unavailable)?;
        if ends <= self.clock.now() { Err(TargetError::Unavailable) } else { Ok(pin) }
    }

    pub fn clear(&self) {
        let ended = std::mem::take(&mut self.state.lock().kept);
        drop(ended);
    }

    /// End every target and refuse new ones.
    pub fn close(&self) {
        self.state.lock().closed = true;
        self.clear();
    }

    pub fn len(&self) -> usize {
        self.state.lock().kept.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn a_target_works_once_and_in_time() {
        let time = Arc::new(AtomicU64::new(0));
        let read = time.clone();
        let pins = Pins::new(Clock::new(move || read.load(Ordering::SeqCst) as f64));
        let place = pins.reserve().unwrap();
        let tokens = [10.0, 20.0, 20.0].map(|ends| place.keep(ends, ends).unwrap());
        assert_eq!(pins.consume(&tokens[1]), Ok(20.0));
        assert!(pins.consume(&tokens[1]).is_err() && pins.consume("other").is_err());
        time.store(10, Ordering::SeqCst);
        assert!(pins.consume(&tokens[0]).is_err());
        assert_eq!(pins.len(), 1);
        time.store(20, Ordering::SeqCst);
        pins.prune();
        assert!(pins.is_empty());
    }

    #[test]
    fn places_have_a_limit_and_a_closed_map_takes_none() {
        let pins = Pins::new(Clock::monotonic());
        let mut places: Vec<_> = (0..MAX_PINS).map(|_| pins.reserve().unwrap()).collect();
        assert!(pins.reserve().is_err());
        places.pop();
        let place = pins.reserve().unwrap();
        let value = Arc::new(());
        place.keep(f64::MAX, value.clone()).unwrap();
        pins.close();
        assert_eq!(Arc::strong_count(&value), 1);
        assert!(place.keep(f64::MAX, value.clone()).is_err());
        drop((place, places));
        assert!(pins.reserve().is_err());
    }
}
