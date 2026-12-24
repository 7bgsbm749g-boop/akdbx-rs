//! Limits for each client address, in memory only.
//!
//! An address is kept only as long as a limit needs it and is never written to a file or a log. Each table has a
//! size cap. When a new address arrives at a full table, the entries that no longer limit anything go first and
//! then the least recently used one. A flood of addresses can so reset the limits of others early, but it can
//! never lock every new address out.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

const MAX_ADDRESSES: usize = 100_000;
const SWEEP_INTERVAL: f64 = 60.0;

/// What the limits count: an IPv4 address, or the /64 network of an IPv6 address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Address {
    V4(Ipv4Addr),
    V6([u8; 8]),
}

impl From<IpAddr> for Address {
    fn from(address: IpAddr) -> Self {
        match address.to_canonical() {
            IpAddr::V4(address) => Address::V4(address),
            IpAddr::V6(address) => {
                let [network @ .., _, _, _, _, _, _, _, _] = address.octets();
                Address::V6(network)
            }
        }
    }
}

/// Entries by address, with the order of their last use.
struct Recent<V> {
    entries: HashMap<Address, (u64, V)>,
    order: BTreeMap<u64, Address>,
    next: u64,
    cap: usize,
    last_sweep: f64,
}

impl<V> Recent<V> {
    fn new(cap: usize) -> Self {
        Recent { entries: HashMap::new(), order: BTreeMap::new(), next: 0, cap, last_sweep: 0.0 }
    }

    fn remove(&mut self, address: Address) -> Option<V> {
        let (number, value) = self.entries.remove(&address)?;
        self.order.remove(&number);
        Some(value)
    }

    /// Add an entry that is not in the table, as the most recently used one.
    fn insert(&mut self, address: Address, value: V, now: f64, keep: impl FnMut(&mut V) -> bool) {
        if self.entries.len() >= self.cap {
            self.sweep(now, true, keep);
            while self.entries.len() >= self.cap
                && let Some((_, oldest)) = self.order.pop_first()
            {
                self.entries.remove(&oldest);
            }
        }
        self.order.insert(self.next, address);
        self.entries.insert(address, (self.next, value));
        self.next += 1;
    }

    /// Drop the entries that limit nothing, at most once a minute unless it is forced.
    fn sweep(&mut self, now: f64, force: bool, mut keep: impl FnMut(&mut V) -> bool) {
        if !force && now - self.last_sweep < SWEEP_INTERVAL {
            return;
        }
        self.last_sweep = now;
        let order = &mut self.order;
        self.entries.retain(|_, (number, value)| {
            let kept = keep(value);
            if !kept {
                order.remove(number);
            }
            kept
        });
    }
}

/// `rate` tokens a second for each address, at most `burst` tokens. Times are seconds of one clock.
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    buckets: Recent<(f64, f64)>,
}

impl TokenBucket {
    pub fn new(rate: f64, burst: usize) -> Self {
        Self::with_cap(rate, burst, MAX_ADDRESSES)
    }

    fn with_cap(rate: f64, burst: usize, cap: usize) -> Self {
        TokenBucket { rate, burst: burst as f64, buckets: Recent::new(cap) }
    }

    pub fn allow(&mut self, address: Address, now: f64) -> bool {
        // A bucket that is full again limits nothing.
        let full_after = self.burst / self.rate;
        let keep = |(_, stamp): &mut (f64, f64)| now - *stamp <= full_after;
        self.buckets.sweep(now, false, keep);
        let (tokens, stamp) = self.buckets.remove(address).unwrap_or((self.burst, now));
        let tokens = f64::min(self.burst, tokens + (now - stamp) * self.rate);
        let allowed = tokens >= 1.0;
        self.buckets.insert(address, (if allowed { tokens - 1.0 } else { tokens }, now), now, keep);
        allowed
    }

    /// Give one token back.
    pub fn refund(&mut self, address: Address) {
        if let Some((_, (tokens, _))) = self.buckets.entries.get_mut(&address) {
            *tokens = f64::min(self.burst, *tokens + 1.0);
        }
    }
}

/// At most `limit` events of each address in the last `window` seconds.
pub struct SlidingWindow {
    limit: usize,
    window: f64,
    events: Recent<VecDeque<f64>>,
}

impl SlidingWindow {
    pub fn new(limit: usize, window: f64) -> Self {
        Self::with_cap(limit, window, MAX_ADDRESSES)
    }

    fn with_cap(limit: usize, window: f64, cap: usize) -> Self {
        SlidingWindow { limit, window, events: Recent::new(cap) }
    }

    fn trim(window: f64, now: f64) -> impl FnMut(&mut VecDeque<f64>) -> bool {
        move |events| {
            while events.front().is_some_and(|first| now - first >= window) {
                events.pop_front();
            }
            !events.is_empty()
        }
    }

    /// The seconds until the next event is allowed, or `None` when it is allowed now.
    pub fn wait(&mut self, address: Address, now: f64) -> Option<f64> {
        let mut trim = Self::trim(self.window, now);
        self.events.sweep(now, false, &mut trim);
        let (_, events) = self.events.entries.get_mut(&address)?;
        if !trim(events) {
            self.events.remove(address);
            return None;
        }
        let oldest = *events.front().filter(|_| events.len() >= self.limit)?;
        Some(f64::max(1.0, self.window - (now - oldest)))
    }

    pub fn record(&mut self, address: Address, now: f64) {
        let mut events = self.events.remove(address).unwrap_or_default();
        events.push_back(now);
        self.events.insert(address, events, now, Self::trim(self.window, now));
    }
}

/// Open items of each address.
#[derive(Default)]
pub struct Counts(HashMap<Address, usize>);

impl Counts {
    pub fn acquire(&mut self, address: Address, limit: usize) -> bool {
        let count = self.0.get(&address).copied().unwrap_or(0);
        if count >= limit {
            return false;
        }
        self.0.insert(address, count + 1);
        true
    }

    pub fn release(&mut self, address: Address) {
        match self.0.get_mut(&address) {
            Some(count) if *count > 1 => *count -= 1,
            _ => drop(self.0.remove(&address)),
        }
    }

    #[cfg(test)]
    pub fn get(&self, address: Address) -> usize {
        self.0.get(&address).copied().unwrap_or(0)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: f64 = 86400.0;

    fn address(text: &str) -> Address {
        text.parse::<IpAddr>().unwrap().into()
    }

    fn some(number: u8) -> Address {
        Address::V4([192, 0, 2, number].into())
    }

    #[test]
    fn a_bucket_fills_again_with_time() {
        let mut bucket = TokenBucket::new(10.0, 3);
        let allowed: Vec<_> = (0..4).map(|_| bucket.allow(some(1), 1000.0)).collect();
        assert_eq!(allowed, [true, true, true, false]);
        assert!(bucket.allow(some(2), 1000.0));
        assert!(bucket.allow(some(1), 1000.1) && !bucket.allow(some(1), 1000.1));
        bucket.refund(some(1));
        assert!(bucket.allow(some(1), 1000.1) && !bucket.allow(some(1), 1000.1));
        bucket.allow(some(3), 1120.0);
        assert_eq!((bucket.buckets.entries.len(), bucket.buckets.order.len()), (1, 1)); // full ones are gone
    }

    #[test]
    fn a_full_table_drops_the_least_recently_used_address() {
        let mut bucket = TokenBucket::with_cap(1.0, 2, 2);
        assert!(bucket.allow(some(1), 0.0) && bucket.allow(some(2), 0.0) && bucket.allow(some(1), 0.0));
        assert!(bucket.allow(some(3), 0.0)); // in place of 2
        assert_eq!(bucket.buckets.entries.len(), 2);
        assert!(!bucket.allow(some(1), 0.0)); // still empty

        let mut window = SlidingWindow::with_cap(1, DAY, 2);
        window.record(some(1), 0.0);
        window.record(some(2), 0.0);
        assert_eq!(window.wait(some(3), 0.0), None);
        window.record(some(3), 0.0);
        assert_eq!((window.events.entries.len(), window.events.order.len()), (2, 2));
        assert!(window.wait(some(3), 0.0).is_some() && window.wait(some(1), 0.0).is_none());
    }

    #[test]
    fn a_window_counts_the_events_in_it() {
        let mut window = SlidingWindow::new(2, DAY);
        assert_eq!(window.wait(some(1), 1000.0), None);
        window.record(some(1), 1000.0);
        window.record(some(1), 1001.0);
        assert_eq!(window.wait(some(1), 1001.0), Some(DAY - 1.0));
        assert_eq!(window.wait(some(1), 1000.0 + DAY - 0.5), Some(1.0));
        assert_eq!(window.wait(some(2), 1001.0), None);
        assert_eq!(window.wait(some(1), 1001.0 + DAY), None);
        assert_eq!(window.events.entries.len(), 0);
    }

    #[test]
    fn an_ipv6_network_counts_as_one_address() {
        assert_eq!(address("::ffff:192.0.2.1"), address("192.0.2.1"));
        assert_eq!(address("2001:db8:1:2:3:4:5:6"), address("2001:db8:1:2:ffff::1"));
        assert_ne!(address("2001:db8:1:3::1"), address("2001:db8:1:2::1"));
    }

    #[test]
    fn counts_end_with_their_items() {
        let mut counts = Counts::default();
        assert!(counts.acquire(some(1), 2) && counts.acquire(some(1), 2) && !counts.acquire(some(1), 2));
        counts.release(some(1));
        assert_eq!(counts.get(some(1)), 1);
        counts.release(some(1));
        assert_eq!(counts.len(), 0);
    }
}
