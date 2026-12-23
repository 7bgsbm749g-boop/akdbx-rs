//! Bounded, one-shot webhooks. No vault data crosses this boundary.
//!
//! An agent registers a callback URL and ends its turn; one event then wakes it. The URL holds a private
//! token, so it stays out of answers, logs and errors, and its saved copy is in a private file.

pub mod card;
pub mod pairing;
mod send;
pub mod sms;
mod state;
pub mod unlock;
pub mod write;

pub use card::CardSaveNotifications;
pub use pairing::PairingNotifications;
pub use send::{MAX_DELIVERY_INPUT, post_event};
pub use sms::SmsNotifications;
pub use state::{MAX_STATE_FILE, StateError};
pub use unlock::{StatePaths, UnlockNotifications, capabilities};
pub use write::WriteNotifications;

use crate::clock::Clock;
use crate::json::{self, Object, Value, json};
use crate::site_url::UrlParts;
use indexmap::IndexMap;
use parking_lot::{Condvar, Mutex};
use sha2::{Digest, Sha256};
use std::io;
use std::marker::PhantomData;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const MAX_SUBSCRIPTIONS: usize = 64;
pub const MAX_ATTEMPTS: u32 = 3;
pub const DELIVERY_TIMEOUT: Duration = Duration::from_secs(4);
pub const INVALID_WEBHOOK: &str = "webhook must be an HTTPS URL without credentials or fragment";
const NOT_CHANGED: &str = "notification could not be saved; subscription not changed";
const NOT_REGISTERED: &str = "notification could not be saved; subscription not registered";

/// Whether a callback URL may be used.
pub fn valid_webhook_url(value: &str) -> bool {
    if value.is_empty() || value.len() > 4096 || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return false;
    }
    let Ok(url) = UrlParts::parse(value) else { return false };
    let port = url.port();
    url.scheme == "https"
        && url.hostname().is_some()
        && !url.has_userinfo()
        && url.fragment.is_empty()
        && port.is_ok_and(|port| port != Some(0))
}

/// Sends one event to a callback URL. An error means that the event may be sent again.
pub type Sender = Arc<dyn Fn(&str, &Value) -> io::Result<()> + Send + Sync>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Subscribed,
    Pending,
    Sending,
    Delivered,
    Failed,
    Cancelled,
    Expired,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Subscribed => "subscribed",
            State::Pending => "pending",
            State::Sending => "sending",
            State::Delivered => "delivered",
            State::Failed => "failed",
            State::Cancelled => "cancelled",
            State::Expired => "expired",
        }
    }

    fn is_active(self) -> bool {
        matches!(self, State::Subscribed | State::Pending | State::Sending)
    }
}

/// One callback. It has no `Debug`, because the URL is private.
pub struct Subscription {
    url: Zeroizing<String>,
    url_hash: [u8; 32],
    /// `None` waits until the event or a cancel.
    expires_at: Option<f64>,
    event_id: String,
    state: State,
    attempts: u32,
    /// What the subscription waits for; `None` is the vault's unlock or any subject.
    subject: Option<String>,
    result: Option<String>,
    /// Also send an event when the unlock link is blocked, before the unlock.
    blocked_events: bool,
}

fn url_hash(url: &str) -> [u8; 32] {
    Sha256::digest(url).into()
}

fn new_id() -> String {
    Uuid::new_v4().simple().to_string()
}

fn is_hex(text: &str, size: usize) -> bool {
    text.len() == size && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

impl Subscription {
    fn new(url: &str, expires_at: Option<f64>) -> Self {
        Subscription {
            url: Zeroizing::new(url.to_owned()),
            url_hash: url_hash(url),
            expires_at,
            event_id: new_id(),
            state: State::Subscribed,
            attempts: 0,
            subject: None,
            result: None,
            blocked_events: false,
        }
    }

    /// End the subscription and forget its URL.
    fn end(&mut self, state: State) {
        self.state = state;
        self.url = Zeroizing::default();
    }
}

/// One extra event for a subscription that keeps waiting. It never changes the state of its subscription,
/// which still delivers its final event. Notices live only in memory; the block itself is saved, and a
/// broker that restores it sends the notice again to the subscriptions that asked for it.
struct Notice {
    key: String,
    event_id: String,
    state: State,
}

/// What one kind of webhook adds to the common subscription.
pub trait Kind: Send + Sync + 'static {
    /// The name in error texts.
    const LABEL: &'static str;

    /// Read the fields that [`Kind::save`] wrote.
    fn restore(row: &Object, item: &mut Subscription) -> Result<(), StateError>;
    fn save(item: &Subscription, row: &mut Object);
    fn payload(key: &str, item: &Subscription) -> Value;
    /// Add the fields of this kind to an answer.
    fn describe(item: &Subscription, receipt: &mut Object);
}

/// How a manager sends, keeps time and saves its waiting subscriptions.
#[derive(Clone)]
pub struct Options {
    pub sender: Sender,
    pub clock: Clock,
    pub state_path: Option<PathBuf>,
    capacity: usize,
    /// The wait before the first retry; each later one is twice as long.
    retry_delay: Duration,
}

impl Options {
    pub fn new(state_path: Option<PathBuf>) -> Self {
        Options {
            sender: Arc::new(post_event),
            clock: Clock::monotonic(),
            state_path,
            capacity: MAX_SUBSCRIPTIONS,
            retry_delay: Duration::from_secs(1),
        }
    }
}

/// The delivery thread.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Worker {
    Idle,
    Running,
    /// The thread ended because the state folder failed its checks. Nothing more is sent.
    Ended,
}

struct Inner {
    items: IndexMap<String, Subscription>,
    notices: Vec<Notice>,
    worker: Worker,
}

/// A flag that also ends a wait.
#[derive(Default)]
struct Stop {
    set: Mutex<bool>,
    changed: Condvar,
}

impl Stop {
    fn is_set(&self) -> bool {
        *self.set.lock()
    }

    fn set(&self) {
        *self.set.lock() = true;
        self.changed.notify_all();
    }

    /// Wait at most `time`; true when the flag is set.
    fn wait(&self, time: Duration) -> bool {
        let mut set = self.set.lock();
        self.changed.wait_while_for(&mut set, |set| !*set, time);
        *set
    }
}

struct Shared<K> {
    options: Options,
    inner: Mutex<Inner>,
    /// Told when the delivery thread ends.
    idle: Condvar,
    stop: Stop,
    kind: PhantomData<K>,
}

/// The subscriptions of one kind and the thread that delivers them.
pub struct Notifications<K: Kind> {
    shared: Arc<Shared<K>>,
}

enum Job {
    Notice(String),
    Event(String),
}

impl<K: Kind> Shared<K> {
    /// Forget subscriptions whose time ended.
    fn prune(&self, inner: &mut Inner) {
        let now = self.options.clock.now();
        inner.items.retain(|_, item| {
            item.state == State::Sending || item.expires_at.is_none_or(|expires_at| expires_at > now)
        });
    }

    fn receipt(key: &str, item: &Subscription) -> Object {
        let mut receipt = Object::new();
        receipt.insert("ok".into(), json!(true));
        receipt.insert("subscription_id".into(), json!(key));
        receipt.insert("state".into(), json!(item.state.name()));
        receipt.insert("attempts".into(), json!(item.attempts));
        K::describe(item, &mut receipt);
        receipt
    }

    fn row(key: &str, item: &Subscription) -> Value {
        let mut row = Object::new();
        row.insert("id".into(), json!(key));
        row.insert("url".into(), json!(*item.url));
        row.insert("event_id".into(), json!(item.event_id));
        row.insert("attempts".into(), json!(item.attempts));
        if item.blocked_events {
            row.insert("blocked_events".into(), json!(true));
        }
        K::save(item, &mut row);
        Value::Object(row)
    }

    /// Save the waiting subscriptions. Only a wait without an end needs durable storage. Vault contents,
    /// unlock tokens and credentials are never in it.
    fn persist(&self, inner: &Inner) -> Result<(), StateError> {
        let Some(path) = self.options.state_path.as_ref().filter(|_| !self.stop.is_set()) else {
            return Ok(());
        };
        let rows: Vec<Value> = inner
            .items
            .iter()
            .filter(|(_, item)| item.expires_at.is_none() && item.state.is_active())
            .map(|(key, item)| Self::row(key, item))
            .collect();
        // On Windows nothing is written until a subscription is saved.
        let create = !rows.is_empty() || cfg!(unix);
        state::write(path, &Value::Array(rows), create, false)
    }

    fn restore(&self, inner: &mut Inner) -> Result<(), StateError> {
        const INVALID: StateError = StateError::Invalid("invalid notification state");
        let Some(path) = &self.options.state_path else { return Ok(()) };
        let Some(data) = state::load(path, false)? else { return Ok(()) };
        let rows = data.as_array().filter(|rows| rows.len() <= MAX_SUBSCRIPTIONS).ok_or(INVALID)?;
        for row in rows {
            let row = row.as_object().ok_or(INVALID)?;
            let id =
                |name: &str| row.get(name).and_then(Value::as_str).filter(|id| is_hex(id, 32)).ok_or(INVALID);
            let (key, event_id) = (id("id")?, id("event_id")?);
            let attempts = row.get("attempts").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok());
            let attempts = attempts.filter(|attempts| *attempts <= MAX_ATTEMPTS).ok_or(INVALID)?;
            // A row without the field stays with the unlock event only.
            let blocked_events =
                row.get("blocked_events").map_or(Some(false), Value::as_bool).ok_or(INVALID)?;
            let url = row.get("url").ok_or(INVALID)?.as_str().filter(|url| valid_webhook_url(url));
            let mut item = Subscription::new(url.ok_or(StateError::Invalid(INVALID_WEBHOOK))?, None);
            item.event_id = event_id.to_owned();
            item.attempts = attempts;
            item.blocked_events = blocked_events;
            K::restore(row, &mut item)?;
            if attempts < MAX_ATTEMPTS {
                inner.items.insert(key.to_owned(), item);
            }
        }
        Ok(())
    }

    /// Start the delivery thread when something waits for it. There is at most one, and none while idle.
    fn start_worker(self: &Arc<Self>, inner: &mut Inner) {
        let waiting = inner.items.values().any(|item| item.state == State::Pending)
            || inner.notices.iter().any(|notice| notice.state == State::Pending);
        if inner.worker != Worker::Idle || !waiting {
            return;
        }
        let shared = Arc::clone(self);
        let thread = thread::Builder::new().name("akdbx-unlock-events".into());
        if thread.spawn(move || shared.deliver()).is_ok() {
            inner.worker = Worker::Running;
            return;
        }
        fail_pending(inner);
        for notice in &mut inner.notices {
            if notice.state == State::Pending {
                notice.state = State::Failed;
            }
        }
    }

    fn next_job(&self, inner: &mut Inner) -> Option<Job> {
        self.prune(inner);
        // Notices first: they report an older event than any unlock.
        inner.notices.retain(|notice| matches!(notice.state, State::Pending | State::Sending));
        for notice in inner.notices.iter_mut().filter(|notice| notice.state == State::Pending) {
            // A pending unlock waits behind its own earlier notice.
            if inner.items.get(&notice.key).is_some_and(can_be_told) {
                notice.state = State::Sending;
                return Some(Job::Notice(notice.event_id.clone()));
            }
            notice.state = State::Cancelled;
        }
        let (key, item) = inner.items.iter_mut().find(|(_, item)| item.state == State::Pending)?;
        item.state = State::Sending;
        Some(Job::Event(key.clone()))
    }

    fn deliver(&self) {
        let mut end = Worker::Idle;
        while !self.stop.is_set() {
            let mut inner = self.inner.lock();
            let Some(job) = self.next_job(&mut inner) else {
                inner.worker = Worker::Idle;
                self.idle.notify_all();
                return;
            };
            drop(inner);
            match job {
                Job::Notice(id) => self.deliver_notice(&id),
                Job::Event(key) => {
                    if self.deliver_event(&key).is_err() {
                        end = Worker::Ended;
                        break;
                    }
                }
            }
        }
        self.inner.lock().worker = end;
        self.idle.notify_all();
    }

    /// Wait before the next attempt; false when there is none.
    fn may_retry(&self, attempt: u32) -> bool {
        attempt + 1 < MAX_ATTEMPTS && !self.stop.wait(self.options.retry_delay * (1 << attempt))
    }

    fn deliver_notice(&self, id: &str) {
        let end = |state: State| {
            if let Some(notice) = self.inner.lock().notices.iter_mut().find(|notice| notice.event_id == id) {
                notice.state = state;
            }
        };
        for attempt in 0..MAX_ATTEMPTS {
            let message = {
                let inner = self.inner.lock();
                let notice = inner.notices.iter().find(|notice| notice.event_id == id);
                notice.filter(|_| !self.stop.is_set()).and_then(|notice| {
                    let item = inner.items.get(&notice.key).filter(|item| can_be_told(item))?;
                    Some((item.url.clone(), blocked_payload(notice)))
                })
            };
            let Some((url, payload)) = message else { return end(State::Cancelled) };
            if (self.options.sender)(&url, &payload).is_ok() {
                return end(State::Delivered);
            }
            if !self.may_retry(attempt) {
                return end(State::Failed);
            }
        }
    }

    /// Send the final event of one subscription. An error is a state folder that cannot be trusted or a
    /// result that cannot be saved.
    fn deliver_event(&self, key: &str) -> Result<(), StateError> {
        let first = self.inner.lock().items.get(key).map_or(MAX_ATTEMPTS, |item| item.attempts);
        for attempt in first..MAX_ATTEMPTS {
            let (url, payload) = {
                let mut inner = self.inner.lock();
                let now = self.options.clock.now();
                let Some(item) = inner.items.get_mut(key).filter(|item| item.state != State::Cancelled)
                else {
                    return Ok(());
                };
                if self.stop.is_set() {
                    return Ok(());
                }
                if item.expires_at.is_some_and(|expires_at| expires_at <= now) {
                    item.end(State::Expired);
                    return Ok(());
                }
                item.attempts += 1;
                let message = (item.url.clone(), K::payload(key, item));
                match self.persist(&inner) {
                    Ok(()) => message,
                    Err(StateError::Io(_)) => {
                        if let Some(item) = inner.items.get_mut(key) {
                            item.end(State::Failed);
                        }
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                }
            };
            // An error of the sender may hold the URL and its token: never keep or show it.
            let sent = (self.options.sender)(&url, &payload).is_ok();
            if !sent && self.may_retry(attempt) {
                continue;
            }
            let mut inner = self.inner.lock();
            if let Some(item) = inner.items.get_mut(key).filter(|item| item.state != State::Cancelled) {
                item.end(if sent { State::Delivered } else { State::Failed });
            }
            return self.persist(&inner);
        }
        Ok(())
    }
}

/// A subscription that still waits for its unlock, or for the event about it.
fn can_be_told(item: &Subscription) -> bool {
    matches!(item.state, State::Subscribed | State::Pending) && !item.url.is_empty()
}

fn fail_pending(inner: &mut Inner) {
    for item in inner.items.values_mut().filter(|item| item.state == State::Pending) {
        item.end(State::Failed);
    }
}

/// The subscription stays and later sends its unlock event.
fn blocked_payload(notice: &Notice) -> Value {
    json!({"event": "akdbx.unlock-blocked", "locked": true, "unlock_blocked": true,
           "subscription_id": notice.key, "event_id": notice.event_id, "subscription_state": "subscribed"})
}

impl<K: Kind> Notifications<K> {
    /// Load the saved subscriptions. A saved file that cannot be trusted refuses.
    pub fn new(options: Options) -> Result<Self, StateError> {
        let shared = Shared {
            options,
            inner: Mutex::new(Inner { items: IndexMap::new(), notices: Vec::new(), worker: Worker::Idle }),
            idle: Condvar::new(),
            stop: Stop::default(),
            kind: PhantomData,
        };
        shared.restore(&mut shared.inner.lock())?;
        Ok(Notifications { shared: Arc::new(shared) })
    }

    /// Register a callback. `ready` is true when the event already happened: it is then sent at once.
    ///
    /// The answer is a receipt or a refusal. An error is a state folder that cannot be trusted.
    pub fn subscribe(
        &self,
        request: &Object,
        ready: bool,
        subject: Option<&str>,
        result: Option<&str>,
    ) -> Result<Value, StateError> {
        let shared = &self.shared;
        if request.get("notification_protocol").and_then(Value::as_i64) != Some(1) {
            return Ok(json::refused("unlock notification protocol 1 required"));
        }
        let url = request.get("webhook_url").and_then(Value::as_str).filter(|url| valid_webhook_url(url));
        let Some(url) = url else { return Ok(json::refused(INVALID_WEBHOOK)) };
        let ttl = request.get("ttl").map_or(Some(0), Value::as_i64);
        let Some(ttl) = ttl.filter(|ttl| *ttl == 0 || (60..=3600).contains(ttl)) else {
            return Ok(json::refused("subscription TTL must be 0 (until unlock/cancel) or 60–3600 seconds"));
        };
        let blocked_events = request.get("blocked_events").map_or(Some(false), Value::as_bool);
        let Some(blocked_events) = blocked_events.filter(|blocked| !*blocked || subject.is_none()) else {
            return Ok(json::refused("blocked_events must be true or false on an unlock subscription"));
        };
        let receipt = |key: &str, item: &Subscription, expires_in: Value| {
            let mut receipt = Shared::<K>::receipt(key, item);
            receipt.insert("expires_in".into(), expires_in);
            Value::Object(receipt)
        };
        let mut guard = shared.inner.lock();
        let inner = &mut *guard;
        shared.prune(inner);
        if shared.stop.is_set() {
            return Ok(json::refused(format!("{} notifications stopped", K::LABEL)));
        }
        // A retry after a lost receipt reuses the existing subscription.
        let hash = url_hash(url);
        let known = |item: &Subscription| item.url_hash == hash && item.subject.as_deref() == subject;
        if let Some(index) = inner.items.values().position(known) {
            let item = &mut inner.items[index];
            if blocked_events && !item.blocked_events && item.state == State::Subscribed {
                // A retry can opt in; it never opts out.
                item.blocked_events = true;
                match shared.persist(inner) {
                    Err(StateError::Io(_)) => {
                        inner.items[index].blocked_events = false;
                        return Ok(json::refused(NOT_CHANGED));
                    }
                    result => result?,
                }
            }
            let (key, item) = inner.items.get_index(index).expect("the index that was found");
            let left = |expires_at: f64| (expires_at - shared.options.clock.now()).max(0.0) as i64;
            return Ok(receipt(key, item, json!(item.expires_at.map(left))));
        }
        if inner.items.len() >= shared.options.capacity {
            let Some(ended) = inner.items.values().position(|item| !item.state.is_active()) else {
                return Ok(json::refused(format!("{} subscription limit reached", K::LABEL)));
            };
            inner.items.shift_remove_index(ended);
        }
        let key = new_id();
        let mut item = Subscription::new(url, (ttl != 0).then(|| shared.options.clock.now() + ttl as f64));
        item.state = if ready { State::Pending } else { State::Subscribed };
        item.subject = subject.map(str::to_owned);
        item.result = result.map(str::to_owned);
        item.blocked_events = blocked_events;
        inner.items.insert(key.clone(), item);
        match shared.persist(inner) {
            Err(StateError::Io(_)) => {
                inner.items.shift_remove(&key);
                return Ok(json::refused(NOT_REGISTERED));
            }
            result => result?,
        }
        shared.start_worker(inner);
        let item = &inner.items[&key];
        Ok(receipt(&key, item, if ttl == 0 { Value::Null } else { json!(ttl) }))
    }

    /// The event happened: send it to each subscription that waits for exactly this subject.
    pub fn publish(&self, subject: Option<&str>, result: Option<&str>) {
        let mut inner = self.shared.inner.lock();
        self.shared.prune(&mut inner);
        for item in inner.items.values_mut() {
            if item.state == State::Subscribed && item.subject.as_deref() == subject {
                item.state = State::Pending;
                item.result = result.map(str::to_owned);
            }
        }
        // A failure here must never undo an accepted vault save.
        if self.shared.persist(&inner).is_err() {
            fail_pending(&mut inner);
        }
        self.shared.start_worker(&mut inner);
    }

    /// Tell the subscriptions that wait for an unlock and asked for it that the unlock link is blocked. The
    /// others get only the unlock event, because their reader may take any event as the unlock. A newer
    /// block replaces a notice that was not sent yet.
    pub fn publish_blocked(&self) {
        let mut guard = self.shared.inner.lock();
        let inner = &mut *guard;
        self.shared.prune(inner);
        if self.shared.stop.is_set() {
            return;
        }
        let waits = |item: &Subscription| {
            item.state == State::Subscribed && item.subject.is_none() && item.blocked_events
        };
        let waiting: Vec<String> =
            inner.items.iter().filter(|(_, item)| waits(item)).map(|(key, _)| key.clone()).collect();
        inner.notices.retain(|notice| {
            notice.state == State::Sending || notice.state == State::Pending && !waiting.contains(&notice.key)
        });
        let notices = waiting.into_iter();
        inner.notices.extend(notices.map(|key| Notice { key, event_id: new_id(), state: State::Pending }));
        self.shared.start_worker(inner);
    }

    /// The state of one subscription; `cancel` ends it first. An error is a cancel that was not saved.
    pub fn status(&self, key: Option<&str>, cancel: bool) -> Result<Value, StateError> {
        let mut guard = self.shared.inner.lock();
        let inner = &mut *guard;
        self.shared.prune(inner);
        let Some((key, item)) = key.and_then(|key| Some((key, inner.items.get_mut(key)?))) else {
            return Ok(json::refused(format!("unknown or expired {} subscription", K::LABEL)));
        };
        if cancel && item.state.is_active() {
            item.end(State::Cancelled);
            self.shared.persist(inner)?;
        }
        Ok(Value::Object(Shared::<K>::receipt(key, &inner.items[key])))
    }

    /// Deliver what a restored file already had ready.
    pub fn resume(&self) {
        self.shared.start_worker(&mut self.shared.inner.lock());
    }

    /// Save the waiting subscriptions, stop, and wait a short time for a delivery that runs. When the save
    /// fails, nothing stops.
    pub fn close(&self) -> Result<(), StateError> {
        let mut inner = self.shared.inner.lock();
        self.shared.persist(&inner)?;
        self.shared.stop.set();
        for item in inner.items.values_mut().filter(|item| item.state.is_active()) {
            item.end(State::Cancelled);
        }
        for notice in inner.notices.iter_mut().filter(|notice| notice.state == State::Pending) {
            notice.state = State::Cancelled;
        }
        let time = DELIVERY_TIMEOUT + Duration::from_millis(500);
        self.shared.idle.wait_while_for(&mut inner, |inner| inner.worker == Worker::Running, time);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
