//! One-shot results of a private save page, keyed by its write handle.
//!
//! The event carries only its name, the result and two random IDs: no card or entry data. The write handle is
//! saved only as a SHA-256 hash.

use super::{Kind, Notifications, Options, State, StateError, Subscription, is_hex};
use crate::json::{self, Object, Value, json};
use crate::versions::sha256_hex;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::ops::Deref;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

pub const RESULTS: [&str; 5] = ["saved", "failed", "cancelled", "expired", "interrupted"];

pub fn capabilities() -> Value {
    json!({"card_save_notifications_supported": true, "card_save_notifications_protocol": 1,
           "card_save_notifications_until_result": true})
}

/// The names of one family of save results.
pub trait SaveKind: Send + Sync + 'static {
    const LABEL: &'static str;
    const EVENT: &'static str;
    const PROTOCOL_ERROR: &'static str;
    const INVALID_STATE: &'static str;
}

pub struct CardSave;

impl SaveKind for CardSave {
    const LABEL: &'static str = "card-save";
    const EVENT: &'static str = "akdbx.card-save";
    const PROTOCOL_ERROR: &'static str = "card-save notification protocol 1 and exact write handle required";
    const INVALID_STATE: &'static str = "invalid card-save notification state";
}

impl<K: SaveKind> Kind for K {
    const LABEL: &'static str = K::LABEL;

    fn restore(row: &Object, item: &mut Subscription) -> Result<(), StateError> {
        const NULL: Value = Value::Null;
        let subject = row.get("subject").and_then(Value::as_str).filter(|subject| is_hex(subject, 64));
        let result = match row.get("result").unwrap_or(&NULL) {
            Value::Null => Some("interrupted"),
            result => result.as_str().filter(|result| RESULTS.contains(result)),
        };
        let (Some(subject), Some(result)) = (subject, result) else {
            return Err(StateError::Invalid(K::INVALID_STATE));
        };
        // A private form is not restored. Report the interruption, and never a save of a lost write.
        item.subject = Some(subject.to_owned());
        item.result = Some(result.to_owned());
        item.state = State::Pending;
        Ok(())
    }

    fn save(item: &Subscription, row: &mut Object) {
        row.insert("subject".into(), json!(item.subject));
        row.insert("result".into(), json!(item.result));
    }

    fn payload(key: &str, item: &Subscription) -> Value {
        json!({"event": K::EVENT, "state": item.result, "subscription_id": key, "event_id": item.event_id})
    }

    fn describe(item: &Subscription, receipt: &mut Object) {
        receipt.insert("result".into(), json!(item.result));
    }
}

/// Called with the write handle of a form whose time ended.
pub type ExpireHandler = Arc<dyn Fn(&str) + Send + Sync>;

pub struct SaveNotifications<K: SaveKind> {
    events: Notifications<K>,
    expire: ExpireHandler,
    /// One deadline for each form, by subject. Dropping the sender ends the wait. The lock of the
    /// subscriptions is always taken first.
    timers: Mutex<HashMap<String, mpsc::Sender<()>>>,
}

pub type CardSaveNotifications = SaveNotifications<CardSave>;

impl<K: SaveKind> Deref for SaveNotifications<K> {
    type Target = Notifications<K>;

    fn deref(&self) -> &Self::Target {
        &self.events
    }
}

impl<K: SaveKind> SaveNotifications<K> {
    /// Restored results wait for [`Notifications::resume`], when the broker's socket is ready.
    pub fn new(options: Options, expire: ExpireHandler) -> Result<Self, StateError> {
        Ok(SaveNotifications { events: Notifications::new(options)?, expire, timers: Mutex::default() })
    }

    /// Wait for the result of one form. `state` is its state now, and `expires` is its end on the clock of the
    /// options.
    pub fn subscribe_save(&self, request: &Object, state: &str, expires: f64) -> Result<Value, StateError> {
        let handle = request.get("write_handle").and_then(Value::as_str).filter(|handle| is_hex(handle, 64));
        let keys = ["action", "notification_protocol", "webhook_url", "write_handle"];
        let protocol = request.get("notification_protocol").and_then(Value::as_i64) == Some(1);
        let Some(handle) = handle.filter(|_| protocol && json::has_only(request, &keys)) else {
            return Ok(json::refused(K::PROTOCOL_ERROR));
        };
        let subject = sha256_hex(handle.as_bytes());
        let result = (state != "pending").then_some(state);
        let receipt = self.events.subscribe(request, result.is_some(), Some(&subject), result)?;
        if receipt["state"] == "subscribed" {
            let shared = &self.events.shared;
            let _lock = shared.inner.lock();
            let mut timers = self.timers.lock();
            if !shared.stop.is_set() && !timers.contains_key(&subject) {
                let time = (expires - shared.options.clock.now()).max(0.0);
                timers.insert(subject, self.timer(time, handle.to_owned()));
            }
        }
        Ok(receipt)
    }

    /// Call the handler once after `time` seconds, unless the sender is dropped before.
    fn timer(&self, time: f64, handle: String) -> mpsc::Sender<()> {
        let (sender, receiver) = mpsc::channel();
        let expire = Arc::clone(&self.expire);
        let time = Duration::try_from_secs_f64(time).unwrap_or(Duration::MAX);
        let wait = move || {
            if receiver.recv_timeout(time) == Err(mpsc::RecvTimeoutError::Timeout) {
                expire(&handle);
            }
        };
        // Without a thread the form still ends; only its event then waits for the next request.
        let _ = thread::Builder::new().name("akdbx-save-deadline".into()).spawn(wait);
        sender
    }

    /// The form of a write handle reached a result.
    pub fn publish_save(&self, handle: &str, state: &str) {
        if !RESULTS.contains(&state) {
            return;
        }
        let subject = sha256_hex(handle.as_bytes());
        {
            let inner = self.events.shared.inner.lock();
            self.timers.lock().remove(&subject);
            if !inner.items.values().any(|item| waits(item, Some(&subject))) {
                // Nothing waits for this write: do not write the state file again.
                return;
            }
        }
        self.events.publish(Some(&subject), Some(state));
    }

    /// As [`Notifications::status`]; a cancel of the last wait also ends the deadline of its form.
    pub fn status(&self, key: Option<&str>, cancel: bool) -> Result<Value, StateError> {
        let receipt = self.events.status(key, cancel)?;
        if let Some(key) = key.filter(|_| cancel && receipt["ok"] == true) {
            let inner = self.events.shared.inner.lock();
            if let Some(subject) = inner.items.get(key).and_then(|item| item.subject.as_deref())
                && !inner.items.values().any(|item| waits(item, Some(subject)))
            {
                self.timers.lock().remove(subject);
            }
        }
        Ok(receipt)
    }

    pub fn close(&self) -> Result<(), StateError> {
        {
            let _lock = self.events.shared.inner.lock();
            self.timers.lock().clear();
        }
        self.events.close()
    }
}

fn waits(item: &Subscription, subject: Option<&str>) -> bool {
    item.state == State::Subscribed && item.subject.as_deref() == subject
}
