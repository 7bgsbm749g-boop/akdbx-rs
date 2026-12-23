//! One-shot browser and Android pairing webhooks.
//!
//! An agent that gives the user a pairing link registers a webhook and ends its turn. When a browser is
//! paired and attached, so that it can fill now, the broker posts one `akdbx.extension-paired` event. A
//! pairing approved while the extension is not connected sends the event when that key attaches again. A
//! subscription can name the pairing code to wait for that one browser key, or no code to wait for any
//! browser. A code is not a secret: the popup and the pairing page show it.
//!
//! An Android approval wakes only the waits for that device, never one for any browser. Its event has no
//! device identifier and no permissions.
//!
//! A broker restart ends every pairing, so a restored subscription waits for the next one. The extension
//! keeps its key, and so its code, until the browser restarts.

use super::{Kind, Notifications, Options, StateError, Subscription, is_hex};
use crate::json::{self, Object, Value, json};
use std::ops::Deref;

/// The browsers whose extension can be paired.
pub const BROWSERS: [&str; 6] = ["helium", "chrome", "edge", "chromium", "brave", "firefox"];
const FIELDS: [&str; 5] = ["action", "notification_protocol", "webhook_url", "ttl", "code"];
pub const INVALID: &str = "pairing notification protocol 1 and a valid pairing code or none required";

/// The identifier of an Android device.
pub fn is_device(code: &str) -> bool {
    is_hex(code, 32)
}

/// Two groups of four characters, without the letters and digits that look alike.
fn is_browser_code(code: &str) -> bool {
    let valid = |group: &str| {
        group.len() == 4
            && group.bytes().all(|byte| matches!(byte, b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'2'..=b'9'))
    };
    code.split_once('-').is_some_and(|(first, second)| valid(first) && valid(second))
}

pub fn valid_code(code: Option<&str>) -> bool {
    code.is_none_or(|code| is_device(code) || is_browser_code(code))
}

pub fn capabilities() -> Value {
    json!({"pairing_notifications_supported": true, "pairing_notifications_protocol": 1,
           "pairing_notifications_until_paired": true})
}

/// A code in a request or a saved row: `None` for a value that is not text.
fn code(object: &Object) -> Option<Option<&str>> {
    match object.get("code") {
        None | Some(Value::Null) => Some(None),
        Some(code) => code.as_str().map(Some),
    }
}

pub struct Pairing;

impl Kind for Pairing {
    const LABEL: &'static str = "pairing";

    fn restore(row: &Object, item: &mut Subscription) -> Result<(), StateError> {
        let code = code(row).filter(|code| valid_code(*code));
        // The pairing that the broker had is gone: wait for the next one.
        let code = code.ok_or(StateError::Invalid("invalid pairing notification state"))?;
        item.subject = code.map(str::to_owned);
        Ok(())
    }

    fn save(item: &Subscription, row: &mut Object) {
        row.insert("code".into(), json!(item.subject));
    }

    fn payload(key: &str, item: &Subscription) -> Value {
        if item.subject.as_deref().is_some_and(is_device) {
            return json!({"event": "akdbx.android-paired", "subscription_id": key, "event_id": item.event_id});
        }
        json!({"event": "akdbx.extension-paired", "browser": item.result, "subscription_id": key,
               "event_id": item.event_id})
    }

    fn describe(item: &Subscription, receipt: &mut Object) {
        receipt.insert("code".into(), json!(item.subject));
        receipt.insert("browser".into(), json!(item.result));
    }
}

pub struct PairingNotifications {
    events: Notifications<Pairing>,
}

impl Deref for PairingNotifications {
    type Target = Notifications<Pairing>;

    fn deref(&self) -> &Self::Target {
        &self.events
    }
}

impl PairingNotifications {
    pub fn new(options: Options) -> Result<Self, StateError> {
        Ok(PairingNotifications { events: Notifications::new(options)? })
    }

    /// Wait for a browser. `paired` gives the browser that is already paired for a code, or for any.
    pub fn subscribe_pairing(
        &self,
        request: &Object,
        paired: impl FnOnce(Option<&str>) -> Option<String>,
    ) -> Result<Value, StateError> {
        let code = code(request).filter(|code| only_fields(request) && code.is_none_or(is_browser_code));
        let Some(code) = code else { return Ok(json::refused(INVALID)) };
        // The user may have been faster than the agent: then the event goes out at once.
        let browser = paired(code);
        self.events.subscribe(request, browser.is_some(), code, browser.as_deref())
    }

    /// Wait for an Android device. `paired` says that it is paired already.
    pub fn subscribe_android(&self, request: &Object, paired: bool) -> Result<Value, StateError> {
        match code(request).flatten().filter(|code| only_fields(request) && is_device(code)) {
            Some(code) => self.events.subscribe(request, paired, Some(code), None),
            None => Ok(json::refused(INVALID)),
        }
    }

    /// A browser key became paired: wake the waits for its code and the waits for any browser.
    pub fn publish_paired(&self, code: &str, browser: &str) {
        if BROWSERS.contains(&browser) {
            for subject in [Some(code), None] {
                self.events.publish(subject, Some(browser));
            }
        }
    }
}

fn only_fields(request: &Object) -> bool {
    request.keys().all(|key| FIELDS.contains(&key.as_str()))
}
