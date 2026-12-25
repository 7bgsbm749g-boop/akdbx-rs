//! One-shot webhooks for texts; an event carries only the source and the message ID.
//!
//! An agent that lets a site send a verification text registers a webhook and ends its turn. When the next
//! text with a code arrives (from one source, or from any), the broker posts one `akdbx.sms-received` event
//! with the source name and the message ID for a later fill. The event never carries the code, the text or
//! the sender.
//!
//! A subscription can give `since` (Unix seconds): a text already received at or after that time sends the
//! event at once, so a text that arrives between a wait and the subscription is not missed. A broker restart
//! loses the texts, so a restored subscription waits for the next one.
//!
//! An `any_text` subscription is for the setup or test page of a source: it wakes on the next text that one
//! source forwards, with or without a code. Its event adds `result` and has a message ID only when a code
//! was kept.

use super::{Kind, Notifications, Options, StateError, Subscription, is_hex, url_hash};
use crate::json::{self, Object, Value, json};
use std::ops::Deref;

/// What became of a text that a source forwarded.
pub const RESULTS: [&str; 5] = ["code", "empty", "no-code-word", "no-code", "several-codes"];
/// The end of the subject of an `any_text` subscription; the name of a source never has a space.
const ANY_TEXT: &str = " any-text";
const FIELDS: [&str; 8] =
    ["action", "sms_protocol", "notification_protocol", "webhook_url", "ttl", "source", "since", "any_text"];
const INVALID: &str = "sms notification protocol 1 and a valid source name or none required";
const INVALID_ANY: &str = "an any-text sms subscription needs one source and no since time";

pub fn capabilities() -> Value {
    json!({"sms_notifications_supported": true, "sms_notifications_protocol": 1,
           "sms_notifications_any_text": true})
}

/// The name of a source: at most 32 lower-case letters, digits and inner or final hyphens.
pub fn is_source_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && !name.starts_with('-')
        && name.bytes().all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

pub fn is_message_id(id: &str) -> bool {
    is_hex(id, 32)
}

/// The source of a subject, and whether it waits for any text.
fn split(subject: Option<&str>) -> (Option<&str>, bool) {
    match subject.and_then(|subject| subject.strip_suffix(ANY_TEXT)) {
        Some(source) => (Some(source), true),
        None => (subject, false),
    }
}

/// The source, message ID and result of the text that woke a subscription. The saved result is `SOURCE ID`
/// for a text with a code, and `SOURCE ID RESULT` or `SOURCE - RESULT` for any text.
fn message(item: &Subscription) -> [Option<&str>; 3] {
    let parts: Vec<_> = item.result.as_deref().unwrap_or_default().split(' ').collect();
    match parts[..] {
        [source, id] if is_source_name(source) && is_message_id(id) => [Some(source), Some(id), None],
        [source, id, result]
            if is_source_name(source) && RESULTS.contains(&result) && (id == "-" || is_message_id(id)) =>
        {
            [Some(source), Some(id).filter(|id| *id != "-"), Some(result)]
        }
        _ => [None; 3],
    }
}

/// A source name in a request or a saved row: `None` for an invalid one.
fn source(object: &Object) -> Option<Option<&str>> {
    match object.get("source") {
        None | Some(Value::Null) => Some(None),
        Some(source) => source.as_str().filter(|source| is_source_name(source)).map(Some),
    }
}

pub struct Sms;

impl Kind for Sms {
    const LABEL: &'static str = "sms";

    fn restore(row: &Object, item: &mut Subscription) -> Result<(), StateError> {
        let any_text = row.get("any_text").map_or(Some(false), Value::as_bool);
        item.subject = match (source(row), any_text) {
            (Some(source), Some(false)) => source.map(str::to_owned),
            (Some(Some(source)), Some(true)) => Some(format!("{source}{ANY_TEXT}")),
            _ => return Err(StateError::Invalid("invalid sms notification state")),
        };
        Ok(())
    }

    fn save(item: &Subscription, row: &mut Object) {
        let (source, any_text) = split(item.subject.as_deref());
        row.insert("source".into(), json!(source));
        if any_text {
            row.insert("any_text".into(), json!(true));
        }
    }

    fn payload(key: &str, item: &Subscription) -> Value {
        let [source, id, result] = message(item);
        let mut payload = json!({"event": "akdbx.sms-received", "source": source, "message_id": id,
                                 "subscription_id": key, "event_id": item.event_id});
        if split(item.subject.as_deref()).1 {
            payload["result"] = json!(result);
        }
        payload
    }

    fn describe(item: &Subscription, receipt: &mut Object) {
        let [source, id, result] = message(item);
        let (subject, any_text) = split(item.subject.as_deref());
        receipt.insert("source".into(), json!(subject.or(source)));
        receipt.insert("message_id".into(), json!(id));
        if any_text {
            receipt.insert("any_text".into(), json!(true));
            receipt.insert("result".into(), json!(result));
        }
    }
}

pub struct SmsNotifications {
    events: Notifications<Sms>,
}

impl Deref for SmsNotifications {
    type Target = Notifications<Sms>;

    fn deref(&self) -> &Self::Target {
        &self.events
    }
}

impl SmsNotifications {
    pub fn new(options: Options) -> Result<Self, StateError> {
        Ok(SmsNotifications { events: Notifications::new(options)? })
    }

    /// Wait for a text. `received` gives the source and message ID of a text with a code that arrived from a
    /// source (or any) at or after a time.
    pub fn subscribe_text(
        &self,
        request: &Object,
        received: impl FnOnce(Option<&str>, f64) -> Option<(String, String)>,
    ) -> Result<Value, StateError> {
        let since = match request.get("since") {
            None | Some(Value::Null) => Some(None),
            Some(since) => {
                since.as_f64().filter(|since| (0.0..(1u64 << 34) as f64).contains(since)).map(Some)
            }
        };
        let known = request.keys().all(|key| FIELDS.contains(&key.as_str()));
        let (Some(source), Some(since), true) = (source(request), since, known) else {
            return Ok(json::refused(INVALID));
        };
        let any_text = request.get("any_text").map_or(Some(false), Value::as_bool);
        let any_text = any_text.filter(|any_text| !*any_text || source.is_some() && since.is_none());
        let Some(any_text) = any_text else { return Ok(json::refused(INVALID_ANY)) };
        let subject =
            source.map(|source| if any_text { format!("{source}{ANY_TEXT}") } else { source.into() });
        if let Some(url) = request.get("webhook_url").and_then(Value::as_str) {
            // After an event or a cancel, the same URL and source start a new wait: the old one is over.
            let hash = url_hash(url);
            self.events
                .shared
                .inner
                .lock()
                .items
                .retain(|_, item| item.url_hash != hash || item.subject != subject || item.state.is_active());
        }
        let found = since.and_then(|since| received(source, since));
        let result = found.map(|(source, id)| format!("{source} {id}"));
        self.events.subscribe(request, result.is_some(), subject.as_deref(), result.as_deref())
    }

    /// A text with a code arrived: wake the waits for its source and the waits for any source.
    pub fn publish_text(&self, source: &str, message_id: &str) {
        if is_source_name(source) && is_message_id(message_id) {
            for subject in [Some(source), None] {
                self.events.publish(subject, Some(&format!("{source} {message_id}")));
            }
        }
    }

    /// A source forwarded a text, kept or dropped: wake its waits for any text.
    pub fn publish_any(&self, source: &str, message_id: Option<&str>, result: &str) {
        if is_source_name(source) && RESULTS.contains(&result) && message_id.is_none_or(is_message_id) {
            let text = format!("{source} {} {result}", message_id.unwrap_or("-"));
            self.events.publish(Some(&format!("{source}{ANY_TEXT}")), Some(&text));
        }
    }
}
