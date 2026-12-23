//! Checks of the fields in an answer or in the broker's capabilities.

use crate::json::{self, Object, Value};

/// Typed reads. A field of another type counts as absent.
pub trait Fields {
    fn field(&self, name: &str) -> Option<&Value>;

    fn is_true(&self, name: &str) -> bool {
        self.field(name) == Some(&Value::Bool(true))
    }

    fn is_false(&self, name: &str) -> bool {
        self.field(name) == Some(&Value::Bool(false))
    }

    fn number(&self, name: &str) -> Option<i64> {
        self.field(name)?.as_i64()
    }

    fn string(&self, name: &str) -> Option<&str> {
        self.field(name)?.as_str()
    }

    fn items(&self, name: &str) -> Option<&Vec<Value>> {
        self.field(name)?.as_array()
    }

    fn succeeded(&self) -> bool {
        self.is_true("ok")
    }

    /// The broker answers and has a capability with this protocol number.
    fn has_protocol(&self, name: &str, protocol: i64) -> bool {
        self.succeeded() && self.number(name) == Some(protocol)
    }

    /// A list that names `value`.
    fn lists(&self, name: &str, value: &str) -> bool {
        self.items(name).is_some_and(|items| items.iter().any(|item| item == value))
    }
}

impl Fields for Object {
    fn field(&self, name: &str) -> Option<&Value> {
        self.get(name)
    }
}

/// `length` lower-case hexadecimal digits.
pub fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// An object with exactly these fields, each a text.
pub fn is_texts(value: Option<&Value>, names: &[&str]) -> bool {
    value
        .and_then(Value::as_object)
        .is_some_and(|object| json::has_only(object, names) && object.values().all(Value::is_string))
}

/// The data that names an entry in an answer.
pub fn is_metadata(value: Option<&Value>) -> bool {
    is_texts(value, &["title", "username", "url", "group"])
}

/// The path of a link in an answer. The request checked the link itself.
pub fn link_path(response: &Object, name: &str) -> Option<String> {
    Some(crate::site_url::UrlParts::parse(response.string(name)?).ok()?.path)
}

/// The parts that every answer about a one-shot subscription has: its identifier, state and attempts.
pub fn is_subscription(response: &Object) -> bool {
    const STATES: [&str; 7] =
        ["subscribed", "pending", "sending", "delivered", "failed", "cancelled", "expired"];
    response.string("subscription_id").is_some_and(|id| is_hex(id, 32))
        && response.string("state").is_some_and(|state| STATES.contains(&state))
        && response.number("attempts").is_some_and(|attempts| (0..=3).contains(&attempts))
}

/// A refusal with only one of these texts.
pub fn is_known_refusal(response: &Object, errors: &[&str]) -> bool {
    response.is_false("ok")
        && json::has_only(response, &["ok", "error"])
        && response.string("error").is_some_and(|error| errors.contains(&error))
}

/// A refusal with a text of at most `limit` characters. Only a locked vault adds its private link.
pub fn is_short_refusal(response: &Object, limit: usize) -> bool {
    let error = response.string("error");
    let allowed: &[&str] = match error {
        Some("vault locked") => &["ok", "error", "unlock_url", "unlock_blocked"],
        _ => &["ok", "error"],
    };
    response.is_false("ok")
        && error.is_some_and(|error| error.chars().count() <= limit)
        && has_at_most(response, allowed)
}

/// Only these fields.
pub fn has_at_most(response: &Object, names: &[&str]) -> bool {
    response.keys().all(|name| names.contains(&name.as_str()))
}
