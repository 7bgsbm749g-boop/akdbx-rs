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

/// Only these fields.
pub fn has_at_most(response: &Object, names: &[&str]) -> bool {
    response.keys().all(|name| names.contains(&name.as_str()))
}
