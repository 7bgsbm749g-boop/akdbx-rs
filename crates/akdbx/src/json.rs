//! JSON text in the exact forms that other parts of akdbx sign, hash or print.
//!
//! The browser extension, the phone app and saved state compare some of these texts byte for byte, so their spaces,
//! escapes and numbers never change.

pub use serde_json::{Map, Value, json};
use std::fmt::Write;

pub type Object = Map<String, Value>;

#[derive(Clone, Copy)]
struct Form {
    item: &'static str,
    key: &'static str,
    ascii: bool,
    sorted: bool,
    indent: Option<usize>,
}

/// `separators=(',', ':')`: the wire form.
pub fn compact(value: &Value) -> String {
    text(value, Form { item: ",", key: ":", ascii: true, sorted: false, indent: None })
}

/// The wire form with sorted keys.
pub fn compact_sorted(value: &Value) -> String {
    text(value, Form { item: ",", key: ":", ascii: true, sorted: true, indent: None })
}

/// Sorted keys, no spaces and no escapes for other scripts: the form that hashes use.
pub fn canonical(value: &Value) -> String {
    text(value, Form { item: ",", key: ":", ascii: false, sorted: true, indent: None })
}

/// `json.dumps(value)` with its default spaces.
pub fn spaced(value: &Value) -> String {
    text(value, Form { item: ", ", key: ": ", ascii: true, sorted: false, indent: None })
}

/// `json.dumps(value, sort_keys=True)`.
pub fn spaced_sorted(value: &Value) -> String {
    text(value, Form { item: ", ", key: ": ", ascii: true, sorted: true, indent: None })
}

/// `json.dumps(value, indent=indent)`.
pub fn indented(value: &Value, indent: usize) -> String {
    text(value, Form { item: ",", key: ": ", ascii: true, sorted: false, indent: Some(indent) })
}

/// `json.dumps(value, indent=indent, sort_keys=True)`.
pub fn indented_sorted(value: &Value, indent: usize) -> String {
    text(value, Form { item: ",", key: ": ", ascii: true, sorted: true, indent: Some(indent) })
}

fn text(value: &Value, form: Form) -> String {
    let mut output = String::new();
    write(value, form, 0, &mut output);
    output
}

fn line(form: Form, depth: usize, output: &mut String) {
    if let Some(indent) = form.indent {
        output.push('\n');
        output.extend(std::iter::repeat_n(' ', indent * depth));
    }
}

fn write(value: &Value, form: Form, depth: usize, output: &mut String) {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(flag) => output.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => output.push_str(&self::number(number)),
        Value::String(value) => string(value, form.ascii, output),
        Value::Array(items) if items.is_empty() => output.push_str("[]"),
        Value::Object(items) if items.is_empty() => output.push_str("{}"),
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push_str(form.item);
                }
                line(form, depth + 1, output);
                write(item, form, depth + 1, output);
            }
            line(form, depth, output);
            output.push(']');
        }
        Value::Object(items) => {
            let mut items: Vec<_> = items.iter().collect();
            if form.sorted {
                items.sort_by_key(|item| item.0);
            }
            output.push('{');
            for (index, (key, item)) in items.into_iter().enumerate() {
                if index > 0 {
                    output.push_str(form.item);
                }
                line(form, depth + 1, output);
                string(key, form.ascii, output);
                output.push_str(form.key);
                write(item, form, depth + 1, output);
            }
            line(form, depth, output);
            output.push('}');
        }
    }
}

/// The text of a number: an exponent has a sign and at least two digits.
fn number(number: &serde_json::Number) -> String {
    let Some(value) = number.as_f64().filter(|_| number.is_f64()) else { return number.to_string() };
    if value == 0.0 || (1e-4..1e16).contains(&value.abs()) {
        return format!("{value:?}");
    }
    let text = format!("{value:e}");
    let (digits, exponent) = text.split_once('e').expect("an exponent");
    let (sign, exponent) = exponent.strip_prefix('-').map_or(('+', exponent), |exponent| ('-', exponent));
    format!("{digits}e{sign}{exponent:0>2}")
}

/// Add a JSON string to `output`.
pub fn string(value: &str, ascii: bool, output: &mut String) {
    output.push('"');
    for c in value.chars() {
        match c {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            '\u{8}' => output.push_str("\\b"),
            '\u{c}' => output.push_str("\\f"),
            c if (c as u32) < 0x20 || ascii && !matches!(c, ' '..='~') => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    write!(output, "\\u{unit:04x}").expect("writing to a string");
                }
            }
            c => output.push(c),
        }
    }
    output.push('"');
}

/// The wire form of an object that holds secrets, in one buffer that is wiped at its end and when it grows.
pub struct SecretObject(zeroize::Zeroizing<String>);

impl Default for SecretObject {
    fn default() -> Self {
        SecretObject::new()
    }
}

impl SecretObject {
    pub fn new() -> Self {
        SecretObject(zeroize::Zeroizing::new("{".to_owned()))
    }

    /// A buffer that grows by itself would leave its old bytes in free memory.
    fn reserve(&mut self, more: usize) {
        if self.0.capacity() - self.0.len() < more {
            let mut larger = zeroize::Zeroizing::new(String::with_capacity(2 * (self.0.len() + more)));
            larger.push_str(&self.0);
            self.0 = larger;
        }
    }

    fn name(&mut self, key: &str, size: usize) {
        self.reserve(6 * key.len() + 4 + size);
        if self.0.len() > 1 {
            self.0.push(',');
        }
        string(key, true, &mut self.0);
        self.0.push(':');
    }

    /// Add a text. A byte of it takes at most six in an escape.
    pub fn text(mut self, key: &str, value: &str) -> Self {
        self.name(key, 6 * value.len() + 2);
        string(value, true, &mut self.0);
        self
    }

    /// Add a value that is no secret.
    pub fn value(mut self, key: &str, value: &Value) -> Self {
        let value = compact(value);
        self.name(key, value.len());
        self.0.push_str(&value);
        self
    }

    /// An object that is no secret itself, such as the answer that a page gets.
    pub fn of(value: &Value) -> Self {
        let fields = value.as_object().into_iter().flatten();
        fields.fold(SecretObject::new(), |object, (key, value)| object.value(key, value))
    }

    pub fn object(mut self, key: &str, value: SecretObject) -> Self {
        let value = value.finish();
        self.name(key, value.len());
        self.0.push_str(&value);
        self
    }

    pub fn finish(mut self) -> zeroize::Zeroizing<String> {
        self.reserve(1);
        self.0.push('}');
        self.0
    }
}

/// `{"ok": false, "error": message}`: the answer for a refused request.
pub fn refused(message: impl Into<String>) -> Value {
    json!({"ok": false, "error": message.into()})
}

/// True when the object has exactly these keys.
pub fn has_only(object: &Object, keys: &[&str]) -> bool {
    object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_object_has_the_wire_form() {
        let value = json!({"a": "\u{1}\u{1F600}é\"", "b": [1, null], "c": {"d": ""}, "é": {}});
        let inner = SecretObject::new().text("d", "");
        let text = SecretObject::new()
            .text("a", "\u{1}\u{1F600}é\"")
            .value("b", &json!([1, null]))
            .object("c", inner)
            .object("é", SecretObject::new());
        assert_eq!(*text.finish(), compact(&value));
    }

    #[test]
    fn each_form_has_its_exact_text() {
        let value = json!({"b": [1, 2.5, 1e22, 1.5e-7, 100.0], "a": "é\u{1F600}\"\\\n\u{1}\u{7f}", "c": {}, "d": [null, true]});
        assert_eq!(
            compact(&value),
            r#"{"b":[1,2.5,1e+22,1.5e-07,100.0],"a":"\u00e9\ud83d\ude00\"\\\n\u0001"#.to_owned()
                + r#"\u007f","c":{},"d":[null,true]}"#
        );
        assert_eq!(canonical(&json!({"b": 1, "a": "é\u{7f}"})), "{\"a\":\"é\u{7f}\",\"b\":1}");
        assert_eq!(spaced(&json!({"b": 1, "a": [1, 2]})), r#"{"b": 1, "a": [1, 2]}"#);
        assert_eq!(
            indented(&json!({"b": 1, "a": [1, {}]}), 2),
            "{\n  \"b\": 1,\n  \"a\": [\n    1,\n    {}\n  ]\n}"
        );
    }
}
