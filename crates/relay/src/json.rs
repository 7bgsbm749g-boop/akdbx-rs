//! The members of a JSON object from a peer.
//!
//! Only the outer members are kept: no request of the protocol has more. Nested values are checked and dropped
//! without recursion, so a deep text costs no stack.

use std::collections::HashMap;

#[derive(Debug, PartialEq)]
pub enum Value {
    Text(String),
    Number(f64),
    Bool(bool),
    Null,
    /// The outer object. An object inside another value is `Nested`.
    Object(Members),
    Nested,
}

pub type Members = HashMap<String, Value>;

/// Stands for half of a surrogate pair, which a string cannot hold. It is not ASCII and not printable.
const HALF_PAIR: char = '\u{ffff}';
/// The longest whole number that is read.
const MAX_DIGITS: usize = 4300;

struct Reader<'a> {
    text: &'a str,
    at: usize,
}

/// The value of a JSON text, or `None` when it is not one.
pub fn parse(text: &str) -> Option<Value> {
    let mut reader = Reader { text, at: 0 };
    let mut members = Members::new();
    let mut open = Vec::new();
    let mut key = String::new();
    'value: loop {
        reader.skip_space();
        let mut value = match reader.peek() {
            Some(bracket @ (b'{' | b'[')) => {
                reader.at += 1;
                reader.skip_space();
                open.push(bracket);
                if reader.peek() == Some(if bracket == b'{' { b'}' } else { b']' }) {
                    // The empty value ends below, like every other one.
                    reader.at += 1;
                    open.pop();
                    if bracket == b'{' && open.is_empty() {
                        Value::Object(Members::new())
                    } else {
                        Value::Nested
                    }
                } else {
                    if bracket == b'{' {
                        let name = reader.key()?;
                        if open.len() == 1 {
                            key = name;
                        }
                    }
                    continue 'value;
                }
            }
            _ => reader.scalar()?,
        };
        loop {
            reader.skip_space();
            let Some(&bracket) = open.last() else {
                return (reader.at == text.len()).then_some(value);
            };
            let next = reader.peek()?;
            reader.at += 1;
            if bracket == b'{' && open.len() == 1 {
                members.insert(std::mem::take(&mut key), value);
            }
            match (bracket, next) {
                (b'{', b',') => {
                    reader.skip_space();
                    let name = reader.key()?;
                    if open.len() == 1 {
                        key = name;
                    }
                    continue 'value;
                }
                (b'[', b',') => continue 'value,
                (b'{', b'}') | (b'[', b']') => {
                    open.pop();
                    let outer = bracket == b'{' && open.is_empty();
                    value = if outer { Value::Object(std::mem::take(&mut members)) } else { Value::Nested };
                }
                _ => return None,
            }
        }
    }
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn take(&mut self, word: &str) -> bool {
        let found = self.text[self.at..].starts_with(word);
        if found {
            self.at += word.len();
        }
        found
    }

    /// The name of a member and the colon after it.
    fn key(&mut self) -> Option<String> {
        let key = self.string()?;
        self.skip_space();
        self.take(":").then_some(key)
    }

    fn string(&mut self) -> Option<String> {
        if !self.take("\"") {
            return None;
        }
        let mut value = String::new();
        loop {
            let rest = &self.text[self.at..];
            let end = rest.find(|c: char| matches!(c, '"' | '\\') || c < ' ')?;
            value.push_str(&rest[..end]);
            self.at += end + 1;
            match rest.as_bytes()[end] {
                b'"' => return Some(value),
                b'\\' => value.push(self.escape()?),
                _ => return None,
            }
        }
    }

    fn escape(&mut self) -> Option<char> {
        let kind = self.peek()?;
        self.at += 1;
        Some(match kind {
            b'"' | b'\\' | b'/' => char::from(kind),
            b'b' => '\x08',
            b'f' => '\x0c',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.unit()?;
                let after_first = self.at;
                if (0xd800..0xdc00).contains(&first) && self.take("\\u") {
                    if let Some(second @ 0xdc00..=0xdfff) = self.unit() {
                        return char::from_u32(0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00));
                    }
                    self.at = after_first;
                }
                char::from_u32(first).unwrap_or(HALF_PAIR)
            }
            _ => return None,
        })
    }

    fn unit(&mut self) -> Option<u32> {
        let digits = self.text.get(self.at..self.at + 4)?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        self.at += 4;
        u32::from_str_radix(digits, 16).ok()
    }

    fn scalar(&mut self) -> Option<Value> {
        if self.peek() == Some(b'"') {
            return self.string().map(Value::Text);
        }
        for (word, value) in [
            ("true", Value::Bool(true)),
            ("false", Value::Bool(false)),
            ("null", Value::Null),
            ("NaN", Value::Number(f64::NAN)),
            ("Infinity", Value::Number(f64::INFINITY)),
            ("-Infinity", Value::Number(f64::NEG_INFINITY)),
        ] {
            if self.take(word) {
                return Some(value);
            }
        }
        self.number()
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.at += 1;
        }
        self.at - start
    }

    fn number(&mut self) -> Option<Value> {
        let start = self.at;
        self.take("-");
        let whole = if self.take("0") { 1 } else { self.digits() };
        if whole == 0 {
            return None;
        }
        let mut end = self.at;
        if self.take(".") && self.digits() > 0 {
            end = self.at;
        }
        self.at = end;
        if self.take("e") || self.take("E") {
            let _ = self.take("+") || self.take("-");
            if self.digits() > 0 {
                end = self.at;
            }
        }
        self.at = end;
        let text = &self.text[start..end];
        if whole > MAX_DIGITS && text.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
            return None;
        }
        text.parse().ok().map(Value::Number)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members(text: &str) -> Members {
        match parse(text) {
            Some(Value::Object(members)) => members,
            other => panic!("{text}: {other:?}"),
        }
    }

    #[test]
    fn the_outer_members_are_read() {
        let found =
            members(r#" {"protocol": 1, "client":"a\n\u00e9\ud83d\ude00", "x": [1, {"y": []}], "t": true} "#);
        assert_eq!(found["protocol"], Value::Number(1.0));
        assert_eq!(found["client"], Value::Text("a\né😀".into()));
        assert_eq!((&found["x"], &found["t"]), (&Value::Nested, &Value::Bool(true)));
        assert_eq!(found.len(), 4);
        assert_eq!(members(r#"{"a":1,"a":{"a":2},"a":3}"#)["a"], Value::Number(3.0));
        assert_eq!(members("{}").len(), 0);
        assert_eq!(members(r#"{"a":"\ud800"}"#)["a"], Value::Text(HALF_PAIR.into()));
    }

    #[test]
    fn other_values_are_not_objects() {
        for (text, value) in [
            ("[]", Value::Nested),
            ("[{}]", Value::Nested),
            ("-1.5e3", Value::Number(-1500.0)),
            ("null", Value::Null),
            ("\"\"", Value::Text(String::new())),
            ("-Infinity", Value::Number(f64::NEG_INFINITY)),
        ] {
            assert_eq!(parse(text), Some(value), "{text}");
        }
    }

    #[test]
    fn wrong_texts_are_refused() {
        for text in [
            "",
            "{",
            "{\"a\"}",
            "{\"a\":}",
            "{\"a\":1,}",
            "{,}",
            "[1,]",
            "[1 2]",
            "{\"a\":1]",
            "01",
            "1.",
            "-",
            "1e",
            "+1",
            ".5",
            "tru",
            "{} x",
            "\"\n\"",
            "\"\\x\"",
            "\"\\u12\"",
            "\"\\u12é\"",
            "\"",
            "\u{feff}{}",
            "'a'",
            &"1".repeat(4301),
        ] {
            assert_eq!(parse(text), None, "{text:?}");
        }
        assert!(parse(&format!("{}.0", "1".repeat(4301))).is_some());
    }

    #[test]
    fn a_deep_text_needs_no_stack() {
        let depth = 1_000_000;
        assert_eq!(parse(&format!("{}{}", "[".repeat(depth), "]".repeat(depth))), Some(Value::Nested));
        assert_eq!(parse(&"[".repeat(depth)), None);
    }
}
