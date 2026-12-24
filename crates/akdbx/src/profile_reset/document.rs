//! JSON files of a browser, read and written without a change to the parts that stay.
//!
//! The browser's own numbers and texts must survive the rewrite: integers of any size, and texts with half of a
//! surrogate pair, which a JavaScript page can store.

use std::fmt::Write;

/// Deeper data is not read. Browsers nest far less.
const DEEPEST: usize = 900;

/// A text as its characters; half of a surrogate pair stays as its number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text(Vec<u32>);

impl Text {
    /// The text with a replacement character for each half of a pair.
    pub fn lossy(&self) -> String {
        self.0.iter().map(|c| char::from_u32(*c).unwrap_or(char::REPLACEMENT_CHARACTER)).collect()
    }

    pub fn is(&self, text: &str) -> bool {
        self.0.iter().copied().eq(text.chars().map(u32::from))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Null,
    Bool(bool),
    /// An integer as its digits.
    Integer(String),
    Float(f64),
    Text(Text),
    List(Vec<Node>),
    /// The members in their order. A later member replaces an earlier one with the same name.
    Object(Vec<(Text, Node)>),
}

impl Node {
    pub fn get_mut(&mut self, name: &str) -> Option<&mut Node> {
        match self {
            Node::Object(members) => members.iter_mut().find(|(key, _)| key.is(name)).map(|(_, value)| value),
            _ => None,
        }
    }
}

struct Reader<'a> {
    data: &'a str,
    position: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.data.as_bytes().get(self.position).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.position += 1;
        }
    }

    fn take(&mut self, text: &str) -> Option<()> {
        self.data[self.position..].starts_with(text).then(|| self.position += text.len())
    }

    fn take_digits(&mut self) -> usize {
        let start = self.position;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.position += 1;
        }
        self.position - start
    }

    fn number(&mut self) -> Option<Node> {
        let start = self.position;
        let negative = self.take("-").is_some();
        if self.take("0").is_none() && self.take_digits() == 0 {
            return None;
        }
        let digits = &self.data[start..self.position];
        let mut float = false;
        // A point or exponent without digits is not a part of the number.
        let end = self.position;
        if self.take(".").is_some() {
            if self.take_digits() > 0 { float = true } else { self.position = end }
        }
        let end = self.position;
        if self.take("e").or_else(|| self.take("E")).is_some() {
            let _ = self.take("+").or_else(|| self.take("-"));
            if self.take_digits() > 0 { float = true } else { self.position = end }
        }
        Some(if float {
            Node::Float(self.data[start..self.position].parse().ok()?)
        } else {
            // There is no negative zero among the integers.
            Node::Integer(if negative && digits == "-0" { "0" } else { digits }.to_owned())
        })
    }

    fn unit(&mut self) -> Option<u32> {
        let digits = self.data.get(self.position..self.position + 4)?;
        let plain = digits.bytes().all(|byte| byte.is_ascii_hexdigit());
        self.position += 4;
        plain.then(|| u32::from_str_radix(digits, 16).ok())?
    }

    fn text(&mut self) -> Option<Text> {
        self.take("\"")?;
        let mut output = Vec::new();
        loop {
            let c = self.data[self.position..].chars().next()?;
            self.position += c.len_utf8();
            match c {
                '"' => return Some(Text(output)),
                '\\' => {
                    let escape = self.peek()?;
                    self.position += 1;
                    output.push(match escape {
                        b'"' | b'\\' | b'/' => u32::from(escape),
                        b'b' => 8,
                        b'f' => 12,
                        b'n' => 10,
                        b'r' => 13,
                        b't' => 9,
                        b'u' => self.escaped()?,
                        _ => return None,
                    });
                }
                c if c < ' ' => return None,
                c => output.push(u32::from(c)),
            }
        }
    }

    /// The character of a `\u` escape, with the second escape of a pair.
    fn escaped(&mut self) -> Option<u32> {
        let high = self.unit()?;
        let after = self.position;
        if (0xd800..0xdc00).contains(&high) && self.take("\\u").is_some() {
            match self.unit() {
                Some(low @ 0xdc00..0xe000) => {
                    return Some(0x10000 + ((high - 0xd800) << 10 | (low - 0xdc00)));
                }
                _ => self.position = after,
            }
        }
        Some(high)
    }

    /// The items between two marks, separated by commas.
    fn items(&mut self, end: &str, mut item: impl FnMut(&mut Self) -> Option<()>) -> Option<()> {
        self.position += 1;
        self.skip_space();
        if self.take(end).is_some() {
            return Some(());
        }
        loop {
            self.skip_space();
            item(self)?;
            self.skip_space();
            if self.take(end).is_some() {
                return Some(());
            }
            self.take(",")?;
        }
    }

    fn node(&mut self, depth: usize) -> Option<Node> {
        if depth > DEEPEST {
            return None;
        }
        match self.peek()? {
            b'"' => self.text().map(Node::Text),
            b'[' => {
                let mut list = Vec::new();
                self.items("]", |reader| {
                    list.push(reader.node(depth + 1)?);
                    Some(())
                })?;
                Some(Node::List(list))
            }
            b'{' => {
                let mut members = indexmap::IndexMap::new();
                self.items("}", |reader| {
                    let key = reader.text()?;
                    reader.skip_space();
                    reader.take(":")?;
                    reader.skip_space();
                    let value = reader.node(depth + 1)?;
                    members.insert(key.0, value);
                    Some(())
                })?;
                Some(Node::Object(members.into_iter().map(|(key, value)| (Text(key), value)).collect()))
            }
            b'n' => self.take("null").map(|()| Node::Null),
            b't' => self.take("true").map(|()| Node::Bool(true)),
            b'f' => self.take("false").map(|()| Node::Bool(false)),
            b'N' => self.take("NaN").map(|()| Node::Float(f64::NAN)),
            b'I' => self.take("Infinity").map(|()| Node::Float(f64::INFINITY)),
            b'-' if self.take("-Infinity").is_some() => Some(Node::Float(f64::NEG_INFINITY)),
            _ => self.number(),
        }
    }
}

pub fn parse(data: &str) -> Option<Node> {
    let mut reader = Reader { data, position: 0 };
    reader.skip_space();
    let node = reader.node(0)?;
    reader.skip_space();
    (reader.position == data.len()).then_some(node)
}

fn write_text(text: &Text, output: &mut String) {
    output.push('"');
    for c in &text.0 {
        match char::from_u32(*c) {
            Some('"') => output.push_str("\\\""),
            Some('\\') => output.push_str("\\\\"),
            Some('\n') => output.push_str("\\n"),
            Some('\r') => output.push_str("\\r"),
            Some('\t') => output.push_str("\\t"),
            Some('\u{8}') => output.push_str("\\b"),
            Some('\u{c}') => output.push_str("\\f"),
            Some(c @ ' '..='~') => output.push(c),
            Some(c) => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    write!(output, "\\u{unit:04x}").expect("writing to a string");
                }
            }
            None => write!(output, "\\u{c:04x}").expect("writing to a string"),
        }
    }
    output.push('"');
}

fn write_node(node: &Node, output: &mut String) {
    let separate = |index: usize, output: &mut String| {
        if index > 0 {
            output.push(',');
        }
    };
    match node {
        Node::Null => output.push_str("null"),
        Node::Bool(flag) => output.push_str(if *flag { "true" } else { "false" }),
        Node::Integer(digits) => output.push_str(digits),
        Node::Float(value) if value.is_nan() => output.push_str("NaN"),
        Node::Float(value) if value.is_infinite() => {
            output.push_str(if *value > 0.0 { "Infinity" } else { "-Infinity" });
        }
        Node::Float(value) => output.push_str(&crate::json::compact(&(*value).into())),
        Node::Text(text) => write_text(text, output),
        Node::List(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                separate(index, output);
                write_node(item, output);
            }
            output.push(']');
        }
        Node::Object(members) => {
            output.push('{');
            for (index, (key, value)) in members.iter().enumerate() {
                separate(index, output);
                write_text(key, output);
                output.push(':');
                write_node(value, output);
            }
            output.push('}');
        }
    }
}

/// The text without spaces, with an escape for every character outside ASCII.
pub fn write(node: &Node) -> String {
    let mut output = String::new();
    write_node(node, &mut output);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_keep_their_exact_form() {
        for text in [
            r#"{"a":[1,-2,123456789012345678901234567890,2.5,1e+22,1.5e-07,0.1,-0.0],"b":{},"c":[]}"#,
            r#"{"text":"\ud800 \ud83d\ude00 \u00e9\"\\\n\u0001\u007f","n":null,"t":true,"f":false}"#,
            r#"[NaN,Infinity,-Infinity]"#,
            r#""\ud800\u0041""#,
        ] {
            let wanted = text.replace("\\u0041", "A");
            assert_eq!(write(&parse(text).unwrap()), wanted);
        }
        assert_eq!(write(&parse(" { \"a\" : -0 , \"b\":1.0E5,\"a\":\"\\/\u{e9}\" } ").unwrap()), {
            r#"{"a":"/\u00e9","b":100000.0}"#
        });
    }

    #[test]
    fn other_texts_are_not_json() {
        for text in [
            "",
            "{",
            "[1,]",
            "{\"a\"}",
            "{a:1}",
            "01",
            "1.",
            "+1",
            "\"\t\"",
            "\"\\x\"",
            "\"\\u12\"",
            "nul",
            "1 2",
            "\u{feff}1",
            "'a'",
            "-",
            "[1 2]",
            "\"\\u+123\"",
        ] {
            assert!(parse(text).is_none(), "{text}");
        }
        assert!(parse(&"[".repeat(100_000)).is_none());
    }
}
