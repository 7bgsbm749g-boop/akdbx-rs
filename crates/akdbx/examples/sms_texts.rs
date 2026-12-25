//! Read JSON strings, one per line, and print how each reads as a phone text and as a sender.

use akdbx::json::{Value, json, spaced};
use akdbx::sms;
use std::io::{BufRead, stdin};

fn main() {
    for line in stdin().lock().lines() {
        let value: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        let value = value.as_str().expect("a string");
        let reading = sms::read(value);
        let code = reading.code.as_ref().map(|code| code.as_str());
        println!(
            "{}",
            spaced(&json!([
                code,
                reading.result,
                reading.preview,
                sms::clean_sender(value, code),
                sms::clean_sender(value, Some("482913")),
            ]))
        );
    }
}
