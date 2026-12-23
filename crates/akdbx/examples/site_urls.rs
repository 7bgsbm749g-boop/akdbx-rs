//! Read JSON strings, one per line, and print how each reads as an address, name and folded text.

use akdbx::json::{Value, json, spaced};
use akdbx::{site_url, text};
use std::io::{BufRead, stdin};

fn main() {
    for line in stdin().lock().lines() {
        let value: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        let value = value.as_str().expect("a string");
        let origin = |result: Result<site_url::Origin, _>| {
            result.map(|origin| json!([origin.secure, origin.host, origin.port])).unwrap_or(Value::Null)
        };
        let answer = json!([
            origin(site_url::site_origin(value)),
            origin(site_url::https_origin(value)),
            site_url::canonical_origin(value).is_ok(),
            site_url::normalize_site_url(value).ok(),
            text::casefold(value),
            text::strip(value),
            value.chars().map(|c| text::is_other(c) as u8).collect::<Vec<_>>(),
        ]);
        println!("{}", spaced(&answer));
    }
}
