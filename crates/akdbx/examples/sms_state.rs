//! Change a state file of SMS sources: read one JSON list per line, such as `["add", "name", "kind"]`, open the
//! file anew for each, and print the answer and the sources.

use akdbx::clock::Clock;
use akdbx::json::{Value, json, spaced};
use akdbx::sms::SmsInbox;
use std::io::{BufRead, stdin};
use std::path::PathBuf;

fn main() {
    let path = PathBuf::from(std::env::args_os().nth(1).expect("a path"));
    for line in stdin().lock().lines() {
        let command: Vec<String> = serde_json::from_str(&line.expect("a line")).expect("JSON");
        let answer = match SmsInbox::open(Some(&path), Clock::monotonic(), Clock::wall()) {
            Err(error) => json!([error.to_string(), null]),
            Ok(inbox) => {
                let command: Vec<&str> = command.iter().map(String::as_str).collect();
                let answer = match command[..] {
                    ["add", name, kind] => {
                        inbox.add_source(name, kind, false).map(|token| json!(token.as_str()))
                    }
                    ["rotate", name, kind] => {
                        inbox.add_source(name, kind, true).map(|token| json!(token.as_str()))
                    }
                    ["remove", name] => inbox.remove_source(name).map(Value::from),
                    ["receive", token, text] => Ok(json!(format!("{:?}", inbox.receive(token, "", text)))),
                    _ => Ok(Value::Null),
                };
                let mut rows = inbox.list_sources();
                for row in rows.iter_mut().filter_map(Value::as_object_mut) {
                    row.shift_remove("last_result");
                }
                json!([answer.unwrap_or_else(|error| json!(error.to_string())), rows])
            }
        };
        println!("{}", spaced(&answer));
    }
}
