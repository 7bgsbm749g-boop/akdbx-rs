//! Parse command lines from standard input, one JSON list per line, and print the result.
//! `tools/cli_interop.py` compares it with another implementation.

use akdbx::args::Value;
use akdbx::cli::commands::parser;
use akdbx::json::{self, json};
use std::ffi::OsString;
use std::io::BufRead;

fn shown(value: Option<&Value>) -> json::Value {
    match value {
        None => json!(null),
        Some(Value::Flag(value)) => json!(value),
        Some(Value::Text(value)) => json!(value),
        Some(Value::Path(value)) => json!({"path": value.to_string_lossy()}),
        Some(Value::Int(value)) => json!(value),
        Some(Value::Float(value)) => json!({"float": format!("{value:?}")}),
        Some(Value::List(values)) => values.iter().map(|value| shown(Some(value))).collect(),
    }
}

fn main() {
    for line in std::io::stdin().lock().lines() {
        let words: Vec<String> = serde_json::from_str(&line.expect("a line")).expect("JSON");
        let answer = match parser().parse(words.into_iter().map(OsString::from)) {
            Ok(matches) => {
                let values: json::Object =
                    matches.values().map(|(name, value)| (name.to_owned(), shown(value))).collect();
                json!({"values": values})
            }
            Err(exit) => json!({"status": exit.status, "output": exit.output, "error": exit.error}),
        };
        println!("{}", json::compact(&answer));
    }
}
