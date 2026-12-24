//! Answer questions about the texts and decisions for Windows, one JSON object per line. They need no system call, so
//! this runs on every system. `tools/windows_rules_interop.py` asks another implementation the same.

use akdbx::client_trust::windows as trust;
use akdbx::json::{Value, json};
use akdbx::sink_helper::{check_value, sink_digest, windows as sinks};
use akdbx::windows::names;
use akdbx::windows::rules::{self, Access, Entry, Kind};
use base64::prelude::*;
use std::fmt::Display;
use std::io::BufRead;
use std::path::Path;

fn answer<T: Into<Value>>(result: Result<T, impl Display>) -> Value {
    match result {
        Ok(value) => json!({"ok": value.into()}),
        Err(error) => json!({"error": error.to_string()}),
    }
}

fn access(call: &Value) -> Access {
    let entry = |entry: &Value| Entry {
        kind: match entry[0].as_u64() {
            Some(0) => Kind::Allowed,
            Some(1) => Kind::Denied,
            _ => Kind::Other,
        },
        flags: entry[1].as_u64().unwrap() as u8,
        mask: entry[2].as_u64().unwrap() as u32,
        sid: entry[3].as_str().unwrap().to_owned(),
    };
    Access {
        owner: call["owner"].as_str().unwrap().to_owned(),
        entries: call["entries"].as_array().map(|entries| entries.iter().map(entry).collect()),
    }
}

fn ask(call: &Value) -> Value {
    let text = |key: &str| call[key].as_str().unwrap_or_default();
    let flag = |key: &str| call[key].as_bool().unwrap_or_default();
    let number = |key: &str| call[key].as_u64().unwrap_or_default() as u32;
    let data = |key: &str| BASE64_STANDARD.decode(text(key)).unwrap();
    match text("ask") {
        "pipe" => answer(names::pipe_name(text("name"))),
        "capture-name" => answer(names::capture_name(text("name"))),
        "capture-pipe" => answer(names::capture_pipe(text("name"))),
        "agent-pipe" => answer(names::agent_pipe(text("name"))),
        "default-pipe" => json!(names::default_pipe(text("sid"), number("session"))),
        "fold" => json!(names::fold_name(text("name"))),
        "identity" => json!(akdbx::broker_identity::pipe_file_name(text("name"), text("default"))),
        "private" => json!(rules::private_sddl(text("sid"), flag("folder"), call["client"].as_str())),
        "pipe-list" => json!(rules::pipe_sddl(text("sid"), call["client"].as_str(), number("access"))),
        "guard" => json!(rules::guard_sddl(text("sid"), number("system"), number("user"))),
        "lent" => json!(rules::lent_sddl(text("list"), text("sid"))),
        "check" => {
            let mut trusted = vec![text("sid")];
            trusted.extend(rules::MACHINE_OWNERS);
            trusted.extend(call["client"].as_str());
            answer(access(call).check_private(&trusted, flag("private")).map(|()| true))
        }
        "machine" => answer(access(call).check_machine(flag("ancestor")).map(|()| true)),
        "changeable" => json!(access(call).changeable_by(text("client"))),
        "path" => answer(sinks::check_path(text("path")).map(|()| true)),
        "sinks" => answer(sinks::parse_config(&data("data")).map(|config| {
            let digests = config.sinks.iter().map(|sink| (sink.name.clone(), json!(sink_digest(sink))));
            json!({"pipe": config.helper_socket, "sinks": Value::Object(digests.collect())})
        })),
        "sink-file" => {
            let updated = check_value(text("value"))
                .and_then(|()| sinks::updated(&data("data"), text("key"), text("value")));
            answer(updated.map(|data| BASE64_STANDARD.encode(&*data)))
        }
        "trust" => {
            let content = trust::parse(Path::new(text("path")), text("sid"), &data("data"));
            answer(content.map(|content| {
                json!([content.broker_sid, content.pipe, content.capture_pipe, content.unlock_origin])
            }))
        }
        other => panic!("unknown question {other}"),
    }
}

fn main() {
    for line in std::io::stdin().lock().lines() {
        let call: Value = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", akdbx::json::compact(&ask(&call)));
    }
}
