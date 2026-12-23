//! Read JSON lines of macOS inputs and print what the macOS modules make of each: a job of launchd, an access list, a
//! socket path, a program path, or an application with the steps that use its fields.

#[cfg(unix)]
use akdbx::json::Value;
#[cfg(unix)]
use akdbx::macos_fields::{Answer, Attribute, Identity, Status, System};

#[cfg(unix)]
#[path = "../src/macos_fields/fake.rs"]
mod fake;

#[cfg(unix)]
fn main() {
    use akdbx::json::spaced;
    use std::io::{BufRead, stdin};

    for line in stdin().lock().lines() {
        let value: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        println!("{}", spaced(&answer(&value)));
    }
}

#[cfg(unix)]
fn answer(value: &Value) -> Value {
    use akdbx::json::json;
    use akdbx::macos_acl::{Entry, is_read_only, outsider};
    use akdbx::{launch_agent, macos, macos_fields, plist};
    use std::path::Path;

    let numbers = |value: &Value| -> Vec<u32> {
        value.as_array().expect("a list").iter().map(|item| item.as_u64().expect("a number") as u32).collect()
    };
    if let Some(arguments) = value.get("arguments") {
        let arguments: Vec<String> = serde_json::from_value(arguments.clone()).expect("texts");
        return match launch_agent::configuration(&arguments, value["environment"].as_object().expect("a map"))
        {
            Ok(data) => json!([String::from_utf8(data.clone()).expect("UTF-8"), plist::parse(&data)]),
            Err(error) => json!(error),
        };
    }
    if let Some(entries) = value.get("entries") {
        let entry = |entry: &Value| Entry {
            kind: entry[0].as_i64().expect("a kind") as i32,
            uid: entry[1].as_u64().map(|uid| uid as u32),
            permissions: entry[2].as_u64().expect("permissions") as u32,
            flags: entry[3].as_u64().expect("flags") as u32,
        };
        let entries: Vec<Entry> = entries.as_array().expect("a list").iter().map(entry).collect();
        let found = outsider(&entries, &numbers(&value["owners"]));
        let place = found.and_then(|found| entries.iter().position(|entry| entry == found));
        return json!([place, is_read_only(&entries)]);
    }
    if let Some(socket) = value.get("socket").and_then(Value::as_str) {
        return json!(macos::page_socket(Path::new(socket)).to_str());
    }
    if let Some(program) = value.get("program").and_then(Value::as_str) {
        return json!(macos_fields::is_browser(Path::new(program)));
    }
    steps(value)
}

/// Run the steps on the application and give the result of each: `null` for a step that has no meaning.
#[cfg(unix)]
fn steps(value: &Value) -> Value {
    use akdbx::json::json;
    use akdbx::macos_fields::open;
    use akdbx::native_fields::{Facts, FieldError, FieldSession};
    use std::collections::HashMap;

    let fake = fake::Fake::new(value["app"].clone());
    let mut session: Option<Box<dyn FieldSession>> = None;
    let mut known: HashMap<usize, Facts> = HashMap::new();
    let failed = |error: FieldError| match error {
        FieldError::AccessibilityRequired => json!("accessibility"),
        FieldError::Target(_) => json!("unavailable"),
    };
    let mut results = Vec::new();
    for step in value["steps"].as_array().expect("steps") {
        let kind = step[0].as_str().expect("a step");
        if kind == "set" {
            let mut state = fake.0.lock();
            *state.pointer_mut(step[1].as_str().expect("a pointer")).expect("a place") = step[2].clone();
            continue;
        }
        if kind == "scan" {
            known.clear();
            session = None;
            results.push(match open(fake.clone(), 7) {
                Ok(mut found) => {
                    let found = session.insert(found.remove(0));
                    json!([found.count()])
                }
                Err(error) => failed(error),
            });
            continue;
        }
        let indices: Vec<usize> = match &step[1] {
            Value::Array(items) => {
                items.iter().map(|item| item.as_u64().expect("an index") as usize).collect()
            }
            item => vec![item.as_u64().expect("an index") as usize],
        };
        let Some(session) = session.as_ref().filter(|session| indices.iter().all(|i| *i < session.count()))
        else {
            results.push(Value::Null);
            continue;
        };
        let text = step[2].as_str().unwrap_or_default();
        let result = match kind {
            "describe" => session.describe(indices[0]).map(|facts| {
                known.insert(indices[0], facts.clone());
                json!([facts.masked, facts.readonly, facts.multiline])
            }),
            "focus" => session.focus(&indices).map(|focus| json!([focus])),
            "check" => {
                let facts: Option<Vec<Facts>> =
                    indices.iter().map(|index| known.get(index).cloned()).collect();
                let Some(facts) = facts else {
                    results.push(Value::Null);
                    continue;
                };
                session
                    .check(&indices, &facts, step[2].as_u64().expect("a focus") as usize)
                    .map(|()| json!([]))
            }
            "prepare" => session.prepare(indices[0], text).map(|()| json!([])),
            "write" => session.write(indices[0], text, &|| Ok(1.0)).map(|()| json!([])),
            "read" => session.read(indices[0]).map(|text| json!([text.as_str()])),
            _ => panic!("unknown step"),
        };
        results.push(result.unwrap_or_else(failed));
    }
    results.push(
        fake.0.lock()["nodes"].as_array().expect("nodes").iter().map(|node| node["text"].clone()).collect(),
    );
    results.into()
}

#[cfg(not(unix))]
fn main() {}
