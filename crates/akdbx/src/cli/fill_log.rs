//! Fill sessions and the fill log: which secrets the broker delivered.

use super::output::{Step, Stop, answer_line, refuse, say, warn};
use super::receipt::{Fields, is_hex};
use super::request::{Failed, Requests, SESSION_VARIABLE};
use crate::args::{Matches, repr};
use crate::fill_log::PROTOCOL;
use crate::json::{self, Object, Value, json};
use crate::relay::equals;

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    let operation = args.text("fill_session_command");
    let session = args.word("session");
    if operation == Some("end") && !session.strip_prefix("fs-").is_some_and(|id| is_hex(id, 16)) {
        say(&json::spaced(&json::refused("not a fill session ID; nothing sent")));
        return Err(Stop(2));
    }
    let response = match exchange(args, operation, broker) {
        Ok(response) => Value::Object(response),
        Err(Failed::Stop(stop)) => return Err(stop),
        Err(Failed::Request(_)) => return refuse("fill log request failed"),
    };
    let status = answer_line(&response);
    if status == 0 && operation == Some("start") {
        let session = match &response["fill_session"] {
            Value::String(session) => session.clone(),
            other => shown(other),
        };
        warn(&format!("Name this session on each fill: {SESSION_VARIABLE}={session} akdbx fill ..."));
    }
    Ok(status)
}

/// A value as a line for the user shows it.
fn shown(value: &Value) -> String {
    match value {
        Value::Null => "None".to_owned(),
        Value::Bool(true) => "True".to_owned(),
        Value::Bool(false) => "False".to_owned(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => repr(text),
        Value::Array(items) => format!("[{}]", items.iter().map(shown).collect::<Vec<_>>().join(", ")),
        Value::Object(fields) => {
            let fields = fields.iter().map(|(name, value)| format!("{}: {}", repr(name), shown(value)));
            format!("{{{}}}", fields.collect::<Vec<_>>().join(", "))
        }
    }
}

fn exchange(args: &Matches, operation: Option<&str>, broker: &dyn Requests) -> Result<Object, Failed> {
    let capabilities = broker.ping()?;
    if !capabilities.succeeded() || !equals(capabilities.get("fill_log_protocol"), PROTOCOL as u64) {
        refuse("broker has no fill log; require broker 0.72.0 or newer")?;
    }
    match operation {
        None => pages(broker, json!({"action": "fill-log", "after": args.int("after")})),
        Some("start") => {
            Ok(broker.request(json!({"action": "fill-session-start", "label": args.word("label")}))?)
        }
        Some(_) => review(broker, args.word("session")),
    }
}

/// Every page of an answer, joined in the fields of the last one.
fn pages(broker: &dyn Requests, mut payload: Value) -> Result<Object, Failed> {
    let mut lines = Vec::new();
    let mut log = Value::Null;
    loop {
        let mut response = broker.request(payload.clone())?;
        if !response.succeeded() {
            return Ok(response);
        }
        let Some(Value::Array(mut page)) = response.get_mut("lines").map(Value::take) else {
            return Failed::unexpected();
        };
        // Line IDs start again after a broker restart, so the pages of two logs do not join.
        let found = response.get("log_id").cloned().unwrap_or_default();
        if !log.is_null() && found != log {
            let error = "the broker restarted during the read; the earlier lines are gone";
            let mut refusal = Object::new();
            refusal.insert("ok".into(), false.into());
            refusal.insert("error".into(), error.into());
            refusal.insert("log_id".into(), found);
            return Ok(refusal);
        }
        log = found;
        if response.is_true("more") {
            let ids: Option<Vec<_>> = page.iter().map(|line| line.as_object()?.number("id")).collect();
            let Some(last) = ids.and_then(|ids| ids.last().copied()) else { return Failed::unexpected() };
            payload["after"] = last.into();
            lines.append(&mut page);
            continue;
        }
        lines.append(&mut page);
        response.insert("lines".into(), lines.into());
        response.shift_remove("more");
        return Ok(response);
    }
}

/// Close a session. The answer has its own fills, and the fills without a session that its review took.
fn review(broker: &dyn Requests, session: &str) -> Result<Object, Failed> {
    let mut response = pages(broker, json!({"action": "fill-session-end", "fill_session": session}))?;
    if response.succeeded() {
        let Some(Value::Array(lines)) = response.shift_remove("lines") else { return Failed::unexpected() };
        let (mut fills, mut outside) = (Vec::new(), Vec::new());
        for line in lines {
            let Some(fields) = line.as_object() else { return Failed::unexpected() };
            match fields.get("session") {
                Some(Value::String(found)) if found == session => fills.push(line),
                None | Some(Value::Null) => outside.push(line),
                Some(_) => {}
            }
        }
        response.insert("fills".into(), fills.into());
        response.insert("outside_any_session".into(), outside.into());
    }
    Ok(response)
}
