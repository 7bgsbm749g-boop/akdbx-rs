//! Read SSH key files, sign with them, and check card processor records, one JSON object per line on standard
//! input. `tools/ssh_processor_interop.py` compares the answers with those of another implementation.

use akdbx::json::{self, Object, Value, json};
use akdbx::processor_list::{self as list, Action};
use akdbx::processor_records as records;
use akdbx::ssh_keys::{self, KeyType, PrivateKey, SshKeyError};
use akdbx_kdbx::{decode64, encode64};
use std::io::{BufRead, Write};

fn text<'a>(call: &'a Value, key: &str) -> &'a str {
    call[key].as_str().unwrap_or_default()
}

fn data(call: &Value, key: &str) -> Vec<u8> {
    decode64(text(call, key)).expect("Base64")
}

fn refused(error: SshKeyError) -> Value {
    match error {
        SshKeyError::Refused(reason) => json!({"error": reason}),
        SshKeyError::Broken => json!({"error": null}),
    }
}

fn with_key(call: &Value, operation: impl FnOnce(PrivateKey) -> Value) -> Value {
    ssh_keys::load_private_key(&data(call, "file"), call["password"].as_str()).map_or_else(refused, operation)
}

fn record(result: Result<Value, records::RecordError>) -> Value {
    result.unwrap_or_else(|error| json!({"error": error.0}))
}

fn answer(call: &Value) -> Value {
    let object = |key: &str| call[key].as_object().cloned().unwrap_or_else(Object::new);
    let action = || Action::parse(text(call, "action")).ok_or(records::RecordError("invalid submission"));
    match text(call, "do") {
        "load" => with_key(
            call,
            |key| json!({"line": key.public_line(), "fingerprint": ssh_keys::fingerprint(&key.blob())}),
        ),
        "sign" => with_key(call, |key| {
            let flags = call["flags"].as_u64().expect("flags") as u32;
            json!({"signature": encode64(&key.sign(&data(call, "data"), flags).expect("a signature"))})
        }),
        "sshsig" => with_key(call, |key| json!({"signature": list::sshsig(&key, &data(call, "data"))})),
        "generate" => {
            let kind = KeyType::find(text(call, "kind")).expect("a kind of key");
            let (key, file) = ssh_keys::generate_key(kind).expect("a key");
            json!({"line": key.public_line(), "file": *file})
        }
        "settings" => match ssh_keys::parse_settings(&data(call, "data")) {
            Err(error) => refused(error),
            Ok(found) => {
                json!({"allow": found.allow, "confirm": found.confirm, "destination": found.destination,
                                "lifetime": found.lifetime, "at_open": found.at_open, "location": found.location,
                                "attachment": found.attachment})
            }
        },
        "settings-file" => json!(encode64(&ssh_keys::settings_file(text(call, "attachment")))),
        "message" => record(
            action()
                .and_then(|action| records::message(action, text(call, "origin"), text(call, "when")))
                .map(|message| json!(encode64(&message))),
        ),
        "parse" => record(records::parse(text(call, "text")).map(|list| json!(list.dump()))),
        "apply" => record(records::apply(text(call, "text"), &object("submission")).map(|text| json!(text))),
        "change" => {
            record(records::change(text(call, "base"), text(call, "head")).map(|change| json!(change)))
        }
        // Signatures are checked with the tools of a Unix system.
        #[cfg(unix)]
        "check" => {
            let now =
                chrono::DateTime::from_timestamp(call["now"].as_i64().expect("a time"), 0).expect("a time");
            let (base, head) = (text(call, "base"), text(call, "head"));
            let checked = records::check(base, head, text(call, "submitters"), now, &records::ssh_verify);
            record(checked.map(|(submission, signer)| json!([submission, signer])))
        }
        "trusted" => {
            let mut keys: Vec<_> = list::trusted_keys(text(call, "text")).into_iter().collect();
            keys.sort();
            json!(keys)
        }
        "notes" => json!(list::parse_notes(text(call, "text"))),
        "origin" => {
            let url = text(call, "url");
            json!([list::processor_origin(url), list::https_origin(url, 4096)])
        }
        "covers" => {
            let approved: Vec<String> = serde_json::from_value(call["approved"].clone()).expect("texts");
            json!([
                list::approved_covers(text(call, "origin"), &approved),
                list::site_of(text(call, "origin"))
            ])
        }
        _ => json!("unknown call"),
    }
}

fn main() {
    let mut output = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let call: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        writeln!(output, "{}", json::compact(&answer(&call))).and_then(|()| output.flush()).expect("output");
    }
}
