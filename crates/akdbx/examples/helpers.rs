//! Answer requests about codes, fill lines, events and security key setups, one JSON object on each line.
//! `tools/helper_interop.py` compares the answers with another implementation. Every value is synthetic.

use akdbx::clock::Clock;
use akdbx::fill_log::{FillLog, Note, logged};
use akdbx::import_totp::parse_import;
use akdbx::json::{Object, Value, compact, json};
use akdbx::notifications::card::CardSaveNotifications;
use akdbx::notifications::pairing::PairingNotifications;
use akdbx::notifications::sms::SmsNotifications;
use akdbx::notifications::write::WriteNotifications;
use akdbx::notifications::{Options, StateError, StatePaths, UnlockNotifications, valid_webhook_url};
use akdbx::quick_unlock::{
    Assertion, EnrollError, NewSetup, QuickUnlock, SavedKeys, VerifyError, b64u, unb64u, vault_id,
};
use akdbx::totp::{self, Configuration, code_at, parse_setup};
use akdbx::{hardware_key, persistence};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{BufRead, Write, stdin, stdout};
use std::path::Path;
use std::sync::Arc;

const NOW: f64 = 1000.0;

fn text<'a>(request: &'a Value, name: &str) -> &'a str {
    request[name].as_str().expect("a text")
}

fn bytes(request: &Value, name: &str) -> Vec<u8> {
    unb64u(text(request, name), 1 << 21).unwrap_or_default()
}

fn list<'a>(request: &'a Value, name: &str) -> &'a [Value] {
    request[name].as_array().expect("a list")
}

fn object(value: &Value) -> &Object {
    value.as_object().expect("an object")
}

#[cfg(unix)]
fn path(data: Vec<u8>) -> OsString {
    std::os::unix::ffi::OsStringExt::from_vec(data)
}

#[cfg(windows)]
fn path(data: Vec<u8>) -> OsString {
    String::from_utf8(data).expect("a path").into()
}

fn setup(config: &Configuration, times: &[Value]) -> Value {
    let code = |time: &Value| match code_at(config, time.as_f64().expect("a time")) {
        Ok(code) => json!(code.as_str()),
        Err(error) => json!({"error": error.0}),
    };
    json!({"uri": config.uri().as_str(), "codes": times.iter().map(code).collect::<Vec<_>>()})
}

fn vault(request: &Value) -> Value {
    let data = std::fs::read(text(request, "path")).expect("a vault");
    let vault = persistence::open_encrypted(&data, Some(text(request, "password")), None).expect("open");
    let entries = vault.entries().into_iter().map(|entry| {
        let config = match totp::read_configuration(&vault, entry) {
            Ok(config) => json!(config.uri().as_str()),
            Err(error) => json!({"error": error.0}),
        };
        (entry.title(&vault).unwrap_or_default().to_owned(), json!([totp::configured(&vault, entry), config]))
    });
    Value::Object(entries.collect())
}

/// Run the steps of one fill log. `$0` in a request names the first session that a step started.
fn log(request: &Value) -> Value {
    let time = Arc::new(Mutex::new(NOW));
    let clock = Arc::clone(&time);
    let log = FillLog::new(Clock::new(move || *clock.lock()));
    let (mut sessions, mut running) = (Vec::<String>::new(), Vec::new());
    let mut answers = Vec::new();
    for step in list(request, "steps") {
        // As text, because the JSON reader may be one unit in the last place off.
        *time.lock() = text(step, "time").parse().expect("a time");
        let mut fields = object(&step["request"]).clone();
        if let Some(Value::String(name)) = fields.get_mut("fill_session")
            && let Some(known) = name.strip_prefix('$').and_then(|index| index.parse::<usize>().ok())
        {
            *name = sessions.get(known).cloned().unwrap_or_default();
        }
        let action = fields.get("action").and_then(Value::as_str).unwrap_or_default().to_owned();
        match text(step, "do") {
            "begin" => {
                let session = log.begin(&fields);
                answers.push(json!([logged(&fields), session.is_some()]));
                running.push((action, fields, session));
            }
            "record" => {
                let (action, fields, session) = running.remove(0);
                let known = |name: &str| step["note"].get(name).map(|v| v.as_str().map(str::to_owned));
                let mode = known("mode").flatten();
                let mut note = Note::default();
                (note.title, note.site, note.mode) = (known("title"), known("site"), mode);
                log.record(&action, &fields, step.get("response"), &note, session.as_deref());
            }
            _ => {
                let answer = log.dispatch(&fields);
                if action == "fill-session-start"
                    && let Some(name) = answer["fill_session"].as_str()
                {
                    sessions.push(name.to_owned());
                }
                answers.push(answer);
            }
        }
    }
    json!({"answers": answers, "sessions": sessions})
}

type Answer = Result<Value, StateError>;

fn receipts(
    request: &Value,
    subscribe: impl Fn(&Object) -> Answer,
    status: impl Fn(Option<&str>, bool) -> Answer,
) -> Value {
    let value = |answer: Answer| answer.unwrap_or_else(|_| json!("raised"));
    let ids = list(request, "ids").iter().map(|id| value(status(id.as_str(), false)));
    let answers = list(request, "requests").iter().map(|item| {
        let answer = value(subscribe(object(&item["request"])));
        match item["cancel"].as_bool() {
            Some(true) => json!([answer, value(status(answer["subscription_id"].as_str(), true))]),
            _ => json!([answer]),
        }
    });
    let answers: Vec<_> = answers.collect();
    json!({"answers": answers, "known": ids.collect::<Vec<_>>()})
}

fn events(request: &Value) -> Result<Value, StateError> {
    let mut options = Options::new(Some(text(request, "path").into()));
    options.sender = Arc::new(|_, _| Ok(()));
    options.clock = Clock::new(|| NOW);
    let pending = |events: &dyn Fn(&Object, &str, f64) -> Answer, fields: &Object| {
        events(fields, "pending", NOW + 300.0)
    };
    Ok(match text(request, "kind") {
        "unlock" => {
            let events = UnlockNotifications::new(options, StatePaths::default())?;
            let answer =
                receipts(request, |f| events.subscribe(f, false, None, None), |k, c| events.status(k, c));
            events.close()?;
            answer
        }
        "card" => {
            let events = CardSaveNotifications::new(options, Arc::new(|_| {}))?;
            let answer = receipts(
                request,
                |f| pending(&|f, s, e| events.subscribe_save(f, s, e), f),
                |k, c| events.status(k, c),
            );
            events.close()?;
            answer
        }
        "write" => {
            let events = WriteNotifications::new(options, Arc::new(|_| {}))?;
            let answer = receipts(
                request,
                |f| pending(&|f, s, e| events.subscribe_save(f, s, e), f),
                |k, c| events.status(k, c),
            );
            events.close()?;
            answer
        }
        "pairing" => {
            let events = PairingNotifications::new(options)?;
            let answer =
                receipts(request, |f| events.subscribe_pairing(f, |_| None), |k, c| events.status(k, c));
            events.close()?;
            answer
        }
        "android" => {
            let events = PairingNotifications::new(options)?;
            let answer =
                receipts(request, |f| events.subscribe_android(f, false), |k, c| events.status(k, c));
            events.close()?;
            answer
        }
        "sms" => {
            let events = SmsNotifications::new(options)?;
            let answer =
                receipts(request, |f| events.subscribe_text(f, |_, _| None), |k, c| events.status(k, c));
            events.close()?;
            answer
        }
        kind => panic!("unknown kind {kind}"),
    })
}

fn quick(request: &Value, known: &mut HashMap<String, QuickUnlock>) -> Value {
    let (path, vault) = (text(request, "path"), text(request, "vault"));
    let quick = known.entry(format!("{path}\n{vault}")).or_insert_with(|| {
        let store = UnlockNotifications::new(Options::new(Some(path.into())), StatePaths::default());
        QuickUnlock::new(Arc::new(store.expect("a store")), vault.to_owned(), Clock::new(|| NOW))
    });
    let rp_id = text(request, "rp_id");
    match text(request, "do") {
        "enroll" => {
            let setup = NewSetup {
                credential: &bytes(request, "credential"),
                prf: &bytes(request, "prf"),
                salt: &bytes(request, "salt"),
                public_key: &bytes(request, "public_key"),
                alg: request["alg"].as_i64().expect("a number"),
            };
            let keys = SavedKeys {
                password: request["password"].as_str().map(|text| text.to_owned().into()),
                material: request["material"].is_string().then(|| bytes(request, "material").into()),
                ..SavedKeys::default()
            };
            match quick.enroll(rp_id, &setup, &keys) {
                Ok(()) => json!("saved"),
                Err(EnrollError::Invalid) => json!("invalid"),
                Err(EnrollError::Full(reason)) => json!(reason.to_string()),
                Err(EnrollError::Io(error)) => json!(error.to_string()),
            }
        }
        "open" => match quick.open(rp_id, &bytes(request, "credential"), &bytes(request, "prf")) {
            Ok(keys) => json!([
                keys.password.as_ref().map(|password| password.as_str()),
                keys.material.as_ref().map(|material| b64u(material))
            ]),
            Err(error) => json!(error.to_string()),
        },
        "challenge" => json!(b64u(&quick.new_challenge(rp_id, 600.0, "unlock"))),
        "verify" => {
            let answer = Assertion {
                credential: &bytes(request, "credential"),
                client_data: &bytes(request, "client"),
                authenticator_data: &bytes(request, "authenticator"),
                signature: &bytes(request, "signature"),
            };
            match quick.verify(rp_id, text(request, "origin"), &answer, "unlock") {
                Ok(()) => json!("valid"),
                Err(VerifyError::BadAssertion) => json!("bad assertion"),
                Err(VerifyError::Malformed) => json!("malformed"),
                Err(VerifyError::Refused(reason)) => json!(reason.to_string()),
            }
        }
        _ => {
            let credentials = quick.credentials(rp_id).into_iter().map(|item| json!([item.id, item.salt]));
            let credentials: Vec<_> = credentials.collect();
            json!([credentials, quick.registrations(rp_id), quick.stored(), quick.damaged()])
        }
    }
}

fn hardware(request: &Value) -> Value {
    let mut touched = 0;
    let found =
        hardware_key::responses_with(&bytes(request, "challenge"), hardware_key::TOUCH_TIMEOUT, &mut || {
            touched += 1
        });
    match found {
        Ok(found) => {
            let answers: Vec<_> = found.found.iter().map(|answer| b64u(answer)).collect();
            json!({"answers": answers, "complete": found.complete, "touched": touched})
        }
        Err(error) => json!({"error": error.0}),
    }
}

fn main() {
    let mut setups = HashMap::new();
    for line in stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        let answer = match text(&request, "op") {
            "setup" => match parse_setup(text(&request, "value"), text(&request, "label")) {
                Ok(config) => setup(&config, list(&request, "times")),
                Err(error) => json!({"error": error.0}),
            },
            "import" => {
                let payloads: Vec<_> =
                    list(&request, "payloads").iter().map(|p| p.as_str().expect("a text")).collect();
                match parse_import(&payloads, text(&request, "label")) {
                    Ok(configs) => json!(configs.iter().map(|c| c.uri().to_string()).collect::<Vec<_>>()),
                    Err(error) => json!({"error": error.0}),
                }
            }
            "vault" => vault(&request),
            "log" => log(&request),
            "webhook" => json!(valid_webhook_url(text(&request, "url"))),
            "events" => events(&request).unwrap_or(json!("refused")),
            "quick" => quick(&request, &mut setups),
            "vault_id" => {
                json!(vault_id(Some(Path::new(&path(bytes(&request, "path"))))))
            }
            "hardware" => hardware(&request),
            operation => panic!("unknown operation {operation}"),
        };
        println!("{}", compact(&answer));
        stdout().flush().expect("the answer is written");
    }
}
