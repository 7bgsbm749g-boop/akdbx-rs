//! Commands of the program with a scripted broker on a private socket.
#![cfg(target_os = "linux")]

use akdbx::json::{Value, json};
use akdbx::protocol::{receive_message, send_message};
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use tempfile::TempDir;

const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ID: &str = "0123456789abcdef0123456789abcdef";
const ENTRY: [&str; 8] =
    ["--title", "Site", "--username", "me", "--url", "https://site.test", "--group", "Web"];

fn entry() -> Value {
    json!({"title": "Site", "username": "me", "url": "https://site.test", "group": "Web"})
}

struct Run {
    status: i32,
    output: String,
    error: String,
    /// The requests other than `ping`.
    requests: Vec<Value>,
}

impl Run {
    fn answer(&self) -> Value {
        serde_json::from_str(&self.output).expect("a JSON answer")
    }
}

/// Run a command. The broker answers `ping` with the capabilities, and then each request with the next answer. It
/// closes the connection when there is none.
fn run_with(folder: &TempDir, capabilities: Value, answers: &[Value], words: &[&str], input: &[u8]) -> Run {
    let socket = folder.path().join("s");
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, PermissionsExt::from_mode(0o600)).unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let mut answers = std::collections::VecDeque::from(answers.to_vec());
    let kept = requests.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let request = Value::Object(receive_message(&mut stream, None).unwrap());
            let answer = if request["action"] == "ping" {
                let mut answer = json!({"ok": true});
                answer.as_object_mut().unwrap().extend(capabilities.as_object().unwrap().clone());
                Some(answer)
            } else {
                kept.lock().unwrap().push(request);
                answers.pop_front()
            };
            if let Some(answer) = answer {
                send_message(&mut stream, &answer).unwrap();
            }
        }
    });
    let uid = rustix::process::getuid().as_raw().to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_akdbx"))
        .args(["--broker-uid", &uid, "--unlock-origin", "https://unlock.test", "--socket"])
        .arg(&socket)
        .args(words)
        .env_clear()
        .env("HOME", folder.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that refuses early does not read its input.
    let _ = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output().unwrap();
    let requests = requests.lock().unwrap().clone();
    Run {
        status: output.status.code().unwrap(),
        output: String::from_utf8(output.stdout).unwrap(),
        error: String::from_utf8(output.stderr).unwrap(),
        requests,
    }
}

fn folder() -> TempDir {
    tempfile::Builder::new().permissions(PermissionsExt::from_mode(0o700)).tempdir().unwrap()
}

fn run(capabilities: Value, answers: &[Value], words: &[&str]) -> Run {
    run_with(&folder(), capabilities, answers, words, b"")
}

#[test]
fn an_approval_link_must_lead_to_its_page() {
    let words = ["approve", "--handle", TOKEN, "--minutes", "30"];
    let budget = json!({"fill_budget_protocol": 1});
    let link = |page: &str| json!({"ok": true, "private_url": format!("https://unlock.test/{page}?token=x"), "entries": 1, "minutes": 30});
    let good = run(budget.clone(), &[link("approve")], &words);
    assert_eq!((good.status, good.answer()), (0, link("approve")));
    let request = json!({"action": "approve", "handles": [TOKEN], "minutes": 30, "label": ""});
    assert_eq!(good.requests, [request]);
    let other = run(budget, &[link("approver")], &words);
    assert_eq!(other.status, 1);
    assert_eq!(other.answer()["error"], "approval request failed or its reply was rejected");
    let old = run(json!({}), &[link("approve")], &words);
    assert!(old.status == 1 && old.requests.is_empty());
}

#[test]
fn a_write_subscription_keeps_its_callback_private() {
    let folder = folder();
    let callback = folder.path().join("callback");
    std::fs::write(&callback, "https://hooks.test/private\n").unwrap();
    let words = ["subscribe-write", TOKEN, "--webhook-url-file", callback.to_str().unwrap()];
    let supported = json!({"write_notifications_supported": true, "write_notifications_protocol": 1,
                           "write_notifications_until_result": true});
    let receipt = json!({"ok": true, "subscription_id": ID, "state": "subscribed", "attempts": 0, "result": null,
                         "expires_in": null});
    let call = |mode: u32, words: &[&str], answer: &Value| {
        std::fs::set_permissions(&callback, PermissionsExt::from_mode(mode)).unwrap();
        run_with(&folder, supported.clone(), std::slice::from_ref(answer), words, b"")
    };
    let good = call(0o600, &words, &receipt);
    assert_eq!((good.status, good.answer()), (0, receipt.clone()));
    assert_eq!(good.requests[0]["webhook_url"], "https://hooks.test/private");
    let readable = call(0o644, &words, &receipt);
    assert!(readable.status == 2 && readable.requests.is_empty());
    let short = call(0o600, &["subscribe-write", "abc", words[2], words[3]], &receipt);
    assert!(short.status == 2 && short.requests.is_empty() && short.answer()["ok"] == false);
    let mut echo = receipt.clone();
    echo["webhook_url"] = json!("https://hooks.test/private");
    let withheld = call(0o600, &words, &echo);
    assert_eq!((withheld.status, withheld.output.as_str()), (2, ""));
    assert!(!withheld.error.contains("hooks.test"));
}

#[test]
fn an_android_pairing_wait_checks_the_device_first() {
    let folder = folder();
    let callback = folder.path().join("callback");
    std::fs::write(&callback, "https://hooks.test/private").unwrap();
    std::fs::set_permissions(&callback, PermissionsExt::from_mode(0o600)).unwrap();
    let typed = "0123 4567-89AB cdef 0123456789abcdef";
    let words = ["subscribe-pairing", "--webhook-url-file", callback.to_str().unwrap(), "--code", typed];
    let supported = json!({"pairing_notifications_supported": true, "pairing_notifications_protocol": 1,
                           "pairing_notifications_until_paired": true});
    let status = json!({"ok": true, "device": ID, "paired": false, "pending": true, "register": false,
                        "passwords": false});
    let receipt = json!({"ok": true, "subscription_id": ID, "state": "subscribed", "attempts": 0, "code": ID,
                         "browser": null, "expires_in": null});
    let good = run_with(&folder, supported.clone(), &[status, receipt.clone()], &words, b"");
    assert_eq!((good.status, good.answer()), (0, receipt));
    assert_eq!(good.requests[0], json!({"action": "android-pairing-status", "device": ID}));
    assert_eq!(good.requests[1]["code"], ID);
    let old = run_with(&folder, supported, &[json!({"ok": false, "error": "unknown action"})], &words, b"");
    assert_eq!((old.status, old.requests.len()), (1, 1));
}

#[test]
fn a_native_pin_needs_the_options_of_its_mode() {
    let pin =
        ["pin-native-target", "--window", TOKEN, "--control", "1", "--service-url", "https://site.test"];
    let supported = json!({"native_field_protocol": 1, "native_field_supported": true,
                           "native_field_delivery": "native-field-v1"});
    let pinned = json!({"ok": true, "target": TOKEN, "expires_in": 30, "target_delivery": "native-field-v1"});
    let call = |capabilities: &Value, more: &[&str]| {
        run(capabilities.clone(), std::slice::from_ref(&pinned), &[&pin[..], more].concat())
    };
    assert_eq!(call(&supported, &["--mode", "password"]).status, 0);
    assert_eq!(call(&supported, &["--mode", "login", "--username-control", "0"]).status, 0);
    for more in [&["--mode", "login"][..], &["--mode", "card"], &["--mode", "password", "--field", "x"]] {
        let refused = call(&supported, more);
        assert!(refused.status == 2 && refused.requests.is_empty());
    }
    let own_account = call(&json!({"cdp_handoff_protocol": 1}), &["--mode", "password"]);
    assert_eq!((own_account.status, own_account.answer()["delivery"].as_str()), (1, Some("not-started")));
}

#[test]
fn a_review_joins_the_pages_and_splits_the_fills() {
    let session = "fs-0123456789abcdef";
    let page = |log: &str, more: bool, lines: Value| json!({"ok": true, "log_id": log, "more": more, "lines": lines});
    let first = page("L", true, json!([{"id": 1, "session": session}, {"id": 2, "session": "fs-other"}]));
    let last = page("L", false, json!([{"id": 5}, {"id": 6, "session": session}]));
    let words = ["fill-session", "end", session];
    let protocol = json!({"fill_log_protocol": 1});
    let review = run(protocol.clone(), &[first.clone(), last], &words);
    let wanted = json!({"ok": true, "log_id": "L", "fills": [{"id": 1, "session": session},
        {"id": 6, "session": session}], "outside_any_session": [{"id": 5}]});
    assert_eq!((review.status, review.answer()), (0, wanted));
    assert_eq!(review.requests[1]["after"], 2);
    let restarted = run(protocol.clone(), &[first, page("M", false, json!([]))], &words);
    assert_eq!((restarted.status, restarted.answer()["log_id"].as_str()), (1, Some("M")));
    let wrong = run(protocol, &[], &["fill-session", "end", "fs-1"]);
    assert!(wrong.status == 2 && wrong.requests.is_empty());
}

#[test]
fn a_passkey_receipt_must_name_the_entry() {
    let words = [&["commit-passkey", "--handle", TOKEN, "--site-accepted"][..], &ENTRY].concat();
    let receipt = |entry: Value, replaced: bool| json!({"ok": true, "state": "saved", "replaced": replaced, "metadata": entry});
    let call = |answer: Value| run(json!({"passkey_protocol": 1}), &[answer], &words);
    assert_eq!(call(receipt(entry(), false)).status, 0);
    let mut other = entry();
    other["username"] = json!("you");
    for answer in [receipt(other, false), receipt(entry(), true)] {
        let withheld = call(answer);
        assert_eq!((withheld.status, withheld.output.as_str()), (2, ""));
        assert!(withheld.error.starts_with("Passkey save outcome unconfirmed"));
    }
}

#[test]
fn an_unknown_sink_gets_no_request() {
    let sinks = |locked: bool| json!({"secret_sink_protocol": 1, "secret_sinks": ["api"], "locked": locked});
    let words = ["deliver-secret", "--sink", "web", "--field", "client_secret", TOKEN];
    let unknown = run(sinks(false), &[], &words);
    assert!(unknown.status == 1 && unknown.requests.is_empty());
    let locked = run(sinks(true), &[json!({"ok": false, "error": "vault locked"})], &words);
    assert_eq!((locked.status, locked.requests.len()), (1, 1));
}

const SECRET: &str = "s3cret \"\\ \u{e4}\u{1f600}";

fn save(answers: &[Value], input: &[u8]) -> Run {
    save_on(&folder(), answers, input, &["--stdin"])
}

fn save_on(folder: &TempDir, answers: &[Value], input: &[u8], source: &[&str]) -> Run {
    let ready = json!({"secret_save_protocol": 1, "secret_save_field": "password", "locked": false,
                       "recovery_required": false, "writes_available": true});
    run_with(folder, ready, answers, &[&["save-secret"][..], &ENTRY, source].concat(), input)
}

fn saved() -> Value {
    json!({"ok": true, "state": "saved", "saved": "created", "metadata": entry()})
}

#[test]
fn a_secret_is_sent_exactly_and_never_shown() {
    let run = save(&[saved()], format!("{SECRET}\r\n").as_bytes());
    assert_eq!((run.status, run.answer()), (0, saved()));
    assert_eq!(
        run.requests,
        [json!({"action": "save-secret", "secret_save_protocol": 1, "metadata": entry(), "secret": SECRET})]
    );
    let echoed = save(&[json!({"ok": false, "error": format!("refused {SECRET}")})], SECRET.as_bytes());
    assert_eq!((echoed.status, echoed.output.as_str()), (2, ""));
    assert!(echoed.error.contains("receipt withheld") && !echoed.error.contains(SECRET));
    let lost = save(&[], SECRET.as_bytes());
    assert_eq!((lost.status, lost.output.as_str(), lost.requests.len()), (2, "", 1));
    assert_eq!(
        lost.error,
        "secret save outcome unconfirmed: broker response rejected; check status and search before any retry\n"
    );
}

#[test]
fn an_unusable_secret_is_not_sent() {
    for (input, reason) in [
        (b"".to_vec(), "input is empty"),
        (b"a\nb".to_vec(), "input has control characters or more than one line"),
        (vec![b'x'; 40000], "input is larger than 32 KiB"),
        (
            "\u{20ac}".repeat(10900).into(),
            "secret and metadata exceed the 64 KiB request limit after encoding",
        ),
    ] {
        let run = save(&[saved()], &input);
        assert_eq!(run.error, format!("secret refused: {reason}; request not sent\n"));
        assert!(run.status == 2 && run.requests.is_empty());
    }
}

#[test]
fn a_secret_file_is_a_regular_file_without_a_link() {
    let folder = folder();
    let (file, link) = (folder.path().join("secret"), folder.path().join("link"));
    std::fs::write(&file, "from a file\n").unwrap();
    symlink(&file, &link).unwrap();
    let call = |path: &str| save_on(&folder, &[saved()], b"", &["--file", path]);
    assert_eq!(call(file.to_str().unwrap()).requests[0]["secret"], "from a file");
    for (path, reason) in [
        (link.to_str().unwrap(), "file could not be opened (missing, unreadable or a symbolic link)"),
        ("/nonexistent", "file could not be opened (missing, unreadable or a symbolic link)"),
        ("/dev/null", "path is not a regular file"),
        ("/", "path is not a regular file"),
    ] {
        let refused = call(path);
        assert_eq!(refused.error, format!("secret refused: {reason}; request not sent\n"));
        assert!(refused.requests.is_empty());
    }
}

#[test]
fn a_locked_broker_gets_no_secret() {
    let locked = json!({"secret_save_protocol": 1, "secret_save_field": "password", "locked": true,
                        "unlock_url": "https://unlock.test/?token=x"});
    let run = run_with(
        &folder(),
        locked,
        &[],
        &[&["save-secret", "--stdin"][..], &ENTRY].concat(),
        SECRET.as_bytes(),
    );
    assert_eq!(run.status, 1);
    assert_eq!(run.answer()["unlock_url"], "https://unlock.test/?token=x");
    assert!(run.requests.is_empty());
}
