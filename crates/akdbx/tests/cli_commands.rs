//! Commands of the program with a scripted broker on a private socket.
#![cfg(target_os = "linux")]

mod scripted;

use akdbx::json::{Value, json};
use scripted::{Run, folder, run, run_with};
use std::os::unix::fs::{PermissionsExt, symlink};
use tempfile::TempDir;

const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ID: &str = "0123456789abcdef0123456789abcdef";
const ENTRY: [&str; 8] =
    ["--title", "Site", "--username", "me", "--url", "https://site.test", "--group", "Web"];

fn entry() -> Value {
    json!({"title": "Site", "username": "me", "url": "https://site.test", "group": "Web"})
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

/// The answer of a broker for a new pairing page.
fn pairing_page(more: Value) -> Value {
    let url = format!("https://unlock.test/android/pair?token={}", "A".repeat(43));
    let mut answer = json!({"ok": true, "device": ID, "pairing_url": url});
    answer.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    answer
}

fn android(answer: &Value, words: &[&str]) -> Run {
    run(json!({}), std::slice::from_ref(answer), &[&["android"], words].concat())
}

#[test]
fn a_phone_gets_the_rights_of_the_command_and_the_receipt_only_known_fields() {
    let page = pairing_page(json!({"password": "ignored"}));
    for (command, flags, register, passwords) in [
        ("pair", &[][..], true, true),
        ("pair", &["--register", "--passwords"], true, true),
        ("pair", &["--no-register"], false, true),
        ("pair", &["--no-passwords"], true, false),
        ("pair", &["--no-register", "--no-passwords"], false, false),
        ("unpair", &[], false, false),
    ] {
        let paired = android(&page, &[&[command, ID], flags].concat());
        let mut receipt = json!({"ok": true, "device": ID});
        if command == "pair" {
            receipt["pairing_url"] = page["pairing_url"].clone();
        }
        assert_eq!((paired.status, paired.answer()), (0, receipt), "{command} {flags:?}");
        let request = json!({"action": format!("android-{command}"), "device": ID, "register": register,
                             "passwords": passwords});
        assert_eq!(paired.requests, [request]);
    }
}

#[test]
fn a_pairing_page_of_another_origin_is_withheld() {
    let mut page = pairing_page(json!({}));
    page["pairing_url"] = json!(format!("https://other.test/android/pair?token={}", "A".repeat(43)));
    let refused = android(&page, &["pair", ID]);
    assert_eq!(refused.status, 1);
    assert!(!refused.output.contains("other.test") && !refused.error.contains("other.test"));
}

#[test]
fn a_short_code_comes_back_with_its_device() {
    let page = pairing_page(json!({"code": "AETW-L36K"}));
    let paired = android(&page, &["pair", "aetw l36k"]);
    assert_eq!((paired.status, paired.answer()), (0, page.clone()));
    assert_eq!(paired.requests[0]["device"], "AETW-L36K");
    let other = "f".repeat(32);
    for (name, value) in [
        ("code", json!("AAAA-AAAA")),
        ("device", json!("AETW-L36K")),
        ("device", json!(other)),
        ("device", json!(null)),
    ] {
        let refused =
            android(&pairing_page(json!({"code": "AETW-L36K", name: value})), &["pair", "aetw l36k"]);
        assert!(refused.status == 1 && refused.output.contains("pairing request failed"), "{name} {value}");
    }
    let old = json!({"ok": false, "error": "use the 32 hexadecimal digits shown by AKDBX"});
    let old = android(&old, &["pair", "aetw l36k"]);
    assert!(old.status == 1 && old.output.contains("update akdbx on the broker"));
    for typed in ["AETW-L36", "AETW-L361", "0123"] {
        let refused = android(&page, &["pair", typed]);
        assert!(
            refused.status == 1
                && refused.requests.is_empty()
                && refused.output.contains("such as ABCD-EFGH")
        );
    }
}

#[test]
fn a_broker_that_ignores_the_limits_of_a_phone_is_refused() {
    let words = ["pair", ID, "--site", "https://example.com/", "--group", "Internet"];
    for more in [json!({}), json!({"sites": ["other.example"], "groups": ["Internet"]})] {
        let refused = android(&pairing_page(more), &words);
        assert!(refused.status == 1 && refused.output.contains("cannot limit a phone"));
    }
    let page = pairing_page(json!({"sites": ["example.com"], "groups": ["Internet"]}));
    let limited = android(&page, &words);
    assert_eq!((limited.status, limited.answer()), (0, page.clone()));
    let request = &limited.requests[0];
    assert_eq!(
        (&request["sites"], &request["groups"]),
        (&json!(["https://example.com/"]), &json!(["Internet"]))
    );
    // A limit that cannot be used is refused before the request, and the broker's own refusal is shown.
    let refused = android(&page, &["pair", ID, "--site", "example.com/login"]);
    assert!(refused.status == 1 && refused.requests.is_empty());
    assert!(refused.output.contains("HTTPS origin or a host name"));
    let refused = android(&json!({"ok": false, "error": "each group must name one group"}), &words);
    assert!(refused.status == 1 && refused.output.contains("each group must name one group"));
}

#[test]
fn a_broker_without_phones_is_refused_before_the_callback_is_read() {
    let words = ["subscribe-pairing", "--code", ID, "--webhook-url-file", "/absent"];
    let supported = json!({"pairing_notifications_supported": true, "pairing_notifications_protocol": 1,
                           "pairing_notifications_until_paired": true});
    let old = run(supported, &[json!({"ok": false, "error": "unknown action"})], &words);
    assert!(old.status == 1 && old.output.contains("subscription not sent"));
    assert_eq!(old.requests, [json!({"action": "android-pairing-status", "device": ID})]);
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
