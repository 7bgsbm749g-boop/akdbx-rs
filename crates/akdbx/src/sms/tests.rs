use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use crate::clock::Clock;
use crate::json::{Value, compact, json};
use crate::testing::private_folder;

/// A clock that a test moves.
#[derive(Clone)]
struct TestClock(Arc<AtomicU64>);

impl TestClock {
    fn new() -> Self {
        TestClock(Arc::new(AtomicU64::new(1000)))
    }

    fn pass(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }

    fn now(&self) -> f64 {
        self.0.load(Ordering::SeqCst) as f64
    }

    fn clock(&self, offset: f64) -> Clock {
        let time = self.clone();
        Clock::new(move || time.now() + offset)
    }
}

const WALL: f64 = 1_800_000_000.0;

struct Fixture {
    _folder: tempfile::TempDir,
    path: std::path::PathBuf,
    time: TestClock,
    inbox: SmsInbox,
}

impl Fixture {
    fn new() -> Self {
        let (folder, path) = private_folder();
        let path = path.join("state/sms-sources.json");
        let time = TestClock::new();
        let inbox = SmsInbox::open(Some(&path), time.clock(0.0), time.clock(WALL)).unwrap();
        Fixture { _folder: folder, path, time, inbox }
    }

    /// Another broker with the same state file.
    fn other(&self) -> SmsInbox {
        SmsInbox::open(Some(&self.path), self.time.clock(0.0), self.time.clock(WALL)).unwrap()
    }
}

fn rows(inbox: &SmsInbox, wait: Wait<'_>) -> Vec<Value> {
    let receipt = inbox.wait_receipt(&wait, &|| true).unwrap();
    receipt["messages"].as_array().unwrap().clone()
}

fn all(inbox: &SmsInbox) -> Vec<Value> {
    rows(inbox, Wait::default())
}

mod reading {
    use super::*;

    #[test]
    fn known_texts_give_their_code_reason_and_preview() {
        let table: Vec<(String, Option<String>, String, String, String)> =
            serde_json::from_str(include_str!("../../tests/fixtures/sms_texts.json")).unwrap();
        assert!(table.len() > 700);
        for (text, code, result, preview, sender) in table {
            let reading = read(&text);
            assert_eq!(reading.code.as_ref().map(|code| code.as_str()), code.as_deref(), "{text}");
            assert_eq!((reading.result, &reading.preview), (result.as_str(), &preview), "{text}");
            assert_eq!(clean_sender(&text, Some("482913")), sender, "{text}");
        }
    }

    #[test]
    fn a_label_that_gives_no_typed_code_stops_every_other_number() {
        for value in ["HXKQWP", "hxkqwp", "Kxqrpt", "MapleRiver", "AB12CD", "tiger", "123", "12 34 56"] {
            for label in ["Your code is {}", "Your Lyft code is {}", "OTP: {}", "Your PIN is {}"] {
                for other in ["Order 483920", "Ref 20481", "Your user ID is 641892", "Reply STOP to 89203"] {
                    let label = label.replace("{}", value);
                    for text in [format!("{label}. {other}"), format!("{other}\n{label}")] {
                        let reading = read(&text);
                        assert!(reading.code.is_none(), "{text}");
                        let letters: String = value.chars().filter(|c| c.is_alphabetic()).collect();
                        assert!(letters.is_empty() || !reading.preview.contains(&letters), "{text}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_long_text_keeps_the_code_in_view_and_a_hostile_one_reads_fast() {
        let text = "word ".repeat(120) + "your code is 482913 " + &"tail ".repeat(60);
        let preview = mask(&text);
        assert!(preview.chars().count() <= MAX_PREVIEW && preview.starts_with('…'));
        assert!(preview.contains("your code is [code] tail"));
        let started = std::time::Instant::now();
        for text in ["is ".repeat(680) + " code", "code code is ".repeat(150), "4821 9934 ".repeat(200)] {
            read(&text);
        }
        assert!(started.elapsed().as_secs() < 5);
        assert_eq!(read(&"code 1".repeat(400)).result, "empty");
    }

    #[test]
    fn digits_of_other_scripts_are_never_a_code() {
        let arabic: String =
            "482913".chars().map(|c| char::from_u32(0x660 + c as u32 - 48).unwrap()).collect();
        let reading = read(&format!("Your code is {arabic}"));
        assert!(reading.code.is_none() && reading.preview == "Your code is ••••••");
        // The full-width forms are the same digits.
        assert_eq!(**extract("Your code is ４８２９１３").as_ref().unwrap(), "482913");
        // An invisible character between digits puts the number in doubt.
        assert_eq!(extract("Your code is 4829\u{200b}13").unwrap_err(), "no-code");
    }
}

mod inbox {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn names_kinds_and_saved_sources() {
        let test = Fixture::new();
        let token = test.inbox.add_source("iphone", "shortcut", false).unwrap();
        let raw = std::fs::read_to_string(&test.path).unwrap();
        assert!(
            !raw.contains(token.as_str()) && raw.contains(&crate::versions::sha256_hex(token.as_bytes()))
        );
        let again = test.other();
        assert_eq!(again.list_sources()[0]["name"], "iphone");
        assert_eq!(again.source_for(&token).unwrap().kind, "shortcut");
        for (name, kind, error) in [
            ("iphone", "shortcut", "source exists; use replace to issue a new webhook URL"),
            ("Bad Name", "shortcut", "source name must be 1-32 lowercase letters, digits or hyphens"),
            ("other", "carrier-pigeon", "source kind must be one of: shortcut, twilio, webhook"),
        ] {
            assert_eq!(test.inbox.add_source(name, kind, false).unwrap_err().to_string(), error);
        }
        for index in 1..MAX_SOURCES {
            test.inbox.add_source(&format!("source-{index}"), "webhook", false).unwrap();
        }
        let error = test.inbox.add_source("one-more", "webhook", false).unwrap_err();
        assert_eq!(error.to_string(), "at most 16 SMS sources");
        let memory = SmsInbox::open(None, Clock::monotonic(), Clock::wall()).unwrap();
        let error = memory.add_source("iphone", "shortcut", false).unwrap_err();
        assert_eq!(error.to_string(), "this broker has no SMS source state file");
        assert_eq!(
            compact(&Value::Object(test.inbox.capabilities())),
            r#"{"sms_protocol":1,"sms_source_kinds":["shortcut","twilio","webhook"],"sms_sources_configured":16,"sms_message_ttl":600,"sms_wait_diagnostics":true}"#
        );
    }

    #[test]
    fn a_rotated_token_stops_and_a_removed_source_takes_its_texts_along() {
        let test = Fixture::new();
        let inbox = &test.inbox;
        let old = inbox.add_source("twilio-us", "twilio", false).unwrap();
        let new = inbox.add_source("twilio-us", "twilio", true).unwrap();
        assert_eq!(inbox.receive(&old, "+15550100", "code 123456"), Received::Unknown);
        assert_eq!(inbox.receive(&new, "+15550100", "code 123456"), Received::Kept);
        assert_eq!(inbox.remove_source("twilio-us"), Ok(true));
        assert_eq!(inbox.receive(&new, "+15550100", "code 123456"), Received::Unknown);
        assert!(all(inbox).is_empty());
        assert_eq!(inbox.remove_source("twilio-us"), Ok(false));
    }

    #[test]
    fn a_code_is_never_in_the_metadata_and_is_used_once() {
        let test = Fixture::new();
        let inbox = &test.inbox;
        let token = inbox.add_source("iphone", "shortcut", false).unwrap();
        assert_eq!(inbox.receive(&token, "Google", "Hello there"), Received::Dropped);
        let text = "G-482913 is your Google verification code.";
        assert_eq!(inbox.receive(&token, "Google", text), Received::Kept);
        test.time.pass(5);
        let row = all(inbox).remove(0);
        let id = row["id"].as_str().unwrap().to_owned();
        assert!(is_message_id(&id));
        assert_eq!(
            row,
            json!({"id": id, "source": "iphone", "sender": "Google", "preview": "[code] is your Google verification code.",
                   "code_length": 6, "received_at": "2027-01-15T08:16:40Z", "age_seconds": 5})
        );
        assert_eq!(inbox.list_sources()[0]["last_received"], row["received_at"]);
        let message = inbox.take(&id).unwrap();
        assert_eq!(message.code.as_str(), "482913");
        assert_eq!(inbox.take(&id).err().unwrap().to_string(), "unknown or expired SMS message");
        inbox.restore(message);
        assert_eq!(inbox.take(&id).unwrap().code.as_str(), "482913");
    }

    #[test]
    fn texts_expire_and_the_time_and_the_source_select() {
        let test = Fixture::new();
        let inbox = &test.inbox;
        let phone = inbox.add_source("iphone", "shortcut", false).unwrap();
        let other = inbox.add_source("twilio-us", "twilio", false).unwrap();
        inbox.receive(&phone, "A", "code 111111");
        test.time.pass(30);
        inbox.receive(&other, "B", "code 222222");
        let names =
            |wait| -> Vec<Value> { rows(inbox, wait).iter().map(|row| row["source"].clone()).collect() };
        assert_eq!(names(Wait::default()), ["twilio-us", "iphone"]);
        assert_eq!(names(Wait { source: Some("iphone"), ..Wait::default() }), ["iphone"]);
        assert_eq!(names(Wait { since: Some(WALL + 1010.0), ..Wait::default() }), ["twilio-us"]);
        for (wait, error) in [
            (Wait { source: Some("unknown"), ..Wait::default() }, "unknown SMS source"),
            (Wait { since: Some(f64::INFINITY), ..Wait::default() }, "since must be a Unix time in seconds"),
            (Wait { timeout: 301, ..Wait::default() }, "timeout must be 0-300 seconds"),
            (
                Wait { diagnostics: true, ..Wait::default() },
                "SMS diagnostics require a source and start time",
            ),
        ] {
            assert_eq!(inbox.wait_receipt(&wait, &|| true).unwrap_err().to_string(), error);
        }
        test.time.pass(570);
        assert_eq!(names(Wait::default()), ["twilio-us"]);
        test.time.pass(30);
        assert!(names(Wait::default()).is_empty());
    }

    #[test]
    fn a_source_is_limited_to_its_rate() {
        let test = Fixture::new();
        let inbox = &test.inbox;
        let token = inbox.add_source("iphone", "shortcut", false).unwrap();
        let key = inbox.new_test_page("iphone").unwrap();
        for _ in 0..RATE_LIMIT {
            assert_eq!(inbox.receive(&token, "x", "code 123456"), Received::Kept);
        }
        assert_eq!(inbox.receive(&token, "x", "code 123456"), Received::Limited);
        let status = |inbox: &SmsInbox| Value::Object(inbox.setup_status(&key, None, 0.0, None).unwrap());
        assert_eq!(status(inbox), json!({"count": RATE_LIMIT + 1, "result": "limited", "words": []}));
        assert_eq!(inbox.list_sources()[0]["last_result"], "code");
        test.time.pass(61);
        assert_eq!(inbox.receive(&token, "x", "code 123456"), Received::Kept);
        assert_eq!(status(inbox)["result"], "code");
        for minute in 0..2 {
            test.time.pass(61);
            for _ in 0..RATE_LIMIT {
                assert_eq!(inbox.receive(&token, "x", "code 123456"), Received::Kept, "{minute}");
            }
        }
        assert_eq!(all(inbox).len(), MAX_MESSAGES);
    }

    #[test]
    fn a_wait_ends_when_a_text_arrives_and_waits_are_few() {
        let test = Fixture::new();
        let inbox = SmsInbox::open(Some(&test.path), Clock::monotonic(), Clock::wall()).unwrap();
        let token = inbox.add_source("webhook", "webhook", false).unwrap();
        let started = Instant::now();
        std::thread::scope(|scope| {
            let waits: Vec<_> = (0..MAX_WAITERS)
                .map(|_| scope.spawn(|| rows(&inbox, Wait { timeout: 10, ..Wait::default() })))
                .collect();
            let refusal = loop {
                let result = inbox.wait_receipt(&Wait { timeout: 1, ..Wait::default() }, &|| false);
                if let Err(error) = result {
                    break error;
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            assert_eq!(refusal.to_string(), "too many SMS waits; try again later");
            inbox.receive(&token, "x", "code 654321");
            assert!(waits.into_iter().all(|wait| wait.join().unwrap().len() == 1));
        });
        assert!(started.elapsed() < Duration::from_secs(5));
        let wait = Wait { timeout: 1, ..Wait::default() };
        assert_eq!(inbox.wait_receipt(&wait, &|| false).unwrap()["messages"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn setup_pages_expire_and_end_with_the_token_of_their_source() {
        let test = Fixture::new();
        let inbox = &test.inbox;
        let token = inbox.add_source("iphone", "shortcut", false).unwrap();
        let source = inbox.source_for(&token).unwrap();
        let key = inbox.new_setup("iphone", &token).unwrap();
        assert_eq!(inbox.setup(&key).unwrap().token.unwrap(), token);
        assert!(inbox.new_setup("iphone", &"A".repeat(43)).is_err() && inbox.new_test_page("other").is_err());
        let token = inbox.add_source("iphone", "shortcut", true).unwrap();
        assert!(inbox.setup(&key).is_none());
        let key = inbox.new_test_page("iphone").unwrap();
        assert!(inbox.setup(&key).unwrap().token.is_none());
        inbox.rejected_request(&source, false); // a request with the old token
        assert_eq!(inbox.setup_status(&key, None, 0.0, None).unwrap()["count"], 0);
        inbox.rejected_request(&inbox.source_for(&token).unwrap(), true);
        assert_eq!(inbox.setup_status(&key, None, 0.0, None).unwrap()["result"], "missing-text");
        assert!(inbox.setup_status(&key, None, 0.0, Some("other")).is_none());
        test.time.pass(SETUP_TTL as u64);
        assert!(inbox.setup(&key).is_none() && inbox.setup_status(&key, None, 0.0, None).is_none());
    }

    #[test]
    fn a_test_step_passes_only_with_its_own_word_after_the_step_began() {
        let test = Fixture::new();
        let inbox = &test.inbox;
        let token = inbox.add_source("iphone", "shortcut", false).unwrap();
        inbox.receive(&token, "Me", "Your test code is 482913");
        let key = inbox.new_setup("iphone", &token).unwrap();
        let status = |after, test| Value::Object(inbox.setup_status(&key, after, 0.0, test).unwrap());
        assert_eq!(status(Some(0), Some("code"))["matched"], false); // before the page was made
        inbox.receive(&token, "Me", "hello");
        assert_eq!(status(Some(1), None), json!({"count": 2, "result": "no-code-word", "words": []}));
        inbox.receive(&token, "Me", "Your test code is 482913");
        inbox.receive(&token, "Me", "Your OTP and code: 482913");
        inbox.rejected_request(&inbox.source_for(&token).unwrap(), false);
        let found = json!({"count": 5, "result": "invalid-request", "words": [], "matched": true});
        assert_eq!(status(Some(2), Some("code")), found);
        assert_eq!(status(Some(3), Some("any")), found);
        assert_eq!(status(Some(3), Some("code"))["matched"], false);
        assert_eq!(status(Some(0), Some("otp"))["matched"], false); // a text with both words tests neither
        inbox.receive(&token, "Me", &"x".repeat(MAX_TEXT + 1));
        assert_eq!(status(None, Some("any")), json!({"count": 6, "result": "too-long", "words": []}));
        assert_eq!(inbox.list_sources()[0]["last_result"], "empty");
    }

    #[test]
    fn a_text_of_both_automations_is_kept_once() {
        let test = Fixture::new();
        let inbox = &test.inbox;
        let calls = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let seen = calls.clone();
        inbox.on_any_text(move |source, id, result| {
            seen.lock().push((source.to_owned(), id.map(str::to_owned), result.to_owned()));
        });
        let token = inbox.add_source("iphone", "shortcut", false).unwrap();
        let text = "Santander: Your OTP is 48291354 for a payment of £25.00. Never share this code.";
        assert_eq!(inbox.receive(&token, "", text), Received::Kept);
        let first = all(inbox)[0]["id"].as_str().unwrap().to_owned();
        test.time.pass(1);
        assert_eq!(inbox.receive(&token, "Microsoft", "Microsoft security code: 482913"), Received::Kept);
        test.time.pass(1);
        // The copy gives the sender and the later arrival.
        assert_eq!(inbox.receive(&token, "Santander", text), Received::Kept);
        let found = all(inbox);
        assert_eq!(
            (found.len(), &found[0]["sender"], &found[0]["id"]),
            (2, &json!("Santander"), &json!(first))
        );
        assert_eq!(inbox.lock().newest(Some("iphone"), 0.0), Some(("iphone".to_owned(), first.clone())));
        assert_eq!(calls.lock()[2], ("iphone".to_owned(), Some(first.clone()), "code".to_owned()));
        // After the code was used a copy does not offer it again, until the window ends.
        inbox.take(&first).unwrap();
        assert_eq!(inbox.receive(&token, "Santander", text), Received::Dropped);
        assert_eq!(calls.lock()[3].1, None);
        test.time.pass(16);
        assert_eq!(inbox.receive(&token, "Santander", text), Received::Kept);
        // Only a text that both automations match is one text.
        let other = inbox.add_source("twilio-us", "twilio", false).unwrap();
        for _ in 0..2 {
            assert_eq!(inbox.receive(&other, "", text), Received::Kept);
        }
        assert_eq!(rows(inbox, Wait { source: Some("twilio-us"), ..Wait::default() }).len(), 2);
    }

    #[test]
    fn a_full_inbox_fits_one_answer() {
        let test = Fixture::new();
        let tokens: Vec<_> = (0..MAX_SOURCES)
            .map(|index| test.inbox.add_source(&format!("source-{index}"), "webhook", false).unwrap())
            .collect();
        for index in 0..MAX_MESSAGES {
            // Letters outside the BMP take twelve bytes each.
            let text =
                format!("{} code 48291{}", "\u{10428}".repeat(20) + &" \u{10428}".repeat(400), index % 10);
            let sender = "\u{10428} ".repeat(64);
            assert_eq!(test.inbox.receive(&tokens[index % tokens.len()], &sender, &text), Received::Kept);
        }
        let receipt = test.inbox.wait_receipt(&Wait::default(), &|| true).unwrap();
        assert_eq!(receipt["messages"].as_array().unwrap().len(), MAX_MESSAGES);
        assert!(compact(&Value::Object(receipt)).len() < 64 * 1024);
        test.inbox.clear();
        test.inbox.receive(&tokens[0], &("x".repeat(60) + " 482913"), "Your code is 482913");
        let sender = all(&test.inbox)[0]["sender"].as_str().unwrap().to_owned();
        assert!(!sender.contains(|c: char| c.is_ascii_digit()));
    }

    #[test]
    fn diagnostics_name_only_a_request_of_this_source_and_time() {
        let test = Fixture::new();
        let inbox = &test.inbox;
        let token = inbox.add_source("iphone", "shortcut", false).unwrap();
        let other = inbox.add_source("other", "twilio", false).unwrap();
        let since = |source, back: f64| {
            let since = Some(WALL + test.time.now() - back);
            let wait = Wait { since, source: Some(source), diagnostics: true, ..Wait::default() };
            Value::Object(inbox.wait_receipt(&wait, &|| true).unwrap())
        };
        let expected = |result: &str| json!({"ok": true, "messages": [], "last_request": result});
        assert_eq!(since("iphone", 0.0), expected("none-observed"));
        inbox.receive(&token, "", " ");
        assert_eq!(since("iphone", 0.0), expected("empty"));
        test.time.pass(1);
        inbox.receive(&other, "", "Your test code is 482913");
        assert_eq!(since("iphone", 0.0), expected("none-observed"));
        assert_eq!(since("iphone", 1.0), expected("empty"));
        assert_eq!(since("other", -1.0), json!({"ok": true, "messages": []}));
        inbox.receive(&token, "", "Your test code is 482913");
        let found = since("iphone", 0.0);
        assert!(found.get("last_request").is_none());
        inbox.take(found["messages"][0]["id"].as_str().unwrap()).unwrap();
        assert_eq!(since("iphone", 0.0), expected("code"));
    }
}

#[cfg(unix)]
mod saving {
    use super::*;
    use crate::sms::state::Step;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::mpsc::channel;

    fn saved(path: &std::path::Path) -> Value {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    fn mode(path: &std::path::Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn the_file_is_private_and_an_unsafe_or_foreign_one_is_refused() {
        let test = Fixture::new();
        test.inbox.add_source("iphone", "shortcut", false).unwrap();
        assert_eq!((mode(&test.path), mode(test.path.parent().unwrap())), (0o600, 0o700));
        let open = || SmsInbox::open(Some(&test.path), Clock::monotonic(), Clock::wall()).map(|_| ());
        fs::set_permissions(&test.path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(open().unwrap_err().to_string(), "invalid SMS source state");
        fs::set_permissions(&test.path, fs::Permissions::from_mode(0o600)).unwrap();
        let hash = "0".repeat(64);
        let row = |name: &str| json!({"name": name, "kind": "twilio", "token_sha256": hash, "created": "x"});
        for (state, valid) in [
            (json!({"version": 1, "sources": [row("a"), row("b")], "other": 1}), true),
            (json!({"version": 1.0, "sources": []}), true),
            (json!({"version": 2, "sources": []}), false),
            (json!({"version": 1, "sources": [{"name": "x"}]}), false),
            (json!({"version": 1, "sources": [row("a"), row("a")]}), false),
            (json!({"version": 1, "sources": [row("A")]}), false),
            (json!([]), false),
            (Value::from(""), false),
        ] {
            fs::write(&test.path, compact(&state)).unwrap();
            assert_eq!(open().is_ok(), valid, "{state}");
        }
        fs::write(&test.path, "").unwrap();
        assert!(open().is_err());
        let error = test.inbox.add_source("other", "shortcut", false).unwrap_err();
        assert_eq!(error.to_string(), "SMS source not saved; nothing changed");
        assert!(fs::read(&test.path).unwrap().is_empty());
    }

    #[test]
    fn a_restart_keeps_the_receipt_time_and_no_text() {
        let test = Fixture::new();
        let token = test.inbox.add_source("iphone", "shortcut", false).unwrap();
        test.inbox.receive(&token, "Example", "Your test code is 482913");
        let other = test.inbox.add_source("other", "twilio", false).unwrap();
        let before = saved(&test.path);
        test.inbox.receive(&other, "", "Your test code is 482913");
        assert_eq!(saved(&test.path), before); // only an iPhone source saves its receipt time
        let key = test.inbox.new_test_page("iphone").unwrap();
        test.time.pass(30);
        test.inbox.receive(&token, "Example", "Your OTP is 771204");
        let latest = test.inbox.list_sources()[0]["last_received"].clone();
        assert_ne!(latest, before["sources"][0]["last_received"]);
        let mut expected = before.clone();
        expected["sources"][0]["last_received"] = latest.clone();
        assert_eq!(fs::read_to_string(&test.path).unwrap(), crate::json::spaced_sorted(&expected));
        let again = test.other();
        assert_eq!(json!(again.source_for(&token).unwrap().last_received), latest);
        assert!(again.source_for(&token).unwrap().last_result.is_none());
        assert!(all(&again).is_empty() && again.setup(&key).is_none());
    }

    #[test]
    fn two_brokers_never_undo_each_others_changes() {
        let test = Fixture::new();
        let inbox = &test.inbox;
        let token = inbox.add_source("iphone", "shortcut", false).unwrap();
        let other = inbox.add_source("other", "twilio", false).unwrap();
        let editor = test.other();
        editor.remove_source("other").unwrap();
        editor.add_source("new", "webhook", false).unwrap();
        inbox.receive(&token, "", "");
        let again = test.other();
        assert!(again.source_for(&other).is_none() && again.list_sources().len() == 2);
        assert_eq!(again.list_sources()[0]["last_received"], inbox.list_sources()[0]["last_received"]);
        // A change keeps the newer receipt time of the other broker.
        editor.add_source("more", "webhook", false).unwrap();
        assert_eq!(test.other().list_sources()[0]["last_received"], inbox.list_sources()[0]["last_received"]);
        let error = inbox.remove_source("other").unwrap_err();
        assert_eq!(error.to_string(), "SMS source not removed; nothing changed");
        assert!(inbox.source_for(&other).is_some());
        // A receipt does not bring back a rotated source or a removed file.
        editor.add_source("iphone", "shortcut", true).unwrap();
        let before = fs::read(&test.path).unwrap();
        test.time.pass(1);
        inbox.receive(&token, "", "");
        assert_eq!(fs::read(&test.path).unwrap(), before);
        fs::remove_file(&test.path).unwrap();
        test.time.pass(1);
        inbox.receive(&token, "", "");
        assert!(!test.path.exists());
    }

    #[test]
    fn a_receipt_does_not_replace_a_newer_saved_time() {
        let test = Fixture::new();
        let token = test.inbox.add_source("iphone", "shortcut", false).unwrap();
        let late =
            SmsInbox::open(Some(&test.path), test.time.clock(0.0), test.time.clock(WALL - 5.0)).unwrap();
        test.inbox.receive(&token, "", "");
        assert_eq!(late.receive(&token, "", ""), Received::Dropped);
        let latest = test.inbox.source_for(&token).unwrap().last_received;
        assert!(late.source_for(&token).unwrap().last_received < latest);
        assert_eq!(test.other().source_for(&token).unwrap().last_received, latest);
    }

    /// Let every step of this kind fail.
    fn fail(inbox: &SmsInbox, step: Option<Step>) {
        *inbox.state_file().hook.write() =
            step.map(|step| -> crate::sms::state::Hook { Box::new(move |current| current != step) });
    }

    #[test]
    fn a_failure_before_the_replacement_changes_nothing() {
        for step in [Step::Write, Step::SyncFile, Step::Publish] {
            let test = Fixture::new();
            let inbox = &test.inbox;
            fail(inbox, Some(step));
            let error = inbox.add_source("iphone", "shortcut", false).unwrap_err();
            assert_eq!(error.to_string(), "SMS source not saved; nothing changed");
            assert!(inbox.list_sources().is_empty());
            assert_eq!(fs::read_dir(test.path.parent().unwrap()).unwrap().count(), 0);
            fail(inbox, None);
            let token = inbox.add_source("iphone", "shortcut", false).unwrap();
            let setup = inbox.new_setup("iphone", &token).unwrap();
            fail(inbox, Some(step));
            assert!(inbox.add_source("iphone", "shortcut", true).is_err());
            assert!(inbox.remove_source("iphone").is_err());
            assert!(inbox.setup(&setup).is_some());
            assert!(test.other().source_for(&token).is_some());
            assert_eq!(fs::read_dir(test.path.parent().unwrap()).unwrap().count(), 1);
            // A receipt time that is not saved does not lose a code.
            assert_eq!(inbox.receive(&token, "Example", "Your test code is 482913"), Received::Kept);
            assert!(test.other().source_for(&token).unwrap().last_received.is_none());
        }
    }

    #[test]
    fn a_visible_change_stays_when_the_folder_sync_fails() {
        let test = Fixture::new();
        let inbox = &test.inbox;
        fail(inbox, Some(Step::SyncFolder));
        let first = inbox.add_source("iphone", "shortcut", false).unwrap();
        assert!(test.other().source_for(&first).is_some());
        let setup = inbox.new_setup("iphone", &first).unwrap();
        let second = inbox.add_source("iphone", "shortcut", true).unwrap();
        for inbox in [inbox, &test.other()] {
            assert!(inbox.source_for(&first).is_none() && inbox.source_for(&second).is_some());
        }
        assert!(inbox.setup(&setup).is_none());
        assert_eq!(inbox.receive(&second, "", "code 482913"), Received::Kept);
        assert!(test.other().source_for(&second).unwrap().last_received.is_some());
        assert_eq!(inbox.remove_source("iphone"), Ok(true));
        assert!(inbox.list_sources().is_empty() && test.other().list_sources().is_empty());
    }

    #[test]
    fn a_second_writer_is_refused_while_one_writes() {
        let test = Fixture::new();
        let token = test.inbox.add_source("iphone", "shortcut", false).unwrap();
        // Another name of the same file shares its lock.
        let alias = test.path.with_file_name("alias.json");
        fs::hard_link(&test.path, &alias).unwrap();
        let editor = SmsInbox::open(Some(&alias), Clock::monotonic(), Clock::wall()).unwrap();
        let (writing, started) = channel();
        let (resume, resumed) = channel::<()>();
        let resumed = parking_lot::Mutex::new(resumed);
        *test.inbox.state_file().hook.write() = Some(Box::new(move |step| {
            if step == Step::Write {
                writing.send(()).unwrap();
                resumed.lock().recv().unwrap();
            }
            true
        }));
        std::thread::scope(|scope| {
            let receipt = scope.spawn(|| test.inbox.receive(&token, "", "Your test code is 482913"));
            started.recv().unwrap();
            assert!(editor.add_source("iphone", "shortcut", true).is_err());
            // An independent state file has its own lock.
            let apart = test.path.with_file_name(".sms-sources.lock");
            let apart = SmsInbox::open(Some(&apart), Clock::monotonic(), Clock::wall()).unwrap();
            apart.add_source("other", "webhook", false).unwrap();
            resume.send(()).unwrap();
            assert_eq!(receipt.join().unwrap(), Received::Kept);
        });
        assert!(test.other().source_for(&token).unwrap().last_received.is_some());
    }

    #[test]
    fn a_file_that_another_writer_replaced_before_the_lock_is_refused() {
        let test = Fixture::new();
        test.inbox.add_source("iphone", "shortcut", false).unwrap();
        let other = test.other();
        *test.inbox.state_file().hook.write() = Some(Box::new(move |step| {
            if step == Step::Lock {
                other.add_source("second", "webhook", false).unwrap();
            }
            true
        }));
        assert!(test.inbox.add_source("third", "shortcut", false).is_err());
        let names: Vec<_> = test.other().list_sources().iter().map(|row| row["name"].clone()).collect();
        assert_eq!(names, ["iphone", "second"]);
        assert_eq!(test.inbox.list_sources().len(), 1);
    }

    #[test]
    fn a_name_of_full_length_works() {
        let test = Fixture::new();
        let path = test.path.with_file_name("s".repeat(255));
        let inbox = SmsInbox::open(Some(&path), Clock::monotonic(), Clock::wall()).unwrap();
        let token = inbox.add_source("iphone", "shortcut", false).unwrap();
        inbox.receive(&token, "", "");
        inbox.remove_source("iphone").unwrap();
        assert!(
            SmsInbox::open(Some(&path), Clock::monotonic(), Clock::wall()).unwrap().list_sources().is_empty()
        );
        assert!(SmsInbox::open(Some("relative.json".as_ref()), Clock::monotonic(), Clock::wall()).is_ok());
    }
}

mod requests {
    use super::*;
    use crate::json::Object;
    use crate::site_url::{Origin, https_origin};
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Duration;

    type Log = Rc<RefCell<Vec<String>>>;

    struct Pin {
        purpose: &'static str,
        origin: Option<Origin>,
        answer: Result<Value, Fault>,
        log: Log,
    }

    impl PinnedField for Pin {
        fn purpose(&self) -> &str {
            self.purpose
        }

        fn origin(&self) -> Option<&Origin> {
            self.origin.as_ref()
        }

        fn fill(
            self: Box<Self>,
            value: &str,
            field: &str,
            ready: &dyn Fn() -> bool,
            _deadline: f64,
        ) -> Result<Value, Fault> {
            assert!(ready());
            self.log.borrow_mut().push(format!("{field}={value}"));
            self.answer.clone()
        }
    }

    impl Drop for Pin {
        fn drop(&mut self) {
            self.log.borrow_mut().push("closed".into());
        }
    }

    struct Window(Log, Result<&'static str, Option<Value>>);

    impl PinnedWindow for Window {
        fn deliver(
            self: Box<Self>,
            value: &str,
            _: &dyn Fn() -> bool,
        ) -> Result<&'static str, Option<Value>> {
            self.0.borrow_mut().push(format!("typed {value}"));
            self.1
        }
    }

    /// The token of a target names its kind.
    struct Broker {
        test: Fixture,
        origin: Option<&'static str>,
        purpose: &'static str,
        answer: Result<Value, Fault>,
        window: Result<&'static str, Option<Value>>,
        keyboard: bool,
        log: Log,
    }

    impl Broker {
        fn new() -> Self {
            Broker {
                test: Fixture::new(),
                origin: Some("https://box.example.test"),
                purpose: "one-time-code",
                answer: Ok(json!({"ok": true, "filled": "one-time-code"})),
                window: Ok("x11-send-event-v1"),
                keyboard: true,
                log: Log::default(),
            }
        }

        fn pin(&self, token: &Value, kind: &str, purpose: &'static str) -> Option<Box<dyn PinnedField>> {
            (token == kind).then(|| -> Box<dyn PinnedField> {
                let origin = https_origin("https://shop.example.test").ok();
                Box::new(Pin { purpose, origin, answer: self.answer.clone(), log: self.log.clone() })
            })
        }

        fn call(&self, action: &str, fields: Value) -> Value {
            self.try_call(action, fields).unwrap()
        }

        fn try_call(&self, action: &str, fields: Value) -> Result<Value, Fault> {
            let mut request =
                Object::from_iter([("action".into(), json!(action)), ("sms_protocol".into(), json!(1))]);
            request.extend(fields.as_object().unwrap().clone());
            dispatch(self, &request, &|| true)
        }

        /// The id of a new text with the code 482913.
        fn text(&self) -> String {
            let inbox = self.inbox();
            let token = inbox.add_source("iphone", "shortcut", true).unwrap();
            inbox.receive(&token, "Google", "G-482913 is your Google verification code.");
            all(inbox)[0]["id"].as_str().unwrap().to_owned()
        }

        fn fill(&self, message: &str, target: &str, url: Option<&str>) -> Value {
            let mut fields = json!({"message": message, "target": target, "target_protocol": 1,
                                    "start_deadline": self.now() + 3.0});
            if let Some(url) = url {
                fields["target_url"] = json!(url);
            }
            self.call("fill-sms-code", fields)
        }

        fn log(&self) -> Vec<String> {
            self.log.take()
        }
    }

    impl SmsBroker for Broker {
        fn inbox(&self) -> &SmsInbox {
            &self.test.inbox
        }

        fn now(&self) -> f64 {
            self.test.time.now()
        }

        fn page_origin(&self) -> Option<String> {
            self.origin.map(str::to_owned)
        }

        fn pin_code_target(&self, request: &Object) -> Result<Value, PinError> {
            match request.get("case").and_then(Value::as_str) {
                Some("slot") => Err(PinError::Slot("browser slot busy".into())),
                Some("reason") => Err(PinError::Reason("page-focus")),
                Some("other") => Err(PinError::Other),
                _ => Ok(Value::Object(request.clone())),
            }
        }

        fn take_native(&self, token: &Value) -> Result<Option<Box<dyn PinnedField>>, Fault> {
            Ok(self.pin(token, "native", "one-time-code"))
        }

        fn take_android(&self, token: &Value) -> Result<Option<Box<dyn PinnedField>>, Fault> {
            Ok(self.pin(token, "android", "sms"))
        }

        fn take_page_field(&self, token: &Value) -> Result<Option<Box<dyn PinnedField>>, Fault> {
            Ok(self.pin(token, "page", self.purpose))
        }

        fn take_window(&self, token: &Value, protocol: &Value) -> Result<Box<dyn PinnedWindow>, Fault> {
            if token == "window" && protocol == 1 {
                return Ok(Box::new(Window(self.log.clone(), self.window.clone())));
            }
            Err(Fault)
        }

        fn with_keyboard(&self, wait: Duration, action: &mut dyn FnMut()) -> bool {
            assert!(wait <= Duration::from_secs(4));
            if self.keyboard {
                action();
            }
            self.keyboard
        }

        fn subscribe(&self, request: &Object, received: &mut LockedInbox<'_>) -> Result<Value, Fault> {
            let found = received.newest(None, request["since"].as_f64().ok_or(Fault)?);
            Ok(json!({"ok": true, "found": found.map(|found| found.0)}))
        }

        fn subscription(&self, id: &Value, cancel: bool) -> Result<Value, Fault> {
            Ok(json!({"ok": true, "id": id, "cancel": cancel}))
        }
    }

    const NOT_STARTED: &str = "code fill not started: target unavailable, changed or unsupported; pin again";

    #[test]
    fn requests_have_one_protocol_and_only_known_fields() {
        let broker = Broker::new();
        let request = |value: Value| dispatch(&broker, value.as_object().unwrap(), &|| true).unwrap();
        for protocol in [
            json!({}),
            json!({"sms_protocol": 1.0}),
            json!({"sms_protocol": true}),
            json!({"sms_protocol": 2}),
        ] {
            let mut fields = protocol;
            fields["action"] = json!("sms-sources");
            assert_eq!(request(fields), json!({"ok": false, "error": "SMS protocol 1 required"}));
        }
        let refused = json!({"ok": false, "error": "invalid SMS request"});
        for (action, fields) in [
            ("sms-sources", json!({"x": 1})),
            ("sms-remove-source", json!({})),
            ("sms-wait", json!({"x": 1})),
            ("sms-add-source", json!({"name": "a", "kind": "twilio", "replace": 1})),
            ("sms-add-source", json!({"name": "a", "kind": "twilio", "start_deadline": 1})),
            ("fill-sms-code", json!({"x": 1})),
            ("sms-test-page", json!({"name": "a", "x": 1})),
            ("unsubscribe-sms", json!({})),
        ] {
            assert_eq!(broker.call(action, fields), refused, "{action}");
        }
        assert_eq!(broker.call("other", json!({}))["error"], "unknown action");
        for (field, value, error) in [
            ("timeout", json!(301), "timeout must be 0-300 seconds"),
            ("timeout", json!(1.0), "timeout must be 0-300 seconds"),
            ("timeout", json!(null), "timeout must be 0-300 seconds"),
            ("timeout", json!(true), "timeout must be 0-300 seconds"),
            ("since", json!("1"), "since must be a Unix time in seconds"),
            ("since", json!(true), "since must be a Unix time in seconds"),
            ("source", json!(1), "unknown SMS source"),
            ("source", json!("none"), "unknown SMS source"),
            ("diagnostics", json!(1), "SMS diagnostics require a source and start time"),
            ("diagnostics", json!(true), "SMS diagnostics require a source and start time"),
        ] {
            assert_eq!(broker.call("sms-wait", json!({field: value}))["error"], error, "{field} {value}");
        }
        assert_eq!(
            broker.call("sms-wait", json!({"since": null, "source": null})),
            json!({"ok": true, "messages": []})
        );
    }

    #[test]
    fn a_new_source_gives_a_private_page_and_never_its_token() {
        let mut broker = Broker::new();
        let receipt = broker.call("sms-add-source", json!({"name": "iphone", "kind": "shortcut"}));
        let url = receipt["private_url"].as_str().unwrap();
        let key = url.strip_prefix("https://box.example.test/sms/setup?token=").unwrap();
        assert_eq!(receipt, json!({"ok": true, "name": "iphone", "kind": "shortcut", "private_url": url}));
        let token = broker.inbox().setup(key).unwrap().token.unwrap();
        assert!(!compact(&receipt).contains(token.as_str()));
        assert_eq!(broker.call("sms-sources", json!({}))["sources"], json!(broker.inbox().list_sources()));
        let page = broker.call("sms-test-page", json!({"name": "iphone"}));
        let key = page["private_url"].as_str().unwrap().rsplit('=').next().unwrap();
        assert!(broker.inbox().setup(key).unwrap().token.is_none());
        assert_eq!(broker.call("sms-test-page", json!({"name": 5}))["error"], "unknown SMS source");
        assert_eq!(
            broker.call("sms-remove-source", json!({"name": "iphone"})),
            json!({"ok": true, "removed": true})
        );
        assert_eq!(
            broker.call("sms-remove-source", json!({"name": []})),
            json!({"ok": true, "removed": false})
        );
        broker.origin = Some("http://box.example.test");
        for action in ["sms-add-source", "sms-test-page"] {
            let answer = broker.call(action, json!({"name": "iphone"}));
            assert_eq!(answer["error"], "this broker has no HTTPS private page origin");
        }
    }

    #[test]
    fn a_webhook_url_goes_only_into_its_own_page_field() {
        let mut broker = Broker::new();
        let add = |broker: &Broker, target: &str, deadline: f64| {
            let fields = json!({"name": "twilio-us", "kind": "twilio", "replace": true, "target": target,
                                "target_protocol": 1, "start_deadline": deadline});
            broker.try_call("sms-add-source", fields)
        };
        for target in ["window", "native", "android", "page", "none"] {
            let answer = add(&broker, target, broker.now() + 1.0).unwrap();
            assert_eq!(
                answer,
                json!({"ok": false, "delivery": "not-started", "error": NOT_STARTED}),
                "{target}"
            );
        }
        assert!(
            broker.log().iter().all(|event| event == "closed") && broker.inbox().list_sources().is_empty()
        );
        broker.purpose = "webhook-url";
        let answer = add(&broker, "page", broker.now() + 1.0).unwrap();
        assert_eq!(
            answer,
            json!({"ok": true, "name": "twilio-us", "kind": "twilio", "filled": "one-time-code"})
        );
        let typed = broker.log().remove(0);
        let token = typed.strip_prefix("webhook-url=https://box.example.test/sms/in/").unwrap();
        assert!(broker.inbox().source_for(token).is_some());
        // The source exists when the fill does not start: its page is the fallback.
        let late = add(&broker, "page", broker.now()).unwrap();
        let keys: Vec<_> = late.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["ok", "name", "kind", "delivery", "error", "private_url"]);
        assert_eq!((late["ok"].as_bool(), broker.log()), (Some(false), vec!["closed".to_owned()]));
        broker.answer = Ok(json!({"ok": false, "error": "code fill outcome uncertain"}));
        assert!(add(&broker, "page", broker.now() + 1.0).unwrap()["private_url"].is_string());
        broker.answer = Err(Fault);
        assert_eq!(add(&broker, "page", broker.now() + 1.0), Err(Fault));
    }

    #[test]
    fn a_code_is_typed_once_into_a_target_of_its_site() {
        let broker = Broker::new();
        let site = Some("https://shop.example.test/login");
        for (target, url, event) in [
            ("page", None, "one-time-code=482913"),
            ("native", None, "one-time-code=482913"),
            ("native", site, "one-time-code=482913"),
            ("android", site, "one-time-code=482913"),
            ("window", site, "typed 482913"),
        ] {
            let id = broker.text();
            let receipt = broker.fill(&id, target, url);
            assert_eq!(receipt["ok"], true, "{target}");
            assert_eq!(broker.log()[0], event);
            assert!(!compact(&receipt).contains("482913"));
            let again = broker.fill(&id, target, url);
            assert_eq!(again, json!({"ok": false, "error": "unknown or expired SMS message"}));
            assert!(broker.log().iter().all(|event| event == "closed"));
        }
        let id = broker.text();
        let receipt = broker.fill(&id, "window", site);
        assert_eq!(
            receipt,
            json!({"ok": true, "filled": "one-time-code", "target_delivery": "x11-send-event-v1"})
        );
    }

    #[test]
    fn a_fill_that_does_not_start_keeps_the_text() {
        let mut broker = Broker::new();
        let id = broker.text();
        let android = "autofill not started: Android SMS fill needs a matching HTTPS target URL";
        let window = "autofill not started: window code fill needs --target-url";
        for (target, url, error) in [
            ("none", None, NOT_STARTED),
            ("window", None, window),
            ("window", Some("http://shop.example.test"), window),
            ("window", Some("https://user@shop.example.test"), window),
            ("android", None, android),
            ("android", Some("https://other.example.test"), android),
            ("native", Some("https://other.example.test"), NOT_STARTED),
            ("native", Some("no address"), NOT_STARTED),
        ] {
            assert_eq!(broker.fill(&id, target, url)["error"], error, "{target} {url:?}");
            assert_eq!(all(broker.inbox())[0]["id"], json!(id));
        }
        broker.purpose = "webhook-url";
        assert_eq!(broker.fill(&id, "page", None)["error"], NOT_STARTED);
        broker.purpose = "one-time-code";
        for deadline in [json!(null), json!(true), json!(broker.now()), json!(broker.now() + 4.5)] {
            let fields =
                json!({"message": id, "target": "page", "target_protocol": 1, "start_deadline": deadline});
            let answer = broker.call("fill-sms-code", fields);
            assert_eq!(answer, json!({"ok": false, "error": "autofill not started: request expired"}));
        }
        assert!(broker.log().iter().all(|event| event == "closed"));
        let site = Some("https://shop.example.test/");
        broker.keyboard = false;
        assert_eq!(broker.fill(&id, "window", site)["error"], "autofill not started: request expired");
        broker.keyboard = true;
        broker.window = Err(Some(json!({"ok": false, "error": "autofill not started: target unavailable"})));
        assert_eq!(broker.fill(&id, "window", site)["ok"], false);
        broker.answer = Ok(json!({"ok": false, "error": NOT_STARTED}));
        assert_eq!(broker.fill(&id, "page", None)["error"], NOT_STARTED);
        assert_eq!(all(broker.inbox())[0]["id"], json!(id));
        // An unclear result spends the code.
        broker.answer = Err(Fault);
        let uncertain =
            json!({"ok": false, "error": "code fill outcome uncertain; do not retry automatically"});
        assert_eq!(broker.fill(&id, "page", None), uncertain);
        assert!(all(broker.inbox()).is_empty());
    }

    #[test]
    fn pins_and_subscriptions_go_to_the_broker() {
        let broker = Broker::new();
        let pinned = broker.call("pin-code-target", json!({"selector": "#code"}));
        assert_eq!(pinned, json!({"action": "pin-code-target", "selector": "#code", "code_protocol": 1}));
        let answer = |case: &str| broker.call("pin-code-target", json!({"case": case}));
        assert_eq!(answer("slot"), json!({"ok": false, "error": "browser slot busy"}));
        assert_eq!(answer("reason"), crate::reasons::refusal("page-focus", "code fill"));
        assert_eq!(answer("other")["error"], NOT_STARTED);
        broker.text();
        assert_eq!(broker.call("subscribe-sms", json!({"since": 0})), json!({"ok": true, "found": "iphone"}));
        assert_eq!(broker.try_call("subscribe-sms", json!({"since": null})), Err(Fault));
        let answer = broker.call("unsubscribe-sms", json!({"subscription_id": "x"}));
        assert_eq!(answer, json!({"ok": true, "id": "x", "cancel": true}));
    }
}
