use super::card::CardSaveNotifications;
use super::pairing::PairingNotifications;
use super::sms::SmsNotifications;
use super::write::WriteNotifications;
use super::*;
use crate::testing::{create_private_folder, is_private, private_folder, share, write_private};
use std::fs;
use std::path::Path;
use std::sync::mpsc;
use std::time::Instant;
use tempfile::TempDir;

const URL: &str = "https://callback.example/hooks/private-bearer-token";
type Sent = Arc<Mutex<Vec<(String, Value)>>>;

/// Options that keep each event in memory and retry without a wait.
fn recording(path: Option<PathBuf>) -> (Options, Sent) {
    let sent = Sent::default();
    let events = Arc::clone(&sent);
    let sender: Sender = Arc::new(move |url, payload| {
        events.lock().push((url.to_owned(), payload.clone()));
        Ok(())
    });
    (sending(path, sender), sent)
}

fn sending(path: Option<PathBuf>, sender: Sender) -> Options {
    Options { sender, retry_delay: Duration::ZERO, ..Options::new(path) }
}

fn unlock(options: Options) -> UnlockNotifications {
    UnlockNotifications::new(options, StatePaths::default()).unwrap()
}

/// A request for `url`, with more fields.
fn request(url: &str, more: Value) -> Object {
    let mut request = json!({"action": "subscribe", "notification_protocol": 1, "webhook_url": url});
    let request = request.as_object_mut().unwrap();
    request.extend(more.as_object().unwrap().clone());
    request.clone()
}

fn wait_for(mut ready: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(5);
    while !ready() {
        assert!(Instant::now() < end, "the event did not come");
        thread::sleep(Duration::from_millis(2));
    }
}

fn id(receipt: &Value) -> String {
    receipt["subscription_id"].as_str().expect("a receipt").to_owned()
}

fn state<K: Kind>(events: &Notifications<K>, key: &str) -> Value {
    events.status(Some(key), false).unwrap()["state"].clone()
}

/// The receipt after the delivery ended.
fn terminal<K: Kind>(events: &Notifications<K>, key: &str) -> Value {
    wait_for(|| ["delivered", "failed", "cancelled"].iter().any(|end| state(events, key) == *end));
    events.status(Some(key), false).unwrap()
}

fn state_file() -> (TempDir, PathBuf) {
    let (folder, path) = private_folder();
    (folder, path.join("private").join("notifications.json"))
}

fn saved(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn an_unlock_is_sent_once_and_a_late_wait_gets_it_too() {
    let (options, sent) = recording(None);
    let events = unlock(options);
    let receipt = events.subscribe(&request(URL, json!({})), false, None, None).unwrap();
    let key = id(&receipt);
    assert_eq!(
        json::compact(&receipt),
        format!(
            r#"{{"ok":true,"subscription_id":"{key}","state":"subscribed","attempts":0,"expires_in":null}}"#
        )
    );
    events.publish(None, None);
    assert_eq!(
        terminal(&events, &key),
        json!({"ok": true, "subscription_id": key, "state": "delivered", "attempts": 1})
    );
    let event_id = sent.lock()[0].1["event_id"].clone();
    let payload =
        json!({"event": "akdbx.unlocked", "locked": false, "subscription_id": key, "event_id": event_id});
    assert_eq!(*sent.lock(), [(URL.to_owned(), payload)]);
    // The retry of a lost receipt sends nothing more.
    assert_eq!(id(&events.subscribe(&request(URL, json!({})), true, None, None).unwrap()), key);
    let late = events.subscribe(&request(&format!("{URL}-late"), json!({})), true, None, None).unwrap();
    assert_eq!(terminal(&events, &id(&late))["state"], "delivered");
    assert_eq!(sent.lock().len(), 2);
    events.close().unwrap();
    let stopped = events.subscribe(&request("https://a.example/", json!({})), true, None, None).unwrap();
    assert_eq!(stopped["error"], "unlock notifications stopped");
}

#[test]
fn invalid_requests_are_refused_without_an_echo() {
    let events = unlock(recording(None).0);
    let refused = |request: &Object| {
        let answer = events.subscribe(request, false, None, None).unwrap();
        assert_eq!(answer["ok"], false);
        answer["error"].as_str().unwrap().to_owned()
    };
    let long = format!("https://callback.example/{}", "a".repeat(4096));
    for url in [
        "",
        "http://callback.example/",
        "https://user:pass@callback.example/",
        "https://callback.example/#fragment",
        "https://callback.example:0/",
        "https://callback.example:99999/",
        "https://callback.example/\nsecret",
        "https://",
        &long,
    ] {
        assert_eq!(refused(&request(url, json!({}))), INVALID_WEBHOOK, "{url}");
    }
    for ttl in [json!(-1), json!(59), json!(3601), json!(true), json!(60.5), json!("600"), json!(null)] {
        assert!(refused(&request(URL, json!({"ttl": ttl}))).starts_with("subscription TTL"));
    }
    for blocked in [json!("yes"), json!(1), json!(null)] {
        assert!(refused(&request(URL, json!({"blocked_events": blocked}))).starts_with("blocked_events"));
    }
    for protocol in [json!(true), json!(1.0), json!(2)] {
        assert!(refused(&request(URL, json!({"notification_protocol": protocol}))).contains("protocol 1"));
    }
    let request = request(URL, json!({"blocked_events": true}));
    assert_eq!(events.subscribe(&request, false, Some("subject"), None).unwrap()["ok"], false);
}

#[test]
fn a_wait_ends_with_its_time_and_the_storage_is_bounded() {
    let time = Arc::new(Mutex::new(0.0));
    let (mut options, sent) = recording(None);
    let clock = Arc::clone(&time);
    options.clock = Clock::new(move || *clock.lock());
    options.capacity = 2;
    let events = unlock(options);
    let subscribe = |end: &str, more: Value| {
        events.subscribe(&request(&format!("{URL}{end}"), more), false, None, None).unwrap()
    };
    let first = subscribe("", json!({"ttl": 60}));
    assert_eq!(first["expires_in"], 60);
    *time.lock() = 10.5;
    assert_eq!(subscribe("", json!({"ttl": 60}))["expires_in"], 49);
    let lasting = subscribe("-2", json!({}));
    assert_eq!(subscribe("-3", json!({}))["error"], "unlock subscription limit reached");
    *time.lock() = 366.0 * 86400.0;
    let gone = events.status(Some(&id(&first)), false).unwrap();
    assert_eq!(gone["error"], "unknown or expired unlock subscription");
    events.publish(None, None);
    terminal(&events, &id(&lasting));
    assert_eq!(sent.lock().len(), 1);
    // A finished subscription makes room.
    subscribe("-3", json!({}));
    assert_eq!(subscribe("-4", json!({}))["ok"], true);
    assert_eq!(subscribe("-5", json!({}))["ok"], false);
}

#[test]
fn a_slow_delivery_delays_nobody_and_a_queued_one_can_be_cancelled() {
    let (started, start) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let released = Mutex::new(released);
    let events = unlock(sending(
        None,
        Arc::new(move |url, _| {
            started.send(url.to_owned()).unwrap();
            released.lock().recv().map_err(|_| io::ErrorKind::Other.into())
        }),
    ));
    let first = id(&events.subscribe(&request(URL, json!({})), false, None, None).unwrap());
    let second = id(&events.subscribe(&request("https://b.example/", json!({})), false, None, None).unwrap());
    events.publish(None, None);
    assert_eq!(start.recv().unwrap(), URL);
    assert_eq!(state(&events, &first), "sending");
    assert_eq!(events.status(Some(&second), true).unwrap()["state"], "cancelled");
    release.send(()).unwrap();
    assert_eq!(terminal(&events, &first)["state"], "delivered");
    events.close().unwrap();
    assert!(start.try_recv().is_err());
}

#[test]
fn attempts_are_bounded_and_repeat_the_same_event() {
    for failures in [1, 3] {
        let sent = Sent::default();
        let log = Arc::clone(&sent);
        let events = unlock(sending(
            None,
            Arc::new(move |url, payload| {
                let mut log = log.lock();
                log.push((url.to_owned(), payload.clone()));
                if log.len() > failures { Ok(()) } else { Err(io::Error::other(url.to_owned())) }
            }),
        ));
        let receipt = events.subscribe(&request(URL, json!({})), true, None, None).unwrap();
        let end = terminal(&events, &id(&receipt));
        let expected = if failures == 1 { (json!("delivered"), 2) } else { (json!("failed"), 3) };
        assert_eq!((end["state"].clone(), sent.lock().len()), expected);
        assert_eq!(end["attempts"], expected.1);
        let sent = sent.lock();
        assert!(sent.iter().all(|event| *event == sent[0]));
        assert!(!end.to_string().contains("callback"));
    }
}

#[test]
fn waits_survive_a_restart_with_the_same_event() {
    let (_folder, path) = state_file();
    let events = unlock(recording(Some(path.clone())).0);
    let key = id(&events.subscribe(&request(URL, json!({})), false, None, None).unwrap());
    let rows = saved(&path);
    let event_id = rows[0]["event_id"].as_str().unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        format!(r#"[{{"id": "{key}", "url": "{URL}", "event_id": "{event_id}", "attempts": 0}}]"#)
    );
    assert!(is_private(&path));
    events.close().unwrap();
    let (options, sent) = recording(Some(path.clone()));
    let events = unlock(options);
    let again = events.subscribe(&request(URL, json!({})), false, None, None).unwrap();
    assert_eq!((id(&again), &again["state"]), (key.clone(), &json!("subscribed")));
    events.publish(None, None);
    terminal(&events, &key);
    assert_eq!(sent.lock()[0].1["event_id"], event_id);
    wait_for(|| saved(&path) == json!([]));
    let key = id(&events.subscribe(&request("https://b.example/", json!({})), false, None, None).unwrap());
    events.status(Some(&key), true).unwrap();
    assert_eq!(saved(&path), json!([]));
}

#[test]
fn untrusted_state_is_refused() {
    let (_folder, root) = private_folder();
    let path = root.join("notifications.json");
    let id = "a".repeat(32);
    let row = |change: Value| {
        let mut row = json!({"id": id, "url": URL, "event_id": id, "attempts": 0});
        row.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
        json!([row]).to_string()
    };
    let open = || UnlockNotifications::new(recording(Some(path.clone())).0, StatePaths::default());
    for (text, is_shared) in [
        ("bad".to_owned(), false),
        ("{}".to_owned(), false),
        ("[1]".to_owned(), false),
        ("[]".to_owned(), true),
        ("x".repeat(MAX_STATE_FILE + 1), false),
        (row(json!({"id": "A".repeat(32)})), false),
        (row(json!({"attempts": 4})), false),
        (row(json!({"attempts": true})), false),
        (row(json!({"url": "http://a.example/"})), false),
        (row(json!({"blocked_events": 1})), false),
    ] {
        write_private(&path, text.as_bytes());
        if is_shared {
            share(&path);
        }
        assert!(open().is_err(), "{}", &text[..text.len().min(80)]);
    }
    fs::remove_file(&path).unwrap();
    write_private(&path, row(json!({})).as_bytes());
    assert_eq!(state(&open().unwrap(), &id), "subscribed");
    fs::remove_file(&path).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("missing"), &path).unwrap();
        assert!(open().is_err());
    }
}

#[test]
fn a_subscription_that_cannot_be_saved_is_not_registered() {
    let (_folder, path) = state_file();
    let events = unlock(recording(Some(path.clone())).0);
    // On Windows the folder comes with the first saved event.
    if !path.parent().unwrap().exists() {
        create_private_folder(path.parent().unwrap());
    }
    fs::create_dir(&path).unwrap();
    let answer = events.subscribe(&request(URL, json!({})), false, None, None).unwrap();
    assert_eq!(answer["error"], "notification could not be saved; subscription not registered");
    assert!(events.shared.inner.lock().items.is_empty());
    // A folder that others can open is an error of the broker, not a refusal of this request.
    #[cfg(unix)]
    {
        share(path.parent().unwrap());
        let answer = events.subscribe(&request(URL, json!({})), false, None, None);
        assert!(matches!(answer, Err(StateError::Folder(_))));
    }
}

#[test]
fn a_block_is_told_only_to_waits_that_asked_and_before_their_unlock() {
    let (_folder, path) = state_file();
    let (options, sent) = recording(Some(path.clone()));
    let events = unlock(options);
    let subscribe = |events: &UnlockNotifications, url: &str, more: Value| {
        id(&events.subscribe(&request(url, more), false, None, None).unwrap())
    };
    let plain = subscribe(&events, URL, json!({}));
    let asked = subscribe(&events, "https://b.example/", json!({"blocked_events": true}));
    let cancelled = subscribe(&events, "https://c.example/", json!({"blocked_events": true}));
    events.status(Some(&cancelled), true).unwrap();
    let before = saved(&path);
    assert_eq!((&before[0].get("blocked_events"), &before[1]["blocked_events"]), (&None, &json!(true)));
    events.publish_blocked();
    wait_for(|| sent.lock().len() == 1);
    let event_id = sent.lock()[0].1["event_id"].clone();
    let notice = json!({"event": "akdbx.unlock-blocked", "locked": true, "unlock_blocked": true,
                        "subscription_id": asked, "event_id": event_id, "subscription_state": "subscribed"});
    assert_eq!(*sent.lock(), [("https://b.example/".to_owned(), notice)]);
    assert_eq!((state(&events, &asked), saved(&path)), (json!("subscribed"), before));
    events.close().unwrap();
    let (options, sent) = recording(Some(path.clone()));
    let events = unlock(options);
    // A retry opts the older wait in.
    assert_eq!(subscribe(&events, URL, json!({"blocked_events": true})), plain);
    assert_eq!(saved(&path)[0]["blocked_events"], true);
    events.publish_blocked();
    events.publish(None, None);
    wait_for(|| sent.lock().len() == 4);
    for key in [&plain, &asked] {
        let sent = sent.lock();
        let names: Vec<_> = sent
            .iter()
            .filter(|(_, event)| event["subscription_id"] == **key)
            .map(|(_, e)| &e["event"])
            .collect();
        assert_eq!(names, ["akdbx.unlock-blocked", "akdbx.unlocked"]);
    }
}

#[test]
fn a_failed_notice_does_not_use_up_the_unlock_event() {
    let events = unlock(sending(
        None,
        Arc::new(|_, payload| match payload["event"] == "akdbx.unlocked" {
            true => Ok(()),
            false => Err(io::ErrorKind::Other.into()),
        }),
    ));
    let key =
        id(&events.subscribe(&request(URL, json!({"blocked_events": true})), false, None, None).unwrap());
    events.publish_blocked();
    wait_for(|| events.shared.inner.lock().worker == Worker::Idle);
    assert_eq!(state(&events, &key), "subscribed");
    events.publish(None, None);
    assert_eq!(terminal(&events, &key)["attempts"], 1);
}

fn handle(letter: &str) -> String {
    letter.repeat(64)
}

fn save_request(handle: &str) -> Object {
    request(URL, json!({"write_handle": handle}))
}

fn never() -> card::ExpireHandler {
    Arc::new(|_| panic!("no form expires here"))
}

#[test]
fn a_save_result_names_no_handle() {
    let (options, sent) = recording(None);
    let clock = options.clock.clone();
    let events = WriteNotifications::new(options, never()).unwrap();
    let handle = handle("a");
    let receipt = events.subscribe_save(&save_request(&handle), "pending", clock.now() + 300.0).unwrap();
    let key = id(&receipt);
    assert_eq!(
        receipt,
        json!({"ok": true, "subscription_id": key, "state": "subscribed", "attempts": 0, "result": null,
               "expires_in": null})
    );
    events.publish_save(&handle, "other");
    events.publish_save(&self::handle("b"), "saved");
    assert_eq!(state(&events, &key), "subscribed");
    events.publish_save(&handle, "saved");
    assert_eq!(terminal(&events, &key)["result"], "saved");
    let sent = sent.lock();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].1,
        json!({"event": "akdbx.write-result", "state": "saved", "subscription_id": key,
               "event_id": sent[0].1["event_id"]})
    );
    for (key, value) in [("ttl", json!(60)), ("write_handle", json!("A".repeat(64)))] {
        let mut request = save_request(&handle);
        request.insert(key.into(), value);
        let answer = events.subscribe_save(&request, "pending", 0.0).unwrap();
        assert_eq!(answer["error"], "write notification protocol 1 and exact write handle required");
    }
}

#[test]
fn a_form_deadline_fires_once_and_a_result_or_cancel_ends_it() {
    let (told, ended) = mpsc::channel();
    let told = Mutex::new(told);
    let (options, _) = recording(None);
    let clock = options.clock.clone();
    let events = CardSaveNotifications::new(
        options,
        Arc::new(move |handle| told.lock().send(handle.to_owned()).unwrap()),
    )
    .unwrap();
    let subscribe = |letter: &str, time: f64| {
        id(&events.subscribe_save(&save_request(&handle(letter)), "pending", clock.now() + time).unwrap())
    };
    subscribe("a", 0.05);
    let cancelled = subscribe("b", 0.05);
    subscribe("c", 0.05);
    subscribe("d", 300.0);
    events.status(Some(&cancelled), true).unwrap();
    events.publish_save(&handle("c"), "saved");
    assert_eq!(ended.recv_timeout(Duration::from_secs(5)).unwrap(), handle("a"));
    assert!(ended.recv_timeout(Duration::from_millis(150)).is_err());
    events.close().unwrap();
}

#[test]
fn a_restart_keeps_the_result_or_reports_an_interruption() {
    for result in [None, Some("saved")] {
        let (_folder, path) = state_file();
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let sender: Sender = Arc::new(move |_, _| {
            // Hold the delivery, as a process that ends right after the save.
            let _ = released.lock().recv();
            Err(io::ErrorKind::Other.into())
        });
        let options = sending(Some(path.clone()), sender);
        let clock = options.clock.clone();
        let events = CardSaveNotifications::new(options, never()).unwrap();
        let handle = handle("a");
        let key = id(&events.subscribe_save(&save_request(&handle), "pending", clock.now() + 300.0).unwrap());
        if let Some(result) = result {
            events.publish_save(&handle, result);
        }
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&handle));
        let copy = path.with_file_name("copy.json");
        write_private(&copy, &fs::read(&path).unwrap());
        let event_id = saved(&copy)[0]["event_id"].clone();
        drop(release);
        let (options, sent) = recording(Some(copy.clone()));
        let restored = CardSaveNotifications::new(options, never()).unwrap();
        assert_eq!(state(&restored, &key), "pending");
        restored.resume();
        assert_eq!(terminal(&restored, &key)["result"], result.unwrap_or("interrupted"));
        assert_eq!(sent.lock()[0].1["event_id"], event_id);
        wait_for(|| saved(&copy) == json!([]));
    }
}

#[test]
fn a_pairing_wakes_its_code_and_the_waits_for_any_browser() {
    let (_folder, path) = state_file();
    let (options, sent) = recording(Some(path.clone()));
    let events = PairingNotifications::new(options.clone()).unwrap();
    let subscribe = |url: &str, more: Value| events.subscribe_pairing(&request(url, more), |_| None).unwrap();
    let any = subscribe(URL, json!({}));
    let own = subscribe(URL, json!({"code": "ABCD-EF23"}));
    let other = subscribe(URL, json!({"code": "WXYZ-2345"}));
    assert_eq!(
        (&any["code"], &any["browser"], &own["code"]),
        (&json!(null), &json!(null), &json!("ABCD-EF23"))
    );
    assert_eq!(saved(&path)[1]["code"], "ABCD-EF23");
    events.publish_paired("ABCD-EF23", "opera");
    events.publish_paired("ABCD-EF23", "firefox");
    for key in [id(&any), id(&own)] {
        assert_eq!(terminal(&events, &key)["browser"], "firefox");
    }
    assert_eq!(state(&events, &id(&other)), "subscribed");
    let paired = events
        .subscribe_pairing(&request("https://b.example/", json!({"code": "ABCD-EF23"})), |code| {
            code.map(|_| "chrome".to_owned())
        })
        .unwrap();
    assert_eq!(terminal(&events, &id(&paired))["browser"], "chrome");
    for more in
        [json!({"code": "abcd-efgh"}), json!({"code": "ABCD-EFG1"}), json!({"code": 5}), json!({"a": 1})]
    {
        assert_eq!(subscribe("https://c.example/", more)["error"], pairing::INVALID);
    }
    // Only a browser code waits for a browser, and only a device for an Android approval.
    let device = "0123456789abcdef".repeat(2);
    let device_request = request("https://d.example/", json!({"code": device}));
    assert_eq!(events.subscribe_pairing(&device_request, |_| None).unwrap()["ok"], false);
    assert_eq!(events.subscribe_android(&request(URL, json!({})), true).unwrap()["ok"], false);
    let android = events.subscribe_android(&device_request, false).unwrap();
    events.publish(Some(&device), None);
    terminal(&events, &id(&android));
    let last = sent.lock().last().unwrap().1.clone();
    assert_eq!((&last["event"], last.as_object().unwrap().len()), (&json!("akdbx.android-paired"), 3));
    events.close().unwrap();
    let restored = PairingNotifications::new(options.clone()).unwrap();
    assert_eq!(state(&restored, &id(&other)), "subscribed");
    restored.close().unwrap();
    let mut rows = saved(&path);
    rows[0]["code"] = json!("bad");
    fs::write(&path, rows.to_string()).unwrap();
    assert!(PairingNotifications::new(options).is_err());
}

#[test]
fn a_text_wakes_its_source_and_any_source_without_its_code() {
    let (_folder, path) = state_file();
    let (options, sent) = recording(Some(path.clone()));
    let events = SmsNotifications::new(options.clone()).unwrap();
    let subscribe = |url: &str, more: Value| events.subscribe_text(&request(url, more), |_, _| None).unwrap();
    let message = "a".repeat(32);
    let any = subscribe(URL, json!({"sms_protocol": 1}));
    assert_eq!((&any["source"], &any["message_id"]), (&json!(null), &json!(null)));
    let phone = subscribe(URL, json!({"source": "iphone"}));
    let other = subscribe(URL, json!({"source": "ipad"}));
    let setup = subscribe(URL, json!({"source": "iphone", "any_text": true}));
    assert_eq!((&setup["any_text"], &setup["result"]), (&json!(true), &json!(null)));
    events.publish_text("iphone", &message);
    for key in [id(&any), id(&phone)] {
        let end = terminal(&events, &key);
        assert_eq!((&end["source"], &end["message_id"]), (&json!("iphone"), &json!(message)));
    }
    assert_eq!(
        (state(&events, &id(&other)), state(&events, &id(&setup))),
        (json!("subscribed"), json!("subscribed"))
    );
    // The same URL waits again after its event.
    let again = subscribe(URL, json!({"source": "iphone"}));
    assert_ne!(id(&again), id(&phone));
    events.publish_any("iphone", None, "no-code-word");
    let end = terminal(&events, &id(&setup));
    assert_eq!((&end["result"], &end["message_id"]), (&json!("no-code-word"), &json!(null)));
    let last = sent.lock().last().unwrap().1.clone();
    assert_eq!(
        last,
        json!({"event": "akdbx.sms-received", "source": "iphone", "message_id": null, "subscription_id": id(&setup),
               "event_id": last["event_id"], "result": "no-code-word"})
    );
    // A text that came before the subscription.
    let early = request("https://b.example/", json!({"source": "iphone", "since": 0}));
    let found = |source: Option<&str>, since: f64| {
        assert_eq!((source, since), (Some("iphone"), 0.0));
        Some(("iphone".to_owned(), message.clone()))
    };
    let early = events.subscribe_text(&early, found).unwrap();
    assert_eq!(terminal(&events, &id(&early))["message_id"], json!(message));
    for more in [
        json!({"source": "Not A Name"}),
        json!({"since": "yesterday"}),
        json!({"since": -1}),
        json!({"a": 1}),
    ] {
        assert!(subscribe(URL, more)["error"].as_str().unwrap().starts_with("sms notification protocol 1"));
    }
    for more in [
        json!({"any_text": true}),
        json!({"any_text": true, "source": "iphone", "since": 1.0}),
        json!({"any_text": "yes", "source": "iphone"}),
    ] {
        assert!(subscribe(URL, more)["error"].as_str().unwrap().starts_with("an any-text sms"));
    }
    subscribe(URL, json!({"source": "iphone", "any_text": true}));
    events.close().unwrap();
    let rows = saved(&path);
    assert_eq!(rows.as_array().unwrap().iter().filter(|row| row["any_text"] == true).count(), 1);
    let restored = SmsNotifications::new(options).unwrap();
    assert_eq!(state(&restored, &id(&other)), "subscribed");
}

#[test]
fn one_broker_at_a_time_changes_the_setups() {
    let (_folder, root) = private_folder();
    let broker = || {
        UnlockNotifications::new(recording(Some(root.join("state.json"))).0, StatePaths::default()).unwrap()
    };
    let (first, second) = (broker(), broker());
    let short = Duration::from_millis(20);
    let held = first.hold_quick_unlock(short).unwrap();
    let refused = second.hold_quick_unlock(short).err().unwrap();
    assert_eq!(refused.kind(), std::io::ErrorKind::WouldBlock);
    std::thread::scope(|scope| {
        scope.spawn(|| second.hold_quick_unlock(Duration::from_secs(20)).unwrap());
        std::thread::sleep(short);
        drop(held);
    });
    first.hold_quick_unlock(Duration::ZERO).unwrap();
}

#[test]
fn the_state_files_lie_beside_the_block() {
    let (_folder, root) = private_folder();
    let names = |state: Option<PathBuf>, blocked: Option<PathBuf>| {
        let events =
            UnlockNotifications::new(recording(state).0, StatePaths { blocked, ..Default::default() })
                .unwrap();
        events.save_unlock_blocked(true).unwrap();
        events.save_quick_unlock(&[json!({"a": 1})]).unwrap();
        events.save_key_setup_hidden(true).unwrap();
        events.save_fill_approvals(&Object::from_iter([("b".into(), json!(2))])).unwrap();
        assert!(events.load_unlock_blocked().unwrap() && events.load_key_setup_hidden().unwrap());
        assert_eq!(events.load_quick_unlock().unwrap(), [json!({"a": 1})]);
        assert_eq!(events.load_fill_approvals().unwrap().unwrap()["b"], 2);
        assert!(events.quick_unlock_available() && events.fill_approvals_available());
        events.save_unlock_blocked(false).unwrap();
        assert!(!events.load_unlock_blocked().unwrap());
        let folder = events.blocked_path().unwrap();
        let files = fs::read_dir(folder.parent().unwrap()).unwrap();
        let mut names: Vec<_> = files.map(|file| file.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    };
    assert_eq!(
        names(Some(root.join("one/notify.json")), None),
        [
            "notify.json.fill-approvals",
            "notify.json.quick-unlock",
            "notify.json.quick-unlock-offer",
            "notify.json.unlock-blocked"
        ]
    );
    // The folders above a persistent file are made too; on Windows only the last one.
    let deep = if cfg!(windows) { "a" } else { "a/b/c" };
    assert_eq!(
        names(None, Some(root.join(deep).join("unlock-blocked-broker.sock"))),
        [
            "fill-approvals-broker.sock",
            "quick-unlock-broker.sock",
            "quick-unlock-offer-broker.sock",
            "unlock-blocked-broker.sock"
        ]
    );
    let nothing = unlock(recording(None).0);
    assert!(!nothing.quick_unlock_available() && nothing.save_quick_unlock(&[]).is_err());
    assert!(!nothing.load_unlock_blocked().unwrap() && nothing.save_unlock_blocked(true).is_ok());
}

#[test]
fn damaged_and_untrusted_state_files_are_refused() {
    let (_folder, root) = private_folder();
    let folder = root.join("state");
    create_private_folder(&folder);
    let events = unlock(recording(Some(folder.join("n"))).0);
    let write = |name: &str, text: &str| write_private(&folder.join(name), text.as_bytes());
    for text in ["bad", "[]", "{}", r#"{"blocked": 1}"#, r#"{"blocked": true, "more": 1}"#] {
        write("n.unlock-blocked", text);
        assert_eq!(events.load_unlock_blocked().unwrap_err().to_string(), "invalid unlock block state");
    }
    for text in ["bad", "[]", "{}", r#"{"records": 1}"#] {
        write("n.quick-unlock", text);
        assert_eq!(events.load_quick_unlock().unwrap_err().to_string(), "invalid quick unlock state");
    }
    write("n.quick-unlock-offer", r#"{"hidden": 0}"#);
    assert_eq!(events.load_key_setup_hidden().unwrap_err().to_string(), "invalid security key offer state");
    let large = Object::from_iter([("a".to_owned(), json!("a".repeat(MAX_STATE_FILE)))]);
    assert!(events.save_fill_approvals(&large).is_err());
    #[cfg(unix)]
    {
        share(&folder);
        assert_eq!(events.load_quick_unlock().unwrap_err().to_string(), "invalid quick unlock state");
        assert_eq!(
            events.save_quick_unlock(&[]).unwrap_err().to_string(),
            "the quick unlock state folder cannot be trusted"
        );
        assert!(events.unlock_block_folder_problem().unwrap().to_string().contains("must have mode 0700"));
        assert!(!events.quick_unlock_available());
    }
}

#[test]
fn setups_of_older_session_files_move_to_one_file() {
    let (_folder, root) = private_folder();
    let setup = |credential: &str| json!({"rp_id": "a", "vault": "v", "credential": credential});
    let open = |session: &str| {
        let paths = StatePaths { quick: Some(root.join("quick-unlock.json")), ..Default::default() };
        let state = root.join(format!("notifications-akdbx-S-1-5-{session}.json"));
        UnlockNotifications::new(recording(Some(state)).0, paths).unwrap()
    };
    // Files that an older broker left for two sessions, one with another case, and one of another pipe.
    let old = |name: &str, records: Value| {
        let path = root.join(name);
        write_private(&path, json!({"records": records}).to_string().as_bytes());
        path
    };
    let first = old("notifications-akdbx-S-1-5-1.json.quick-unlock", json!([setup("1"), {"damaged": 1}]));
    let second = old("Notifications-AKDBX-S-1-5-22.json.quick-unlock", json!([setup("1"), setup("2")]));
    let other = old("notifications-other-1.json.quick-unlock", json!([setup("3")]));
    let events = open("7");
    let records = events.load_quick_unlock().unwrap();
    assert_eq!(records.len(), 3);
    events.save_quick_unlock(&records[1..]).unwrap();
    assert!(!first.exists() && !second.exists() && other.exists());
    assert_eq!(open("8").load_quick_unlock().unwrap(), records[1..]);
    // Too much for one file: each old file keeps its own setups.
    let large = |credential: &str| {
        let mut setup = setup(credential);
        setup["ciphertext"] = json!("c".repeat(300 * 1024));
        setup
    };
    events.save_quick_unlock(&[large("6")]).unwrap();
    let first = old("notifications-akdbx-S-1-5-1.json.quick-unlock", json!([large("4"), setup("5")]));
    let records = events.load_quick_unlock().unwrap();
    assert_eq!(records.len(), 3);
    events.save_quick_unlock(&records[..2]).unwrap();
    assert_eq!(saved(&first)["records"], json!([large("4")]));
    assert_eq!(saved(&root.join("quick-unlock.json"))["records"], json!([large("6")]));
}
