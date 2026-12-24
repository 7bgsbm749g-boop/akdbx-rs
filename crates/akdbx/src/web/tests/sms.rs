use super::*;

const TEXT: &str = "Your test code is 482913";

fn add(lab: &Lab, name: &str, kind: &str) -> (String, String) {
    let (_, page) =
        lab.stage(json!({"action": "sms-add-source", "sms_protocol": 1, "name": name, "kind": kind}));
    let shown = lab.get(&page);
    let webhook = format!("{BASE}/sms/in/");
    (page, between(&shown.body, &webhook, "\"").unwrap().to_owned())
}

/// Send a text as the forwarding service does. It has no login, which the listener for the public has no use for.
fn deliver(lab: &Lab, token: &str, kind: &str, body: &str) -> Answer {
    let headers = [("Tailscale-User-Login", "service"), ("Content-Type", kind)];
    lab.send("POST", &format!("/sms/in/{token}"), &headers, body.as_bytes())
}

fn last(lab: &Lab, name: &str) -> Value {
    lab.ask(json!({"action": "sms-wait", "sms_protocol": 1, "source": name, "since": 0, "timeout": 0, "diagnostics": true}))
}

#[test]
fn a_shortcut_and_twilio_deliver_their_texts() {
    let lab = Lab::new();
    let (_, phone) = add(&lab, "iphone", "shortcut");
    let (_, twilio) = add(&lab, "twilio-us", "twilio");
    let good = json!({"text": "G-482913 is your Google verification code.", "from": "Google"}).to_string();
    let answer = deliver(&lab, &phone, "application/json", &good);
    assert_eq!((answer.status, answer.body.as_str()), (200, r#"{"ok":true}"#));
    let form =
        encode(&[("Body", "Your Twilio verification code is: 771204"), ("From", "+15550100"), ("To", "x")]);
    let answer = deliver(&lab, &twilio, FORM, &form);
    assert_eq!((answer.status, answer.header("Content-Type")), (200, Some("text/xml")));
    assert!(answer.has("<Response>"));
    // A text without a code gets the same answer.
    let answer = deliver(&lab, &phone, "application/json", r#"{"text": "Lunch?", "from": "Sam"}"#);
    assert_eq!((answer.status, answer.body.as_str()), (200, r#"{"ok":true}"#));
    for (name, sender) in [("iphone", "Google"), ("twilio-us", "+15550100")] {
        let messages = last(&lab, name)["messages"].clone();
        assert_eq!(messages.as_array().unwrap().len(), 1);
        assert_eq!(messages[0]["code_length"], 6);
        assert!(
            !messages.to_string().contains("482913") && !messages.to_string().contains("771204"),
            "{sender}"
        );
    }
}

#[test]
fn a_text_can_stand_under_each_known_name() {
    let lab = Lab::new();
    let (_, token) = add(&lab, "iphone", "shortcut");
    for (count, name) in ["text", "body", "Body", "message", "content"].iter().enumerate() {
        let body = json!({*name: TEXT}).to_string();
        assert_eq!(deliver(&lab, &token, "application/json; charset=utf-8", &body).status, 200);
        assert_eq!(last(&lab, "iphone")["messages"].as_array().unwrap().len(), count + 1);
    }
    assert_eq!(deliver(&lab, &token, FORM, &encode(&[("Body", TEXT)])).status, 200);
}

#[test]
fn a_refused_request_is_told_apart_from_a_text_and_keeps_nothing() {
    let lab = Lab::new();
    let (_, token) = add(&lab, "iphone", "shortcut");
    let path = format!("/sms/in/{token}");
    let private = r#"{"from":"PrivateSender","text":{"content":"private 482913"}}"#;
    assert_eq!(deliver(&lab, &"A".repeat(43), "application/json", private).status, 404);
    let from_browser =
        [("Tailscale-User-Login", "x"), ("Origin", BASE), ("Content-Type", "application/json")];
    assert_eq!(lab.send("POST", &path, &from_browser, private.as_bytes()).status, 404);
    assert_eq!(lab.get(&path).status, 404);
    assert_eq!(last(&lab, "iphone"), json!({"ok": true, "messages": [], "last_request": "none-observed"}));
    let long = format!("{{\"text\":\"{}\"}}", "x".repeat(16 * 1024));
    for (kind, body, result) in [
        ("application/json", "{}", "missing-text"),
        ("application/json", r#"{"text":null}"#, "missing-text"),
        ("application/json", private, "missing-text"),
        ("application/json", r#"{"text":["a","b"]}"#, "missing-text"),
        ("application/json", r#"{"text":123456}"#, "missing-text"),
        ("application/json", "{", "invalid-request"),
        ("application/json", "[]", "invalid-request"),
        ("application/json", "", "invalid-request"),
        ("application/json", &long, "invalid-request"),
        ("text/plain", "private", "invalid-request"),
    ] {
        let answer = deliver(&lab, &token, kind, body);
        assert_eq!((answer.status, answer.body.as_str()), (400, r#"{"ok":false}"#), "{result}");
        assert_eq!(answer.header("Cache-Control"), Some("no-store"));
        assert_eq!(last(&lab, "iphone")["last_request"], result);
    }
    let mut cut =
        message("POST", &path, &[("Tailscale-User-Login", "x"), ("Content-Type", "application/json")], b"{}");
    cut.pop();
    assert_eq!(lab.serve(Wire::new(cut)), None);
    assert_eq!(last(&lab, "iphone")["last_request"], "invalid-request");
    assert_eq!(last(&lab, "iphone")["messages"], json!([]));
    let state = std::fs::read_to_string(lab.folder.join("state/sms.json")).unwrap();
    assert!(!state.contains(&token) && !state.contains("482913") && !state.contains("PrivateSender"));
}

#[test]
fn the_setup_page_shows_the_address_and_the_steps_for_the_phone() {
    let lab = Lab::new();
    let (page, token) = add(&lab, "iphone", "shortcut");
    for (agent, group) in [
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) Version/26.0 Mobile Safari/604.1", "ios17"),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) Version/27.0 Mobile Safari/604.1", "ios27"),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 16_5 like Mac OS X) CriOS/120.0 Mobile Safari/604.1", "ios16"),
    ] {
        let shown = lab.send("GET", &page, &[("Tailscale-User-Login", LOGIN), ("User-Agent", agent)], b"");
        check_page(&shown);
        let steps =
            format!("<ol class=\"setup-steps\" data-variant=\"{group}\" data-variant-group=\"ios-steps\">");
        shown.check(200, &[&steps, &format!("<option data-show=\"{group}\" selected>")]);
        assert_eq!(shown.body.matches("data-variant-group=\"ios-steps\" hidden>").count(), 2);
        shown.check(200, &[&format!("data-copy=\"{BASE}/sms/in/{token}\""), "Webhook URL. Tap to copy."]);
        assert_eq!(
            shown.body.matches("data-test=\"Your test code is 482913\" data-words=\"code\">").count(),
            3
        );
    }
    let unknown = lab.get(&format!("/sms/setup?token={}", "B".repeat(43)));
    assert!(unknown.status == 404 && !unknown.has(&token));
}

#[test]
fn the_setup_page_waits_for_the_test_text() {
    let lab = Lab::new();
    let (page, token) = add(&lab, "iphone", "shortcut");
    let wait = page.replace("/setup?", "/setup/wait?");
    let read = |query: &str| -> Value {
        let answer = lab.get(&format!("{wait}{query}"));
        assert_eq!(answer.status, 200, "{query}");
        assert!(!answer.has("482913"));
        serde_json::from_str(&answer.body).unwrap()
    };
    assert_eq!(read("&after=now"), json!({"ok": true, "count": 0}));
    std::thread::scope(|scope| {
        let broker = &lab.broker;
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(200));
            broker.sms.receive(&token, "Me", TEXT);
        });
        assert_eq!(read("&after=0"), json!({"ok": true, "count": 1, "result": "code", "words": ["code"]}));
    });
    // A text of an earlier step does not pass a later one.
    assert_eq!(read("&after=now"), json!({"ok": true, "count": 1}));
    assert_eq!(read("&after=0&test=otp")["matched"], false);
    assert_eq!(read("&after=0&test=code")["matched"], true);
    for bad in ["&after=x", "", "&after=0&test=other"] {
        assert_eq!(lab.get(&format!("{wait}{bad}")).status, 404, "{bad}");
    }
    assert_eq!(lab.get(&format!("/sms/setup/wait?token={}&after=0", "B".repeat(43))).status, 404);
}

#[test]
fn the_test_page_never_shows_the_address() {
    let lab = Lab::new();
    let (_, token) = add(&lab, "iphone", "shortcut");
    let (_, page) = lab.stage(json!({"action": "sms-test-page", "sms_protocol": 1, "name": "iphone"}));
    let shown = lab.get(&page);
    check_page(&shown);
    shown.check(200, &["Test SMS forwarding", "data-wizard-test", "data-words=\"\"", "Your OTP is 482913"]);
    assert_eq!(shown.body.matches(" data-test=").count(), 1);
    assert!(!shown.has(&token) && !shown.has("/sms/in/"));
    assert_eq!(deliver(&lab, &token, "application/json", &json!({"text": TEXT}).to_string()).status, 200);
}
