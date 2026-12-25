//! Card, identity, SMS code and read pins.

use super::*;

const PAGE: &str = "https://example.com/challenge";

fn request(mode: &str, purpose: Option<&str>) -> Value {
    let request = json!({"mode": mode, "field": "#test"});
    if let Some(purpose) = purpose { with(request, json!({"purpose": purpose})) } else { request }
}

const PINS: [(&str, Option<&str>); 5] = [
    ("read", None),
    ("sms", None),
    ("card", Some("cc-name")),
    ("identity", Some("email")),
    ("identity", Some("tel-national")),
];

fn chrome_page() -> (Phone, Arc<Mutex<Browser>>) {
    Phone::chrome(PAGE, json!("example.com"))
}

/// Read, or fill a synthetic value. Returns whether it worked, and the answer of a fill.
fn operate(phone: &Phone, pin: AndroidPin) -> (bool, Value) {
    let deadline = *phone.now.lock() + 4.0;
    if pin.mode == Mode::Read {
        let text = phone.targets.read(pin, &[origin(PAGE)], &|| true, deadline);
        return (text.is_ok_and(|text| text.as_str() == "Synthetic read text"), Value::Null);
    }
    let field = pin.purpose.clone().unwrap_or("one-time-code".into());
    let answer = phone.targets.fill_element(pin, "fixture", &field, &|| true, deadline, true);
    (answer["ok"] == true, answer)
}

fn untouched(browser: &Mutex<Browser>) -> bool {
    let browser = browser.lock();
    browser.arguments_of("this.write(").is_empty() && browser.arguments_of("this.capture(").is_empty()
}

#[test]
fn each_structured_page_field_is_proven_and_then_used_once() {
    for (mode, purpose) in PINS {
        let (phone, browser) = chrome_page();
        let pinned = phone.pin(request(mode, purpose)).unwrap();
        let (worked, answer) = operate(&phone, phone.take(&pinned));
        assert!(worked, "{mode}");
        let typed = phone.scene.lock().typed();
        assert!(typed.len() == 1 && typed[0].len() == 16 && !browser.lock().received(&typed[0]));
        if mode != "read" {
            let key = if mode == "sms" { "target_delivery".into() } else { format!("{mode}_delivery") };
            let filled = purpose.unwrap_or("one-time-code");
            assert_eq!(answer, json!({"ok": true, "filled": filled, key: CHROME_DELIVERY}));
            let browser = browser.lock();
            let write =
                browser.calls.iter().rfind(|call| call.1["arguments"][0]["value"] == "fixture").unwrap();
            // The write ends with the request's deadline: 4 seconds after the renderer time 1000.
            assert_eq!(
                write.1["arguments"],
                json!([{"value": "fixture"}, {"value": true}, {"value": 5000.0}])
            );
        }
        assert_eq!(browser.lock().connections, 0);
    }
}

#[test]
fn the_expression_of_a_structured_pin_has_its_script_and_its_proof() {
    for (mode, purpose, guard) in [
        ("read", None, r##"(READ)("#test","https://example.com/challenge","https://example.com")"##),
        (
            "sms",
            None,
            r##"(CODE)("#test","one-time-code","https://example.com/challenge","https://example.com/challenge",6)"##,
        ),
        (
            "card",
            Some("cc-name"),
            r##"(ELEMENT)("#test","cc-name","https://example.com/challenge","https://example.com/challenge",false,false)"##,
        ),
        (
            "identity",
            Some("email"),
            r##"(ELEMENT)("#test","email","https://example.com/challenge","https://example.com/challenge",false,true)"##,
        ),
    ] {
        let (phone, browser) = chrome_page();
        phone.pin(request(mode, purpose)).unwrap();
        let end = format!(r##"({guard},document.querySelector("#test"),"{mode}","{PAGE}")"##);
        let is_pin = |call: &(String, Value)| {
            let expression = call.1["expression"].as_str().unwrap_or_default();
            expression.strip_prefix(KEY_PROOF).is_some_and(|rest| rest == end)
        };
        assert!(browser.lock().calls.iter().any(is_pin), "{mode}");
    }
}

#[test]
fn a_structured_page_field_needs_a_proven_peer() {
    for (mode, purpose) in PINS {
        let (phone, browser) = chrome_page();
        browser.lock().shows_typed = false;
        let pin = phone.take(&phone.pin(request(mode, purpose)).unwrap());
        let (worked, answer) = operate(&phone, pin);
        assert!(!worked && untouched(&browser));
        assert!(mode == "read" || answer["delivery"] == "not-started");
    }
}

#[test]
fn a_covered_field_is_refused_at_the_pin_and_at_the_fill() {
    let (phone, browser) = chrome_page();
    browser.lock().hit_node = 8;
    assert!(phone.pin(request("card", Some("cc-number"))).is_err());
    browser.lock().hit_node = 7;
    // The centre of the field is free, but its start is not.
    browser.lock().covered_x = Some(1);
    assert!(phone.pin(request("read", None)).is_err());
    browser.lock().covered_x = None;
    let pin = phone.take(&phone.pin(request("card", Some("cc-number"))).unwrap());
    browser.lock().hit_node = 8;
    let (_, answer) = operate(&phone, pin);
    let error = "card fill not started: target unavailable, changed or unsupported; pin again";
    assert_eq!(answer, json!({"ok": false, "delivery": "not-started", "error": error}));
    assert!(untouched(&browser));
}

#[test]
fn a_page_that_handles_the_proof_keys_first_is_refused() {
    for (listener, worked) in [
        (json!({"type": "keydown", "useCapture": true}), false),
        (json!({"type": "keyup", "useCapture": true}), false),
        (json!({"type": "keydown", "useCapture": false}), true),
        (json!({"type": "click", "useCapture": true}), true),
    ] {
        let (phone, browser) = chrome_page();
        browser.lock().listeners = json!([listener]);
        let pin = phone.take(&phone.pin(request("read", None)).unwrap());
        assert_eq!(operate(&phone, pin).0, worked);
        assert_eq!(phone.scene.lock().typed().is_empty(), !worked);
        assert!(browser.lock().calls.iter().any(|call| call.0 == "Runtime.releaseObject"));
    }
}

#[test]
fn a_read_pin_reads_only_its_own_site() {
    let (phone, browser) = chrome_page();
    let pin = || phone.take(&phone.pin(request("read", None)).unwrap());
    let read = |pin, site: &str, ready: bool, time: f64| {
        let deadline = *phone.now.lock() + time;
        phone.targets.read(pin, &[origin(site)], &|| ready, deadline).is_ok()
    };
    assert!(!read(pin(), "https://other.example/", true, 4.0));
    assert!(!read(pin(), PAGE, false, 4.0));
    assert!(!read(pin(), PAGE, true, 0.0));
    let card = phone.take(&phone.pin(request("card", Some("cc-name"))).unwrap());
    assert!(!read(card, PAGE, true, 4.0));
    assert!(untouched(&browser));
    assert!(read(pin(), PAGE, true, 4.0));
    let refused = json!({"mode": "read", "field": ".secret"});
    assert_eq!(phone.pin_refusal(refused), "unsupported read selector");
}

#[test]
fn an_app_field_takes_only_the_detail_of_its_pin() {
    for (mode, purpose) in [("card", "cc-name"), ("identity", "email")] {
        let phone = Phone::app();
        let site =
            json!({"mode": mode, "purpose": purpose, "field": "21", "app_site": "https://example.com"});
        for field in ["wrong", purpose] {
            let pin = phone.take(&phone.pin(site.clone()).unwrap());
            let answer = phone.targets.fill_element(pin, "fixture", field, &|| true, 104.0, false);
            assert_eq!(answer["ok"], field == purpose);
        }
        assert_eq!(phone.scene.lock().of("fill").len(), 1);

        phone.scene.lock().answers.insert("fill", json!({"ok": false, "error": "helper failed: X"}));
        let pin = phone.take(&phone.pin(site).unwrap());
        let answer = phone.targets.fill_element(pin, "fixture", purpose, &|| true, 104.0, false);
        let error = format!("{mode} fill outcome uncertain; do not retry automatically");
        assert_eq!(answer, json!({"ok": false, "delivery": "uncertain", "error": error}));
    }
}

#[test]
fn page_events_and_national_numbers_need_a_page() {
    let phone = Phone::app();
    let identity = |purpose: &str| json!({"mode": "identity", "purpose": purpose, "field": "21", "app_site": "https://example.com"});
    let before = phone.pin(identity("email")).unwrap();
    phone.scene.lock().requests.clear();
    let answer = phone.targets.fill_element(phone.take(&before), "fixture", "email", &|| true, 104.0, true);
    assert_eq!((&answer["ok"], &answer["delivery"]), (&json!(false), &json!("not-started")));
    assert!(answer["error"].as_str().unwrap().contains("--notify-page needs a web page"));
    assert!(phone.scene.lock().requests.is_empty());
    assert!(phone.pin_refusal(identity("tel-national")).contains("requires a Chrome page"));
    assert!(phone.pin_refusal(identity("bday")).contains("--purpose"));
}

#[test]
fn an_sms_code_goes_to_an_app_field_with_the_target_receipt() {
    let phone = Phone::app();
    let sms = json!({"mode": "sms", "field": "21", "app_site": "https://example.com"});
    let pin = phone.take(&phone.pin(sms.clone()).unwrap());
    let answer = phone.targets.fill_element(pin, "1234", "one-time-code", &|| true, 104.0, false);
    assert_eq!(answer, json!({"ok": true, "filled": "one-time-code", "target_delivery": DELIVERY}));
    let pin = phone.take(&phone.pin(sms).unwrap());
    let answer = phone.targets.fill_element(pin, "1234", "one-time-code", &|| false, 104.0, false);
    assert_eq!(answer, crate::target_error::failure(false));
}
