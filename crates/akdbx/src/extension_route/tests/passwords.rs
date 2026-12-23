//! Pins and fills of logins and one-time codes, and the frame list.

use super::*;
use crate::extension_route::refusals::{STALE, mismatch};
use crate::reasons::explained;
use crate::target_error::focus_failure;
use serde_json::from_value;

const OTHER: &str = "https://other.example.org/";
const MISSING: &str = "https://missing.example.net/";
const NO_LIST: &str = "frame list unavailable: page missing, ambiguous, changed or unsupported";
const OTP_KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn top() -> [(i64, Vec<Document>); 1] {
    [(3, vec![page("TOP", LOGIN)])]
}

/// A login page with a frame of its site and one of another site.
fn framed() -> [(i64, Vec<Document>); 1] {
    let auth = frame("AUTH", "https://auth.example.com/login?code=1", "TOP");
    [(3, vec![page("TOP", LOGIN), auth, frame("EVIL", "https://evil.example.net/login", "TOP")])]
}

fn list(lab: &Lab, more: Value) -> Value {
    lab.ask(
        json!({"action": "list-password-frames", "password_protocol": 1, "frame_protocol": 1, "top_url": LOGIN,
               "route": "extension"}),
        more,
    )
}

fn filled(mode: &str, username: &str, password: &str) -> Value {
    json!({"mode": mode, "username": username, "password": password})
}

fn child(origin: &str) -> Value {
    json!({"frame_protocol": 1, "frame_origin": origin})
}

#[test]
fn a_frame_list_has_origins_and_no_addresses() {
    let lab = Lab::new();
    let browser = lab.attach(&framed());
    let listing = list(&lab, json!({}));
    assert_eq!((&listing["ok"], &listing["route"]), (&json!(true), &json!("extension")));
    assert_eq!((&listing["page_id"], &listing["main_frame_id"]), (&json!(browser.page(3)), &json!("TOP")));
    assert!(!listing.to_string().contains("code=1"));
    let frames = listing["frames"].as_array().unwrap();
    let frame = |id: &str| frames.iter().find(|frame| frame["frame_id"] == id).unwrap();
    assert_eq!(frame("AUTH")["origin"], "https://auth.example.com");
    assert_eq!(frame("AUTH")["eligible"], true);
    assert_eq!((&frame("EVIL")["eligible"], &frame("EVIL")["visible_fields"]), (&json!(false), &Value::Null));
}

#[test]
fn an_explanation_runs_the_checks_and_arms_nothing() {
    let lab = Lab::new();
    let browser = lab.attach(&top());
    let explain = json!({"explain": true});
    let found = json!(["page-focus", "token-off", "field-disabled"]);
    browser.model().explain = Some(json!({"ok": true, "reasons": found}));
    let answer = lab.pin_password(&browser, 3, "TOP", LOGIN, explain.clone());
    assert_eq!(answer, explained(["page-focus", "token-off", "field-disabled"]));
    assert_eq!(browser.model().calls, ["explain"]);
    // Only codes of the table are an answer.
    for reply in [
        json!({"ok": true, "reasons": ["made-up"]}),
        json!({"ok": true, "reasons": "token-off"}),
        json!({"ok": true, "reasons": [], "pin_id": "0".repeat(32)}),
        json!({"ok": false}),
    ] {
        browser.model().explain = Some(reply);
        assert_eq!(lab.pin_password(&browser, 3, "TOP", LOGIN, explain.clone()), failure(false));
    }
    assert!(!browser.holds(&lab));

    let old = lab.attach_as(As { version: Some("0.27.0"), ..As::default() }, &top());
    let refused = lab.pin_password(&old, 3, "TOP", LOGIN, explain);
    assert!(refused["ok"] == false && refused["error"].as_str().unwrap().contains("0.28.0"));
    assert!(old.model().calls.is_empty());
}

#[test]
fn an_explanation_names_the_frames_that_a_pin_refuses() {
    for (document, more, first) in [
        ("AUTH", json!({}), Some("frame-changed")),
        ("EVIL", child("https://evil.example.net"), Some("frame-cross-site")),
        ("AUTH", child("https://www.example.com"), Some("frame-changed")),
        ("AUTH", child("https://auth.example.com"), None),
    ] {
        let lab = Lab::new();
        let browser = lab.attach(&framed());
        let more = with(more, json!({"explain": true}));
        browser.model().explain = Some(json!({"ok": true, "reasons": ["token-off"]}));
        let answer = lab.pin_password(&browser, 3, document, LOGIN, more.clone());
        assert_eq!(answer, explained(first.into_iter().chain(["token-off"])), "{more}");
        // The chain of another document is not an answer.
        let chain = json!([{"document_id": "TOP", "url": "https://other.example/"}]);
        browser.model().explain = Some(json!({"ok": true, "reasons": [], "chain": chain}));
        assert_eq!(lab.pin_password(&browser, 3, document, LOGIN, more), failure(false));
        assert!(!browser.holds(&lab));
    }
}

#[test]
fn a_password_reaches_only_the_pinned_element_and_once() {
    let lab = Lab::new();
    let browser = lab.attach(&top());
    let pin = lab.pin_password(&browser, 3, "TOP", LOGIN, json!({}));
    assert_eq!(pin, pinned(&pin));
    let receipt = lab.fill("password", &pin);
    assert_eq!(receipt, json!({"ok": true, "filled": "password", "target_delivery": DELIVERY}));
    assert_eq!(browser.model().filled, [filled("password", "", PASSWORD)]);
    assert_eq!(lab.fill("password", &pin)["ok"], false);
    assert_eq!(browser.model().filled.len(), 1);
}

#[test]
fn the_login_mode_fills_both_fields() {
    let lab = Lab::new();
    let browser = lab.attach(&top());
    let more = json!({"mode": "login", "username_selector": "#username"});
    let pin = lab.pin_password(&browser, 3, "TOP", LOGIN, more);
    assert_eq!(lab.fill("login", &pin)["ok"], true);
    assert_eq!(browser.model().filled, [filled("login", USERNAME, PASSWORD)]);
}

#[test]
fn a_credential_of_another_origin_never_leaves() {
    let lab = Lab::empty();
    lab.add(|vault| login(vault, "Login", USERNAME, PASSWORD, OTHER));
    let browser = lab.attach(&top());
    let pin = lab.pin_password(&browser, 3, "TOP", LOGIN, json!({}));
    assert_eq!(lab.fill("password", &pin), failure(false));
    assert_eq!(browser.called("fill"), 0);
}

#[test]
fn a_pin_needs_a_destination_that_the_browser_proves() {
    let lab = Lab::new();
    let browser = lab.attach(&framed());
    for (document, top, more) in [
        ("TOP", "https://www.example.com/other", json!({})),
        ("AUTH", LOGIN, json!({})),
        ("EVIL", LOGIN, child("https://evil.example.net")),
        ("AUTH", LOGIN, child("https://www.example.com")),
        ("TOP", LOGIN, json!({"selector": "#missing"})),
        ("TOP", LOGIN, json!({"mode": "read"})),
        ("TOP", LOGIN, json!({"page_id": "not-a-page"})),
        ("TOP", LOGIN, json!({"page_id": "00000000.3"})),
    ] {
        assert_eq!(lab.pin_password(&browser, 3, document, top, more.clone()), failure(false), "{more}");
        assert!(!browser.holds(&lab));
    }
}

#[test]
fn a_child_frame_of_the_site_gets_a_credential_of_its_origin() {
    let lab = Lab::empty();
    lab.add(|vault| login(vault, "Login", USERNAME, PASSWORD, "https://auth.example.com/"));
    let browser = lab.attach(&framed());
    let pin = lab.pin_password(&browser, 3, "AUTH", LOGIN, child("https://auth.example.com"));
    assert_eq!(lab.fill("password", &pin)["ok"], true);
    assert_eq!(browser.model().filled[0]["password"], PASSWORD);
}

#[test]
fn a_late_pin_and_a_changed_document_never_fill() {
    let lab = Lab::new();
    let browser = lab.attach(&top());
    let pin = lab.pin_password(&browser, 3, "TOP", LOGIN, json!({}));
    lab.bench.wait(TTL);
    assert_eq!(lab.fill("password", &pin), failure(false));
    let pin = lab.pin_password(&browser, 3, "TOP", LOGIN, json!({}));
    browser.model().tabs.insert(3, vec![page("NEW", LOGIN)]);
    assert_eq!(lab.fill("password", &pin), failure(false));
    assert!(browser.model().filled.is_empty());
}

#[test]
fn an_answer_that_is_not_clear_is_uncertain() {
    let lab = Lab::new();
    let browser = lab.attach(&top());
    browser.model().fill_state = Some("lost");
    let pin = lab.pin_password(&browser, 3, "TOP", LOGIN, json!({}));
    assert_eq!(lab.fill("password", &pin), failure(true));
}

#[test]
fn abandoned_pins_end_and_never_block_new_ones() {
    let lab = Lab::new();
    let browser = lab.attach(&top());
    for _ in 0..MAX_PINS + 2 {
        assert_eq!(lab.pin_password(&browser, 3, "TOP", LOGIN, json!({}))["ok"], true);
        lab.bench.wait(TTL);
    }
    assert_eq!((lab.state().pins.len(), browser.model().pins.len()), (1, 1));
    lab.hub().prune();
    assert!(!browser.holds(&lab));
    // Pins that are still good do take the places.
    for place in 0..MAX_PINS + 1 {
        let pin = lab.pin_password(&browser, 3, "TOP", LOGIN, json!({}));
        assert_eq!(pin["ok"], place < MAX_PINS);
    }
    lab.bench.broker.lock();
    assert!(!browser.holds(&lab));
}

#[test]
fn another_worker_than_the_expected_build_gets_no_list_and_no_pin() {
    let (other, built) = (other_build(), built_version());
    for (version, stale, status) in [
        (other.as_str(), false, "mismatch"),
        (EXTENSION_VERSION.as_str(), false, "mismatch"),
        (built, true, "stale"),
    ] {
        let lab = Lab::new();
        let how = As { version: Some(version), stale, ..As::default() };
        let browser = lab.attach_as(how, &[(3, vec![page("TOP", LOGIN)]), (5, vec![page("TOP", TOP)])]);
        let state = lab.bench.ask(json!({"action": "ping"}));
        assert_eq!(
            state["extension_browsers"],
            json!([{"browser": "helium", "paired": true, "version": version, "version_status": status}])
        );
        let error = if stale { STALE.to_owned() } else { mismatch(version).0 };
        let refused = json!({"ok": false, "error": error});
        assert_eq!(list(&lab, json!({})), refused);
        assert_eq!(lab.pin_password(&browser, 3, "TOP", LOGIN, json!({})), refused);
        let card = json!({"action": "pin-card-target", "card_protocol": 1, "page_id": browser.page(5),
                          "frame_id": "TOP", "top_url": TOP, "selector": "#number", "field": "cc-number",
                          "route": "extension"});
        assert_eq!(lab.bench.ask(card), refused);
        assert!(error.contains("chrome://extensions") && error.contains("pair it again"));
        assert_eq!(error.contains("restart the browser"), stale);
        assert_eq!(
            error.contains("akdbx extension build --output FOLDER") && error.contains(version),
            !stale
        );
        // The worker only counted the tabs with this address.
        assert_eq!(browser.model().calls, ["frames"]);
        assert!(!browser.holds(&lab));
    }
}

/// The worker found a newer build on disk. Its frame lists count the tabs that match.
fn says_stale(browser: &Browser, tabs: &[&'static str]) {
    let tabs = tabs.to_vec();
    let count = move |payload: &Object| tabs.iter().filter(|url| payload["top_url"] == **url).count();
    browser.model().reply = Some(Box::new(move |op, payload| {
        (op == "frames").then(|| json!({"ok": false, "error": "stale", "tabs": count(payload)}))
    }));
}

#[test]
fn a_refused_browser_neither_hides_nor_borrows_a_page_of_another_browser() {
    let other = other_build();
    for refused in ["stale", "mismatch", "worker"] {
        let lab = Lab::new();
        let current = lab.attach(&top());
        let version = if refused == "mismatch" { &other } else { built_version() };
        let how = As { browser: "chrome", version: Some(version), stale: refused == "stale", paired: true };
        let browser = lab.attach_as(how, &[(7, vec![page("TOP", OTHER)])]);
        if refused == "worker" {
            says_stale(&browser, &[OTHER]);
        }
        let error = if refused == "mismatch" { mismatch(&other).0 } else { STALE.to_owned() };
        let error = json!({"ok": false, "error": error});
        // The address is open only in the current browser.
        assert_eq!(list(&lab, json!({}))["page_id"], current.page(3));
        assert_eq!(lab.pin_password(&current, 3, "TOP", LOGIN, json!({}))["ok"], true);
        // Only in the refused one, in both, and nowhere.
        assert_eq!(list(&lab, json!({"top_url": OTHER})), error);
        browser.model().tabs.insert(8, vec![page("TOP", LOGIN)]);
        if refused == "worker" {
            says_stale(&browser, &[OTHER, LOGIN]);
        }
        assert_eq!(list(&lab, json!({})), error);
        assert_eq!(list(&lab, json!({"top_url": MISSING})), error);
        // A page of the refused browser needs no question to it.
        let calls = browser.model().calls.len();
        assert_eq!(list(&lab, json!({"page_id": browser.page(8)})), error);
        assert_eq!(browser.model().calls.len(), calls);
    }
}

#[test]
fn the_frame_list_names_the_fix_of_the_browser_that_has_the_page() {
    let (lab, other) = (Lab::new(), other_build());
    lab.attach_as(As { browser: "chrome", version: Some(&other), ..As::default() }, &[]);
    let browser = lab.attach_as(As { browser: "edge", ..As::default() }, &[]);
    // More tabs than a frame list may name.
    says_stale(&browser, &[LOGIN; 5]);
    assert_eq!(list(&lab, json!({})), json!({"ok": false, "error": STALE}));
    assert_eq!(list(&lab, json!({"top_url": MISSING})), json!({"ok": false, "error": mismatch(&other).0}));
}

#[test]
fn a_stale_answer_needs_a_number_of_tabs() {
    for more in [json!({}), json!({"tabs": -1}), json!({"tabs": true}), json!({"tabs": 1, "x": 1})] {
        let lab = Lab::new();
        let browser = lab.attach(&top());
        let reply = with(json!({"ok": false, "error": "stale"}), more);
        browser.model().reply = Some(Box::new(move |_, _| Some(reply.clone())));
        assert_eq!(list(&lab, json!({})), json!({"ok": false, "error": NO_LIST}));
    }
}

#[test]
fn a_worker_that_becomes_stale_is_refused_from_then_on() {
    let lab = Lab::new();
    let browser = lab.attach(&top());
    assert_eq!(lab.pin_password(&browser, 3, "TOP", LOGIN, json!({}))["ok"], true);
    let stale = |op: &str, _: &Object| (op == "pin").then(|| json!({"ok": false, "error": "stale"}));
    browser.model().reply = Some(Box::new(stale));
    let refused = json!({"ok": false, "error": STALE});
    assert_eq!(lab.pin_password(&browser, 3, "TOP", LOGIN, json!({})), refused);
    let state = lab.bench.ask(json!({"action": "ping"}));
    assert_eq!(state["extension_browsers"][0]["version_status"], "stale");
    let calls = browser.called("pin");
    assert_eq!(lab.pin_password(&browser, 3, "TOP", LOGIN, json!({})), refused);
    assert_eq!(browser.called("pin"), calls);
}

#[test]
fn a_login_pin_names_only_a_page_without_focus() {
    let lab = Lab::new();
    let browser = lab.attach(&top());
    browser.model().pin_reason = Some(json!("no-focus"));
    let login = json!({"mode": "login", "username_selector": "#username"});
    let read = json!({"mode": "read", "capture_protocol": 1});
    let qr = with(read.clone(), json!({"read_kind": "qr"}));
    for more in [json!({}), json!({"mode": "username"}), json!({"mode": "totp"}), login, read.clone(), qr] {
        assert_eq!(lab.pin_password(&browser, 3, "TOP", LOGIN, more), focus_failure());
    }
    for reason in ["tab-url", "document", "busy", "no-focus-x", "selector", "field-hidden"] {
        browser.model().pin_reason = Some(json!(reason));
        assert_eq!(lab.pin_password(&browser, 3, "TOP", LOGIN, json!({})), failure(false), "{reason}");
        assert_eq!(lab.pin_password(&browser, 3, "TOP", LOGIN, read.clone()), failure(false), "{reason}");
    }
}

// ----- one-time codes -----

/// A lab whose login has the authenticator key of the published test vectors, at one of their times.
fn with_totp(url: &str) -> Lab {
    let lab = Lab::empty();
    lab.add(|vault| {
        login(vault, "Login", USERNAME, PASSWORD, url);
        let entry = crate::testing::titled(vault, "Login")[0];
        let uri = format!("otpauth://totp/Example:synthetic-account?secret={OTP_KEY}&issuer=Example");
        entry.set_field(vault, "otp", &uri, Some(true));
    });
    lab.bench.set_wall(1_111_111_111.0);
    lab
}

fn fill_totp(lab: &Lab, pin: &Value, url: &str) -> Value {
    let handle = lab.handle("search", "Login");
    lab.bench.ask(json!({"action": "fill-totp", "handle": handle, "target_url": url, "target": pin["target"],
                         "target_protocol": 1}))
}

#[test]
fn a_code_goes_out_after_the_field_takes_its_length() {
    let lab = with_totp(LOGIN);
    let browser = lab.attach(&top());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    browser.model().reply = Some(Box::new(move |op, payload| {
        if op == "check-totp" {
            seen.lock().push(payload.clone());
        }
        None
    }));
    let pin = lab.pin_password(&browser, 3, "TOP", LOGIN, json!({"mode": "totp"}));
    let receipt = json!({"ok": true, "filled": "totp", "target_delivery": DELIVERY});
    assert_eq!(fill_totp(&lab, &pin, LOGIN), receipt);
    assert_eq!(browser.model().filled, [filled("totp", "", "050471")]);
    let asked: Vec<Value> = from_value(json!(*asked.lock())).unwrap();
    assert_eq!((asked.len(), &asked[0]["digits"]), (1, &json!(6)));
    let mut keys: Vec<_> = asked[0].as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["chain", "digits", "document_id", "op", "pin_id", "tab_id", "type"]);
    assert_eq!(fill_totp(&lab, &pin, LOGIN)["ok"], false);
}

#[test]
fn a_code_pin_needs_an_extension_that_knows_it() {
    let lab = with_totp(LOGIN);
    let browser = lab.attach_as(As { version: Some("0.9.0.1"), ..As::default() }, &top());
    assert_eq!(lab.pin_password(&browser, 3, "TOP", LOGIN, json!({"mode": "totp"})), failure(false));
    assert!(browser.model().calls.is_empty());
}

#[test]
fn a_code_needs_the_origin_of_its_frame_in_the_request_and_the_entry() {
    const AUTH: &str = "https://auth.example.com/login?code=1";
    for (url, entry, fills) in
        [(LOGIN, LOGIN, false), (AUTH, LOGIN, false), (LOGIN, AUTH, false), (AUTH, AUTH, true)]
    {
        let lab = with_totp(entry);
        let browser = lab.attach(&framed());
        let more = with(child("https://auth.example.com"), json!({"mode": "totp"}));
        let pin = lab.pin_password(&browser, 3, "AUTH", LOGIN, more);
        assert_eq!(pin["ok"], true);
        let answer = fill_totp(&lab, &pin, url);
        assert_eq!(answer["ok"], fills, "{url} {entry} {answer}");
        assert_eq!(browser.model().filled.len(), usize::from(fills));
    }
}

#[test]
fn an_answer_with_an_unknown_part_is_not_repeated() {
    for op in ["check-totp", "fill"] {
        let lab = with_totp(LOGIN);
        let browser = lab.attach(&top());
        browser.model().reply = Some(Box::new(move |asked, _| match (op == asked, op) {
            (false, _) => None,
            (true, "fill") => Some(json!({"state": "filled", "secret": OTP_KEY})),
            _ => Some(json!({"ok": true, "code": "050471"})),
        }));
        let pin = lab.pin_password(&browser, 3, "TOP", LOGIN, json!({"mode": "totp"}));
        let started = op == "fill";
        assert_eq!(fill_totp(&lab, &pin, LOGIN), failure(started));
        assert_eq!(browser.called("fill"), usize::from(started));
    }
}
