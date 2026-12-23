//! The commands for cards, identities, codes from texts, Android devices, card processors and Namecheap, with a
//! scripted broker.
#![cfg(target_os = "linux")]

mod scripted;

use akdbx::json::{Value, json};
use scripted::{Run, folder, run, run_with};
use std::os::unix::fs::PermissionsExt;

const ENTRY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TARGET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ID: &str = "dddddddddddddddddddddddddddddddd";
const CDP_IDENTITY: &str = "cdp-identity-element-v1";
const NATIVE: &str = "native-window-accessibility-v1";
const ANDROID: &str = "android-accessibility-set-text-v1";
const CHROME_ANDROID: &str = "android-chrome-verified-dom-v1";
const WEBVIEW: &str = "android-webview-verified-dom-v1";
const EXTENSION: &str = "extension-dom-v1";

/// `first` with the fields of `second`.
fn with(first: &Value, second: Value) -> Value {
    let mut both = first.clone();
    both.as_object_mut().unwrap().extend(second.as_object().unwrap().clone());
    both
}

fn words(line: &str) -> Vec<&str> {
    line.split(' ').collect()
}

/// A run of one command line; the options hold no spaces.
fn send(capabilities: &Value, answers: &[Value], line: &str) -> Run {
    run(capabilities.clone(), answers, &words(line))
}

/// The command refuses with this text and sends nothing.
fn refuses(capabilities: &Value, line: &str, error: &str) {
    let refused = send(capabilities, &[], line);
    assert_eq!(
        (refused.status, &refused.requests[..]),
        (1, &[][..]),
        "{line}\n{}{}",
        refused.output,
        refused.error
    );
    let text = refused.answer()["error"].as_str().unwrap().to_owned();
    assert!(text.contains(error), "{line}: {text}");
}

/// The answer is not shown, and `secret` is in no text.
fn withholds(capabilities: &Value, answer: Value, line: &str, secret: &str) {
    let withheld = send(capabilities, std::slice::from_ref(&answer), line);
    assert_eq!((withheld.status, withheld.output.as_str()), (2, ""), "{line}: {answer}");
    assert!(withheld.requests.len() == 1 && !withheld.error.is_empty(), "{line}");
    assert!(secret.is_empty() || !withheld.error.contains(secret), "{line}");
}

/// The answer is shown as it is.
fn shows(capabilities: &Value, answer: &Value, line: &str) -> Value {
    let shown = send(capabilities, std::slice::from_ref(answer), line);
    assert_eq!(shown.status, 0, "{line}\n{}{}", shown.output, shown.error);
    assert_eq!(&shown.answer(), answer, "{line}");
    shown.requests.into_iter().next().unwrap()
}

// ----- cards -----

const SHOP: &str = "https://shop.test/pay";
const RULE: &str = "merchant-site-or-processor-origin-v1";

fn cards() -> Value {
    json!({"cards_supported": true, "card_protocol": 1, "card_delivery": "cdp-card-element-v1",
           "card_browser_configured": true, "extension_protocol": 1})
}

fn card_pin(options: &str) -> String {
    format!(
        "pin-card-target --page-id P --frame-id F --top-url {SHOP} --selector #n --field cc-number{options}"
    )
}

#[test]
fn a_card_frame_of_another_origin_needs_a_broker_with_the_rule() {
    let frame = "https://pay.processor.test/card";
    let line = card_pin(&format!(" --frame-url {frame}"));
    for extra in [
        json!({}),
        json!({"card_frame_rule": "merchant-site-or-processor-origin-v0"}),
        json!({"card_frame_rule": 1}),
        json!({"card_processor_frames_protocol": 1, "card_processors": ["adyen"]}),
    ] {
        refuses(&with(&cards(), extra), &line, RULE);
    }
    let receipt = json!({"ok": true, "target": TARGET, "expires_in": 30, "field": "cc-number",
                         "card_delivery": "cdp-card-element-v1"});
    let known = with(&cards(), json!({"card_frame_rule": RULE}));
    for (capabilities, options) in [
        (&known, format!(" --frame-url {frame}")),
        (&known, format!(" --frame-url {frame} --processor stripe")),
        // The frame of the shop's own origin needs no rule.
        (&cards(), format!(" --frame-url {SHOP}#frame")),
    ] {
        let request = shows(capabilities, &receipt, &card_pin(&options));
        assert!(request["frame_url"].is_string(), "{options}");
        assert!(!request.as_object().unwrap().keys().any(|name| name.starts_with("processor")), "{options}");
    }
}

#[test]
fn a_card_pin_through_the_extension_needs_no_frame_address() {
    let receipt = json!({"ok": true, "target": TARGET, "expires_in": 30, "field": "cc-number",
                         "card_delivery": EXTENSION});
    let request = shows(&cards(), &receipt, &card_pin(" --route extension"));
    assert!(request["route"] == "extension" && request.get("frame_url").is_none());
    refuses(&cards(), &card_pin(""), "--frame-url or --frame-url-file is required on the cdp route");
    // A receipt of the other route is not one for this pin.
    let other = with(&receipt, json!({"card_delivery": "cdp-card-element-v1"}));
    withholds(&cards(), other, &card_pin(" --route extension"), TARGET);
}

#[test]
fn a_card_answer_shows_no_number() {
    let card =
        json!({"handle": ENTRY, "title": "Card", "group": "Web", "brand": "visa", "last_four": "4242"});
    shows(&cards(), &json!({"ok": true, "entries": [card]}), "search-cards Card");
    for extra in [
        json!({"number": "4242424242424242"}),
        json!({"last_four": "4242424242424242"}),
        json!({"brand": "4242424242424242"}),
    ] {
        let entries = json!({"ok": true, "entries": [with(&card, extra)]});
        withholds(&cards(), entries, "search-cards Card", "4242424242424242");
    }
    let fill = format!("fill-card {ENTRY} --target {TARGET} --field cc-number");
    let receipt = json!({"ok": true, "filled": "cc-number", "card_delivery": "cdp-card-element-v1"});
    shows(&cards(), &receipt, &fill);
    withholds(&cards(), with(&receipt, json!({"filled": "cc-csc"})), &fill, "");
    withholds(&cards(), with(&receipt, json!({"value": "4242424242424242"})), &fill, "4242424242424242");
}

#[test]
fn a_card_or_identity_pin_shows_the_refusal_of_a_browser_slot() {
    let refusal = json!({"ok": false, "error":
        "browser slot required: this broker fills the Chrome of one agent desktop slot; pass --browser-slot SLOT \
         or set AGENT_DESKTOP_SLOT (slots: run akdbx status to list them)"});
    let frame = format!(" --frame-url {SHOP}");
    for (capabilities, line) in [(cards(), card_pin(&frame)), (identities(), identity_pin("tel", ""))] {
        let shown = send(&capabilities, std::slice::from_ref(&refusal), &line);
        assert_eq!((shown.status, shown.answer()), (1, refusal.clone()), "{}", shown.error);
    }
}

// ----- identities -----

fn identities() -> Value {
    json!({"locked": false, "identity_protocol": 1, "identity_delivery": CDP_IDENTITY,
           "identity_browser_configured": true, "default_fill_route": "cdp"})
}

fn birth_dates() -> Value {
    with(
        &identities(),
        json!({"identity_fields_protocol": 1, "identity_update_protocol": 1, "identity_bday_protocol": 1,
               "identity_field_purpose_protocol": 1}),
    )
}

fn national() -> Value {
    with(
        &identities(),
        json!({"identity_tel_national_protocol": 1, "identity_tel_formats": ["national", "international"]}),
    )
}

fn identity_pin(field: &str, options: &str) -> String {
    format!(
        "pin-identity-target --page-id P --frame-id F --top-url {SHOP} --frame-url {SHOP} --selector #f --field \
         {field}{options}"
    )
}

fn identity_fill(field: &str, options: &str) -> String {
    format!("fill-identity {ENTRY} --target {TARGET} --field {field}{options}")
}

#[test]
fn an_old_broker_gets_no_identity_request() {
    refuses(&json!({"locked": false}), "search-identities Home", "request not sent");
}

#[test]
fn an_identity_option_that_the_broker_lacks_is_not_sent() {
    let (plain, birth, national) = (identities(), birth_dates(), national());
    let purpose = with(&plain, json!({"identity_field_purpose_protocol": 1}));
    let formats = with(&plain, json!({"identity_tel_formats": ["national"]}));
    let digits = with(&plain, json!({"identity_phone_digit_protocol": 1}));
    let create = "create-identity --title Home --group Web --fields bday";
    let update = format!("update-identity {ENTRY} --title Home --group Web --fields bday,tel");
    let native = json!({"identity_browser_configured": false, "native_field_protocol": 1,
                        "native_field_supported": true});
    let device = json!({"android_devices_configured": true, "android_fill_modes": ["identity"]});
    let elsewhere = with(&native, device);
    let good_national = " --format national --calling-code 44";
    let cases = [
        (
            with(&plain, json!({"identity_fields_protocol": 1})),
            create.into(),
            "broker lacks birth date identity",
        ),
        (with(&birth, json!({"identity_bday_protocol": true})), update, "broker lacks birth date identity"),
        (plain.clone(), identity_pin("bday-year", ""), "broker lacks birth date identity"),
        (
            with(&birth, json!({"identity_bday_protocol": 2})),
            identity_fill("bday-day", ""),
            "broker lacks birth date identity",
        ),
        (birth.clone(), identity_pin("bday-day", " --field-purpose bday-month"), "--field-purpose must name"),
        (birth.clone(), identity_pin("bday", " --address-processor"), "--address-processor cannot be used"),
        (
            birth.clone(),
            identity_pin("bday-day", " --phone-digit 1 --of-last 4"),
            "--phone-digit applies only",
        ),
        (birth.clone(), identity_fill("bday-day", " --format national"), "--format applies only"),
        // No app takes a part of a birth date or a national number.
        (with(&birth, elsewhere), identity_fill("bday-day", ""), "broker has no identity browser profile"),
        (
            with(&national, native),
            identity_fill("tel-national", good_national),
            "broker has no identity browser profile",
        ),
        (plain.clone(), identity_pin("tel-national", ""), "broker lacks tel-national identity protocol 1"),
        (
            with(&national, json!({"identity_tel_national_protocol": true})),
            identity_fill("tel-national", ""),
            "broker lacks tel-national",
        ),
        (national.clone(), identity_fill("tel-national", ""), "--field tel-national needs --format national"),
        (
            national.clone(),
            identity_fill("tel-national", " --format international --calling-code 44"),
            "--field tel-national needs",
        ),
        (
            national.clone(),
            identity_fill("tel-national", " --format national --calling-code +44"),
            "--calling-code needs",
        ),
        (
            with(&national, json!({"identity_tel_formats": ["international"]})),
            identity_fill("tel-national", good_national),
            "broker lacks the national tel format",
        ),
        (plain.clone(), identity_fill("tel", " --notify-page"), "broker lacks identity page notification"),
        (
            plain.clone(),
            identity_pin("tel", " --field-purpose tel"),
            "broker lacks identity field purpose protocol 1",
        ),
        (
            purpose.clone(),
            identity_pin("tel", " --allow-autocomplete-off"),
            "--allow-autocomplete-off needs --field-purpose",
        ),
        (purpose, identity_pin("tel", " --field-purpose email"), "--field-purpose must name the same detail"),
        (plain.clone(), identity_fill("tel", " --format national"), "broker lacks the national tel format"),
        (
            formats.clone(),
            identity_fill("email", " --format national"),
            "--format applies only to --field tel",
        ),
        (formats, identity_fill("tel", " --calling-code 44"), "--calling-code needs --format"),
        (
            plain.clone(),
            identity_pin("tel", " --phone-digit 1 --of-last 4"),
            "broker lacks identity phone digit",
        ),
        (digits.clone(), identity_pin("tel", " --phone-digit 1"), "--phone-digit and --of-last go together"),
        (digits.clone(), identity_pin("tel", " --of-last 4"), "--phone-digit and --of-last go together"),
        (digits.clone(), identity_pin("tel", " --phone-digit 5 --of-last 4"), "--of-last must be 2 to 8"),
        (digits.clone(), identity_pin("tel", " --phone-digit 1 --of-last 9"), "--of-last must be 2 to 8"),
        (
            digits,
            identity_pin("email", " --phone-digit 1 --of-last 4"),
            "--phone-digit applies only to --field tel",
        ),
    ];
    for (capabilities, line, error) in cases {
        refuses(&capabilities, &line, error);
    }
}

#[test]
fn the_identity_options_are_sent_only_when_they_are_given() {
    let capabilities = with(
        &identities(),
        json!({"identity_field_purpose_protocol": 1, "identity_tel_formats": ["national"],
               "identity_phone_digit_protocol": 1}),
    );
    let pinned = json!({"ok": true, "field": "tel", "target": TARGET, "expires_in": 30,
                        "identity_delivery": CDP_IDENTITY});
    let filled = json!({"ok": true, "filled": "tel", "identity_delivery": CDP_IDENTITY});
    let pin = |options: &str| shows(&capabilities, &pinned, &identity_pin("tel", options));
    let fill = |options: &str| shows(&capabilities, &filled, &identity_fill("tel", options));
    let request = pin(" --field-purpose tel --allow-autocomplete-off");
    assert!(request["field_purpose"] == "tel" && request["allow_autocomplete_off"] == true);
    let request = pin(" --phone-digit 2 --of-last 4");
    assert!(request["phone_digit"] == 2 && request["of_last"] == 4 && request.get("field_purpose").is_none());
    let request = fill(" --format national --calling-code 44");
    assert!(request["format"] == "national" && request["calling_code"] == "44");
    let (plain_pin, plain_fill) = (pin(""), fill(""));
    for name in
        ["field_purpose", "allow_autocomplete_off", "phone_digit", "of_last", "format", "calling_code"]
    {
        assert!(plain_pin.get(name).is_none() && plain_fill.get(name).is_none(), "{name}");
    }
}

#[test]
fn an_identity_answer_shows_no_detail() {
    let found = json!({"title": "Home", "group": "Web", "handle": ENTRY, "email": "ada@site.test"});
    withholds(
        &identities(),
        json!({"ok": true, "entries": [found]}),
        "search-identities Home",
        "ada@site.test",
    );

    let receipt = json!({"ok": true, "filled": "bday-day", "identity_delivery": CDP_IDENTITY});
    let line = identity_fill("bday-day", "");
    shows(&birth_dates(), &receipt, &line);
    for extra in [
        json!({"filled": "bday"}),
        json!({"identity_delivery": NATIVE}),
        json!({"identity_delivery": ANDROID}),
        json!({"identity_delivery": CHROME_ANDROID}),
        json!({"value": "1987-03-09"}),
        json!({"ok": false, "error": "1987-03-09"}),
    ] {
        withholds(&birth_dates(), with(&receipt, extra), &line, "1987");
    }

    let receipt = json!({"ok": true, "filled": "tel-national", "identity_delivery": CDP_IDENTITY});
    let line = identity_fill("tel-national", " --format national --calling-code 44");
    shows(&national(), &receipt, &line);
    for extra in [
        json!({"filled": "tel"}),
        json!({"identity_delivery": NATIVE}),
        json!({"identity_delivery": ANDROID}),
        json!({"value": "+447700900123"}),
    ] {
        withholds(&national(), with(&receipt, extra), &line, "7700900123");
    }
}

#[test]
fn a_fill_that_contradicts_itself_is_not_shown() {
    let uncertain = "identity fill outcome uncertain; do not retry automatically";
    let answer = json!({"ok": false, "error": uncertain, "delivery": "uncertain"});
    let line = identity_fill("tel", "");
    let shown = send(&identities(), std::slice::from_ref(&answer), &line);
    assert_eq!((shown.status, shown.answer()), (1, answer.clone()));
    withholds(&identities(), with(&answer, json!({"delivery": "not-started"})), &line, "");
}

#[test]
fn an_android_device_takes_an_identity_without_a_browser_profile() {
    let capabilities = with(
        &identities(),
        json!({"identity_browser_configured": false, "android_devices_configured": true,
               "android_fill_modes": ["identity"]}),
    );
    let receipt = json!({"ok": true, "filled": "tel", "identity_delivery": ANDROID});
    shows(&capabilities, &receipt, &identity_fill("tel", ""));
}

#[test]
fn a_used_up_fill_budget_is_shown() {
    let card = format!("fill-card {ENTRY} --target {TARGET} --field cc-number");
    for (capabilities, line) in [(identities(), identity_fill("tel", "")), (cards(), card)] {
        for error in akdbx::fill_approvals::REFUSALS {
            let refusal = json!({"ok": false, "error": error});
            let shown = send(&capabilities, std::slice::from_ref(&refusal), &line);
            assert_eq!((shown.status, shown.answer()), (1, refusal), "{}", shown.error);
        }
        // Another text of this kind could hold anything.
        withholds(
            &capabilities,
            json!({"ok": false, "error": "fill budget reached: 482913"}),
            &line,
            "482913",
        );
    }
}

// ----- codes from texts -----

fn texts() -> Value {
    json!({"sms_protocol": 1, "locked": false, "code_browser_configured": true})
}

const CODE_TOP: &str = "https://login.test/u/mfa";

fn code_pin(options: &str) -> String {
    format!(
        "pin-code-target --page-id 0a1b2c3d.5 --frame-id DOC --top-url {CODE_TOP} --frame-url {CODE_TOP} --selector \
         #otp{options}"
    )
}

#[test]
fn an_old_broker_gets_no_sms_request() {
    refuses(&json!({}), "sms-sources", "SMS protocol 1");
}

#[test]
fn only_a_capable_broker_is_asked_why_no_text_came() {
    let capable = with(&texts(), json!({"sms_wait_diagnostics": true}));
    let plain = json!({"ok": true, "messages": []});
    let found = with(&plain, json!({"last_request": "none-observed"}));
    let since = "sms-wait --source iphone --since 100";
    for line in [since, "sms-wait --source iphone --recent 60"] {
        assert_eq!(shows(&capable, &found, line)["diagnostics"], true, "{line}");
    }
    let empty = with(&plain, json!({"last_request": "empty"}));
    for (capabilities, line) in
        [(&texts(), since), (&capable, "sms-wait --source iphone"), (&capable, "sms-wait --since 100")]
    {
        assert!(shows(capabilities, &plain, line).get("diagnostics").is_none(), "{line}");
        withholds(capabilities, empty.clone(), line, "");
    }
    for extra in [
        json!({"last_request": "private 482913"}),
        json!({"last_request": ["482913"]}),
        json!({"last_request": "empty", "body": "private 482913"}),
    ] {
        withholds(&capable, with(&plain, extra), since, "482913");
    }
}

#[test]
fn a_message_is_shown_only_without_its_code() {
    let message = json!({"id": ID, "source": "iphone", "sender": "Google", "preview": "G-•••• is your code",
                         "code_length": 6, "received_at": "2026-11-23T10:00:00Z", "age_seconds": 3});
    let request =
        shows(&texts(), &json!({"ok": true, "messages": [message]}), "sms-wait --recent 60 --timeout 30");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
    assert!(request["timeout"] == 30 && (now - 60.0 - request["since"].as_f64().unwrap()).abs() < 5.0);
    let leaked = with(&message, json!({"preview": "G-482913 is your code"}));
    withholds(&texts(), json!({"ok": true, "messages": [leaked]}), "sms-wait", "482913");
    let fill = format!("fill-sms-code {ID} --target {TARGET}");
    withholds(&texts(), json!({"ok": true, "filled": "one-time-code", "code": "482913"}), &fill, "482913");
    shows(&texts(), &json!({"ok": true, "filled": "one-time-code", "code_delivery": EXTENSION}), &fill);
}

fn extension() -> Value {
    with(
        &texts(),
        json!({"extension_protocol": 1, "extension_delivery": EXTENSION, "extension_code_protocol": 1,
               "extension_code_min_version": "0.13.0", "default_fill_route": "cdp",
               "extension_browsers": [browser(true, "0.13.0.7", "current")]}),
    )
}

fn browser(paired: bool, version: &str, status: &str) -> Value {
    json!({"browser": "chrome", "paired": paired, "version": version, "version_status": status})
}

#[test]
fn a_code_pin_goes_through_the_extension_only_when_both_sides_can() {
    let receipt = json!({"ok": true, "field": "one-time-code", "target": TARGET, "expires_in": 30,
                         "code_delivery": EXTENSION});
    let cdp = with(&receipt, json!({"code_delivery": "cdp-code-element-v1"}));
    let line = code_pin(" --route extension");
    assert_eq!(shows(&extension(), &receipt, &line)["route"], "extension");
    let current = browser(true, "0.13.0.7", "current");
    // One paired browser with the current extension is enough.
    let two = json!({"extension_browsers": [browser(true, "0.13.0.7", "mismatch"), current]});
    shows(&with(&extension(), two), &receipt, &line);
    // The broker applies its own default route.
    let default = json!({"default_fill_route": "extension"});
    assert!(shows(&with(&extension(), default.clone()), &receipt, &code_pin("")).get("route").is_none());
    withholds(&extension(), cdp.clone(), &line, TARGET);

    let stale = "runs a stale build or another build than this broker";
    let missing = "no paired akdbx fill extension 0.13.0 or newer";
    for (browsers, error) in [
        (json!([browser(true, "0.12.0.3", "current")]), missing),
        (json!([browser(false, "0.13.0.7", "current")]), missing),
        (json!([]), missing),
        (json!([browser(true, "0.13.0.7", "mismatch")]), stale),
        (json!([browser(true, "0.13.0.7", "stale")]), stale),
    ] {
        refuses(&with(&extension(), json!({"extension_browsers": browsers})), &line, error);
    }
    let old = with(&texts(), json!({"extension_protocol": 1, "extension_delivery": EXTENSION}));
    refuses(&old, &line, "broker lacks extension code protocol 1");
    let slot = code_pin(" --route extension --browser-slot slot2");
    refuses(&extension(), &slot, "browser slot applies only to the cdp route");

    // A broker without pins through the extension takes them over CDP, whatever its default route is.
    assert!(shows(&with(&texts(), default.clone()), &cdp, &code_pin("")).get("route").is_none());
    assert_eq!(shows(&extension(), &cdp, &code_pin(" --route cdp"))["route"], "cdp");
    let no_profile = with(&with(&extension(), default), json!({"code_browser_configured": false}));
    refuses(&no_profile, &code_pin(" --route cdp"), "no browser profile for code fills");
    shows(&no_profile, &receipt, &code_pin(""));
}

#[test]
fn a_code_goes_to_an_android_device_when_there_is_no_desktop_route() {
    let line = format!("fill-sms-code {ID} --target {TARGET} --target-url {CODE_TOP}");
    let none = with(&json!({"sms_protocol": 1, "locked": false}), json!({"sms_fill_routes": []}));
    let device = |configured: bool, modes: Value| {
        with(&none, json!({"android_devices_configured": configured, "android_fill_modes": modes}))
    };
    let receipt = json!({"ok": true, "filled": "one-time-code", "target_delivery": ANDROID});
    shows(&device(true, json!(["login", "sms"])), &receipt, &line);
    for capabilities in [device(false, json!(["login", "sms"])), device(true, json!(["login"])), none] {
        refuses(&capabilities, &line, "no SMS fill route");
    }
}

#[test]
fn a_wait_for_any_text_needs_a_source_and_a_broker_that_can() {
    let folder = folder();
    let callback = folder.path().join("callback");
    std::fs::write(&callback, "https://hooks.test/private\n").unwrap();
    std::fs::set_permissions(&callback, PermissionsExt::from_mode(0o600)).unwrap();
    let end = format!("--any-text --webhook-url-file {}", callback.display());
    let with_source = format!("subscribe-sms --source iphone {end}");
    let old = with(&texts(), json!({"sms_notifications_supported": true, "sms_notifications_protocol": 1}));
    let able = with(&old, json!({"sms_notifications_any_text": true}));
    refuses(&old, &with_source, "subscription request not sent");
    refuses(&able, &format!("subscribe-sms {end}"), "subscription request not sent");
    let receipt = json!({"ok": true, "subscription_id": ID, "state": "subscribed", "attempts": 0,
                         "source": "iphone", "message_id": null, "any_text": true, "result": null,
                         "expires_in": null});
    let request = shows(&able, &receipt, &with_source);
    assert!(request["any_text"] == true && request["source"] == "iphone" && request.get("since").is_none());
    assert_eq!(request["webhook_url"], "https://hooks.test/private");
    withholds(&able, with(&receipt, json!({"result": "482913"})), &with_source, "482913");
    let mut plain = receipt.clone();
    for name in ["any_text", "result"] {
        plain.as_object_mut().unwrap().shift_remove(name);
    }
    withholds(&able, plain.clone(), &with_source, "");
    let codes = with_source.replace("--any-text ", "");
    shows(&able, &plain, &codes);
    withholds(&able, receipt, &codes, "");
    withholds(&able, with(&plain, json!({"message_id": "482913"})), &codes, "482913");
}

// ----- Android -----

fn android() -> Value {
    json!({"android_fill_protocol": 1, "android_fill_delivery": ANDROID})
}

fn android_pin(options: &str) -> String {
    format!("android pin --device phone --mode {options}")
}

#[test]
fn a_page_of_a_web_view_needs_a_broker_that_can_choose_it() {
    let (page, pages) = ("a".repeat(16), with(&android(), json!({"android_webview_pages": 1})));
    let pin = android_pin(&format!("username --field #u --page {page}"));
    let inspect = format!("android inspect --device phone --page {page}");
    for version in [json!(0), json!(2), json!(true), json!("yes"), Value::Null] {
        let other = with(&android(), json!({"android_webview_pages": version}));
        refuses(&other, &pin, "0.86.2");
        refuses(&other, &inspect, "0.86.2");
    }
    refuses(&android(), &pin, "0.86.2");
    refuses(&pages, &pin.replace(&page, "NOTHEX16CHARSXXX"), "--page is a page value");
    let pinned = json!({"ok": true, "target": TARGET, "expires_in": 30, "android_delivery": WEBVIEW,
                        "mode": "username", "origin": "https://login.test", "site_source": "webview",
                        "package": "com.example.app", "app_proof": "approval", "site_note": "approved by the user"});
    assert_eq!(shows(&pages, &pinned, &pin)["page"], page.as_str());
    withholds(&pages, with(&pinned, json!({"site_source": "chrome"})), &pin, "");
    let one = json!({"ok": true, "device": "phone", "app": {}, "speak_password": false,
                     "site": {"origin": "https://login.test"}, "fields": [{"field": "#u", "kind": "app"}]});
    assert_eq!(shows(&pages, &one, &inspect)["page"], page.as_str());
}

#[test]
fn an_inspection_lists_several_pages_without_their_fields() {
    let page = |name: &str| json!({"page": name.repeat(16), "origin": "https://login.test"});
    let answer = json!({"ok": true, "device": "phone", "app": {}, "speak_password": false, "site": null,
                        "site_note": "several pages", "pages": [page("a"), page("b")]});
    let line = "android inspect --device phone";
    shows(&android(), &answer, line);
    for bad in [
        json!({"page": "nothex", "origin": "x"}),
        json!({"page": "a".repeat(16)}),
        with(&page("a"), json!({"fields": []})),
    ] {
        withholds(&android(), with(&answer, json!({"pages": [bad]})), line, "");
    }
}

#[test]
fn an_inspection_shows_no_address_of_a_page() {
    let safe = json!({"ok": true, "device": "phone", "site": {"origin": "https://site.test"}, "fields": []});
    let whole = with(&safe, json!({"page_url": "https://site.test/reset?token=private"}));
    let shown = send(&android(), &[whole], "android inspect --device phone");
    assert_eq!((shown.status, shown.answer(), shown.error.as_str()), (0, safe, ""));
}

#[test]
fn an_android_fill_prints_only_its_receipt() {
    let fill = format!("android fill {ENTRY} --target {TARGET} --mode password");
    let receipt = json!({"ok": true, "filled": "password", "target_delivery": ANDROID});
    let request = shows(&android(), &receipt, &fill);
    let names: Vec<&String> = request.as_object().unwrap().keys().collect();
    assert_eq!(names, ["action", "handle", "target", "target_protocol", "start_deadline", "mode"]);
    let totp = format!("android fill-totp {ENTRY} --target {TARGET}");
    let leak = json!({"ok": true, "filled": "totp", "target_delivery": ANDROID, "code": "123456"});
    withholds(&android(), leak, &totp, "123456");
    // A refusal before the fill says so.
    let refusal = json!({"ok": false, "error": "unknown or expired handle; search again"});
    let refused = send(&android(), std::slice::from_ref(&refusal), &fill);
    assert_eq!((refused.status, refused.answer(), refused.error.as_str()), (1, refusal, ""));

    let pending = format!("{totp} --pending");
    refuses(&android(), &pending, "broker lacks pending Android authenticator delivery");
    let receipt = json!({"ok": true, "filled": "totp", "target_delivery": ANDROID});
    let able = with(&android(), json!({"android_pending_totp": true}));
    assert_eq!(shows(&able, &receipt, &pending)["pending"], true);

    let google =
        json!({"ok": true, "filled": ["email"], "stopped_at": "password", "target_delivery": ANDROID});
    let request =
        shows(&android(), &google, &format!("android google-sign-in {ENTRY} --device phone --code"));
    let names: Vec<&String> = request.as_object().unwrap().keys().collect();
    assert_eq!(names, ["action", "android_protocol", "device", "handle", "code", "start_deadline"]);
    assert_eq!(request["code"], true);
}

#[test]
fn an_android_pin_needs_the_options_of_its_mode() {
    refuses(&android(), &android_pin("login --field 1"), "--username-field is required in login mode");
    refuses(
        &android(),
        &android_pin("password --field 1 --username-field 2"),
        "--username-field is required",
    );
    let pinned = json!({"ok": true, "target": TARGET, "expires_in": 30, "android_delivery": ANDROID,
                        "mode": "password", "origin": "https://accounts.google.com",
                        "site_source": "google-sign-in", "package": "com.google.android.gms"});
    let request = shows(&android(), &pinned, &android_pin("password --field 1"));
    let expected = json!({"action": "android-pin", "android_protocol": 1, "device": "phone", "mode": "password",
                          "field": "1"});
    assert_eq!(request, expected);
}

#[test]
fn a_detail_that_android_does_not_take_starts_no_device() {
    let managed = json!({"android_managed_devices": {"phone": {"unit": "phone"}}});
    let line = |purpose: &str| android_pin(&format!("identity --field #f --purpose {purpose}"));
    for extra in [json!({}), json!({"identity_tel_national_protocol": true})] {
        refuses(
            &with(&with(&android(), managed.clone()), extra),
            &line("tel-national"),
            "lacks tel-national",
        );
    }
    for purpose in ["bday", "bday-day", "bday-month", "bday-year"] {
        refuses(&with(&android(), managed.clone()), &line(purpose), "desktop browser");
    }
}

#[test]
fn a_managed_device_of_another_configuration_gets_no_request() {
    let managed = |locked: bool| {
        let devices = json!({"phone": {"unit": "akdbx-android-other", "state": "asleep"}});
        with(&android(), json!({"locked": locked, "android_managed_devices": devices}))
    };
    let line = format!("android google-sign-in {ENTRY} --device phone");
    refuses(&managed(false), &line, "use the broker host and its AKDBX_ANDROID_DEVICES file");
    refuses(&managed(true), "android inspect --device phone", "use the broker host");
    // A locked broker refuses anyway, so the device stays asleep.
    let locked = json!({"ok": false, "error": "vault locked"});
    let shown = send(&managed(true), std::slice::from_ref(&locked), &line);
    assert_eq!((shown.status, shown.answer(), shown.requests.len()), (1, locked, 1));
}

#[test]
fn an_app_approval_names_one_app_and_one_login() {
    let line = format!("android approve-app {ENTRY} --device phone");
    refuses(&android(), &line, "require broker 0.64.0 or newer");
    let able = with(&android(), json!({"android_app_approval_protocol": 1}));
    let receipt = json!({"ok": true, "state": "pending", "write_handle": TARGET,
                         "private_url": format!("https://unlock.test/app?token={}", "A".repeat(43)),
                         "expires_in": 900, "expires_at": "2026-12-01T00:15:00Z",
                         "metadata": {"title": "Site", "username": "me", "url": "https://site.test", "group": "Web"},
                         "app": {"package": "com.example.app", "signer": "AB".repeat(32)}});
    let request = shows(&able, &receipt, &line);
    assert_eq!(request["action"], "android-request-app-approval");
    for bad in [
        json!({"private_url": "https://unlock.test/app?token=short"}),
        json!({"private_url": format!("https://unlock.test/other?token={}", "A".repeat(43))}),
        json!({"app": {"package": "com.example.app", "signer": "ab".repeat(32)}}),
        json!({"password": "private"}),
    ] {
        withholds(&able, with(&receipt, bad), &line, "private\"");
    }
}

fn pairing_url() -> String {
    format!("https://unlock.test/android/pair?token={}", "A".repeat(43))
}

#[test]
fn a_phone_pairs_with_the_options_that_the_user_chose() {
    let device = "1234abcd".repeat(4);
    for (command, options, register, passwords) in [
        ("pair", "", true, true),
        ("pair", " --register --passwords", true, true),
        ("pair", " --no-register", false, true),
        ("pair", " --no-passwords", true, false),
        ("pair", " --no-register --no-passwords", false, false),
        ("unpair", "", false, false),
    ] {
        let answer =
            json!({"ok": true, "device": device, "pairing_url": pairing_url(), "password": "ignored"});
        let paired = send(&json!({}), &[answer], &format!("android {command} {device}{options}"));
        let mut expected = json!({"ok": true, "device": device});
        if command == "pair" {
            expected["pairing_url"] = pairing_url().into();
        }
        assert_eq!((paired.status, paired.answer()), (0, expected));
        let request = json!({"action": format!("android-{command}"), "device": device, "register": register,
                             "passwords": passwords});
        assert_eq!(paired.requests, [request]);
    }
}

#[test]
fn a_short_code_must_belong_to_the_device_of_the_answer() {
    let device = "0123456789abcdef".repeat(2);
    let answer = json!({"ok": true, "device": device, "code": "AETW-L36K", "pairing_url": pairing_url()});
    let words = ["android", "pair", "aetw l36k"];
    let paired = run(json!({}), std::slice::from_ref(&answer), &words);
    assert_eq!((paired.status, paired.answer()), (0, answer.clone()));
    assert_eq!(paired.requests[0]["device"], "AETW-L36K");
    for bad in [
        json!({"code": "AAAA-AAAA"}),
        json!({"device": "AETW-L36K"}),
        json!({"device": "f".repeat(32)}),
        json!({"device": null}),
    ] {
        let refused = run(json!({}), &[with(&answer, bad)], &words);
        assert!(
            refused.status == 1 && refused.output.contains("pairing request failed"),
            "{}",
            refused.output
        );
    }
    let old = json!({"ok": false, "error": "use the 32 hexadecimal digits shown by AKDBX"});
    assert!(run(json!({}), &[old], &words).output.contains("update akdbx on the broker"));
    for typo in ["AETW-L36", "AETW-L361", "0123"] {
        refuses(&json!({}), &format!("android pair {typo}"), "such as ABCD-EFGH");
    }
}

#[test]
fn a_broker_must_confirm_the_limits_of_a_phone() {
    let device = "1234abcd".repeat(4);
    let line = format!("android pair {device} --site https://Shop.test/ --group /Web/Shops/");
    let old = json!({"ok": true, "device": device, "pairing_url": pairing_url()});
    let refused = send(&json!({}), std::slice::from_ref(&old), &line);
    assert!(refused.status == 1 && refused.output.contains("cannot limit a phone"), "{}", refused.output);
    let limits = json!({"sites": ["shop.test"], "groups": ["Web/Shops"]});
    let paired = send(&json!({}), &[with(&old, limits.clone())], &line);
    assert_eq!((paired.status, paired.answer()), (0, with(&old, limits)));
}

// ----- card processors and Namecheap -----

#[test]
fn a_processor_page_must_be_for_the_origin_that_was_asked_for() {
    let able = json!({"card_processor_approval_protocol": 1, "card_processor_submission_protocol": 1});
    let line = "processors approve --origin https://pay.processor.test --shop https://shop.test";
    refuses(&json!({}), line, "broker lacks the card processor lists");
    let receipt = json!({"ok": true, "state": "pending", "write_handle": TARGET, "expires_in": 300,
                         "expires_at": "2026-12-01T00:15:00Z",
                         "private_url": format!("https://unlock.test/processor?token={}", "A".repeat(43)),
                         "origin": "https://pay.processor.test", "shop": "https://shop.test"});
    let request = shows(&able, &receipt, line);
    assert_eq!(request["action"], "request-processor-approval");
    for bad in [
        json!({"origin": "https://other.test"}),
        json!({"private_url": format!("https://unlock.test/card?token={}", "A".repeat(43))}),
        json!({"private_url": format!("http://unlock.test/processor?token={}", "A".repeat(43))}),
        json!({"write_handle": "x"}),
        json!({"more": 1}),
    ] {
        withholds(&able, with(&receipt, bad), line, "");
    }
}

#[test]
fn a_pull_request_needs_a_signed_submission() {
    let line = format!("processors open-pr {TARGET}");
    let shown = send(&json!({}), &[json!({"ok": true, "state": "pending"})], &line);
    assert!(shown.status == 1 && shown.output.contains("no signed submission for this write handle"));
    let shown = send(&json!({}), &[json!({"ok": true, "submission_error": "the key is locked"})], &line);
    assert_eq!(shown.answer()["error"], "the key is locked");
    let shown = send(&json!({}), &[json!({"ok": true, "submission": {}})], &(line + " --repo owner/a/b"));
    assert_eq!(shown.answer()["error"], "invalid --repo");
}

#[test]
fn an_unexpected_namecheap_answer_is_not_shown() {
    let line =
        format!("namecheap-page --page-id 12345678.1 --frame-id {} --client-ip 192.0.2.1", "A".repeat(32));
    let answer = json!({"ok": true, "controls": {}, "secret": "unexpected"});
    let shown = run_with(&folder(), json!({}), &[answer], &words(&line), b"");
    assert_eq!(shown.status, 1);
    assert!(!(shown.output + &shown.error).contains("unexpected"));
}
