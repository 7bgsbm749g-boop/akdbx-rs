//! Fields of apps, and Google's account sign-in.

use super::*;
use zeroize::Zeroizing;

const SITE: &str = "https://example.com";

fn password(app_site: &str) -> Value {
    json!({"mode": "password", "field": "22", "app_site": app_site})
}

#[test]
fn an_app_takes_only_the_login_of_the_site_that_names_it() {
    let phone = Phone::app();
    let shown = phone.inspect(json!({})).unwrap();
    assert_eq!(shown["site"], Value::Null);
    assert!(shown["site_note"].as_str().unwrap().contains("give --app-site"));
    assert_eq!([&shown["fields"][0]["field"], &shown["fields"][1]["field"]], ["21", "22"]);
    assert!(phone.pin_refusal(json!({"mode": "password", "field": "22"})).contains("give --app-site"));
    assert!(phone.pin_refusal(password("http://example.com")).contains("exact HTTPS origin"));
    assert!(phone.pin_refusal(password("https://other.example")).contains("do not name this app"));

    let pinned = phone.pin(password(SITE)).unwrap();
    assert_eq!((&pinned["origin"], &pinned["site_source"]), (&json!(SITE), &json!("asset-links")));
    assert_eq!((&pinned["android_delivery"], &pinned["expires_in"]), (&json!(DELIVERY), &json!(30)));
    let pin = phone.take(&pinned);
    assert_eq!(pin.check_entry(&[origin("https://other.example/")], &[]), Err(AndroidMismatch));
    assert_eq!(pin.check_entry(&[origin(SITE)], &[]), Ok(()));
    // An approval of the app does not replace the site.
    assert_eq!(pin.check_entry(&[], &[(PACKAGE.into(), signer())]), Err(AndroidMismatch));
    assert!(phone.scene.lock().of("fill").is_empty());

    let pinned = phone.pin(password(SITE)).unwrap();
    phone.fill(&pinned, &[SECRET]).unwrap();
    let requests = phone.scene.lock().of("fill");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["boot_id"], BOOT);
    assert_eq!(requests[0]["context"], context(json!({})));
    assert_eq!(requests[0]["fields"], json!([{"expect": field("22", true, json!({})), "value": SECRET}]));
    // A pin is for one use.
    assert!(phone.targets.take(pinned["target"].as_str().unwrap()).unwrap().is_none());
}

#[test]
fn login_mode_fills_both_fields_in_order() {
    let phone = Phone::app();
    let request = json!({"mode": "login", "field": "22", "username_field": "21", "app_site": SITE});
    let pinned = phone.pin(request).unwrap();
    phone.fill(&pinned, &["synthetic-user", SECRET]).unwrap();
    let fields = phone.scene.lock().of("fill")[0]["fields"].clone();
    assert_eq!(
        (&fields[0]["expect"]["node_id"], &fields[0]["value"]),
        (&json!("21"), &json!("synthetic-user"))
    );
    assert_eq!((&fields[1]["expect"]["node_id"], &fields[1]["value"]), (&json!("22"), &json!(SECRET)));
}

#[test]
fn unsafe_or_wrong_targets_are_refused() {
    let phone = Phone::app();
    let refusal = |changes| phone.pin_refusal(with(password(SITE), changes));
    for (changes, text) in [
        (json!({"field": "21"}), "password value needs a password field"),
        (json!({"mode": "username"}), "not a password field"),
        (json!({"field": "99"}), "field not found"),
        (json!({"field": "#password", "app_site": null}), "field values from android inspect"),
        (json!({"mode": "login"}), "required in login mode"),
        (json!({"username_field": "21"}), "required in login mode"),
        (json!({"mode": "login", "username_field": "22"}), "field values from android inspect"),
        (json!({"mode": "login", "username_field": "#user"}), "field values from android inspect"),
        (json!({"mode": "other"}), "unsupported Android pin mode"),
        (json!({"mode": "read"}), "focused Chrome page field"),
        (json!({"purpose": "email"}), "--purpose requires"),
        (json!({"mode": "card"}), "--purpose"),
        (json!({"app_site": 1}), "invalid --app-site"),
        (json!({"page": "a".repeat(16)}), "app accessibility fields"),
        (json!({"page": "NOTHEX"}), "invalid --page"),
        (json!({"android_protocol": 2}), "invalid Android pin request"),
        (json!({"other": 1}), "invalid Android pin request"),
    ] {
        let shown = refusal(changes.clone());
        assert!(shown.contains(text), "{changes}: {shown}");
    }
    phone.scene.lock().context = context(json!({"speak_password": true}));
    assert!(refusal(json!({})).contains("speak_password 0"));
    phone.scene.lock().context = context(json!({}));
    for change in
        [json!({"visible": false}), json!({"enabled": false}), json!({"package": "com.example.other"})]
    {
        phone.scene.lock().fields = vec![field("22", true, change)];
        assert!(refusal(json!({})).contains("visible"));
    }
    // A web view shows no page address: the asset links name the app, not the page.
    phone.scene.lock().fields = web_fields();
    assert!(refusal(json!({})).contains("--app-site is for native app fields"));
    phone.scene.lock().fields = vec![field("22", true, json!({"web": true, "in_frame": true}))];
    assert!(refusal(json!({})).contains("inside a frame"));
}

#[test]
fn a_malformed_answer_of_the_helper_is_refused() {
    let phone = Phone::app();
    let refusal = || phone.pin_refusal(password(SITE));
    for change in [
        json!({"task_id": "12"}),
        json!({"sdk": true}),
        json!({"signers": []}),
        json!({"signers": [signer(), signer()]}),
        json!({"signer_lineage": ["CD".repeat(32)]}),
        json!({"signers": ["ab".repeat(32)], "signer_lineage": ["ab".repeat(32)]}),
        json!({"address_bar": 1}),
    ] {
        phone.scene.lock().context = context(change.clone());
        assert_eq!(refusal(), MALFORMED, "{change}");
    }
    phone.scene.lock().context = context(json!({}));
    for change in [json!({"bounds": [0, 0, 1]}), json!({"bounds": [0, 0, 1, 1.5]}), json!({"in_frame": 1})] {
        phone.scene.lock().fields = vec![field("22", true, change.clone())];
        assert_eq!(refusal(), MALFORMED, "{change}");
    }
    phone.scene.lock().answers.insert("context", json!({"ok": false, "error": "no window"}));
    assert_eq!(refusal(), "device refused: no window");
}

#[test]
fn a_debuggable_app_fills_like_any_other() {
    let phone = Phone::app();
    phone.scene.lock().context = context(json!({"debuggable": true}));
    assert_eq!(phone.inspect(json!({})).unwrap()["app"]["debuggable"], true);
    phone.fill(&phone.pin(password(SITE)).unwrap(), &[SECRET]).unwrap();
}

#[test]
fn a_fill_stops_before_any_value_when_something_changed() {
    let phone = Phone::app();
    let refused = |pinned: &Object, mode, values: &[&str], ready: bool| {
        let pin = phone.take(pinned);
        phone.targets.deliver(pin, mode, values, &Checks::ready(&|| ready)).unwrap_err().started
    };
    let pin = || phone.pin(password(SITE)).unwrap();
    assert!(!refused(&pin(), Mode::Username, &[SECRET], true));
    assert!(!refused(&pin(), Mode::Password, &["user", SECRET], true));
    assert!(!refused(&pin(), Mode::Password, &[SECRET], false));
    let restarted = pin();
    phone.scene.lock().boot = "another-boot".into();
    assert!(!refused(&restarted, Mode::Password, &[SECRET], true));
    phone.scene.lock().boot = BOOT.into();
    let speaking = pin();
    phone.scene.lock().context["speak_password"] = json!(true);
    assert!(!refused(&speaking, Mode::Password, &[SECRET], true));
    phone.scene.lock().context["speak_password"] = json!(false);
    // The pin ends while the device answers the first check.
    let slow = pin();
    let now = phone.now.clone();
    phone.scene.lock().before = Some(Box::new(move |_| *now.lock() += 31.0));
    assert!(!refused(&slow, Mode::Password, &[SECRET], true));
    phone.scene.lock().before = None;
    assert!(phone.scene.lock().of("fill").is_empty());
}

#[test]
fn a_failed_fill_says_whether_a_value_may_have_arrived() {
    for (answer, started) in [
        (json!({"ok": false, "error": "field changed since the pin"}), false),
        (json!({"ok": false, "error": "helper failed: RuntimeException"}), true),
        (json!({"ok": false}), true),
        (
            json!({"ok": true, "delivered": false, "results": [{"accepted": false, "confirmed": false}]}),
            false,
        ),
        (json!({"ok": true, "delivered": true, "results": [{"accepted": false}]}), true),
        // The field took the write but does not hold the value, as when a maximum length cut it.
        (json!({"ok": true, "delivered": true, "results": [{"accepted": true, "confirmed": false}]}), true),
        (json!({"ok": true, "delivered": true, "results": []}), true),
    ] {
        let phone = Phone::app();
        let pinned = phone.pin(password(SITE)).unwrap();
        phone.scene.lock().answers.insert("fill", answer.clone());
        assert_eq!(phone.fill(&pinned, &[SECRET]), Err(DeliveryError { started }), "{answer}");
        assert_eq!(phone.scene.lock().of("fill").len(), 1);
    }
}

#[test]
fn a_pin_ends_after_its_time_or_when_the_vault_locks() {
    let phone = Phone::app();
    let token = |pinned: &Object| pinned["target"].as_str().unwrap().to_owned();
    let old = token(&phone.pin(password(SITE)).unwrap());
    *phone.now.lock() += PIN_TTL;
    assert_eq!(phone.targets.take(&old).unwrap_err(), TargetError::Unavailable);
    let locked = token(&phone.pin(password(SITE)).unwrap());
    phone.targets.clear();
    assert!(phone.targets.take(&locked).unwrap().is_none());
    // The oldest pin makes room for a new one.
    let tokens: Vec<_> = (0..65).map(|_| token(&phone.pin(password(SITE)).unwrap())).collect();
    assert!(phone.targets.take(&tokens[0]).unwrap().is_none());
    assert!(phone.targets.take(&tokens[1]).unwrap().is_some());
}

// ----- a web view whose page cannot be read -----

#[test]
fn a_web_view_without_debugging_takes_only_a_login_that_approves_the_app() {
    let phone = Phone::new(context(json!({})), web_fields(), linked);
    let shown = phone.inspect(json!({})).unwrap();
    assert_eq!(shown["site"], json!({"origin": "androidapp://com.example.app", "source": "app-approval"}));
    let note = shown["site_note"].as_str().unwrap();
    assert!(note.contains("android_app_approvals") && note.contains("android approve-app"));

    let request = json!({"mode": "password", "field": "22"});
    let pinned = phone.pin(request.clone()).unwrap();
    assert_eq!(pinned["origin"], "androidapp://com.example.app");
    let approved = [(PACKAGE.to_owned(), signer())];
    let pin = phone.take(&pinned);
    assert_eq!(pin.check_entry(&[origin(SITE)], &[]), Err(AndroidMismatch));
    assert_eq!(pin.check_entry(&[], &approved), Ok(()));
    assert_eq!(pin.check_entry(&[], &[(PACKAGE.to_owned(), "CD".repeat(32))]), Err(AndroidMismatch));
    phone.targets.deliver(pin, Mode::Password, &[SECRET], &Checks::ready(&|| true)).unwrap();

    // Another app, or the same package with another certificate, is not approved.
    let other = "com.example.other";
    let key = "CD".repeat(32);
    for (scene, package) in [
        (context(json!({"package": other})), other),
        (context(json!({"signers": [key], "signer_lineage": [key]})), PACKAGE),
    ] {
        phone.scene.lock().context = scene;
        let web = json!({"web": true, "package": package});
        phone.scene.lock().fields = vec![field("22", true, web)];
        assert_eq!(
            phone.take(&phone.pin(request.clone()).unwrap()).check_entry(&[], &approved),
            Err(AndroidMismatch)
        );
    }
}

#[test]
fn a_web_view_takes_only_sign_in_values() {
    let phone = Phone::new(context(json!({})), web_fields(), linked);
    for request in [
        json!({"mode": "card", "purpose": "cc-number"}),
        json!({"mode": "identity", "purpose": "email"}),
        json!({"mode": "sms"}),
    ] {
        let refusal = phone.pin_refusal(with(request, json!({"field": "21"})));
        assert!(refusal.contains("only login, username, password and totp"));
    }
}

// ----- Google's account sign-in -----

fn google_fields() -> Vec<Value> {
    let google = || json!({"web": true, "package": GMS_PACKAGE});
    vec![field("11", false, google()), field("12", true, google())]
}

#[test]
fn the_google_sign_in_window_takes_only_an_email_pin() {
    let phone = Phone::new(google_sign_in(json!({})), google_fields(), linked);
    let shown = phone.inspect(json!({})).unwrap();
    assert_eq!(shown["site"], json!({"origin": "https://accounts.google.com", "source": "google-sign-in"}));
    assert!(shown["site_note"].as_str().unwrap().contains("google-sign-in"));
    for request in [
        json!({"mode": "password", "field": "12"}),
        json!({"mode": "totp", "field": "11"}),
        json!({"mode": "login", "field": "12", "username_field": "11"}),
    ] {
        assert!(phone.pin_refusal(request).contains("android google-sign-in"));
    }
    let pinned = phone.pin(json!({"mode": "username", "field": "11"})).unwrap();
    let pin = phone.take(&pinned);
    assert_eq!(pin.check_entry(&[google_sign_in_origin()], &[]), Ok(()));
    phone.targets.deliver(pin, Mode::Username, &["synthetic@gmail.com"], &Checks::ready(&|| true)).unwrap();
}

fn sign_in(
    phone: &Phone,
    code: Option<CodeSource<'_>>,
    ready: bool,
) -> std::result::Result<Object, SignInError> {
    let request = object(json!({"device": "phone"}));
    let values = SignIn { email: "synthetic@gmail.com", password: SECRET, code };
    phone.targets.google_sign_in(&request, values, &|| ready)
}

#[test]
fn a_google_sign_in_runs_once_and_gets_the_code_on_request() {
    let phone = Phone::new(google_sign_in(json!({})), google_fields(), linked);
    let receipt = sign_in(&phone, None, true).unwrap();
    let expected = json!({"ok": true, "filled": ["email", "password"], "target_delivery": DELIVERY});
    assert_eq!(Value::Object(receipt), expected);
    let runs = phone.scene.lock().of("google_sign_in");
    let expected = json!([{"op": "google_sign_in", "boot_id": BOOT, "email": "synthetic@gmail.com",
                           "password": SECRET}]);
    assert_eq!(json!(runs), expected);

    let receipt = sign_in(&phone, Some(&|| Some(Zeroizing::new("123456".to_owned()))), true).unwrap();
    assert_eq!(receipt["filled"], json!(["email", "password", "code"]));
    let run = phone.scene.lock().of("google_sign_in").pop().unwrap();
    assert_eq!(run["code"], true);
    assert_eq!(phone.scene.lock().codes, ["123456"]);
    // Without a code, the outcome of the run is not known.
    let failed = sign_in(&phone, Some(&|| None), true);
    assert_eq!(failed, Err(SignInError::Delivery(DeliveryError { started: true })));
}

#[test]
fn a_google_sign_in_that_does_not_start_sends_no_value() {
    let not_started = Err(SignInError::Delivery(DeliveryError { started: false }));
    let phone = Phone::new(google_sign_in(json!({})), google_fields(), linked);
    assert_eq!(sign_in(&phone, None, false), not_started);
    phone.scene.lock().answers.insert("context", json!({"ok": false, "error": "no window"}));
    assert_eq!(sign_in(&phone, None, true), not_started);
    phone.scene.lock().answers.clear();
    phone.scene.lock().context = google_sign_in(json!({"speak_password": true}));
    assert_eq!(sign_in(&phone, None, true), Err(SignInError::Android(SPEAK_PASSWORD_REFUSAL.into())));
    assert!(phone.scene.lock().of("google_sign_in").is_empty());
}

#[test]
fn a_google_sign_in_says_where_it_stopped() {
    let stopped = |answer: Value| {
        let phone = Phone::new(google_sign_in(json!({})), google_fields(), linked);
        phone.scene.lock().answers.insert("google_sign_in", answer);
        sign_in(&phone, None, true)
    };
    let receipt = stopped(json!({"ok": true, "steps": ["email"], "stopped_at": "password"})).unwrap();
    let expected =
        json!({"ok": true, "filled": ["email"], "target_delivery": DELIVERY, "stopped_at": "password"});
    assert_eq!(Value::Object(receipt), expected);
    for (answer, started) in [
        (json!({"ok": true, "steps": ["email"], "stopped_at": "password", "uncertain": true}), true),
        (json!({"ok": true, "steps": ["email", "code"]}), true),
        (json!({"ok": true, "steps": ["email"], "stopped_at": "other"}), true),
        (json!({"ok": true}), true),
        (json!({"ok": false, "error": "Google sign-in screen changed"}), false),
        (json!({"ok": false, "error": "helper failed: IllegalStateException"}), true),
    ] {
        assert_eq!(stopped(answer), Err(SignInError::Delivery(DeliveryError { started })));
    }
}
