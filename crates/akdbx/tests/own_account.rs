//! A broker in its own account, which serves another user. The served user is one setting of the whole process, so
//! these tests have a process of their own. No socket of this test's user belongs to the served one.
#![cfg(unix)]

use akdbx::broker::{Broker, Settings};
use akdbx::browser_card::BrowserCards;
use akdbx::browser_code::BrowserCodes;
use akdbx::browser_identity::BrowserIdentities;
use akdbx::browser_password::BrowserPasswords;
use akdbx::browser_password::endpoint::{LiveBrowser, Profile};
use akdbx::browser_slots::{self, BrowserSlots, PinError, SlotError};
use akdbx::clock::Clock;
use akdbx::devtools_handoff::{self as handoff, PassedDevTools, Profiles};
use akdbx::field_targets::{FieldTargets, PinContext};
use akdbx::json::{Object, Value, json};
use akdbx::page_shape;
use akdbx::runtime::{own_uid, set_client_uid};
use akdbx::target_error::{self, TargetError};
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const URL: &str = "https://example.com/login";
const DEVTOOLS: &str = "/devtools/browser/synthetic";
const MISSING: &str = if cfg!(target_os = "macos") { handoff::MACOS_MISSING } else { handoff::MISSING };

fn serve_another_user() {
    set_client_uid(Some(own_uid() + 1000)).unwrap();
}

fn object(value: Value) -> Object {
    value.as_object().unwrap().clone()
}

fn missing() -> Result<Value, PinError> {
    Err(PinError::Slot(SlotError(MISSING.into())))
}

/// A connection of this test's user, and the server's end of it.
fn passed() -> (Arc<dyn LiveBrowser>, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    (Arc::new(PassedDevTools::new(client.into(), DEVTOOLS.into())), listener.accept().unwrap().0)
}

fn got_nothing(mut server: TcpStream) -> bool {
    server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    matches!(server.read(&mut [0]), Ok(0))
}

/// The pin of each kind and a page shape, with the profile and slots of the broker.
fn answers(
    profile: Option<Profile>,
    slots: Option<BrowserSlots>,
    slot: Option<&str>,
    connect: impl Fn() -> Option<Arc<dyn LiveBrowser>>,
) -> Vec<Result<Value, PinError>> {
    let request = |action: &str, protocol: &str, field: &str| {
        let mut request = json!({"action": action, protocol: 1, "page_id": "page", "frame_id": "frame",
                                 "top_url": URL, "frame_url": URL, "selector": "#field", "field": field});
        if let Some(slot) = slot {
            request["browser_slot"] = json!(slot);
        }
        object(request)
    };
    let clock = Clock::monotonic;
    let context = || PinContext { approved: &Vec::new, passed: connect() };
    let cards = BrowserCards::new(profile.clone(), slots.clone(), clock());
    let identities = BrowserIdentities::new(profile.clone(), slots.clone(), clock());
    let codes = BrowserCodes::new(profile.clone(), slots.clone(), clock());
    let passwords = BrowserPasswords::new(profile, slots, clock());
    let mut password = json!({"action": "pin-password-target", "password_protocol": 1, "page_id": "page",
                              "frame_id": "frame", "top_url": URL, "selector": "#field", "mode": "password"});
    if let Some(slot) = slot {
        password["browser_slot"] = json!(slot);
    }
    let mut shape = request("capture-page-shape", "shape_protocol", "cc-number");
    shape.insert("kind".into(), json!("card"));
    vec![
        cards.pin(&request("pin-card-target", "card_protocol", "cc-number"), context()),
        identities.pin(&request("pin-identity-target", "identity_protocol", "tel"), context()),
        codes.pin(&request("pin-code-target", "code_protocol", "one-time-code"), context()),
        passwords.pin(&object(password), connect()),
        page_shape::capture(&cards.shape_source(&Vec::new), &shape, connect()),
    ]
}

#[test]
fn a_pin_without_a_connection_names_what_is_missing() {
    serve_another_user();
    let profile = Some(Profile::Folder("/nonexistent/profile".into()));
    assert_eq!(answers(profile.clone(), None, None, || None), vec![missing(); 5]);
    // This account cannot read the slots, so it checks only the name.
    let slots = BrowserSlots::new(Path::new("/nonexistent/slots")).unwrap();
    assert_eq!(answers(None, Some(slots.clone()), Some("slot3"), || None), vec![missing(); 5]);
    for answer in answers(None, Some(slots), Some("../slot3"), || None) {
        let error = SlotError("browser slot invalid: use a slot name such as slot1".into());
        assert_eq!(answer, Err(PinError::Slot(error)));
    }
    assert!(browser_slots::valid_message(MISSING));
}

#[test]
fn a_browser_of_another_user_gets_no_byte() {
    serve_another_user();
    let servers = std::sync::Mutex::new(Vec::new());
    let connect = || {
        let (passed, server) = passed();
        servers.lock().unwrap().push(server);
        Some(passed)
    };
    let slots = BrowserSlots::new(Path::new("/nonexistent/slots")).unwrap();
    let mut found = answers(Some(Profile::Folder("/nonexistent/profile".into())), None, None, connect);
    found.extend(answers(None, Some(slots), Some("slot3"), connect));
    assert_eq!(found, vec![Err(PinError::Target(TargetError::Unavailable)); 10]);
    let servers = servers.into_inner().unwrap();
    assert_eq!(servers.len(), 10);
    assert!(servers.into_iter().all(got_nothing));
}

#[test]
fn only_the_served_user_passes_a_socket() {
    serve_another_user();
    assert!(handoff::accepts_from(own_uid() + 1000));
    assert!(!handoff::accepts_from(own_uid()) && !handoff::accepts_from(0));
}

#[test]
fn routes_to_the_desktop_refuse() {
    serve_another_user();
    let (window, native, android) =
        (handoff::WINDOW_REFUSAL, handoff::NATIVE_REFUSAL, handoff::ANDROID_REFUSAL);
    for (action, error, delivery) in [
        ("pin-target", window, true),
        ("list-native-fields", native, true),
        ("pin-native-target", native, true),
        ("android-google-sign-in", android, true),
        ("android-devices", android, false),
        ("android-inspect", android, false),
        ("android-pin", android, false),
        ("android-request-app-approval", android, false),
    ] {
        let mut expected = json!({"ok": false, "error": error});
        if delivery {
            expected["delivery"] = json!("not-started");
        }
        assert_eq!(handoff::refusal(action), Some(expected), "{action}");
    }
    // The credential provider of Android does not use adb.
    for action in ["android-pair", "android-unpair", "pin-password-target", "fill", ""] {
        assert_eq!(handoff::refusal(action), None);
    }
}

#[test]
fn the_status_has_no_refused_route() {
    serve_another_user();
    let mut status = object(target_error::capabilities());
    status.extend(object(json!({
        "native_field_supported": true, "native_field_modes": ["password"], "android_fill_modes": ["username"],
        "android_webview_modes": ["totp"], "android_devices_configured": true, "android_managed_emulators": true,
        "android_generated_password": true, "android_pending_totp": true, "target_slot_protocol": 1,
        "sms_fill_routes": ["cdp", "extension", "native", "window"], "android_pair_protocol": 1})));
    let status = handoff::restrict(status);
    for name in ["native_field_modes", "target_fill_modes", "android_fill_modes", "android_webview_modes"] {
        assert_eq!(status[name], json!([]), "{name}");
    }
    for name in [
        "native_field_supported",
        "android_devices_configured",
        "android_managed_emulators",
        "android_generated_password",
        "android_pending_totp",
    ] {
        assert_eq!(status[name], false, "{name}");
    }
    assert!(!status.contains_key("target_slot_protocol"));
    assert_eq!(status["sms_fill_routes"], json!(["cdp", "extension"]));
    assert_eq!(status["android_pair_protocol"], 1);
}

#[test]
fn the_status_names_the_profile_of_each_request() {
    serve_another_user();
    let (password, card) = (PathBuf::from("/p/password"), PathBuf::from("relative/card"));
    let own = handoff::capabilities(&Profiles {
        password: Some(&password),
        card: Some(&card),
        identity: Some(&password),
        code: None,
    });
    let full = std::env::current_dir().unwrap().join("relative/card");
    assert_eq!(own["cdp_handoff_protocol"], 1);
    assert_eq!(own.contains_key("broker_own_account"), cfg!(target_os = "macos"));
    let expected = json!({"pin-password-target": "/p/password", "list-password-frames": "/p/password",
                          "pin-card-target": full, "capture-page-shape": full,
                          "pin-identity-target": "/p/password"});
    assert_eq!(own["cdp_handoff_profiles"], expected);
    let extension = if cfg!(target_os = "macos") { "extension" } else { "cdp" };
    assert_eq!(handoff::default_route("cdp", false), extension);
    assert_eq!(
        (handoff::default_route("cdp", true), handoff::default_route("extension", true)),
        ("cdp", "extension")
    );
}

#[test]
fn the_status_names_the_profile_of_each_pin() {
    serve_another_user();
    let start = |password: Option<&str>, card: Option<&str>| {
        let settings = Settings {
            password_browser_profile: password.map(PathBuf::from),
            card_browser_profile: card.map(PathBuf::from),
            ..Settings::default()
        };
        let broker = Broker::start(settings).unwrap();
        object(broker.dispatch(&object(json!({"action": "ping"})), None))
    };
    let status = start(Some("/profiles/password"), Some("/profiles/card"));
    assert_eq!(status["cdp_handoff_protocol"], 1);
    assert_eq!(status.get("broker_own_account").is_some(), cfg!(target_os = "macos"));
    let (password, card) = ("/profiles/password", "/profiles/card");
    let expected = json!({"pin-password-target": password, "list-password-frames": password,
        "pin-card-target": card, "capture-page-shape": card, "pin-identity-target": password,
        "pin-code-target": password});
    assert_eq!(status["cdp_handoff_profiles"], expected);
    let card_only = json!({"pin-card-target": card, "capture-page-shape": card, "pin-identity-target": card,
        "pin-code-target": card});
    assert_eq!(start(None, Some(card))["cdp_handoff_profiles"], card_only);
    assert_eq!(start(None, None)["cdp_handoff_profiles"], json!({}));
}
