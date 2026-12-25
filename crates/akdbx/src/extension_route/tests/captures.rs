//! Read pins, the sealed way back, and the keys of a connection.

use super::*;
use crate::broker_identity::{Identity, canonical_bytes};
use crate::site_url::https_origin;
use crate::target_error::TargetError;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};

const SECRET: &str = "sk_synthetic_ONLY_0123456789abcdef";
const QR: &str =
    "otpauth://totp/Synthetic:synthetic-key?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Synthetic";

fn tabs() -> [(i64, Vec<Document>); 1] {
    let same = frame("SAME", "https://keys.example.com/frame", "TOP");
    [(4, vec![page("TOP", SECRET_SITE), same, frame("EVIL", "https://evil.example.net/frame", "TOP")])]
}

/// A lab with a browser that shows a secret.
fn shown(secret: &str) -> (Lab, Browser) {
    let lab = Lab::empty();
    lab.add(|vault| login(vault, "Login", USERNAME, PASSWORD, SECRET_SITE));
    let browser = lab.attach(&tabs());
    browser.model().secret = Some(secret.to_owned());
    (lab, browser)
}

fn read_pin(lab: &Lab, browser: &Browser, document: &str, more: Value) -> Value {
    let read = json!({"selector": "#secret", "mode": "read", "capture_protocol": 1});
    lab.pin_password(browser, 4, document, SECRET_SITE, with(read, more))
}

/// Read a pin for a record of this origin.
fn read(lab: &Lab, pin: &Value, url: &str) -> Result<String, TargetError> {
    let taken = lab.hub().take(pin["target"].as_str().unwrap(), PinKind::Read)?;
    let taken = taken.ok_or(TargetError::Unavailable)?;
    let deadline = lab.bench.broker.clock.now() + 4.0;
    let value = lab.hub().read(&taken, &[https_origin(url).unwrap()], &|| true, deadline)?;
    Ok(value.to_string())
}

#[test]
fn a_read_pin_gives_the_text_once() {
    let (lab, browser) = shown(SECRET);
    let pin = read_pin(&lab, &browser, "TOP", json!({}));
    assert_eq!(pin, pinned(&pin));
    assert_eq!(read(&lab, &pin, SECRET_SITE).unwrap(), SECRET);
    assert!(read(&lab, &pin, SECRET_SITE).is_err());
    assert_eq!((browser.called("read"), browser.called("release")), (1, 1));
}

#[test]
fn a_read_pin_never_fills_and_a_fill_pin_never_reads() {
    let (lab, browser) = shown(SECRET);
    let pin = read_pin(&lab, &browser, "TOP", json!({}));
    assert_eq!(lab.fill("password", &pin)["ok"], false);
    let pin = lab.pin_password(&browser, 4, "TOP", SECRET_SITE, json!({}));
    assert!(read(&lab, &pin, SECRET_SITE).is_err());
    assert_eq!((browser.called("fill"), browser.called("read")), (0, 0));
    assert!(!browser.holds(&lab));
}

#[test]
fn a_reply_that_the_extension_did_not_seal_for_this_pin_is_refused() {
    for forgery in ["none", "other key", "other pin", "other facts", "plain value", "extra field"] {
        let (lab, browser) = shown(SECRET);
        let stranger = ExtensionKeys::new();
        let broker = *browser.channel.broker_public_key();
        let fake = Arc::downgrade(&browser.fake);
        browser.model().reply = Some(Box::new(move |op, payload| {
            if op != "read" {
                return None;
            }
            let mut facts = json!({"tab_id": payload["tab_id"], "document_id": payload["document_id"],
                                   "chain": payload["chain"], "pin_id": payload["pin_id"]});
            let mut context = format!("capture:{}", payload["pin_id"].as_str().unwrap());
            let own = fake.upgrade().unwrap();
            let mut keys = &own.keys;
            match forgery {
                "other key" => keys = &stranger,
                "other pin" => context = format!("capture:{}", "f".repeat(32)),
                "other facts" => facts["document_id"] = json!("ELSEWHERE"),
                "plain value" => {
                    let sealed = json!({"iv": "A".repeat(16), "data": "B".repeat(40)});
                    return Some(json!({"state": "read", "sealed": sealed, "value": SECRET}));
                }
                _ => {}
            }
            let value = json!({"value": SECRET, "facts": facts});
            let sealed = keys.seal(Some(built_version()), &broker, &value, &context);
            let mut reply = json!({"state": "read", "sealed": sealed});
            if forgery == "extra field" {
                reply["extra"] = json!(1);
            }
            Some(reply)
        }));
        let pin = read_pin(&lab, &browser, "TOP", json!({}));
        assert_eq!(read(&lab, &pin, SECRET_SITE).is_ok(), forgery == "none", "{forgery}");
    }
}

#[test]
fn a_value_that_the_broker_sealed_is_no_capture() {
    let lab = Lab::empty();
    let browser = lab.attach(&tabs());
    let context = format!("capture:{}", "a".repeat(32));
    let values = crate::json::SecretObject::new().text("value", SECRET);
    let sealed = browser.channel.seal(values, &json!({}), &context);
    assert!(browser.open(&sealed, &context).is_some());
    assert!(browser.channel.open(Some(&sealed), &context).is_none());
}

#[test]
fn a_read_pin_has_the_rules_of_the_debugging_route() {
    let (lab, browser) = shown(SECRET);
    // A selector that depends on the content could test the secret.
    for selector in ["input[value^=\"s\"]", "#secret:not(:empty)", "code:has(b)"] {
        assert_eq!(read_pin(&lab, &browser, "TOP", json!({"selector": selector})), failure(false));
    }
    for more in [
        json!({"password_purpose": "new-password"}),
        json!({"capture_protocol": 2}),
        json!({"read_kind": "text"}),
        json!({"read_kind": "QR"}),
        json!({"read_kind": true}),
        json!({"mode": "totp", "capture_protocol": null, "read_kind": "qr"}),
    ] {
        assert_eq!(read_pin(&lab, &browser, "TOP", more.clone()), failure(false), "{more}");
    }
    for (document, origin) in [("SAME", "https://keys.example.com"), ("EVIL", "https://evil.example.net")] {
        let more = json!({"frame_protocol": 1, "frame_origin": origin});
        assert_eq!(read_pin(&lab, &browser, document, more), failure(false));
    }
    assert!(browser.model().calls.is_empty());
    // A child frame shows itself only in the chain of the browser.
    assert_eq!(read_pin(&lab, &browser, "SAME", json!({})), failure(false));
    assert_eq!(browser.model().calls, ["pin", "release"]);
}

#[test]
fn a_page_of_another_origin_than_the_record_is_not_read() {
    let (lab, browser) = shown(SECRET);
    let pin = read_pin(&lab, &browser, "TOP", json!({}));
    assert!(read(&lab, &pin, "https://keys.example.com/").is_err());
    assert_eq!(browser.called("read"), 0);
}

#[test]
fn an_extension_without_captures_still_fills() {
    let (lab, _) = shown(SECRET);
    let old = lab.attach_as(As { version: Some("0.3.0"), ..As::default() }, &tabs());
    assert_eq!(read_pin(&lab, &old, "TOP", json!({})), failure(false));
    let child = json!({"frame_protocol": 1, "frame_origin": "https://keys.example.com"});
    assert_eq!(lab.pin_password(&old, 4, "SAME", SECRET_SITE, child), failure(false));
    assert!(old.model().calls.is_empty());
    // Its keys do not have the version, and a login of the top document needs nothing new.
    let pin = lab.pin_password(&old, 4, "TOP", SECRET_SITE, json!({}));
    assert_eq!(lab.fill("password", &pin)["ok"], true);
    assert_eq!(old.model().filled[0]["password"], PASSWORD);
}

#[test]
fn a_picture_needs_the_version_that_decodes_it_in_this_browser() {
    for (browser, version, known) in [
        ("helium", "0.13.0", false),
        ("firefox", "0.14.1", false),
        ("chrome", "0.14.0", true),
        ("firefox", built_version(), true),
    ] {
        let (lab, _) = shown(QR);
        let browser = lab.attach_as(As { browser, version: Some(version), ..As::default() }, &tabs());
        let text = read_pin(&lab, &browser, "TOP", json!({}));
        assert_eq!(text["ok"], true);
        assert_eq!(read_pin(&lab, &browser, "TOP", json!({"read_kind": "qr"}))["ok"], known);
        let model = browser.model();
        let specs: Vec<_> = model.pins.values().map(|pin| &pin["spec"]).collect();
        // The spec of a text pin stays as older extensions know it.
        assert_eq!(*specs[0], json!({"selector": "#secret", "frame_origin": null}));
        assert_eq!(specs.len(), if known { 2 } else { 1 });
        if known {
            let spec = json!({"selector": "#secret", "frame_origin": null, "read_kind": "qr"});
            assert_eq!(*specs[1], spec);
        }
    }
}

#[test]
fn a_picture_with_an_authenticator_key_is_only_for_its_own_capture() {
    let (lab, browser) = shown(QR);
    lab.bench.change(|vault| {
        let root = vault.root_group().unwrap();
        let web = root.subgroups(vault)[0];
        let entry =
            NewEntry { title: "QR", username: "synthetic-key", password: "synthetic", ..NewEntry::default() };
        vault.add_entry(web, NewEntry { url: Some(SECRET_SITE), ..entry });
    });
    let metadata = json!({"title": "QR", "username": "synthetic-key", "url": SECRET_SITE, "group": "Web"});
    let capture = |pin: &Value, more: Value| {
        let handle = lab.handle("search", "QR");
        let request = json!({"action": "capture-totp", "totp_capture_protocol": 1, "handle": handle,
                             "metadata": metadata, "target": pin["target"]});
        lab.ask(request, more)
    };
    let qr = json!({"read_kind": "qr"});
    let text = read_pin(&lab, &browser, "TOP", json!({}));
    assert_eq!(capture(&text, qr.clone())["ok"], false);
    let picture = read_pin(&lab, &browser, "TOP", qr.clone());
    assert_eq!(capture(&picture, json!({}))["ok"], false);
    assert_eq!(browser.called("read"), 0);
    let picture = read_pin(&lab, &browser, "TOP", qr.clone());
    let receipt = capture(&picture, qr);
    let expected = json!({"ok": true, "state": "pending", "totp_configured": false, "metadata": metadata,
                          "capture_delivery": CAPTURE_DELIVERY});
    assert_eq!(receipt, expected);
    assert_eq!(browser.called("read"), 1);
}

#[test]
fn a_child_frame_read_without_a_route_is_for_the_debugging_route() {
    let broker = crate::broker::Broker::start(crate::broker::Settings {
        fill_route: FillRoute::Extension,
        ..crate::broker::Settings::default()
    })
    .unwrap();
    let request = json!({"action": "pin-password-target", "password_protocol": 1, "page_id": "PAGE",
                         "frame_id": "SAME", "top_url": SECRET_SITE, "selector": "#secret", "mode": "read",
                         "capture_protocol": 1});
    let mut child = request.as_object().unwrap().clone();
    assert_eq!(broker.route(&mut child.clone()), Some(FillRoute::Extension));
    child.insert("frame_protocol".into(), json!(1));
    child.insert("frame_origin".into(), json!("https://keys.example.com"));
    assert_eq!(broker.route(&mut child), Some(FillRoute::Cdp));
}

#[test]
fn a_state_message_signs_the_keys_of_its_connection() {
    let lab = Lab::empty();
    let key = new_key();
    let point = key.public_key();
    let identity = Arc::new(Identity::new(key, "https://localhost:9443", 1, false).unwrap());
    lab.hub().set_identity(&lab.bench.broker, Some(identity.clone()));
    let state =
        |browser: &Browser| lab.hub().state_message(&lab.bench.broker, &browser.channel, Some("attached"));
    let (first, second) = (lab.attach(&tabs()), lab.attach(&tabs()));
    let message = state(&first);
    let statement = json!({"type": "akdbx-channel", "v": 1, "key_id": identity.key_id,
                           "broker_key": b64u(first.channel.broker_public_key()),
                           "extension_key": b64u(&first.fake.keys.public)});
    let signature = unb64u(message["channel_signature"].as_str().unwrap(), 64).unwrap();
    let signature = Signature::from_slice(&signature).unwrap();
    VerifyingKey::from(point).verify(&canonical_bytes(&statement), &signature).unwrap();
    // A host cannot use the signature again for a key of its own.
    assert_ne!(state(&second)["channel_signature"], message["channel_signature"]);
}

#[test]
fn a_version_that_the_extension_did_not_report_opens_nothing() {
    let lab = Lab::empty();
    let browser = lab.attach(&tabs());
    let context = format!("fill:{}", "a".repeat(32));
    let sealed = browser.channel.seal(crate::json::SecretObject::new(), &json!({}), &context);
    assert_eq!(browser.open(&sealed, &context), Some(json!({"values": {}, "facts": {}})));
    let broker = browser.channel.broker_public_key();
    for version in [None, Some("0.4.0")] {
        assert!(browser.fake.keys.open(version, broker, &sealed, &context).is_none());
    }
}

#[test]
fn the_controls_of_the_api_page_come_sealed_for_this_question() {
    let lab = Lab::empty();
    let browser = lab.attach(&tabs());
    let request = json!({"page_id": browser.page(4), "frame_id": "TOP", "top_url": SECRET_SITE,
                         "client_ip": "192.0.2.7"});
    let request = request.as_object().unwrap();
    for (forged, known) in [(false, true), (true, false)] {
        let broker = *browser.channel.broker_public_key();
        let fake = Arc::downgrade(&browser.fake);
        browser.model().reply = Some(Box::new(move |op, payload| {
            assert_eq!(op, "namecheap-page");
            let (own, version) = (fake.upgrade().unwrap(), Some(built_version()));
            let asked = own.keys.open(version, &broker, &payload["sealed"], "namecheap-page").unwrap();
            let mut facts = asked["facts"].clone();
            assert_eq!((&facts["client_ip"], asked["values"].clone()), (&json!("192.0.2.7"), json!({})));
            if forged {
                facts["nonce"] = json!("0".repeat(32));
            }
            let value = json!({"value": {"state": "synthetic"}, "facts": facts});
            Some(json!({"sealed": own.keys.seal(version, &broker, &value, "namecheap-controls")}))
        }));
        let controls = lab.hub().namecheap_controls(request).ok();
        assert_eq!(controls, known.then(|| json!({"state": "synthetic"})));
    }
}

#[test]
fn only_a_newer_extension_checks_the_address_on_the_api_page() {
    for (version, address, asked) in [
        ("0.32.3", None, false),
        ("0.32.4", None, true),
        ("0.32.4", Some("192.0.2.7"), false),
        ("0.32.5", Some("192.0.2.7"), true),
    ] {
        let lab = Lab::empty();
        let browser = lab.attach_as(As { version: Some(version), ..As::default() }, &tabs());
        let mut request = json!({"page_id": browser.page(4), "frame_id": "TOP", "top_url": SECRET_SITE});
        if let Some(address) = address {
            request["client_ip"] = json!(address);
        }
        // The reply has no sealed value, so there is never an answer.
        assert!(lab.hub().namecheap_controls(request.as_object().unwrap()).is_err());
        assert_eq!(browser.called("namecheap-page"), usize::from(asked), "{version} {address:?}");
    }
}

/// Save the value of a read pin in the entry of this title.
fn capture_in(lab: &Lab, pin: &Value, title: &str, field: &str) -> Value {
    let found = lab.bench.ask(json!({"action": "search", "query": title}))["entries"][0].clone();
    let metadata: Object = ["title", "username", "url", "group"]
        .map(|key| (key.to_owned(), found[key].clone()))
        .into_iter()
        .collect();
    lab.bench.ask(json!({"action": "capture-secret", "capture_protocol": 1, "target": pin["target"],
                         "field": field, "handle": found["handle"], "metadata": metadata}))
}

fn saved(lab: &Lab, title: &str, field: &str) -> Option<String> {
    let open = lab.bench.broker.vault().unwrap();
    let entry = crate::versions::active_entries(&open.vault)
        .into_iter()
        .find(|entry| entry.title(&open.vault) == Some(title))?;
    entry.is_protected(&open.vault, field).then(|| entry.field(&open.vault, field).map(str::to_owned))?
}

#[test]
fn a_shown_secret_goes_into_the_entry_of_its_site_only() {
    let (lab, browser) = shown(SECRET);
    lab.add(|vault| login(vault, "Other site", USERNAME, PASSWORD, "https://other.example.net/"));
    lab.bench.wait(1.0);
    let pin = read_pin(&lab, &browser, "TOP", json!({}));
    let refused = capture_in(&lab, &pin, "Other site", "client_secret");
    assert!(refused["error"].as_str().unwrap().starts_with("secret capture refused: "), "{refused}");
    assert_eq!((saved(&lab, "Other site", "client_secret"), browser.called("read")), (None, 0));

    let pin = read_pin(&lab, &browser, "TOP", json!({}));
    let answer = capture_in(&lab, &pin, "Login", "client_secret");
    assert_eq!((&answer["state"], &answer["length"]), (&json!("saved"), &json!(SECRET.len())), "{answer}");
    assert_eq!(answer["capture_delivery"], CAPTURE_DELIVERY);
    assert!(!answer.to_string().contains(SECRET));
    assert_eq!(saved(&lab, "Login", "client_secret").as_deref(), Some(SECRET));
    assert_eq!(capture_in(&lab, &pin, "Login", "client_secret")["ok"], false);
}

#[test]
fn a_code_in_a_picture_is_no_secret_field() {
    let (lab, browser) = shown(QR);
    let pin = read_pin(&lab, &browser, "TOP", json!({"read_kind": "qr"}));
    assert_eq!(pin["ok"], true);
    assert_eq!(capture_in(&lab, &pin, "Login", "client_secret")["ok"], false);
    assert_eq!(browser.called("read"), 0);
}

#[test]
fn the_key_of_the_registrar_goes_from_its_page_into_its_own_field() {
    use crate::namecheap::{DASHBOARD, FIELD, ORIGIN, OWNER};
    let key = "0123456789abcdef".repeat(2);
    let lab = Lab::empty();
    lab.add(|vault| login(vault, "Registrar", "synthetic_user", PASSWORD, ORIGIN));
    lab.bench.wait(1.0);
    let browser = lab.attach(&[(4, vec![page("TOP", DASHBOARD)])]);
    browser.model().secret = Some(key.clone());
    let request = json!({"action": "namecheap-page", "page_id": browser.page(4), "frame_id": "TOP",
                         "top_url": DASHBOARD, "pin_key": true});
    let pin = lab.bench.ask(request.clone());
    assert_eq!(pin["ok"], true, "{pin}");
    assert_eq!(capture_in(&lab, &pin, "Registrar", "client_secret")["ok"], false);
    let pin = lab.bench.ask(request.clone());
    let answer = capture_in(&lab, &pin, "Registrar", FIELD);
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(saved(&lab, "Registrar", FIELD), Some(key));
    assert_eq!(saved(&lab, "Registrar", OWNER).as_deref(), Some("synthetic_user"));

    // Without focus the page gives a reason, not a pin.
    browser.model().pin_reason = Some(json!("no-focus"));
    assert_eq!(lab.bench.ask(request), json!({"ok": false, "reason": "page-inactive"}));
}
