//! A synthetic phone with AKDBX Remote, through the requests that it sends over the pinned connection.

use super::phones::{Phone, TLS_KEY, WEB, fill, lab, path_of};
use super::*;
use crate::versions::sha256_hex;
use base64::prelude::{BASE64_STANDARD, Engine};
use std::sync::mpsc;
use std::thread;

const DOMAIN: &[u8] = b"akdbx-android-remote-v1\0";

struct Remote<'a> {
    lab: &'a Lab,
    key: SigningKey,
    public: String,
    code: String,
}

impl<'a> Remote<'a> {
    fn new(lab: &'a Lab) -> Self {
        let key = SigningKey::from_slice(&crate::random::bytes::<32>()).unwrap();
        let public = key.verifying_key().to_public_key_der().unwrap();
        let code = sha256_hex(&[DOMAIN, TLS_KEY, public.as_bytes()].concat())[..32].to_owned();
        Remote { lab, key, public: b64u(public.as_bytes()), code }
    }

    /// A phone whose pairing the user approved.
    fn paired(lab: &'a Lab) -> Self {
        let phone = Remote::new(lab);
        let page = phone.approve(&phone.link("android-remote-pair", &phone.code));
        page.check(
            200,
            &["Android approval granted", "Approved. Start a session in AKDBX Remote on the phone."],
        );
        phone
    }

    /// The path of the page that pairs a code.
    #[track_caller]
    fn link(&self, action: &str, code: &str) -> String {
        path_of(&self.lab.ask(json!({"action": action, "device": code})))
    }

    fn approve(&self, path: &str) -> Answer {
        self.lab.post(path, &[("password", MASTER), ("confirmed", "yes")])
    }

    #[track_caller]
    fn send(&self, body: &Value) -> Value {
        let headers = [("Content-Type", "application/json")];
        let mut wire = Wire::new(message("POST", "/android/v1", &headers, body.to_string().as_bytes()));
        wire.tls_key = Some(TLS_KEY);
        serde_json::from_str(&self.lab.serve(wire).expect("an answer").body).unwrap()
    }

    #[track_caller]
    fn signed(&self, mut request: Value) -> Value {
        request["nonce"] = self.send(&json!({"public": self.public, "remote": true}))["nonce"].clone();
        assert!(request["nonce"].is_string(), "no challenge");
        let message = request.to_string();
        let signature: DerSignature = self.key.sign(&[DOMAIN, message.as_bytes()].concat());
        json!({"public": self.public, "remote": true, "message": message,
               "signature": b64u(signature.as_bytes())})
    }

    #[track_caller]
    fn call(&self, request: Value) -> Value {
        self.send(&self.signed(request))
    }

    /// A request of the command line.
    fn ask(&self, op: &str, more: Value) -> Value {
        let mut request = json!({"action": "android-remote", "device": self.code, "op": op});
        request.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        self.lab.ask(request)
    }

    #[track_caller]
    fn start(&self, op: &str, more: Value) -> String {
        let answer = self.ask(op, more);
        answer["id"].as_str().unwrap_or_else(|| panic!("{answer}")).to_owned()
    }

    #[track_caller]
    fn session(&self) -> Session<'_> {
        let id = self.call(json!({"kind": "remote-start", "whole": true}))["session"].take();
        Session { phone: self, id }
    }
}

struct Session<'a> {
    phone: &'a Remote<'a>,
    id: Value,
}

impl Session<'_> {
    /// The ID of the request that waits.
    #[track_caller]
    fn next(&self) -> Value {
        let mut answer = self.phone.call(json!({"kind": "remote-next", "session": self.id}));
        assert_eq!(answer["ok"], true);
        answer["request"]["id"].take()
    }

    #[track_caller]
    fn finish(&self, id: &str, more: &Value) -> bool {
        let mut request =
            json!({"kind": "remote-result", "session": self.id, "id": id, "result": "performed"});
        request.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        self.phone.call(request)["ok"] == true
    }
}

/// More than the limit of the other requests.
fn screen() -> Value {
    let image = [b"\xff\xd8\xff".as_slice(), &[7; 200_000]].concat();
    json!({"screen": {"app": "org.example.mail", "width": 720, "height": 1600, "truncated": false,
                      "elements": [], "image": BASE64_STANDARD.encode(image)}})
}

#[test]
fn a_pairing_lasts_longer_than_its_sessions_and_ends_at_a_lock() {
    let lab = lab(fill);
    let phone = Remote::paired(&lab);
    for _ in 0..2 {
        assert!(
            phone.ask("view", json!({}))["error"].as_str().unwrap().contains("start one in AKDBX Remote")
        );
        let session = phone.session();
        assert_eq!(phone.ask("status", json!({}))["whole_device"], true);
        let id = phone.start("tap", json!({"ref": "abcdef-1"}));
        assert_eq!(session.next(), id.as_str());
        assert!(session.finish(&id, &json!({})));
        assert_eq!(phone.ask("status", json!({"value": id}))["state"], "performed");
        assert_eq!(phone.call(json!({"kind": "remote-stop", "session": session.id}))["ok"], true);
        assert_eq!(phone.call(json!({"kind": "remote-next", "session": session.id})), json!({"ok": false}));
        assert_eq!(phone.ask("status", json!({}))["online"], false);
    }
    phone.session();
    lab.broker.lock();
    let error = "this device is not paired: run akdbx android remote-pair CODE";
    assert_eq!(phone.ask("status", json!({}))["error"], error);
    assert_eq!(phone.send(&json!({"public": phone.public, "remote": true})), json!({"ok": false}));
}

#[test]
fn a_session_goes_on_while_the_vault_is_busy_and_does_not_keep_it_open() {
    let lab = lab(fill);
    let phone = Remote::paired(&lab);
    let session = phone.session();
    let deadline = || lab.broker.session.state().deadline;
    let before = deadline();
    lab.wait(5.0);
    let vault = lab.broker.lock_vault();
    thread::scope(|scope| {
        scope.spawn(|| {
            let id = phone.start("scroll", json!({"value": "forward", "ref": "abcdef-1"}));
            assert_eq!(session.next(), id.as_str());
            assert!(session.finish(&id, &json!({})));
            assert_eq!(deadline(), before);
            let unpaired = lab.ask(json!({"action": "android-unpair", "device": phone.code}));
            assert_eq!(unpaired, json!({"ok": true, "device": phone.code}));
            assert_eq!(phone.ask("status", json!({}))["ok"], false);
        });
    });
    drop(vault);
}

#[test]
fn a_provider_is_unpaired_only_after_the_work_in_the_vault() {
    let lab = lab(fill);
    let phone = Phone::new(&lab);
    phone.approve(json!({}));
    let (ended, is_ended) = mpsc::channel();
    thread::scope(|scope| {
        let vault = lab.broker.lock_vault();
        scope.spawn(|| {
            lab.ask(json!({"action": "android-unpair", "device": phone.code}));
            ended.send(()).unwrap();
        });
        assert!(is_ended.recv_timeout(Duration::from_millis(300)).is_err());
        drop(vault);
        is_ended.recv_timeout(Duration::from_secs(10)).unwrap();
    });
}

#[test]
fn remote_reaches_nothing_in_the_vault() {
    let lab = lab(fill);
    let phone = Remote::paired(&lab);
    let session = phone.session();
    for kind in ["get", "create", "password", "totp", "status"] {
        let request = json!({"kind": kind, "origin": WEB, "session": session.id});
        assert_eq!(phone.call(request), json!({"ok": false}), "{kind}");
    }
    let status = lab.ask(json!({"action": "android-pairing-status", "device": phone.code}));
    assert_eq!(
        (&status["paired"], &status["register"], &status["passwords"]),
        (&json!(true), &json!(false), &json!(false))
    );
}

#[test]
fn an_approval_works_only_for_the_app_that_the_page_named() {
    let lab = lab(fill);
    let (provider, phone) = (Phone::new(&lab), Remote::new(&lab));
    // The code of the provider on the page of Remote, and the reverse.
    let path = phone.link("android-remote-pair", &provider.code);
    let page = lab.get(&path);
    check_page(&page);
    page.check(
        200,
        &[
            "with the official AKDBX Remote app. Check that AKDBX Remote on the phone",
            "<li>Nothing in your vault</li>",
            "tap, scroll and type there",
            "<li>One app or the whole device: you choose on the phone for each session</li>",
            "Check the pairing in AKDBX Remote on your phone.",
        ],
    );
    assert!(!page.has("Sign in with passkeys"));
    assert_eq!(phone.approve(&path).status, 200);
    assert_eq!(provider.send(json!({"public": provider.public})), json!({"ok": false}));
    let path = phone.link("android-pair", &phone.code);
    assert!(!lab.get(&path).has("AKDBX Remote"));
    assert_eq!(phone.approve(&path).status, 200);
    let ask = |more: Value| {
        let mut body = json!({"public": phone.public});
        body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        phone.send(&body)
    };
    assert_eq!(ask(json!({"remote": true})), json!({"ok": false}));
    assert_eq!(ask(json!({"remote": true, "announce": true})), json!({"ok": false}));
    assert!(phone.ask("status", json!({}))["error"].as_str().unwrap().contains("not paired"));
    lab.get("/android/pair?token=x").check(404, &["<code>akdbx android remote-pair</code> for AKDBX Remote"]);
}

#[test]
fn a_large_body_comes_only_for_a_view_that_the_phone_took() {
    let lab = lab(fill);
    let phone = Remote::paired(&lab);
    let session = phone.session();
    let screen = screen();
    assert!(!session.finish(&"0".repeat(32), &screen));
    let id = phone.start("tap", json!({"ref": "abcdef-1"}));
    assert_eq!(session.next(), id.as_str());
    assert!(!session.finish(&id, &screen));
    assert!(session.finish(&id, &json!({})));
    let id = phone.start("view", json!({}));
    assert!(!session.finish(&id, &screen));
    assert_eq!(session.next(), id.as_str());
    assert!(session.finish(&id, &screen));
    assert_eq!(phone.ask("status", json!({"value": id}))["state"], "performed");
    assert_eq!(phone.ask("screen", json!({"value": id, "part": 0}))["ok"], true);
    // A new request drops a screen that nobody read.
    phone.start("back", json!({}));
    assert_eq!(phone.ask("screen", json!({"value": id, "part": 0}))["ok"], false);
}
