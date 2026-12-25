//! The calls of a page that a person approves, through the scripted extension.

use super::*;
use crate::extension_route::tests::{Browser, Lab, with};
use crate::passkeys::pending;
use crate::passkeys::tests::{Account, ORIGIN, RP, SITE, TITLE, Website, tag};
use crate::testing::titled;
use std::sync::mpsc;
use std::time::Duration;

const SETTINGS: &str = "https://login.example.com/settings";

fn ended() -> Value {
    json!({"ok": false, "error": "This request ended."})
}

/// The call of a page, as its place in the browser names it.
fn offer_at(lab: &Lab, browser: &Browser, kind: &str, options: &Value, place: Value) -> Value {
    let facts = with(json!({"tab_id": 7, "document_id": "TOP", "kind": kind, "url": SETTINGS}), place);
    let text = json!({"kind": kind, "options": options}).to_string();
    let sealed = browser.seal(&json!({"value": text, "facts": facts}), "passkey-offer");
    lab.popup(browser, "passkey-offer", json!({"sealed": sealed}))
}

/// An offer that opened the window, and what the window shows.
struct Offered<'a> {
    account: &'a Account,
    id: Value,
    shown: Value,
}

impl Account {
    fn call(&self, kind: &str, options: &Value, place: Value) -> Value {
        offer_at(&self.lab, &self.browser, kind, options, place)
    }

    /// The window before it asks for its list.
    fn window(&self, kind: &str, options: &Value, place: Value) -> Offered<'_> {
        let answer = self.call(kind, options, place);
        assert_eq!(answer["ok"], true, "{answer}");
        let id = answer["request_id"].clone();
        let context = format!("passkey-offer:{}", id.as_str().unwrap());
        let shown = self.browser.open(&answer["sealed"], &context).unwrap()["values"].take();
        // The offer never reads the vault.
        assert_eq!(shown["candidates"], json!([]));
        Offered { account: self, id, shown }
    }

    fn offer(&self, kind: &str, options: &Value) -> Offered<'_> {
        self.window(kind, options, json!({})).listed()
    }
}

impl<'a> Offered<'a> {
    fn listed(mut self) -> Offered<'a> {
        let Account { lab, browser, .. } = self.account;
        let answer = lab.popup(browser, "passkey-window-details", json!({"request_id": self.id}));
        let context = format!("passkey-details:{}", self.id.as_str().unwrap());
        let mut opened = browser.open(&answer["sealed"], &context).unwrap();
        assert_eq!(opened["facts"], json!({"request_id": self.id}));
        self.shown = opened["values"].take();
        self
    }

    /// The titles in the window, and whether each is a new entry.
    fn titles(&self) -> Vec<(&str, bool)> {
        let rows = self.shown["candidates"].as_array().unwrap().iter();
        rows.map(|row| (row["title"].as_str().unwrap(), row.get("new").is_some())).collect()
    }

    fn decide_in(&self, browser: &Browser, value: Value) -> Value {
        let sealed = json!({"value": value, "facts": {"request_id": self.id}});
        let sealed = browser.seal(&sealed, &format!("passkey-decide:{}", self.id.as_str().unwrap()));
        let request = json!({"request_id": self.id, "sealed": sealed});
        self.account.lab.popup(browser, "passkey-decide", request)
    }

    fn decide(&self, value: Value) -> Value {
        self.decide_in(&self.account.browser, value)
    }

    fn wait(&self) -> Value {
        let Account { lab, browser, .. } = self.account;
        lab.popup(browser, "passkey-window-wait", json!({"request_id": self.id}))
    }

    fn is_waiting(&self) -> bool {
        let pending = self.account.lab.bench.broker.passkey_window.pending.lock();
        pending.get(self.id.as_str().unwrap()).is_some_and(|request| request.progress.lock().waiting)
    }

    /// Do something while the extension waits, and return what the page gets.
    fn answer(&self, act: impl FnOnce()) -> Value {
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| self.wait());
            while !self.is_waiting() {
                std::thread::yield_now();
            }
            act();
            waiter.join().unwrap()
        })
    }

    fn choose(&self, value: Value) -> Value {
        self.answer(|| assert_eq!(self.decide(value), json!({"ok": true})))
    }

    /// Use the first candidate, and return the credential for the page.
    fn credential(&self) -> Value {
        let answer = self.choose(json!({"choice": "use", "index": 0}));
        assert_eq!(answer["ok"], true, "{answer}");
        let context = format!("passkey-window:{}", self.id.as_str().unwrap());
        let mut opened = self.account.browser.open(&answer["sealed"], &context).unwrap();
        let facts =
            json!({"request_id": self.id, "tab_id": 7, "document_id": "TOP", "kind": self.shown["kind"]});
        assert_eq!(opened["facts"], facts);
        opened["values"].take()
    }
}

#[test]
fn a_person_adds_a_passkey_to_a_login_and_signs_in_with_it() {
    let account = Account::new();
    let (options, challenge) = SITE.create(&[]);
    let before = account.lab.bench.bytes();
    let offered = account.offer("create", &options);
    assert_eq!(
        with(offered.shown.clone(), json!({"candidates": null})),
        json!({"request_id": offered.id, "kind": "create", "origin": ORIGIN, "rp_id": RP,
               "rp_name": "Synthetic RP", "user_name": "synthetic-account", "expires_in": 85})
    );
    assert_eq!(offered.titles(), [(TITLE, false), ("Synthetic RP", true)]);
    assert_eq!(account.lab.bench.bytes(), before);
    let known = SITE.registered(&offered.credential(), &challenge);
    // Saved at once: the click is the acceptance.
    account.saved(|vault, entry| {
        let passkey = crate::passkeys::stored(vault, entry).unwrap();
        assert_eq!((passkey.rp_id.as_str(), passkey.username.as_str()), (RP, "synthetic-account"));
        assert_eq!(passkey.credential_id, crate::quick_unlock::b64u(&known.id));
        assert!(!pending(vault, entry) && !entry.history(vault).is_empty());
        assert_eq!(entry.tags(vault), ["Passkey"]);
    });
    assert_eq!(account.found(TITLE)["passkey_configured"], true);

    let (options, challenge) = SITE.get(&[&known]);
    let offered = account.offer("get", &options);
    let row = json!({"title": TITLE, "username": "synthetic-account", "index": 0});
    assert_eq!(offered.shown["candidates"], json!([row]));
    assert!(SITE.accepts(&known, &offered.credential(), &challenge, 0x1d));
}

#[test]
fn a_site_without_a_login_gets_a_new_entry() {
    let account = Account::new();
    let site = Website { rp_id: "new.example.net", origin: "https://new.example.net" };
    let (options, challenge) = site.create(&[]);
    let offered = account.window("create", &options, json!({"url": "https://new.example.net/join"})).listed();
    assert_eq!(offered.titles(), [("Synthetic RP", true)]);
    site.registered(&offered.credential(), &challenge);
    let vault = account.lab.bench.saved();
    let entry = titled(&vault, "Synthetic RP")[0];
    assert_eq!(entry.url(&vault), Some("https://new.example.net"));
    assert_eq!(entry.username(&vault), Some("synthetic-account"));
    assert_eq!(crate::passkeys::stored(&vault, entry).unwrap().rp_id, "new.example.net");
}

#[test]
fn only_what_the_page_sent_gives_a_call_to_the_browser() {
    let account = Account::new();
    let fallback = json!({"ok": true, "fallback": true});
    // The window opens without a passkey too, so the page learns nothing about the vault.
    let offered = account.offer("get", &SITE.get(&[]).0);
    assert!(offered.titles().is_empty());
    assert_eq!(offered.choose(json!({"choice": "fallback"})), fallback);
    let writes = &account.lab.bench.broker.writes;
    writes.set_public_base(None);
    assert!(account.offer("create", &SITE.create(&[]).0).titles().is_empty());

    let (get, _) = SITE.get(&[]);
    let (create, _) = SITE.create(&[]);
    let security_key = json!({"authenticatorSelection": {"authenticatorAttachment": "cross-platform"}});
    let elsewhere = json!({"url": "http://example.com/"});
    for (kind, options, place) in [
        ("get", get.clone(), elsewhere),
        ("get", with(get.clone(), json!({"rpId": "seznam.cz"})), json!({})),
        ("get", with(get, json!({"challenge": tag(&[0; 3])})), json!({})),
        ("create", with(create, security_key), json!({})),
    ] {
        assert_eq!(account.call(kind, &options, place), fallback, "{options}");
    }
}

#[test]
fn an_end_without_a_yes_signs_and_saves_nothing() {
    let account = Account::new();
    let before = account.lab.bench.bytes();
    let refused = json!({"ok": false, "error": "NotAllowedError"});
    let (options, _) = SITE.create(&[]);
    assert_eq!(account.offer("create", &options).choose(json!({"choice": "cancel"})), refused);
    // A newer call of the same tab replaces the older one.
    let old = account.offer("create", &options);
    let new = account.offer("create", &options);
    assert_eq!(old.decide(json!({"choice": "use", "index": 0})), ended());
    // Another tab has its own window.
    let other = account.window("create", &options, json!({"tab_id": 8}));
    assert!(account.lab.bench.broker.passkey_window.find(&account.browser.channel, &new.id).is_some());
    assert_eq!(other.decide(json!({"choice": "cancel"})), json!({"ok": true}));
    assert_eq!(new.answer(|| account.lab.bench.broker.lock()), refused);
    assert_eq!(account.lab.bench.bytes(), before);
}

#[test]
fn a_window_has_a_limited_time() {
    let account = Account::new();
    let (options, _) = SITE.create(&[]);
    let offered = account.offer("create", &options);
    account.lab.bench.wait(REQUEST_TTL);
    assert_eq!(offered.decide(json!({"choice": "use", "index": 0})), ended());
}

#[test]
fn an_excluded_passkey_shows_only_after_the_click() {
    let account = Account::new();
    let (options, challenge) = SITE.create(&[]);
    let known = SITE.registered(&account.offer("create", &options).credential(), &challenge);
    let (options, _) = SITE.create(&[&known]);
    let offered = account.offer("create", &options);
    assert_eq!(offered.titles(), [("Synthetic RP", true)]);
    let refused = json!({"ok": false, "error": "InvalidStateError"});
    assert_eq!(offered.choose(json!({"choice": "use", "index": 0})), refused);
    assert!(titled(&account.lab.bench.saved(), "Synthetic RP").is_empty());
    // Another authenticator can still be added.
    let offered = account.offer("create", &options);
    assert_eq!(offered.choose(json!({"choice": "fallback"})), json!({"ok": true, "fallback": true}));
}

#[test]
fn a_choice_needs_a_listed_number_and_the_browser_of_the_window() {
    let account = Account::new();
    let offered = account.offer("create", &SITE.create(&[]).0);
    let invalid = json!({"ok": false, "error": "invalid choice"});
    for index in [json!(9), json!(-1), json!("0"), Value::Null] {
        assert_eq!(offered.decide(json!({"choice": "use", "index": index})), invalid);
    }
    let other = account.lab.attach(&[]);
    assert_eq!(offered.decide_in(&other, json!({"choice": "cancel"})), ended());
    for value in [json!({"choice": "other"}), json!({"choice": "cancel", "extra": 1}), json!("cancel")] {
        assert_eq!(offered.decide(value)["ok"], false);
    }
    let failed = json!({"ok": false, "error": "extension request failed"});
    assert_eq!(offered.decide(json!({"choice": []})), failed);
    assert_eq!(offered.decide(json!({"choice": "cancel"})), json!({"ok": true}));
}

#[test]
fn an_offer_does_not_wait_for_the_vault_and_an_early_cancel_frees_its_place() {
    let account = Account::new();
    let (options, _) = SITE.get(&[]);
    let held = account.lab.bench.broker.lock_vault();
    std::thread::scope(|scope| {
        let (send, receive) = mpsc::channel();
        let (account, options) = (&account, &options);
        scope.spawn(move || send.send(account.call("get", options, json!({}))));
        let answer = receive.recv_timeout(Duration::from_secs(30));
        drop(held);
        assert_eq!(answer.expect("no wait for the vault")["ok"], true);
    });
    let window = &account.lab.bench.broker.passkey_window;
    let offered = account.window("get", &options, json!({}));
    assert_eq!(offered.decide(json!({"choice": "cancel"})), json!({"ok": true}));
    assert!(window.pending.lock().is_empty());
    // Any other early choice stays for the wait that follows.
    let offered = account.window("get", &options, json!({}));
    assert_eq!(offered.decide(json!({"choice": "fallback"})), json!({"ok": true}));
    assert_eq!(offered.wait(), json!({"ok": true, "fallback": true}));
}
