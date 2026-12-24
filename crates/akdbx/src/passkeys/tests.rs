//! Registrations and sign-ins through the scripted extension, checked as a website does.

use super::*;
use crate::extension_route::tests::{As, Browser, Document, Lab, frame, page, with};
use crate::extension_route::{Channel, MAX_PINS};
use crate::json::Object;
use crate::quick_unlock::public_key::PublicKey;
use crate::quick_unlock::{b64u, unb64u};
use crate::random;
use crate::relay::{key_to_pem, new_key};
use crate::site_url::{Origin, canonical_origin};
use crate::testing::titled;
use akdbx_kdbx::{Entry, Vault};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use p256::pkcs8::EncodePublicKey;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Weak};
use uuid::Uuid;

pub(crate) const ORIGIN: &str = "https://login.example.com";
pub(crate) const RP: &str = "example.com";
pub(crate) const TITLE: &str = "Synthetic site";
const SETTINGS: &str = "https://login.example.com/settings/security";
const OLD_PASSWORD: &str = "synthetic-old-password-only";
const RSA_KEY: &str = include_str!("../ssh_keys/test_keys/rsa.pem");

// ----- the website -----

fn hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn bytes(value: &Value) -> Vec<u8> {
    unb64u(value.as_str().unwrap(), 1 << 16).unwrap()
}

pub(crate) fn tag(data: &[u8]) -> Value {
    json!({"$b64": b64u(data)})
}

/// A credential that the website keeps.
pub(crate) struct Known {
    pub id: Vec<u8>,
    key: PublicKey,
}

pub(crate) struct Website {
    pub rp_id: &'static str,
    pub origin: &'static str,
}

impl Website {
    /// The options for a new credential, with the challenge.
    pub fn create(&self, exclude: &[&Known]) -> (Value, [u8; 32]) {
        let challenge = random::bytes();
        let exclude: Vec<_> =
            exclude.iter().map(|known| json!({"type": "public-key", "id": tag(&known.id)})).collect();
        let options = json!({
            "rp": {"id": self.rp_id, "name": "Synthetic RP"}, "challenge": tag(&challenge),
            "user": {"id": tag(b"synthetic-user-handle"), "name": "synthetic-account", "displayName": "Synthetic"},
            "pubKeyCredParams": [{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}],
            "excludeCredentials": exclude,
        });
        (options, challenge)
    }

    pub fn get(&self, allow: &[&Known]) -> (Value, [u8; 32]) {
        let challenge = random::bytes();
        let allow: Vec<_> =
            allow.iter().map(|known| json!({"type": "public-key", "id": tag(&known.id)})).collect();
        let options = json!({"rpId": self.rp_id, "challenge": tag(&challenge), "allowCredentials": allow});
        (options, challenge)
    }

    fn check_client(&self, data: &Value, kind: &str, challenge: &[u8]) -> bool {
        let data: Value = serde_json::from_slice(&bytes(data)).unwrap();
        data == json!({"type": kind, "challenge": b64u(challenge), "origin": self.origin, "crossOrigin": false})
    }

    /// Accept a new credential that can be backed up, and is.
    pub fn registered(&self, response: &Value, challenge: &[u8]) -> Known {
        self.registered_with(response, challenge, 0x5d)
    }

    /// Accept a new credential with these flags.
    pub fn registered_with(&self, response: &Value, challenge: &[u8], flags: u8) -> Known {
        let part = |name: &str| bytes(&response["response"][name]);
        assert!(self.check_client(&response["response"]["clientDataJSON"], "webauthn.create", challenge));
        let data = part("authenticatorData");
        let (head, rest) = data.split_at(37);
        assert_eq!(head[..32], hash(self.rp_id.as_bytes()));
        // The counter stays zero.
        assert_eq!(head[32..], [flags, 0, 0, 0, 0]);
        let (aaguid, rest) = rest.split_at(16);
        assert_eq!(Uuid::from_slice(aaguid).unwrap(), AAGUID);
        let (size, rest) = rest.split_at(2);
        assert_eq!(size, [0, 32]);
        let (id, cose) = rest.split_at(32);
        assert_eq!((&bytes(&response["id"])[..], &response["rawId"]), (id, &response["id"]));
        // An ES256 key on P-256, in the canonical order.
        assert_eq!(
            (&cose[..10], &cose[42..45]),
            (&b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20"[..], &b"\x22\x58\x20"[..])
        );
        let spki = part("publicKey");
        assert_eq!(spki[spki.len() - 64..], [&cose[10..42], &cose[45..]].concat());
        let attestation = [b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58\xa4", &data[..]].concat();
        assert_eq!(part("attestationObject"), attestation);
        Known { id: id.to_vec(), key: PublicKey::parse(&spki, ES256).unwrap() }
    }

    /// Whether a sign-in with this credential is good. The flags are the backup state.
    pub fn accepts(&self, known: &Known, response: &Value, challenge: &[u8], flags: u8) -> bool {
        let part = |name: &str| bytes(&response["response"][name]);
        let data = part("authenticatorData");
        let signed = [&data[..], &hash(&part("clientDataJSON"))].concat();
        self.check_client(&response["response"]["clientDataJSON"], "webauthn.get", challenge)
            && bytes(&response["id"]) == known.id
            && data == [&hash(self.rp_id.as_bytes())[..], &[flags, 0, 0, 0, 0]].concat()
            && known.key.verify(&signed, &part("signature"))
    }
}

pub(crate) const SITE: Website = Website { rp_id: RP, origin: ORIGIN };

fn origin(url: &str) -> Origin {
    canonical_origin(url).unwrap()
}

fn object(value: Value) -> Object {
    value.as_object().unwrap().clone()
}

// ----- the data -----

#[test]
fn a_map_has_the_canonical_order() {
    use super::encoding::Cbor::{Bytes, Int, Map, Text};
    let map = Map(vec![
        (Text("fmt"), Text("none")),
        (Text("b"), Map(Vec::new())),
        (Int(-1), Int(1)),
        (Int(1000), Int(-500)),
        (Int(24), Bytes(b"xy")),
        (Int(1), Int(1 << 40)),
    ]);
    let expected = b"\xa6\x01\x1b\0\0\x01\0\0\0\0\0\x18\x18\x42xy\x19\x03\xe8\x39\x01\xf3\x20\x01\x61b\xa0\x63fmt\x64none";
    assert_eq!(map.encode(), expected);
}

#[test]
fn a_new_credential_signs_for_its_site_and_for_no_other() {
    let (_, challenge) = SITE.create(&[]);
    let registration = Registration {
        rp_id: RP,
        origin: ORIGIN,
        challenge: &challenge,
        attachment: "platform",
        cred_props: true,
        backed_up: true,
    };
    let new = registration.create();
    let known = SITE.registered(&new.response, &challenge);
    assert_eq!(new.response["clientExtensionResults"], json!({"credProps": {"rk": true}}));
    assert_eq!(AAGUID.to_string(), "dc7e23c2-babe-49f3-a060-9b92e818e504");
    let pem = &new.private_key_pem;
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n") && pem.ends_with("-----END PRIVATE KEY-----\n"));

    let handle = b64u(b"synthetic-user-handle");
    let sign = |rp_id: &str, origin: &str, challenge: &[u8]| {
        let assertion = Assertion {
            rp_id,
            origin,
            challenge,
            credential_id: &new.credential_id,
            private_key_pem: pem,
            user_handle: &handle,
            backup_eligible: true,
            backed_up: true,
            client_hash: None,
        };
        assertion.sign().unwrap()
    };
    let (_, challenge) = SITE.get(&[&known]);
    let signed = sign(RP, ORIGIN, &challenge);
    assert!(SITE.accepts(&known, &signed, &challenge, 0x1d));
    assert_eq!(signed["response"]["userHandle"], handle);
    assert!(!SITE.accepts(&known, &sign(RP, "https://evil.example.net", &challenge), &challenge, 0x1d));
    assert!(!SITE.accepts(&known, &sign("login.example.com", ORIGIN, &challenge), &challenge, 0x1d));
    assert!(!SITE.accepts(&known, &sign(RP, ORIGIN, &[1; 32]), &challenge, 0x1d));
}

#[test]
fn keys_of_other_programs_sign_too() {
    let seed: [u8; 32] = random::bytes();
    let ed = ed25519_dalek::SigningKey::from_bytes(&seed);
    let ed_der = [&b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20"[..], &seed].concat();
    let ed_pem =
        format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", STANDARD.encode(ed_der));
    let ed_key = ed.verifying_key();
    let ed_public = [&b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00"[..], ed_key.as_bytes()];
    let p256 = new_key();
    let rsa = <rsa::RsaPrivateKey as rsa::pkcs8::DecodePrivateKey>::from_pkcs8_pem(RSA_KEY).unwrap();
    let rsa_public = rsa::pkcs8::EncodePublicKey::to_public_key_der(&rsa.to_public_key()).unwrap();
    let ec_public = p256.public_key().to_public_key_der().unwrap();
    for (alg, pem, public) in [
        (-8, ed_pem.as_str(), ed_public.concat()),
        (-257, RSA_KEY, rsa_public.as_bytes().to_vec()),
        (ES256, &key_to_pem(&p256), ec_public.as_bytes().to_vec()),
    ] {
        let known = Known { id: vec![7; 32], key: PublicKey::parse(&public, alg).unwrap() };
        let stored = Stored {
            credential_id: b64u(&known.id),
            private_key_pem: pem.to_owned().into(),
            rp_id: RP.to_owned(),
            user_handle: String::new(),
            username: String::new(),
            backup_eligible: false,
            backed_up: false,
        };
        let (_, challenge) = SITE.get(&[&known]);
        let signed = stored.sign(ORIGIN, &challenge).unwrap();
        assert!(SITE.accepts(&known, &signed, &challenge, 0x05), "{alg}");
        assert_eq!(signed["response"]["userHandle"], Value::Null);
    }
}

#[test]
fn a_relying_party_is_the_host_or_a_registrable_suffix_of_it() {
    for (id, page, valid) in [
        ("example.com", ORIGIN, true),
        ("login.example.com", "https://login.example.com:8443", true),
        ("www.npmjs.com", "https://www.npmjs.com", true),
        ("npmjs.com", "https://www.npmjs.com", true),
        ("localhost", "https://localhost:9443", true),
        ("com", ORIGIN, false),
        ("github.io", "https://user.github.io", false),
        ("other.example.com", ORIGIN, false),
        ("ample.com", ORIGIN, false),
        ("Example.com", ORIGIN, false),
        ("127.0.0.1", "https://127.0.0.1", false),
        ("", ORIGIN, false),
    ] {
        assert_eq!(rp_id_valid(id, &origin(page)), valid, "{id} {page}");
    }
}

#[test]
fn page_options_need_bytes_a_long_challenge_and_a_known_key() {
    let (good, challenge) = SITE.create(&[]);
    let parse = |options: Value| CreateOptions::parse(&object(options), &origin(ORIGIN));
    let parsed = parse(good.clone()).unwrap();
    assert_eq!((parsed.rp_id.as_str(), parsed.attachment), (RP, Attachment::Platform));
    assert_eq!((parsed.user_handle, parsed.challenge), (b64u(b"synthetic-user-handle"), challenge.to_vec()));
    let user = |more: Value| with(good["user"].clone(), more);
    for (change, name) in [
        (json!({"challenge": b64u(&challenge)}), "TypeError"),
        (json!({"challenge": tag(b"short")}), "TypeError"),
        (json!({"user": user(json!({"id": "plain-string"}))}), "TypeError"),
        (json!({"user": user(json!({"name": null}))}), "TypeError"),
        (json!({"pubKeyCredParams": [{"type": "public-key", "alg": -257}]}), "NotSupportedError"),
        (json!({"rp": {"id": "other.example.org", "name": "x"}}), "SecurityError"),
    ] {
        let Err(PasskeyError::Refused(refusal)) = parse(with(good.clone(), change.clone())) else {
            panic!("{change}")
        };
        assert_eq!(refusal.name, name, "{change}");
    }
    // An empty list means the defaults, and ES256 is one of them.
    let change = json!({"pubKeyCredParams": [], "user": user(json!({"name": ""})),
                        "authenticatorSelection": {"authenticatorAttachment": "cross-platform"}});
    assert_eq!(parse(with(good.clone(), change)).unwrap().attachment, Attachment::CrossPlatform);
}

// ----- a login with a passkey -----

pub(crate) struct Account {
    title: &'static str,
    pub lab: Lab,
    pub browser: Browser,
}

impl Account {
    pub fn new() -> Account {
        let lab = Lab::new();
        lab.bench.change(|vault| {
            let web = vault.root_group().unwrap().subgroups(vault)[0];
            for (title, username, url) in [
                (TITLE, "synthetic-account", "https://login.example.com/login"),
                ("Other site", "synthetic-other", "https://other.example.org/"),
            ] {
                let entry =
                    akdbx_kdbx::NewEntry { title, username, password: OLD_PASSWORD, ..Default::default() };
                vault.add_entry(web, akdbx_kdbx::NewEntry { url: Some(url), ..entry });
            }
        });
        let browser = lab.attach(&[(7, vec![page("TOP", SETTINGS), frame("CHILD", SETTINGS, "TOP")])]);
        Account { title: TITLE, lab, browser }
    }

    /// An account without a password.
    fn passwordless() -> Account {
        const TITLE: &str = "Synthetic passkey-only site";
        let metadata = json!({"title": TITLE, "username": "synthetic-passkey-owner",
                              "url": "https://login.example.com/login", "group": "Web"});
        let account = Account { title: TITLE, ..Account::new() };
        let request =
            json!({"action": "create-passwordless-entry", "metadata": metadata, "auth_method": "passkey"});
        let saved = json!({"ok": true, "state": "saved", "metadata": metadata, "auth_method": "passkey",
                           "passwordless": true});
        assert_eq!(account.lab.bench.ask(request), saved);
        account
    }

    pub fn found(&self, title: &str) -> Value {
        let found = self.lab.bench.ask(json!({"action": "search", "query": title}));
        let entries = found["entries"].as_array().unwrap();
        entries.iter().find(|entry| entry["title"] == title).unwrap().clone()
    }

    fn metadata(&self, title: &str) -> Value {
        let found = self.found(title);
        json!({"title": found["title"], "username": found["username"], "url": found["url"], "group": "Web"})
    }

    fn pin_for(&self, title: &str, mode: &str, more: Value) -> Value {
        self.lab.ask(
            json!({"action": "pin-passkey", "passkey_protocol": 1, "route": "extension", "frame_id": "TOP",
                   "page_id": self.browser.page(7), "top_url": SETTINGS, "mode": mode,
                   "handle": self.found(title)["handle"], "metadata": self.metadata(title)}),
            more,
        )
    }

    fn pin(&self, mode: &str) -> Armed<'_> {
        let answer = self.pin_for(self.title, mode, json!({}));
        let expected = json!({"ok": true, "target": answer["target"], "mode": mode, "origin": ORIGIN,
                              "expires_in": 60, "passkey_delivery": DELIVERY});
        assert_eq!(answer, expected);
        self.armed(answer["target"].clone())
    }

    fn armed(&self, target: Value) -> Armed<'_> {
        let id = self.browser.model().pins.keys().last().unwrap().clone();
        Armed { account: self, id, target }
    }

    /// Register a passkey; it is pending then.
    fn register(&self) -> Known {
        // A new version of an entry needs a later second.
        self.lab.bench.wait(1.0);
        let (options, challenge) = SITE.create(&[]);
        let response = self.pin("create").ask("create", &options).unwrap();
        SITE.registered(&response, &challenge)
    }

    fn commit(&self, decision: &str, more: Value) -> Value {
        self.lab.bench.wait(1.0);
        self.lab.ask(
            json!({"action": "commit-passkey", "passkey_protocol": 1, "handle": self.found(self.title)["handle"],
                   "metadata": self.metadata(self.title), "decision": decision}),
            more,
        )
    }

    fn accept(&self) {
        let saved =
            json!({"ok": true, "state": "saved", "replaced": false, "metadata": self.metadata(self.title)});
        assert_eq!(self.commit("site-accepted", json!({})), saved);
    }

    /// Read the entry in the saved file.
    pub fn saved<T>(&self, read: impl FnOnce(&Vault, Entry) -> T) -> T {
        let vault = self.lab.bench.saved();
        read(&vault, titled(&vault, self.title)[0])
    }

    pub fn field(&self, key: &str) -> Option<String> {
        self.saved(|vault, entry| entry.field(vault, key).map(str::to_owned))
    }
}

/// A pin that waits for the request of the page.
struct Armed<'a> {
    account: &'a Account,
    id: String,
    target: Value,
}

impl Armed<'_> {
    fn message(&self, kind: &str, options: &Value, facts: Value) -> Value {
        let facts = with(
            json!({"tab_id": 7, "document_id": "TOP", "pin_id": self.id, "kind": kind, "url": SETTINGS}),
            facts,
        );
        let text = json!({"kind": kind, "options": options}).to_string();
        let sealed = json!({"value": text, "facts": facts});
        let sealed = self.account.browser.seal(&sealed, &format!("passkey-request:{}", self.id));
        json!({"pin_id": self.id, "sealed": sealed})
    }

    /// The credential that the page gets, or the name of its error.
    fn ask(&self, kind: &str, options: &Value) -> std::result::Result<Value, Value> {
        self.ask_from(kind, options, json!({}))
    }

    fn ask_from(&self, kind: &str, options: &Value, facts: Value) -> std::result::Result<Value, Value> {
        let Account { lab, browser, .. } = self.account;
        let answer = lab.popup(browser, "passkey", self.message(kind, options, facts));
        if answer["ok"] != true {
            return Err(answer["error"].clone());
        }
        let opened = browser.open(&answer["sealed"], &format!("passkey:{}", self.id)).unwrap();
        let facts = json!({"tab_id": 7, "document_id": "TOP", "pin_id": self.id, "kind": kind});
        assert_eq!(opened["facts"], facts);
        Ok(opened["values"].clone())
    }

    fn result(&self, timeout: i64) -> Value {
        let request = json!({"action": "passkey-result", "passkey_protocol": 1, "target": self.target,
                             "timeout": timeout});
        self.account.lab.bench.ask(request)
    }

    fn note(&self, browser: &Browser, reason: &str) -> Value {
        self.account.lab.popup(browser, "passkey-note", json!({"pin_id": self.id, "reason": reason}))
    }
}

#[test]
fn a_registration_waits_for_the_site_and_then_has_the_form_of_keepassxc() {
    let account = Account::new();
    let armed = account.pin("create");
    assert_eq!(armed.result(0), json!({"ok": true, "state": "waiting", "mode": "create", "expires_in": 60}));
    let (options, challenge) = SITE.create(&[]);
    let response = armed.ask("create", &options).unwrap();
    let known = SITE.registered(&response, &challenge);
    let metadata = account.metadata(TITLE);
    assert_eq!(
        armed.result(0),
        json!({"ok": true, "state": "pending", "mode": "create", "rp_id": RP, "origin": ORIGIN,
               "passkey_configured": false, "metadata": metadata, "passkey_delivery": DELIVERY})
    );
    account.saved(|vault, entry| {
        assert!(entry.is_protected(vault, crate::entries::PASSKEY_PENDING));
        assert!(!entry.has_field(vault, record::PRIVATE_KEY));
    });
    let found = account.found(TITLE);
    assert!(found["passkey_pending"] == true && found.get("passkey_configured").is_none());
    // One waits: no second one before a decision, also for a pin.
    let refused = account.pin_for(TITLE, "create", json!({}));
    assert!(refused["ok"] == false && refused["error"].as_str().unwrap().contains("pending"));

    account.accept();
    account.saved(|vault, entry| {
        assert!(!entry.has_field(vault, crate::entries::PASSKEY_PENDING));
        for (key, value, protected) in [
            (record::USERNAME, "synthetic-account", false),
            (record::CREDENTIAL_ID, response["id"].as_str().unwrap(), true),
            (record::RELYING_PARTY, RP, false),
            (record::USER_HANDLE, &b64u(b"synthetic-user-handle"), true),
            (record::FLAG_BE, "1", false),
            (record::FLAG_BS, "1", false),
        ] {
            assert_eq!(entry.field(vault, key), Some(value));
            assert_eq!(entry.is_protected(vault, key), protected, "{key}");
        }
        assert!(entry.is_protected(vault, record::PRIVATE_KEY));
        assert_eq!(entry.tags(vault), ["Passkey"]);
        assert_eq!(entry.password(vault), Some(OLD_PASSWORD));
        assert!(!entry.history(vault).is_empty());
    });
    let found = account.found(TITLE);
    assert!(found["passkey_configured"] == true && found.get("passkey_pending").is_none());

    let armed = account.pin("get");
    let (options, challenge) = SITE.get(&[&known]);
    assert!(SITE.accepts(&known, &armed.ask("get", &options).unwrap(), &challenge, 0x1d));
    assert_eq!(
        armed.result(0),
        json!({"ok": true, "state": "signed", "mode": "get", "rp_id": RP, "origin": ORIGIN,
               "metadata": metadata, "passkey_delivery": DELIVERY})
    );
}

#[test]
fn a_new_passkey_replaces_one_only_on_request_and_the_old_one_stays_in_the_history() {
    let account = Account::new();
    let first = account.register();
    account.accept();
    let second = account.register();
    let error = "passkey already configured; explicit --replace is required; pending passkey kept";
    assert_eq!(account.commit("site-accepted", json!({})), json!({"ok": false, "error": error}));
    assert_eq!(account.commit("site-accepted", json!({"replace": true}))["replaced"], true);
    account.saved(|vault, entry| {
        let id = |entry: &Entry| entry.field(vault, record::CREDENTIAL_ID).map(str::to_owned);
        assert_eq!(id(&entry), Some(b64u(&second.id)));
        assert!(entry.history(vault).iter().any(|old| id(old) == Some(b64u(&first.id))));
        assert_eq!(entry.tags(vault), ["Passkey"]);
    });
    // Only the pending one goes away.
    account.register();
    let discarded = json!({"ok": true, "state": "discarded", "metadata": account.metadata(TITLE)});
    assert_eq!(account.commit("discard", json!({})), discarded);
    assert_eq!(account.field(record::CREDENTIAL_ID), Some(b64u(&second.id)));
    assert_eq!(account.field(crate::entries::PASSKEY_PENDING), None);
    let error = "no pending passkey on this entry; nothing changed";
    assert_eq!(account.commit("site-accepted", json!({})), json!({"ok": false, "error": error}));
}

#[test]
fn a_refused_request_saves_and_signs_nothing() {
    let account = Account::new();
    let known = account.register();
    account.accept();
    let before = account.lab.bench.bytes();
    let refused = |armed: &Armed, kind: &str, options: &Value, facts: Value, name: &str| {
        assert_eq!(armed.ask_from(kind, options, facts), Err(json!(name)));
        assert_eq!(armed.result(0)["state"], "refused");
        // The pin is used up.
        assert!(armed.ask(kind, options).is_err());
    };
    let (excluding, _) = SITE.create(&[&known]);
    refused(&account.pin("create"), "create", &excluding, json!({}), "InvalidStateError");
    let other = account.pin_for(TITLE, "create", json!({"rp_id": "login.example.com"}));
    let (options, _) = SITE.create(&[]);
    refused(&account.armed(other["target"].clone()), "create", &options, json!({}), "SecurityError");

    let unknown = Known { id: vec![1; 32], key: known.key };
    refused(&account.pin("get"), "get", &SITE.get(&[&unknown]).0, json!({}), "NotAllowedError");
    let login = Website { rp_id: "login.example.com", origin: ORIGIN };
    refused(&account.pin("get"), "get", &login.get(&[]).0, json!({}), "NotAllowedError");
    let (options, _) = SITE.get(&[]);
    refused(&account.pin("create"), "get", &options, json!({}), "NotAllowedError");
    for (facts, name) in [
        (json!({"document_id": "CHILD"}), "NotAllowedError"),
        (json!({"tab_id": 8}), "NotAllowedError"),
        (json!({"extra": 1}), "NotAllowedError"),
        (json!({"url": "https://evil.example.net/"}), "SecurityError"),
    ] {
        refused(&account.pin("get"), "get", &options, facts, name);
    }
    let late = account.pin("get");
    account.lab.bench.wait(PIN_TTL);
    assert_eq!(late.result(0)["state"], "expired");
    assert!(late.ask("get", &options).is_err());
    assert_eq!(account.lab.bench.bytes(), before);
}

#[test]
fn a_pin_needs_a_passkey_of_the_origin_and_a_top_document() {
    let account = Account::new();
    let error = |title: &str, mode: &str, more: Value| {
        let answer = account.pin_for(title, mode, more);
        assert_eq!(answer["ok"], false, "{answer}");
        answer["error"].as_str().unwrap().to_owned()
    };
    let none = json!({});
    assert_eq!(
        error("Other site", "create", none.clone()),
        "passkey refused: the page origin is not one of the entry origins"
    );
    assert!(error(TITLE, "get", none).starts_with("passkey refused: "));
    let invalid = "invalid passkey request; nothing changed";
    for (more, expected) in [
        (json!({"rp_id": "other.example.org"}), "passkey refused: --rp-id is not valid for the page origin"),
        (json!({"top_url": "http://login.example.com/"}), invalid),
        (json!({"route": "cdp"}), invalid),
        (json!({"extra": 1}), invalid),
        (json!({"mode": 1}), invalid),
        (json!({"mode": []}), "passkey pin refused; nothing changed"),
        (json!({"frame_id": "CHILD"}), "passkey pin refused: the page changed; list frames and pin again"),
    ] {
        assert_eq!(error(TITLE, "create", more.clone()), expected, "{more}");
        assert!(!account.browser.holds(&account.lab));
    }
    let slot = error(TITLE, "create", json!({"browser_slot": "slot1"}));
    assert!(slot.starts_with("browser slot applies only to the cdp route"));
    let request = json!({"action": "passkey-result", "passkey_protocol": 1, "target": "0".repeat(64)});
    let unknown = json!({"ok": false, "error": "unknown or expired passkey pin"});
    assert_eq!(account.lab.bench.ask(request), unknown);
    account.lab.bench.broker.lock();
    let locked = account.lab.bench.ask(json!({"action": "pin-passkey", "passkey_protocol": 1}));
    assert_eq!(locked["error"], "vault locked");
}

#[test]
fn a_refused_pin_names_a_known_reason() {
    let account = Account::new();
    let error = |more: Value| account.pin_for(TITLE, "create", more)["error"].as_str().unwrap().to_owned();
    for (reply, start) in [
        (json!({"ok": false, "reason": "tab-url"}), "(tab-url): the tab no longer"),
        (json!({"ok": false, "reason": "page-locked"}), "(page-locked): "),
        (json!({"ok": false, "reason": "relay-no-access"}), "(relay-no-access): the browser does not let"),
        // Known words in a code that the extension never sends.
        (json!({"ok": false, "reason": "no-browser-access"}), "(reply): "),
        (
            json!({"ok": false, "reason": "tab-exception-typeerror"}),
            "(tab-exception-typeerror): the extension hit an internal error (exception-typeerror) in the tab check",
        ),
        (json!({"ok": false, "reason": "stale-check"}), "(reply): "),
        (
            json!({"ok": false, "reason": "exception-typeerror"}),
            "(exception-typeerror): the extension hit an internal error",
        ),
        (json!({"ok": false, "reason": "<script>"}), "(reply): "),
        (json!({"ok": false, "reason": "tab-url", "extra": 1}), "(reply): "),
        (json!({"ok": false}), "(refused): "),
        (json!({"ok": false, "reason": "visit-evil-example"}), "(reply): "),
        (json!({"ok": true, "pin_id": "x"}), "(reply): "),
        (json!({"ok": false, "reason": ["tab-url"]}), "(reply): "),
        (json!({"ok": false, "reason": {"a": 1}}), "(reply): "),
    ] {
        let sent = reply.clone();
        account.browser.model().reply = Some(Box::new(move |op, _| (op == "pin").then(|| sent.clone())));
        let error = error(json!({}));
        assert!(error.starts_with(&format!("passkey pin refused {start}")), "{reply}: {error}");
        assert!(!error.contains("script>") && !error.contains("evil"));
    }
    account.browser.model().reply = None;
    assert!(error(json!({"frame_id": "bad id!"})).starts_with("passkey pin refused (frame-id): "));
    assert!(error(json!({"page_id": "0123abcd.7"})).starts_with("passkey pin refused (no-browser): "));
    let how = As { version: Some("0.21.0.1"), ..As::default() };
    let old = account.lab.attach_as(how, &[(7, vec![page("TOP", SETTINGS)])]);
    assert!(error(json!({"page_id": old.page(7)})).starts_with("passkey pin refused (old-extension): "));
    let channel: Weak<Channel> = Arc::downgrade(&account.browser.channel);
    account.browser.model().reply = Some(Box::new(move |op, _| {
        (op == "pin").then(|| {
            channel.upgrade().unwrap().close();
            json!({"ok": false})
        })
    }));
    assert!(error(json!({})).starts_with("passkey pin refused (channel-closed): "));
    let documents: Vec<Document> = vec![page("TOP", SETTINGS)];
    let browser = account.lab.attach(&[(7, documents)]);
    for _ in 0..MAX_PINS {
        assert_eq!(account.lab.pin_password(&browser, 7, "TOP", SETTINGS, json!({}))["ok"], true);
    }
    assert!(error(json!({"page_id": browser.page(7)})).starts_with("passkey pin refused (pins-full): "));
}

#[test]
fn a_waiting_result_reports_the_saved_credential() {
    let account = Account::new();
    let armed = account.pin("create");
    let (options, _) = SITE.create(&[]);
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| armed.result(20));
        armed.ask("create", &options).unwrap();
        assert_eq!(waiter.join().unwrap()["state"], "pending");
    });
}

#[test]
fn a_pin_that_the_browser_used_up_ends_with_its_reason() {
    let account = Account::new();
    let armed = account.pin("create");
    let unknown = armed.note(&account.browser, "page text");
    assert_eq!(unknown["ok"], false);
    // Another connection cannot end the pin.
    let other = account.lab.attach(&[]);
    assert_eq!(armed.note(&other, "untrusted"), json!({"ok": true}));
    assert_eq!(armed.result(0)["state"], "waiting");

    // The receipt is there while the browser still gets the end of the pin.
    let seen = Arc::new(Mutex::new(Value::Null));
    let (broker, target) = (Arc::downgrade(&account.lab.bench.broker), armed.target.clone());
    let kept = seen.clone();
    account.browser.model().reply = Some(Box::new(move |op, _| {
        if op == "release" {
            let request = json!({"action": "passkey-result", "passkey_protocol": 1, "target": target});
            *kept.lock() = broker.upgrade().unwrap().dispatch(request.as_object().unwrap(), None);
        }
        None
    }));
    assert_eq!(armed.note(&account.browser, "untrusted"), json!({"ok": true}));
    let result = armed.result(0);
    assert_eq!((&result["ok"], &result["state"]), (&json!(false), &json!("refused")));
    assert!(result["error"].as_str().unwrap().contains("Trust this address"));
    assert_eq!(*seen.lock(), result);
    assert!(!account.browser.holds(&account.lab));
    assert_eq!(armed.note(&account.browser, "no-reply"), json!({"ok": true}));
    assert_eq!(armed.result(0), result);
}

#[test]
fn an_account_without_a_name_can_be_saved() {
    let account = Account::new();
    let (mut options, challenge) = SITE.create(&[]);
    options["user"]["name"] = json!("");
    SITE.registered(&account.pin("create").ask("create", &options).unwrap(), &challenge);
    account.accept();
    assert_eq!(account.field(record::RELYING_PARTY).as_deref(), Some(RP));
}

#[test]
fn an_entry_without_a_password_gets_its_first_passkey_without_a_replacement() {
    let account = Account::passwordless();
    let known = account.register();
    account.accept();
    let found = account.found(account.title);
    assert_eq!((&found["passwordless"], &found["auth_method"]), (&json!(true), &json!("passkey")));
    assert_eq!(found["passkey_configured"], true);
    account.saved(|vault, entry| {
        assert_eq!(entry.password(vault).unwrap_or_default(), "");
        assert_eq!(entry.notes(vault), Some("Sign-in method: Passkey. No separate site password."));
    });
    let (options, challenge) = SITE.get(&[]);
    let signed = account.pin("get").ask("get", &options).unwrap();
    assert!(SITE.accepts(&known, &signed, &challenge, 0x1d));
    account.register();
    assert_eq!(account.commit("site-accepted", json!({}))["ok"], false);
    assert_eq!(account.commit("site-accepted", json!({"replace": true}))["replaced"], true);
    assert_eq!(account.found(account.title)["passwordless"], true);
}

#[test]
fn an_entry_that_changed_after_the_pin_gets_no_passkey() {
    let account = Account::new();
    let armed = account.pin("create");
    account.lab.add(|vault| titled(vault, TITLE)[0].set_field(vault, "UserName", "changed", None));
    let (options, _) = SITE.create(&[]);
    assert_eq!(armed.ask("create", &options), Err(json!("NotAllowedError")));
    assert_eq!(
        armed.result(0)["error"],
        "passkey refused: the entry changed after the pin; search and pin again"
    );
}
