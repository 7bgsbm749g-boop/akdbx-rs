//! A synthetic phone and a website, through the requests that the phone sends over the pinned connection.

use super::*;
use crate::android_attestation::Rules;
use crate::android_attestation::synthetic::{self, new_key};
use crate::mobile::{PhoneRoutes, code::short_code};
use crate::passkeys::stored;
use crate::passkeys::tests::{Known, SITE, Website};
use crate::versions::{live_entries, sha256_hex};
use akdbx_kdbx::Group;
use rcgen::{KeyPair, PublicKeyData};

pub(super) const TLS_KEY: &[u8] = b"the synthetic public key of the listener";
const DOMAIN: &[u8] = b"akdbx-android-v1\0";
pub(super) const WEB: &str = SITE.origin;
const OTHER: &str = "https://other.example";
const SECRET: &str = "test-password";
/// The user is present and verified, and the passkey can be backed up but is not yet; a new one comes with its data.
const ASSERTED: u8 = 0x0d;
const CREATED: u8 = 0x4d;
const DENIED: &str = r#"{"ok": false}"#;

pub(super) fn fill(vault: &mut Vault) {
    let root = vault.root_group().unwrap();
    // The test key of RFC 6238.
    let otp = Some("otpauth://totp/Mobile?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    let entry = NewEntry {
        title: "Mobile test",
        username: "mobile-test",
        password: SECRET,
        url: Some(WEB),
        otp,
        ..NewEntry::default()
    };
    vault.add_entry(root, entry);
}

/// Two paths with the same text, and an entry in each named group.
fn fill_groups(vault: &mut Vault) {
    fill(vault);
    let root = vault.root_group().unwrap();
    let internet = vault.add_group(root, "Internet");
    let shopping = vault.add_group(internet, "Shopping");
    vault.add_group(root, "Internet/Shopping");
    for (group, title, username) in [(internet, "Mail", "mail-test"), (shopping, "Shop", "shop-test")] {
        let entry = NewEntry { title, username, password: "pw", url: Some(WEB), ..NewEntry::default() };
        vault.add_entry(group, entry);
    }
}

/// The app as the origin of a request of its own.
fn app_origin() -> String {
    format!("android:apk-key-hash:{}", b64u(&Sha256::digest(b"test certificate")))
}

/// A broker whose own HTTPS listener serves the phones.
pub(super) fn lab(fill: fn(&mut Vault)) -> Lab {
    let mut lab = Lab::with(Setup { fill, ..Setup::default() });
    let Site { broker, .. } = lab.pages.0;
    broker.mobile.set_https();
    let parts = Parts {
        routes: Arc::new(PhoneRoutes::new(broker.clone())),
        names: CodenameStore::new(&lab.folder.join("names")),
        ..Setup::default().parts
    };
    lab.pages = Pages(Site { broker, local_origin: Some(BASE.to_owned()), parts: Arc::new(parts) });
    lab
}

pub(super) struct Phone<'a> {
    lab: &'a Lab,
    /// The hardware that attests the key.
    hardware: synthetic::Phone,
    key: SigningKey,
    pub(super) public: String,
    /// The hash that the phone shows as its code.
    pub(super) code: String,
}

impl<'a> Phone<'a> {
    pub(super) fn new(lab: &'a Lab) -> Self {
        let hardware = synthetic::Phone::new();
        let roots: Vec<[u8; 32]> = vec![Sha256::digest(hardware.root.subject_public_key_info()).into()];
        let apps = Box::leak(Box::new([(synthetic::APP, synthetic::signer())]));
        *lab.broker.mobile.rules.write() = Rules { roots: roots.leak(), apps: Some(apps), need_user: true };
        let public = hardware.key.subject_public_key_info();
        let key = p256::pkcs8::DecodePrivateKey::from_pkcs8_der(&hardware.key.serialize_der()).unwrap();
        let code = sha256_hex(&[DOMAIN, TLS_KEY, &public].concat())[..32].to_owned();
        Phone { lab, hardware, key, public: b64u(&public), code }
    }

    fn pair_answer(&self, more: Value) -> Value {
        let mut request = json!({"action": "android-pair", "device": self.code});
        request.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        self.lab.ask(request)
    }

    /// The path of a pairing page.
    #[track_caller]
    fn pair(&self, more: Value) -> String {
        path_of(&self.pair_answer(more))
    }

    fn chain_of(&self, key: &synthetic::Key) -> Value {
        let challenge = Sha256::digest([DOMAIN, TLS_KEY].concat());
        json!(self.hardware.chain(key, &challenge).iter().map(|part| b64u(part)).collect::<Vec<_>>())
    }

    fn chain(&self) -> Value {
        self.chain_of(&synthetic::Key::default())
    }

    /// Approve a link on its page, without the first request of the app.
    fn approve_page(&self, path: &str, password: &str) -> Answer {
        self.lab.post(path, &[("password", password), ("confirmed", "yes")])
    }

    /// Approve new rights, and send the attestation as the app does.
    #[track_caller]
    pub(super) fn approve(&self, more: Value) {
        let page = self.approve_page(&self.pair(more), MASTER);
        page.check(200, &["Android approval granted", "Select Check approval on the phone"]);
        let status = self.call(json!({"kind": "status", "attestation": self.chain()}));
        assert_eq!(status["key"], json!({"level": "TEE", "boot": "verified", "locked": true}));
    }

    /// The answer to a body with more headers than the app sends.
    #[track_caller]
    fn send_with(&self, body: &str, headers: &[(&str, &str)]) -> Answer {
        let all: Vec<_> = [("Content-Type", "application/json")].iter().chain(headers).copied().collect();
        let mut wire = Wire::new(message("POST", "/android/v1", &all, body.as_bytes()));
        wire.tls_key = Some(TLS_KEY);
        let answer = self.lab.serve(wire).expect("an answer");
        assert_eq!(answer.header("Connection"), Some("close"));
        assert_eq!(answer.header("Cache-Control"), Some("no-store"));
        assert_eq!(answer.status, if answer.body.starts_with(r#"{"ok": true"#) { 200 } else { 403 });
        answer
    }

    #[track_caller]
    pub(super) fn send(&self, body: Value) -> Value {
        serde_json::from_str(&self.send_with(&body.to_string(), &[]).body).unwrap()
    }

    #[track_caller]
    fn is_denied(&self, body: Value) -> bool {
        self.send_with(&body.to_string(), &[]).body == DENIED
    }

    #[track_caller]
    fn signed(&self, mut request: Value) -> Value {
        request["nonce"] = self.send(json!({"public": self.public}))["nonce"].clone();
        assert!(request["nonce"].is_string(), "no challenge");
        let message = request.to_string();
        let signature: DerSignature = self.key.sign(&[DOMAIN, message.as_bytes()].concat());
        json!({"public": self.public, "message": message, "signature": b64u(signature.as_bytes())})
    }

    #[track_caller]
    fn call(&self, request: Value) -> Value {
        let body = self.signed(request);
        self.send(body)
    }

    #[track_caller]
    fn refuses(&self, request: Value) {
        assert_eq!(self.call(request).to_string(), json!({"ok": false}).to_string());
    }

    /// The user names of an account list.
    #[track_caller]
    fn names(&self, kind: &str) -> Vec<String> {
        let answer = self.call(json!({"kind": kind, "origin": WEB}));
        let mut names: Vec<String> = answer["choices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|choice| choice["username"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        names
    }

    /// Choose the account of the vault's own entry.
    #[track_caller]
    fn choose(&self, request: &Value) -> Value {
        let answer = self.call(request.clone());
        let choices = answer["choices"].as_array().unwrap().iter();
        let mut found = choices.filter(|choice| choice["title"] == "Mobile test");
        with(request, "selection", found.next().unwrap()["selection"].clone())
    }
}

fn with(request: &Value, name: &str, value: Value) -> Value {
    let mut request = request.clone();
    request[name] = value;
    request
}

#[track_caller]
pub(super) fn path_of(answer: &Value) -> String {
    local(answer["pairing_url"].as_str().unwrap_or_else(|| panic!("no link: {answer}")))
}

/// The options as Android has them: binary values are plain texts.
fn plain(options: &Value) -> String {
    fn change(value: &mut Value) {
        if let Some(text) = value.get("$b64") {
            *value = text.clone();
        }
        match value {
            Value::Object(items) => items.values_mut().for_each(change),
            Value::Array(items) => items.iter_mut().for_each(change),
            _ => {}
        }
    }
    let mut options = options.clone();
    change(&mut options);
    options.to_string()
}

/// The client data that a browser makes itself, and its hash.
fn client_data(kind: &str, challenge: &[u8]) -> (String, String) {
    let data = json!({"type": kind, "challenge": b64u(challenge), "origin": WEB, "crossOrigin": false});
    let data = format!("{data} ");
    let hash = b64u(&Sha256::digest(&data));
    (b64u(data.as_bytes()), hash)
}

/// The website, for requests of the app itself.
fn app_site() -> Website {
    Website { rp_id: SITE.rp_id, origin: app_origin().leak() }
}

fn create_request(site: &Website, exclude: &[&Known]) -> (Value, [u8; 32]) {
    let (options, challenge) = site.create(exclude);
    (json!({"kind": "create", "origin": site.origin, "options": plain(&options)}), challenge)
}

impl Phone<'_> {
    /// Make a passkey for the app, or `None` after a refusal.
    fn register(&self, exclude: &[&Known]) -> Option<Known> {
        let site = app_site();
        let (request, challenge) = create_request(&site, exclude);
        let answer = self.call(request);
        (answer["ok"] == true).then(|| site.registered_with(&answer["credential"], &challenge, CREATED))
    }

    /// Sign in on the website in a browser. `None` when the phone has no account for it.
    fn sign_in(&self, known: &Known) -> Option<bool> {
        let (options, challenge) = SITE.get(&[known]);
        let (data, hash) = client_data("webauthn.get", &challenge);
        let request = json!({"kind": "get", "origin": WEB, "options": plain(&options), "hash": hash});
        let selection = self.call(request.clone())["choices"].get(0)?["selection"].clone();
        let mut credential = self.call(with(&request, "selection", selection))["credential"].take();
        assert_eq!(credential["response"]["clientDataJSON"], "");
        credential["response"]["clientDataJSON"] = json!(data);
        Some(SITE.accepts(known, &credential, &challenge, ASSERTED))
    }
}

fn group(vault: &Vault, name: &str) -> Group {
    vault.groups().into_iter().find(|group| group.name(vault) == Some(name)).unwrap()
}

/// Change the open vault as a merge does.
fn change(lab: &Lab, change: impl FnOnce(&mut Vault)) {
    let mut vault = Vault::clone(&lab.broker.vault().unwrap().vault);
    change(&mut vault);
    lab.broker.replace_vault(vault);
}

fn status(lab: &Lab, device: &str) -> Value {
    lab.ask(json!({"action": "android-pairing-status", "device": device}))
}

fn rights(device: &str, pending: bool, paired: bool, allowed: bool) -> Value {
    json!({"ok": true, "device": device, "paired": paired, "pending": pending,
           "register": allowed, "passwords": allowed})
}

// ----- the approval -----

#[test]
fn a_phone_gets_the_approved_rights_until_the_vault_locks() {
    let lab = lab(fill);
    let phone = Phone::new(&lab);
    let key = json!({"level": "TEE", "boot": "verified", "locked": true});
    let status = |allowed: bool| json!({"ok": true, "passwords": allowed, "register": allowed, "key": key});
    assert!(phone.is_denied(json!({"public": phone.public})));
    let few = json!({"register": false, "passwords": false});
    let path = phone.pair(few.clone());
    phone.approve_page(&path, "wrong").check(401, &["The master password is not correct."]);
    phone.approve(few);
    phone.approve_page(&path, MASTER).check(404, &["This Android link has expired or is invalid"]);
    assert_eq!(phone.call(json!({"kind": "status"})), status(false));
    let request = json!({"kind": "password", "origin": WEB});
    phone.refuses(request.clone());
    // A new link shows its rights, and changes nothing before the approval.
    let page = lab.get(&phone.pair(json!({})));
    check_page(&page);
    page.check(
        200,
        &["<li>Sign in with passkeys</li><li>Create passkeys</li>\
           <li>Receive passwords and authenticator codes</li>"],
    );
    assert_eq!(phone.call(json!({"kind": "status"})), status(false));
    phone.approve(json!({}));
    assert_eq!(phone.call(json!({"kind": "status"})), status(true));
    let body = phone.signed(request.clone());
    let text = body.to_string();
    assert_eq!(phone.send_with(&text, &[("Origin", OTHER)]).body, DENIED);
    let damaged = with(&body, "message", json!(format!("{} ", body["message"].as_str().unwrap())));
    assert!(phone.is_denied(damaged));
    let list = phone.send_with(&text, &[]);
    assert!(list.has("mobile-test") && !list.has(SECRET));
    assert!(phone.is_denied(body));
    // A selection is for one site, one delivery and this grant.
    let selected = phone.choose(&request);
    phone.refuses(with(&selected, "origin", json!(OTHER)));
    let answer = phone.call(selected.clone());
    assert_eq!(answer, json!({"ok": true, "username": "mobile-test", "password": SECRET}));
    phone.refuses(selected);
    let pending = phone.signed(phone.choose(&request));
    let unpaired = lab.ask(json!({"action": "android-unpair", "device": phone.code}));
    assert_eq!(unpaired, json!({"ok": true, "device": phone.code}));
    assert!(phone.is_denied(pending));
    phone.approve(json!({}));
    lab.broker.lock();
    assert!(phone.is_denied(json!({"public": phone.public})));
}

#[test]
fn a_grant_answers_only_after_the_attestation_of_its_key() {
    let lab = lab(fill);
    let phone = Phone::new(&lab);
    let request = json!({"kind": "password", "origin": WEB});
    let status = |chain: Value| json!({"kind": "status", "attestation": chain});
    phone.approve_page(&phone.pair(json!({})), MASTER).check(200, &[]);
    phone.refuses(request.clone());
    phone.refuses(with(&request, "attestation", phone.chain()));
    phone.refuses(json!({"kind": "status"}));
    phone.refuses(status(json!(vec!["AAAA"; 17])));
    phone.refuses(status(json!("AAAA")));
    // The phone learns why its key is refused.
    let reason = |chain| phone.call(status(chain))["error"].as_str().unwrap().to_owned();
    let weak = synthetic::Key { user: false, timeout: None, ..synthetic::Key::default() };
    assert_eq!(reason(phone.chain_of(&weak)), "attestation: the key can be used without the user's unlock");
    let mut other = synthetic::Phone::new();
    let own: [KeyPair; 2] = [&phone.hardware.root, &phone.hardware.batch]
        .map(|key| KeyPair::try_from(key.serialize_der()).unwrap());
    [other.root, other.batch] = own;
    other.key = new_key();
    let challenge = Sha256::digest([DOMAIN, TLS_KEY].concat());
    let chain: Vec<String> =
        other.chain(&synthetic::Key::default(), &challenge).iter().map(|part| b64u(part)).collect();
    assert_eq!(reason(json!(chain)), "attestation: the attestation describes another key");
    assert_eq!(phone.call(status(phone.chain()))["ok"], true);
    assert_eq!(phone.names("password"), ["mobile-test"]);
    // A new approval of the same phone needs a new attestation.
    phone.approve_page(&phone.pair(json!({})), MASTER).check(200, &[]);
    phone.refuses(request);
}

#[test]
fn challenges_and_selections_end_with_a_new_approval_or_a_change_of_the_vault() {
    let lab = lab(fill);
    let phone = Phone::new(&lab);
    let request = json!({"kind": "password", "origin": WEB});
    phone.approve(json!({}));
    let selected = phone.choose(&request);
    let pending = phone.signed(request.clone());
    phone.approve(json!({}));
    assert!(phone.is_denied(pending));
    phone.refuses(selected);
    let selected = phone.choose(&request);
    lab.broker.writes.invalidate_revision(&lab.broker, None);
    phone.refuses(selected);
    // Each has its own time.
    let selected = phone.choose(&request);
    lab.wait(121.0);
    phone.refuses(selected);
    let pending = phone.signed(request);
    lab.wait(60.0);
    assert!(phone.is_denied(pending));
}

#[test]
fn a_phone_has_few_live_challenges_and_lists() {
    let lab = lab(fill);
    let phone = Phone::new(&lab);
    phone.approve(json!({}));
    let request = json!({"kind": "password", "origin": WEB});
    for _ in 0..32 {
        assert_eq!(phone.call(request.clone())["ok"], true);
    }
    phone.refuses(request.clone());
    for _ in 0..32 {
        assert_eq!(phone.send(json!({"public": phone.public}))["ok"], true);
    }
    assert!(phone.is_denied(json!({"public": phone.public})));
    lab.wait(121.0);
    assert_eq!(phone.call(request)["ok"], true);
}

#[test]
fn only_the_listener_with_the_pinned_key_answers_a_plain_request() {
    let lab = lab(fill);
    let phone = Phone::new(&lab);
    let body = json!({"public": phone.public, "announce": true}).to_string();
    let answer = |path: &str, headers: &[(&str, &str)], key| {
        let mut wire = Wire::new(message("POST", path, headers, body.as_bytes()));
        wire.tls_key = key;
        lab.serve(wire).expect("an answer")
    };
    let json = [("Content-Type", "application/json")];
    answer("/android/v1", &json, Some(TLS_KEY)).check(200, &["\"code\""]);
    for (headers, key) in [
        (&json[..], None),
        (&[("Content-Type", "application/json; charset=utf-8")], Some(TLS_KEY)),
        (&[json[0], json[0]], Some(TLS_KEY)),
        (&[json[0], ("Content-Length", "5")], Some(TLS_KEY)),
        (&[json[0], ("Transfer-Encoding", "chunked")], Some(TLS_KEY)),
        (&[json[0], ("Host", "other.example")], Some(TLS_KEY)),
    ] {
        let answer = answer("/android/v1", headers, key);
        assert_eq!((answer.status, &answer.body[..]), (403, DENIED), "{headers:?}");
    }
    assert_eq!(answer("/android/v1?a=b", &json, Some(TLS_KEY)).status, 404);
    lab.get("/android/v1").check(403, &[DENIED]);
}

// ----- the short code -----

#[test]
fn a_phone_that_announced_its_key_pairs_by_its_short_code() {
    let lab = lab(fill);
    let phone = Phone::new(&lab);
    let short = short_code(&phone.code).unwrap();
    let pair = |more: Value| phone.pair_answer(with(&more, "device", json!(short)));
    assert!(pair(json!({}))["error"].as_str().unwrap().starts_with("no phone shows this code"));
    // The announcement gives the phone its code and grants nothing.
    let announce = |value: Value| phone.send(json!({"public": phone.public, "announce": value}));
    assert_eq!(announce(json!(true)), json!({"ok": true, "code": short}));
    assert_eq!(announce(json!("yes")), json!({"ok": false}));
    assert!(phone.is_denied(json!({"public": phone.public})));
    let answer = pair(json!({"register": false, "passwords": true}));
    assert_eq!((&answer["device"], &answer["code"]), (&json!(phone.code), &json!(short)));
    let path = path_of(&answer);
    let page = lab.get(&path);
    page.check(
        200,
        &[
            &format!("<p class=\"pairing-code\">{short}</p>"),
            "<li>Sign in with passkeys</li><li>Receive passwords and authenticator codes</li>",
            "<li>Every site and entry in your vault</li>",
        ],
    );
    assert!(!page.has(&phone.code));
    phone.approve_page(&path, MASTER).check(200, &[]);
    let unpaired = lab.ask(json!({"action": "android-unpair", "device": short}));
    assert_eq!(unpaired, json!({"ok": true, "device": phone.code, "code": short}));
    // The code ends after half an hour. A live pairing link keeps it, and one that is over does not.
    lab.wait(1700.0);
    assert_eq!(pair(json!({}))["ok"], true);
    lab.wait(150.0);
    assert_eq!(pair(json!({}))["ok"], true);
    lab.wait(601.0);
    assert!(pair(json!({}))["error"].as_str().unwrap().starts_with("no phone shows this code"));
    // A full table refuses a new phone. The full code still pairs one of an older version.
    let table = |number: u8| {
        let public = b64u(&[number; 91]);
        phone.send(json!({"public": public, "announce": true}))["ok"].clone()
    };
    assert!((0..64).all(|number| table(number) == true));
    assert_eq!((announce(json!(true)), table(0)), (json!({"ok": false}), json!(true)));
    assert_eq!(phone.pair_answer(json!({}))["ok"], true);
    for device in [json!(null), json!("ABCD-EFG1"), json!(phone.code.to_uppercase()), json!(5)] {
        let error = &phone.pair_answer(json!({"device": device}))["error"];
        assert_eq!(error, "use the device code shown by AKDBX, such as ABCD-EFGH");
    }
}

// ----- the limits -----

#[test]
fn a_phone_with_limits_gets_nothing_outside_them() {
    let lab = lab(fill_groups);
    let phone = Phone::new(&lab);
    // A path that names two groups, or none.
    for groups in [json!(["Internet/Shopping"]), json!(["Missing"])] {
        let error = &phone.pair_answer(json!({"groups": groups}))["error"];
        assert!(error.as_str().unwrap().contains("exactly one vault group"));
    }
    let names = |limits: Value, kind: &str| {
        phone.approve(limits);
        phone.names(kind)
    };
    let all = ["mail-test", "mobile-test", "shop-test"];
    assert_eq!(names(json!({"sites": ["https://example.com"]}), "password"), all);
    phone.refuses(json!({"kind": "password", "origin": OTHER}));
    for group in ["Internet", "Internet/"] {
        assert_eq!(names(json!({"groups": [group]}), "password"), ["mail-test", "shop-test"]);
    }
    assert_eq!(names(json!({"sites": ["example.com"]}), "totp"), ["mobile-test"]);
    assert!(names(json!({"groups": ["Internet"]}), "totp").is_empty());
    phone.approve(json!({"sites": ["other.example"]}));
    phone.refuses(json!({"kind": "password", "origin": WEB}));
    phone.refuses(json!({"kind": "totp", "origin": WEB}));
    // The page names the limits in the order given.
    let limits = json!({"sites": ["example.com", "b.example.net/"], "groups": ["Internet"]});
    let answer = phone.pair_answer(limits);
    assert_eq!(
        (&answer["sites"], &answer["groups"]),
        (&json!(["example.com", "b.example.net"]), &json!(["Internet"]))
    );
    let page = lab.get(&path_of(&answer));
    page.check(
        200,
        &[
            "<li>example.com and its subdomains</li><li>b.example.net and its subdomains</li>",
            "Entries in the group &quot;Internet&quot; and its subgroups",
            "New passkeys go to the group &quot;Internet&quot;",
            "<p class=\"pairing-code is-long\">",
        ],
    );
    assert!(!page.has("Every site and entry"));
    for bad in [
        json!({"sites": ["http://example.com"]}),
        json!({"sites": ["a b"]}),
        json!({"groups": [""]}),
        json!({"groups": ["/"]}),
        json!({"groups": [5]}),
        json!({"sites": vec!["x.test"; 33]}),
        json!({"sites": "example.com"}),
        json!({"sites": ["https://example.com/login"]}),
        json!({"sites": ["example.com?a=b"]}),
        json!({"sites": ["example.com#top"]}),
    ] {
        assert_eq!(phone.pair_answer(bad.clone())["ok"], false, "{bad}");
    }
}

#[test]
fn the_page_of_a_locked_vault_checks_the_groups() {
    let lab = lab(fill_groups);
    let phone = Phone::new(&lab);
    lab.broker.lock();
    let path = phone.pair(json!({"groups": ["Internet/Shopping"]}));
    phone.approve_page(&path, MASTER).check(409, &["exactly one vault group"]);
    assert_eq!(status(&lab, &phone.code), rights(&phone.code, false, false, false));
}

// ----- passkeys -----

#[test]
fn an_app_makes_a_passkey_and_a_browser_signs_in_with_it() {
    let lab = lab(fill);
    let phone = Phone::new(&lab);
    phone.approve(json!({}));
    let site = app_site();
    let (request, challenge) = create_request(&site, &[]);
    let answer = phone.call(request.clone());
    assert!(!answer.to_string().contains("PRIVATE KEY"));
    let known = site.registered_with(&answer["credential"], &challenge, CREATED);
    // A registration delivers no secret, and a repeated one makes no second key.
    let lines =
        || lab.broker.fill_log.dispatch(json!({"action": "fill-log"}).as_object().unwrap())["lines"].clone();
    assert_eq!(lines(), json!([]));
    phone.refuses(request);
    let (options, challenge) = SITE.get(&[&known]);
    let (_, hash) = client_data("webauthn.get", &challenge);
    let request = json!({"kind": "get", "origin": WEB, "options": plain(&options), "hash": hash});
    phone.refuses(with(&request, "origin", json!("https://unrelated.test")));
    let selection = phone.call(request.clone())["choices"][0]["selection"].clone();
    let other = with(&request, "hash", json!(b64u(&[0; 32])));
    phone.refuses(with(&other, "selection", selection.clone()));
    let reply = phone.call(with(&request, "selection", selection));
    let line = lines()[0].clone();
    assert_eq!((&line["mode"], &line["outcome"]), (&json!("passkey"), &json!("filled")));
    assert!(!line.to_string().contains(reply["credential"]["response"]["signature"].as_str().unwrap()));
    assert_eq!(phone.sign_in(&known), Some(true));
}

#[test]
fn an_app_signs_in_with_the_passkey_of_a_browser() {
    let lab = lab(fill);
    let phone = Phone::new(&lab);
    phone.approve(json!({"register": true}));
    let (options, challenge) = SITE.create(&[]);
    let (data, hash) = client_data("webauthn.create", &challenge);
    let request = json!({"kind": "create", "origin": WEB, "options": plain(&options), "hash": hash});
    let mut created = phone.call(request)["credential"].take();
    assert_eq!(created["response"]["clientDataJSON"], "");
    created["response"]["clientDataJSON"] = json!(data);
    let known = SITE.registered_with(&created, &challenge, CREATED);
    let site = app_site();
    let (options, challenge) = site.get(&[&known]);
    let request =
        json!({"kind": "get", "origin": site.origin, "app": "org.example.one", "options": plain(&options)});
    // The provider makes the client data of an app here.
    phone.refuses(with(&request, "hash", json!(b64u(&[0; 32]))));
    let selection = phone.call(request.clone())["choices"][0]["selection"].clone();
    let selected = with(&request, "selection", selection);
    phone.refuses(with(&selected, "app", json!("org.example.other")));
    let reply = phone.call(selected);
    assert!(site.accepts(&known, &reply["credential"], &challenge, ASSERTED));
}

#[test]
fn a_phone_with_groups_saves_its_passkeys_in_the_first_one() {
    let lab = lab(|vault| {
        fill(vault);
        let root = vault.root_group().unwrap();
        for name in ["Zeta", "Alpha", "Other"] {
            vault.add_group(root, name);
        }
    });
    let phone = Phone::new(&lab);
    phone.approve(json!({"sites": ["example.com"], "groups": ["Zeta", "Alpha"]}));
    // The grant holds the groups themselves: a new name or place keeps them.
    change(&lab, |vault| {
        let (zeta, other) = (group(vault, "Zeta"), group(vault, "Other"));
        zeta.set_child(vault, "Name", "Renamed");
        zeta.move_to(vault, other);
    });
    let places = || {
        let open = lab.broker.vault().unwrap();
        let vault = &open.vault;
        let passkeys = live_entries(vault).into_iter().filter(|entry| stored(vault, *entry).is_some());
        let mut names: Vec<String> =
            passkeys.map(|entry| entry.parent(vault).unwrap().name(vault).unwrap().to_owned()).collect();
        names.sort();
        names
    };
    let known = phone.register(&[]).unwrap();
    assert_eq!(places(), ["Renamed"]);
    let other = Website { rp_id: "example.net", origin: app_origin().leak() };
    phone.refuses(create_request(&other, &[]).0);
    assert_eq!(phone.sign_in(&known), Some(true));
    // A phone with another group does not see the passkey, so the site cannot exclude it there.
    phone.approve(json!({"groups": ["Alpha"]}));
    assert_eq!(phone.sign_in(&known), None);
    assert!(phone.register(&[&known]).is_some());
    assert_eq!(places(), ["Alpha", "Renamed"]);
    phone.approve(json!({}));
    assert!(phone.register(&[&known]).is_none());
    // A group that is gone after the approval saves nothing.
    phone.approve(json!({"groups": ["Other/Renamed"]}));
    change(&lab, |vault| group(vault, "Renamed").delete(vault));
    assert!(phone.register(&[]).is_none());
    assert_eq!(places(), ["Alpha"]);
}

// ----- the fill log -----

#[test]
fn each_delivery_adds_a_line_to_the_fill_log() {
    let lab = lab(fill);
    let phone = Phone::new(&lab);
    phone.approve(json!({}));
    let lines = || {
        let answer = lab.ask(json!({"action": "fill-log"}));
        answer["lines"].as_array().unwrap().clone()
    };
    let deliver = |kind: &str| {
        let request = json!({"kind": kind, "origin": WEB});
        let selected = phone.choose(&request);
        phone.call(selected)
    };
    phone.call(json!({"kind": "password", "origin": WEB}));
    assert!(lines().is_empty());
    assert_eq!(deliver("password")["password"], SECRET);
    let text = lines()[0].to_string();
    assert!(!text.contains(SECRET));
    let line = &lines()[0];
    for (name, value) in [
        ("action", json!("android-phone")),
        ("route", json!("android-phone")),
        ("outcome", json!("filled")),
        ("mode", json!("password")),
        ("session", Value::Null),
        ("entry", json!({"title": "Mobile test", "site": WEB})),
        ("target_site", json!(WEB)),
    ] {
        assert_eq!(line[name], value, "{name}");
    }
    let code = deliver("totp")["code"].as_str().unwrap().to_owned();
    assert!(code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()));
    assert_eq!(lines().iter().filter(|line| line["mode"] == "totp").count(), 1);
    // The review of the fills that named no session shows it.
    let session = lab.ask(json!({"action": "fill-session-start", "label": "check"}))["fill_session"].clone();
    let ended = lab.ask(json!({"action": "fill-session-end", "fill_session": session}));
    let has = |line: &Value| line["route"] == "android-phone" && line["session"].is_null();
    assert!(ended["lines"].as_array().unwrap().iter().any(has));
}

// ----- the notifications -----

/// Wait for the approval of a phone. The address of the callback answers nobody.
fn subscribe(lab: &Lab, code: Option<&str>) -> String {
    let url = format!("https://127.0.0.1:1/{}", crate::random::hex(8));
    let mut request = json!({"action": "subscribe-pairing", "notification_protocol": 1, "webhook_url": url});
    if let Some(code) = code {
        request["code"] = json!(code);
    }
    lab.ask(request)["subscription_id"].as_str().expect("a receipt").to_owned()
}

fn waits(lab: &Lab, subscription: &str) -> bool {
    let request = json!({"action": "pairing-subscription-status", "subscription_id": subscription});
    lab.ask(request)["state"] == "subscribed"
}

#[test]
fn an_approval_wakes_only_the_waits_for_this_phone() {
    let lab = lab(fill);
    let phone = Phone::new(&lab);
    let few = json!({"register": false, "passwords": false});
    let path = phone.pair(few.clone());
    assert_eq!(status(&lab, &phone.code), rights(&phone.code, true, false, false));
    let device = "ab".repeat(16);
    let others = [subscribe(&lab, None), subscribe(&lab, Some(&device))];
    let first = subscribe(&lab, Some(&phone.code));
    phone.approve_page(&path, "wrong").check(401, &[]);
    assert!(waits(&lab, &first));
    phone.approve_page(&path, MASTER).check(200, &[]);
    assert!(!waits(&lab, &first) && others.iter().all(|other| waits(&lab, other)));
    // A wait for new rights is for the new approval, and not for the one that is still there.
    let path = phone.pair(json!({}));
    let second = subscribe(&lab, Some(&phone.code));
    assert_eq!(status(&lab, &phone.code), rights(&phone.code, true, true, false));
    assert!(waits(&lab, &second));
    phone.approve_page(&path, MASTER).check(200, &[]);
    assert!(!waits(&lab, &second));
    assert_eq!(status(&lab, &phone.code), rights(&phone.code, false, true, true));
    // The user approved before the wait came.
    assert!(!waits(&lab, &subscribe(&lab, Some(&phone.code))));
    lab.broker.lock();
    assert_eq!(status(&lab, &phone.code), rights(&phone.code, false, false, false));
    lab.unlock();
    assert!(waits(&lab, &subscribe(&lab, Some(&phone.code))));
}

// ----- the links -----

#[test]
fn a_blocked_unlock_link_ends_the_pairing_links() {
    let lab = lab(fill);
    let phone = Phone::new(&lab);
    let path = phone.pair(json!({}));
    for status in [401, 401, 403] {
        assert_eq!(phone.approve_page(&path, "wrong").status, status);
    }
    lab.get(&path).check(404, &[]);
    let error = "an unblocked broker HTTPS listener is required for Android pairing";
    assert_eq!(phone.pair_answer(json!({}))["error"], error);
}

#[test]
fn a_pairing_link_needs_the_own_listener_and_has_a_limit() {
    let plain = Lab::new();
    let request = |lab: &Lab, number: usize| {
        lab.ask(json!({"action": "android-pair", "device": format!("{number:032x}")}))
    };
    assert!(request(&plain, 0)["error"].as_str().unwrap().contains("HTTPS listener"));
    let lab = lab(fill);
    assert!((0..16).all(|number| request(&lab, number)["ok"] == true));
    // A new link of the same phone replaces its old one.
    assert_eq!(request(&lab, 3)["ok"], true);
    assert_eq!(request(&lab, 16)["error"], "too many pending Android pairings");
    lab.wait(600.0);
    assert_eq!(request(&lab, 16)["ok"], true);
}

// ----- the passkey of the fill approvals -----

#[test]
fn the_vault_credentials_open_the_setup_of_the_approval_passkey() {
    let lab = Lab::new();
    let (_, path) = lab.stage(json!({"action": "approver-enroll"}));
    let page = lab.get(&path);
    check_page(&page);
    page.check(200, &["Fill approval passkey", "Continue only if you asked to "]);
    lab.post(&path, &[("password", "wrong"), ("confirmed", "yes")]).check(401, &[]);
    let page = lab.post(&path, &[("password", MASTER), ("confirmed", "yes")]);
    page.check(200, &["data-token=\""]);
    lab.get(&path).check(404, &["<code>akdbx approver enroll</code>"]);
}
