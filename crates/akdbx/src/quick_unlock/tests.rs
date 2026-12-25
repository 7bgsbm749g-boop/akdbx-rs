use super::*;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePublicKey;

const MASTER: &str = "synthetic master \"é\u{1F511}\\";
const CREDENTIAL: &[u8] = b"synthetic-credential-id-0001";
const SECRET: [u8; 32] = [7; 32];
const SALT: [u8; 32] = [b's'; 32];
const ORIGIN: &str = "https://node.example:9443";
const RP: &str = "node.example";

/// A synthetic credential key that signs like an authenticator.
struct Key(SigningKey);

struct Signed {
    client: String,
    data: Vec<u8>,
    signature: Vec<u8>,
}

struct Page<'a> {
    origin: &'a str,
    rp: &'a str,
    flags: u8,
    kind: &'a str,
}

const PAGE: Page<'static> = Page { origin: ORIGIN, rp: RP, flags: 5, kind: "webauthn.get" };

impl Key {
    fn new(byte: u8) -> Self {
        Key(SigningKey::from_slice(&[byte; 32]).unwrap())
    }

    fn public(&self) -> Vec<u8> {
        self.0.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec()
    }

    fn sign(&self, client: String, page: &Page<'_>) -> Signed {
        let mut data = Sha256::digest(page.rp).to_vec();
        data.extend([page.flags, 0, 0, 0, 7]);
        let message = [&data[..], &Sha256::digest(&client)].concat();
        let signature: DerSignature = self.0.sign(&message);
        Signed { client, data, signature: signature.as_bytes().to_vec() }
    }

    fn assertion(&self, challenge: &[u8], page: &Page<'_>) -> Signed {
        let client = json!({"type": page.kind, "challenge": b64u(challenge), "origin": page.origin,
                            "crossOrigin": false});
        self.sign(json::spaced(&client), page)
    }
}

#[derive(Default)]
struct MemoryStore {
    records: Mutex<Vec<Value>>,
    broken: Mutex<bool>,
    /// Another broker changes the file.
    busy: Mutex<bool>,
}

impl SetupStore for MemoryStore {
    fn available(&self) -> bool {
        true
    }

    fn load(&self) -> io::Result<Vec<Value>> {
        let broken = *self.broken.lock();
        if broken { Err(io::Error::other("damaged")) } else { Ok(self.records.lock().clone()) }
    }

    fn save(&self, records: &[Value]) -> io::Result<()> {
        *self.records.lock() = records.to_vec();
        Ok(())
    }

    fn hold(&self, _wait: Duration) -> io::Result<Held> {
        if *self.busy.lock() { Err(io::ErrorKind::WouldBlock.into()) } else { Ok(Box::new(())) }
    }

    fn load_offer_hidden(&self) -> io::Result<bool> {
        self.load().map(|_| false)
    }

    fn save_offer_hidden(&self, _hidden: bool) -> io::Result<()> {
        self.load().map(|_| ())
    }
}

fn quick(store: &Arc<MemoryStore>, vault: &str) -> QuickUnlock {
    QuickUnlock::new(store.clone(), vault.to_owned(), Clock::new(|| 1000.5))
}

fn keys(password: Option<&str>, material: Option<&[u8]>) -> SavedKeys {
    SavedKeys {
        password: password.map(|text| text.to_owned().into()),
        material: material.map(|data| data.to_vec().into()),
        derived: None,
    }
}

fn enroll(quick: &QuickUnlock, rp_id: &str, credential: &[u8], password: &str) -> Result<(), EnrollError> {
    let public_key = &Key::new(1).public();
    let setup = NewSetup { credential, prf: &SECRET, salt: &SALT, public_key, alg: -7 };
    quick.enroll(rp_id, &setup, &keys(Some(password), None))
}

fn verify(quick: &QuickUnlock, credential: &[u8], signed: &Signed) -> Result<(), VerifyError> {
    let answer = Assertion {
        credential,
        client_data: signed.client.as_bytes(),
        authenticator_data: &signed.data,
        signature: &signed.signature,
    };
    quick.verify(RP, ORIGIN, &answer, "unlock")
}

fn challenge(quick: &QuickUnlock) -> [u8; 32] {
    quick.new_challenge(RP, PAGE_LIFETIME, "unlock")
}

const EXPIRED: Result<(), VerifyError> = Err(VerifyError::Refused(QuickUnlockError::PageExpired));
const NO_SETUP: Result<(), VerifyError> = Err(VerifyError::Refused(QuickUnlockError::NoSetup));
const BAD: Result<(), VerifyError> = Err(VerifyError::BadAssertion);

#[test]
fn a_setup_opens_only_after_a_valid_signature_for_this_page() {
    let store = Arc::<MemoryStore>::default();
    let (quick, key) = (quick(&store, "vault-a"), Key::new(1));
    let (token, salt) = quick.new_setup(RP, PAGE_LIFETIME);
    assert!(quick.issued(&token) && !quick.issued("other"));
    assert_eq!((quick.take_setup(&token, RP), quick.take_setup(&token, RP)), (Some(salt), None));
    let setup =
        NewSetup { credential: CREDENTIAL, prf: &SECRET, salt: &salt, public_key: &key.public(), alg: -7 };
    quick.enroll(RP, &setup, &keys(Some(MASTER), Some(b"<KeyFile>material</KeyFile>"))).unwrap();
    assert_eq!(quick.credentials(RP), [Credential { id: b64u(CREDENTIAL), salt: b64u(&salt) }]);
    assert_eq!(quick.registrations(RP), [(b64u(CREDENTIAL), Some(1000))]);
    assert!(quick.credentials("other.example").is_empty());
    let first = key.assertion(&challenge(&quick), &PAGE);
    assert_eq!(verify(&quick, CREDENTIAL, &first), Ok(()));
    let keys = quick.open(RP, CREDENTIAL, &SECRET).unwrap();
    assert_eq!(keys.password.unwrap().as_str(), MASTER);
    assert_eq!(keys.material.unwrap().as_slice(), b"<KeyFile>material</KeyFile>");
    // The challenge works once.
    assert_eq!(verify(&quick, CREDENTIAL, &first), EXPIRED);
    let default_port = Page { origin: "HTTPS://Node.Example:9443/path", ..PAGE };
    assert_eq!(verify(&quick, CREDENTIAL, &key.assertion(&challenge(&quick), &default_port)), Ok(()));
    // A touch on another page of the same host name, or another key, opens nothing.
    for (page, result) in [
        (Page { origin: "http://node.example:8080", ..PAGE }, BAD),
        (Page { origin: "https://node.example", ..PAGE }, BAD),
        (Page { origin: "https://evil.example", ..PAGE }, BAD),
        (Page { origin: "https://node.example:x", ..PAGE }, Err(VerifyError::Malformed)),
        (Page { rp: "evil.example", ..PAGE }, BAD),
        (Page { flags: 4, ..PAGE }, BAD),
        (Page { kind: "webauthn.create", ..PAGE }, BAD),
    ] {
        assert_eq!(verify(&quick, CREDENTIAL, &key.assertion(&challenge(&quick), &page)), result);
    }
    assert_eq!(verify(&quick, CREDENTIAL, &Key::new(2).assertion(&challenge(&quick), &PAGE)), BAD);
    // An unknown challenge (an old page) is not an attempt, and neither is a key without a setup.
    assert_eq!(verify(&quick, CREDENTIAL, &key.assertion(&[0; 32], &PAGE)), EXPIRED);
    assert_eq!(verify(&quick, b"another", &key.assertion(&challenge(&quick), &PAGE)), NO_SETUP);
    // A wrong secret from the right key: a browser that computes PRF differently.
    for secret in [&[0; 32][..], b"short"] {
        assert_eq!(quick.open(RP, CREDENTIAL, secret).err(), Some(QuickUnlockError::Mismatch));
    }
    let saved = Value::from(store.records.lock().clone()).to_string();
    assert!(!saved.contains("synthetic master") && !saved.contains("material"));
    assert_eq!((quick.forget(RP, None).unwrap(), quick.count(RP)), (1, 0));
}

#[test]
fn client_data_that_is_no_answer_is_told_apart() {
    let store = Arc::<MemoryStore>::default();
    let quick = quick(&store, "vault-a");
    enroll(&quick, RP, CREDENTIAL, MASTER).unwrap();
    let key = Key::new(1);
    for (client, result) in [
        ("not json", BAD),
        ("{}", BAD),
        ("[]", EXPIRED),
        (r#"{"challenge": 5}"#, EXPIRED),
        (r#"{"challenge": null}"#, EXPIRED),
    ] {
        assert_eq!(verify(&quick, CREDENTIAL, &key.sign(client.to_owned(), &PAGE)), result, "{client}");
    }
    let name = b64u(&challenge(&quick));
    let other = json!({"type": "webauthn.get", "challenge": name, "origin": ORIGIN, "crossOrigin": true});
    assert_eq!(verify(&quick, CREDENTIAL, &key.sign(other.to_string(), &PAGE)), BAD);
    // A page of another action.
    let signed = key.assertion(&quick.new_challenge(RP, PAGE_LIFETIME, "other"), &PAGE);
    assert_eq!(verify(&quick, CREDENTIAL, &signed), EXPIRED);
    let mut signed = key.assertion(&challenge(&quick), &PAGE);
    signed.data.truncate(36);
    assert_eq!(verify(&quick, CREDENTIAL, &signed), BAD);
    let signed = key.assertion(&challenge(&quick), &PAGE);
    quick.end_challenges();
    assert_eq!(verify(&quick, CREDENTIAL, &signed), EXPIRED);
}

#[test]
fn tokens_and_challenges_expire_and_are_bounded() {
    let time = Arc::new(Mutex::new(0.0));
    let clock = Arc::clone(&time);
    let store = Arc::<MemoryStore>::default();
    let quick = QuickUnlock::new(store, "vault-a".into(), Clock::new(move || *clock.lock()));
    enroll(&quick, RP, CREDENTIAL, MASTER).unwrap();
    let key = Key::new(1);
    let (token, _) = quick.new_setup(RP, 60.0);
    assert_eq!(quick.take_setup(&quick.new_setup(RP, 600.0).0, "other.example"), None);
    let old = quick.new_challenge(RP, 60.0, "unlock");
    let other = quick.new_challenge("other.example", 600.0, "unlock");
    *time.lock() = 61.0;
    assert!(!quick.issued(&token));
    assert_eq!(quick.take_setup(&token, RP), None);
    for challenge in [old, other] {
        assert_eq!(verify(&quick, CREDENTIAL, &key.assertion(&challenge, &PAGE)), EXPIRED);
    }
    let tokens: Vec<_> = (0..MAX_PENDING + 1).map(|_| quick.new_setup(RP, 600.0).0).collect();
    assert!(!quick.issued(&tokens[0]) && quick.issued(&tokens[1]));
    quick.end_setups();
    assert!(!quick.issued(&tokens[1]));
}

#[test]
fn setups_belong_to_one_vault() {
    let store = Arc::<MemoryStore>::default();
    let (first, second) = (quick(&store, "vault-a"), quick(&store, "vault-b"));
    enroll(&first, RP, CREDENTIAL, MASTER).unwrap();
    assert_eq!((second.count(RP), second.forget(RP, None).unwrap()), (0, 0));
    let signed = Key::new(1).assertion(&challenge(&second), &PAGE);
    assert_eq!(verify(&second, CREDENTIAL, &signed), NO_SETUP);
    // A record that is moved to another vault does not open there.
    store.records.lock()[0]["vault"] = json!("vault-b");
    assert_eq!(second.open(RP, CREDENTIAL, &SECRET).err(), Some(QuickUnlockError::Mismatch));
}

#[test]
fn the_limits_refuse_a_new_key_and_keep_the_others() {
    let store = Arc::<MemoryStore>::default();
    let first = quick(&store, "vault-a");
    let name = |number: usize| format!("credential-{number}").into_bytes();
    for number in 0..MAX_RECORDS {
        enroll(&first, RP, &name(number), MASTER).unwrap();
    }
    assert!(first.full(RP));
    let refused = |result| match result {
        Err(EnrollError::Full(reason)) => reason,
        _ => panic!("the setup was not refused"),
    };
    assert_eq!(refused(enroll(&first, RP, b"new", MASTER)), QuickUnlockError::Full);
    // The same credential again replaces its own setup.
    enroll(&first, RP, &name(0), MASTER).unwrap();
    assert_eq!(first.count(RP), MAX_RECORDS);
    // Another address (a renamed relay) has its own limit.
    assert!(!first.full("new.example"));
    enroll(&first, "new.example", &name(0), MASTER).unwrap();
    for number in 0..MAX_STORED - first.stored() {
        enroll(&quick(&store, &format!("vault-{number}")), RP, b"c", MASTER).unwrap();
    }
    assert_eq!(refused(enroll(&first, "third.example", b"c", MASTER)), QuickUnlockError::BrokerFull);
    assert_eq!(first.forget(RP, Some(&name(1))).unwrap(), 1);
    assert_eq!((first.forget_all().unwrap(), first.stored()), (MAX_STORED - 1, 0));
}

#[test]
fn an_unreadable_setup_file_is_never_overwritten() {
    let store = Arc::<MemoryStore>::default();
    let quick = quick(&store, "vault-a");
    enroll(&quick, RP, CREDENTIAL, MASTER).unwrap();
    let before = store.records.lock().clone();
    assert!(!quick.offer_hidden() && quick.hide_offer(true).is_ok());
    *store.broken.lock() = true;
    assert!(quick.offer_hidden() && quick.hide_offer(true).is_err());
    assert!(matches!(enroll(&quick, RP, b"another", MASTER), Err(EnrollError::Io(_))));
    let unreadable = "the saved security key setups could not be read";
    assert_eq!(quick.forget(RP, None).unwrap_err().to_string(), unreadable);
    assert_eq!(quick.forget_all().unwrap_err().to_string(), unreadable);
    assert_eq!((quick.count(RP), quick.stored(), quick.damaged()), (0, 0, false));
    *store.broken.lock() = false;
    assert_eq!(*store.records.lock(), before);
    // A readable file with one damaged setup: setup and removal change nothing, so it is never lost.
    store.records.lock().push(json!({"v": 2, "rp_id": RP, "damaged": true}));
    assert!(matches!(enroll(&quick, RP, b"another", MASTER), Err(EnrollError::Io(_))));
    let error = quick.forget(RP, None).unwrap_err().to_string();
    assert_eq!(error, "a saved security key setup is damaged");
    assert_eq!((quick.count(RP), quick.stored(), quick.damaged()), (1, 2, true));
    // Clearing every setup is the user's own choice and removes the damaged one too.
    assert_eq!((quick.forget_all().unwrap(), quick.stored(), quick.damaged()), (2, 0, false));
}

#[test]
fn a_setup_never_grows_the_file_past_what_the_broker_reads() {
    let store = Arc::<MemoryStore>::default();
    let long = "p".repeat(8192);
    let mut results = (0..MAX_STORED).map(|number| {
        enroll(&quick(&store, &format!("v{}", number / 8)), RP, format!("c{number}").as_bytes(), &long)
    });
    assert!(results.any(|result| matches!(result, Err(EnrollError::Full(QuickUnlockError::BrokerFull)))));
    let records = store.records.lock().clone();
    assert!((1..MAX_STORED).contains(&records.len()));
    assert!(json::spaced(&json!({"records": records})).len() <= MAX_FILE);
}

#[test]
fn a_setup_refuses_wrong_input_and_a_damaged_record_says_so() {
    let store = Arc::<MemoryStore>::default();
    let quick = quick(&store, "vault-a");
    let key = Key::new(1).public();
    let good = || NewSetup { credential: CREDENTIAL, prf: &SECRET, salt: &SALT, public_key: &key, alg: -7 };
    let refused = |setup: NewSetup<'_>, password| {
        matches!(quick.enroll(RP, &setup, &keys(password, None)), Err(EnrollError::Invalid))
    };
    assert!(refused(NewSetup { alg: -257, ..good() }, Some(MASTER)));
    assert!(refused(NewSetup { alg: -8, ..good() }, Some(MASTER)));
    assert!(refused(NewSetup { alg: -99, ..good() }, Some(MASTER)));
    assert!(refused(NewSetup { public_key: b"not a key", ..good() }, Some(MASTER)));
    assert!(refused(NewSetup { prf: b"short", ..good() }, Some(MASTER)));
    assert!(refused(NewSetup { credential: &[1; 1024], ..good() }, Some(MASTER)));
    assert!(refused(good(), None));
    quick.enroll(RP, &good(), &keys(None, Some(b"material"))).unwrap();
    assert!(quick.open(RP, CREDENTIAL, &SECRET).unwrap().password.is_none());
    for (field, value, reason) in [
        ("nonce", "AAAA", QuickUnlockError::Damaged),
        ("nonce", "AAAAAAAAAAAA", QuickUnlockError::Mismatch),
        ("salt", "*", QuickUnlockError::Damaged),
        ("ciphertext", "AAAA", QuickUnlockError::Mismatch),
        ("public_key", "AAAA", QuickUnlockError::Damaged),
    ] {
        let before = store.records.lock().clone();
        store.records.lock()[0][field] = json!(value);
        if field == "public_key" {
            let signed = Key::new(1).assertion(&challenge(&quick), &PAGE);
            assert_eq!(verify(&quick, CREDENTIAL, &signed), Err(VerifyError::Refused(reason)));
        } else {
            assert_eq!(quick.open(RP, CREDENTIAL, &SECRET).err(), Some(reason), "{field}");
        }
        *store.records.lock() = before;
    }
}

#[test]
fn base64_is_bounded_and_strict() {
    assert_eq!(unb64u("-_8", 2).unwrap(), [0xfb, 0xff]);
    // Bits after the last byte are ignored.
    assert_eq!(unb64u("-_9", 2).unwrap(), [0xfb, 0xff]);
    for (text, limit) in [("", 4), ("A", 4), ("AA==", 4), ("+/8", 4), ("é", 4), ("A A", 4), ("AAAA", 2)] {
        assert_eq!(unb64u(text, limit), None, "{text}");
    }
}

#[test]
fn a_setup_keeps_the_derived_key_and_gets_a_new_one() {
    let store = Arc::<MemoryStore>::default();
    let quick = quick(&store, "vault-a");
    enroll(&quick, RP, CREDENTIAL, MASTER).unwrap();
    enroll(&quick, RP, b"another", MASTER).unwrap();
    let before = store.records.lock().clone();
    assert!(quick.open(RP, CREDENTIAL, &SECRET).unwrap().derived.is_none());
    let new = SavedKeys { derived: Some(vec![9; 64].into()), ..keys(Some(MASTER), Some(b"material")) };
    quick.renew(RP, CREDENTIAL, &SECRET, &new).unwrap();
    let found = quick.open(RP, CREDENTIAL, &SECRET).unwrap();
    assert!(found.password == new.password && found.material == new.material && found.derived == new.derived);
    // Only the sealed text of this one setup changes, with a nonce of its own.
    let after = store.records.lock().clone();
    assert_eq!(after[1], before[1]);
    for (name, value) in before[0].as_object().unwrap() {
        assert_eq!(after[0][name] != *value, ["nonce", "ciphertext"].contains(&name.as_str()), "{name}");
    }
    // A setup that is gone does not come back.
    quick.forget(RP, Some(CREDENTIAL)).unwrap();
    assert!(matches!(quick.renew(RP, CREDENTIAL, &SECRET, &new), Err(EnrollError::Invalid)));
    assert_eq!(quick.count(RP), 1);
}

#[test]
fn a_new_derived_key_does_not_meet_another_change() {
    let store = Arc::<MemoryStore>::default();
    let quick = quick(&store, "vault-a");
    enroll(&quick, RP, CREDENTIAL, MASTER).unwrap();
    let new = SavedKeys { derived: Some(vec![9; 64].into()), ..keys(Some(MASTER), None) };
    let before = store.records.lock().clone();
    let change = quick.hold();
    assert!(matches!(quick.renew(RP, CREDENTIAL, &SECRET, &new), Err(EnrollError::Io(_))));
    drop(change);
    *store.busy.lock() = true;
    assert!(matches!(quick.renew(RP, CREDENTIAL, &SECRET, &new), Err(EnrollError::Io(_))));
    assert_eq!(*store.records.lock(), before);
    // What the user asks for goes on.
    enroll(&quick, RP, b"another", MASTER).unwrap();
    assert_eq!(quick.forget(RP, Some(b"another")).unwrap(), 1);
    *store.busy.lock() = false;
    quick.renew(RP, CREDENTIAL, &SECRET, &new).unwrap();
    assert!(quick.open(RP, CREDENTIAL, &SECRET).unwrap().derived == new.derived);
}

#[test]
fn a_damaged_derived_key_leaves_the_other_keys() {
    for derived in ["1", "\"*\"", "[]", "\"\"", "null"] {
        let text = format!(r#"{{"password": "p", "material": "AAAA", "derived": {derived}}}"#);
        let found = saved_keys(text.as_bytes()).unwrap();
        assert!(found.password.unwrap().as_str() == "p" && found.material.unwrap().len() == 3);
        assert!(found.derived.is_none(), "{derived}");
    }
    assert!(saved_keys(br#"{"password": "p", "material": "*"}"#).is_none());
}

#[test]
fn the_buffer_of_the_sealed_text_never_grows() {
    for password in
        [None, Some(String::new()), Some("p".into()), Some("\u{1}".repeat(99)), Some("é😀".repeat(99))]
    {
        for size in [0, 1, 64, 5000] {
            let data = (size > 0).then(|| Zeroizing::new(vec![9; size]));
            let length = 2 * (size * 4).div_ceil(3) + 6 * password.as_ref().map_or(0, String::len);
            let password = password.clone().map(Zeroizing::new);
            let sealed = sealed_text(&SavedKeys { password, material: data.clone(), derived: data });
            assert_eq!(sealed.capacity(), 128 + length, "{size}");
        }
    }
}
