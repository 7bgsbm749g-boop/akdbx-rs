use super::*;
use crate::broker::{OpenVault, Settings};
use crate::testing::private_folder;
use akdbx_kdbx::{Cipher, Kdf, NewEntry, Vault};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use std::path::Path;

const DAY: f64 = 86400.0;
const ORIGIN: &str = "https://localhost:9443";

/// A phone's passkey for the broker's address.
struct Passkey {
    key: SigningKey,
    count: u32,
}

impl Passkey {
    fn new() -> Self {
        Passkey { key: SigningKey::from_slice(&[7; 32]).unwrap(), count: 0 }
    }

    fn public(&self) -> Vec<u8> {
        self.key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec()
    }

    fn answer(
        &mut self,
        lab: &Lab,
        token: &str,
        challenge: &str,
        origin: &str,
        flags: u8,
    ) -> Result<(), &'static str> {
        self.count += 1;
        let mut data = Sha256::digest("localhost").to_vec();
        data.push(flags);
        data.extend(self.count.to_be_bytes());
        let client = json!({"type": "webauthn.get", "challenge": challenge, "origin": origin}).to_string();
        let mut message = data.clone();
        message.extend(Sha256::digest(client.as_bytes()));
        let signature: Signature = self.key.sign(&message);
        let signature = signature.to_der();
        let answer = Assertion {
            credential: b"passkey",
            client_data: client.as_bytes(),
            authenticator_data: &data,
            signature: signature.as_bytes(),
        };
        lab.broker.fill_approvals.grant(token, "localhost", ORIGIN, &answer)
    }
}

struct Lab {
    broker: Arc<Broker>,
    now: Arc<Mutex<f64>>,
}

impl Lab {
    fn new(state: &Path) -> Lab {
        let mut vault = Vault::create(Some("p"), None, Cipher::Aes256, Kdf::Aes { rounds: 1 }, 4).unwrap();
        for n in 0..8 {
            let root = vault.root_group().unwrap();
            let (title, username, url) =
                (format!("Entry {n}"), format!("user{n}"), format!("https://site{n}.example"));
            let entry =
                NewEntry { title: &title, username: &username, url: Some(&url), ..NewEntry::default() };
            vault.add_entry(root, entry);
        }
        let now = Arc::new(Mutex::new(1_800_000_000.0));
        let clock = now.clone();
        let broker = Broker::start(Settings {
            vault: Some(OpenVault { vault: vault.into(), store: None }),
            wall_clock: Clock::new(move || *clock.lock()),
            notification_state: Some(state.join("notifications.json")),
            ..Settings::default()
        })
        .unwrap();
        broker.serve_link(state.join("vault.kdbx"), None, ORIGIN.to_owned());
        Lab { broker, now }
    }

    fn entry(&self, n: usize) -> EntryRef {
        let open = self.broker.vault().unwrap();
        let entry = open.vault.root_group().unwrap().entries(&open.vault)[n];
        EntryRef { open, entry }
    }

    /// Ask for a fill and end it.
    fn fill(&self, n: usize, delivered: bool) -> Result<Option<HoldKind>, Value> {
        let hold = self.broker.fill_approvals.hold("fill", Some(self.entry(n)))?;
        let kind = hold.as_ref().map(|hold| hold.kind);
        self.broker.fill_approvals.settle(hold, delivered);
        Ok(kind)
    }

    fn ask(&self, request: Value) -> Value {
        self.broker.dispatch(request.as_object().unwrap(), Some(&|| true))
    }

    fn token(&self, request: Value) -> String {
        let answer = self.ask(request);
        answer["private_url"].as_str().expect("a private address").rsplit('=').next().unwrap().to_owned()
    }

    fn enroll(&self) -> Passkey {
        let token = self.token(json!({"action": "approver-enroll"}));
        let approvals = &self.broker.fill_approvals;
        assert!(approvals.issued(APPROVER_ROUTE, &token) && approvals.pairing_code(&token).is_some());
        let Approved::Page { body, .. } = approvals.approve(Some(ORIGIN), &token) else { panic!("no page") };
        let setup = body.split("data-token=\"").nth(1).unwrap().split('"').next().unwrap();
        assert!(approvals.take_setup(setup, "localhost") && !approvals.take_setup(setup, "localhost"));
        let passkey = Passkey::new();
        assert!(approvals.enroll("localhost", b"passkey", &passkey.public(), -7, true).is_err());
        approvals.enroll("localhost", b"passkey", &passkey.public(), -7, false).unwrap();
        passkey
    }
}

#[test]
fn the_budget_limits_new_entries_after_a_passkey_is_set_up() {
    let (_folder, state) = private_folder();
    let lab = Lab::new(&state);
    assert!((0..8).all(|n| lab.fill(n, true) == Ok(None)));
    lab.enroll();
    assert_eq!(lab.fill(5, true), Ok(Some(HoldKind::New)));
    assert_eq!(lab.fill(6, true), Ok(Some(HoldKind::New)));
    // A fill that delivered nothing gives its place back.
    assert_eq!(lab.fill(7, false), Ok(Some(HoldKind::New)));
    assert_eq!(lab.fill(7, true), Ok(Some(HoldKind::New)));
    assert_eq!(lab.fill(0, true), Err(refused(REFUSED)));
    // The refusal keeps the handle of the request.
    let handle = lab.broker.new_handle(lab.entry(0));
    let answer = lab.ask(json!({"action": "fill", "handle": handle}));
    assert!(answer == refused(REFUSED) && lab.broker.peek(Some(&json!(handle))).is_some());
    assert_eq!(lab.ask(json!({"action": "approver-status"}))["new_today"], 3);
    assert_eq!(lab.fill(5, true), Ok(Some(HoldKind::Recent)));
    lab.broker.fill_approvals.note_use(&lab.entry(1));
    assert_eq!(lab.fill(1, true), Ok(Some(HoldKind::Recent)));

    *lab.now.lock() += DAY + 1.0;
    assert_eq!(lab.fill(0, true), Ok(Some(HoldKind::New)));
    *lab.now.lock() += 31.0 * DAY;
    assert!((5..8).all(|n| lab.fill(n, true) == Ok(Some(HoldKind::New))));
    assert!(lab.fill(1, true).is_err());

    // Another broker process keeps the passkey and the uses. The budget belongs to one vault file.
    let again = FillApprovals::new(lab.broker.unlock_notifications.clone(), lab.broker.wall_clock.clone());
    again.set_vault(lab.broker.link().unwrap().quick.vault());
    assert!(again.hold("fill", Some(lab.entry(1))).is_err());
    assert_eq!(again.hold("fill", Some(lab.entry(5))).unwrap().unwrap().kind, HoldKind::Recent);
    again.set_vault("another vault");
    assert!(again.hold("fill", Some(lab.entry(1))).unwrap().is_none());
}

#[test]
fn running_fills_of_one_entry_share_a_place() {
    let (_folder, state) = private_folder();
    let lab = Lab::new(&state);
    lab.enroll();
    let approvals = &lab.broker.fill_approvals;
    let hold = |n| approvals.hold("fill", Some(lab.entry(n))).unwrap().unwrap();
    let (first, second) = (hold(2), hold(2));
    approvals.settle(Some(first), false);
    approvals.settle(Some(second), true);
    assert_eq!(hold(2).kind, HoldKind::Recent);
    let (first, second) = (hold(3), hold(3));
    approvals.settle(Some(first), true);
    let third = hold(4);
    assert_eq!(third.kind, HoldKind::New);
    approvals.settle(Some(second), true);
    approvals.settle(Some(third), false);
    assert_eq!(lab.ask(json!({"action": "approver-status"}))["new_today"], 2);
}

#[test]
fn an_approval_names_its_entries_and_needs_the_passkey() {
    let (_folder, state) = private_folder();
    let lab = Lab::new(&state);
    let mut passkey = lab.enroll();
    assert!((0..3).all(|n| lab.fill(n, true).is_ok()));
    let approvals = &lab.broker.fill_approvals;
    let ask = |n: usize, minutes: i64| {
        let handle = lab.broker.new_handle(lab.entry(n));
        lab.token(json!({"action": "approve", "handles": [handle], "minutes": minutes, "label": "task"}))
    };
    let token = ask(3, 5);
    let page = approvals.page(&token, "localhost").unwrap();
    assert_eq!((page.minutes, page.label.as_str(), page.credentials.len()), (5, "task", 1));
    let shown = &page.entries[0];
    assert_eq!((shown.kind, shown.title.as_str()), ("Login", "Entry 3"));
    assert_eq!(shown.detail, "user3 https://site3.example");
    // Without user verification, or for another address, the answer approves nothing.
    assert!(passkey.answer(&lab, &token, &page.challenge, ORIGIN, 1).is_err());
    assert!(passkey.answer(&lab, &token, &page.challenge, "https://localhost:1", 5).is_err());
    assert!(lab.fill(3, true).is_err());
    assert_eq!(passkey.answer(&lab, &token, &page.challenge, ORIGIN, 5), Ok(()));
    assert_eq!(passkey.answer(&lab, &token, &page.challenge, ORIGIN, 5), Err(GONE));
    let status = lab.ask(json!({"action": "approver-status"}));
    assert_eq!((&status["approvals"][0]["label"], &status["approvals_total"]), (&json!("task"), &json!(1)));
    assert_eq!(lab.fill(3, false), Ok(Some(HoldKind::Approved)));
    assert!(lab.fill(4, true).is_err());
    *lab.now.lock() += 5.0 * 60.0 + 1.0;
    assert!(lab.fill(3, true).is_err());

    // The minutes and the label can be left out. Other keys cannot be added.
    let handle = lab.broker.new_handle(lab.entry(4));
    let token = lab.token(json!({"action": "approve", "handles": [handle]}));
    let page = approvals.page(&token, "localhost").unwrap();
    assert_eq!((page.minutes, page.label.as_str()), (DEFAULT_MINUTES, ""));
    let more = lab.ask(json!({"action": "approve", "handles": [handle], "more": 1}));
    assert!(more["error"].as_str().unwrap().starts_with("name 1 to "));

    // A sign count that goes back approves nothing, and three bad answers end the link.
    let token = ask(4, 60);
    let challenge = |token: &str| approvals.page(token, "localhost").unwrap().challenge;
    passkey.count = 0;
    assert!((0..3).all(|_| passkey.answer(&lab, &token, &challenge(&token), ORIGIN, 5).is_err()));
    assert!(approvals.page(&token, "localhost").is_none());
}

#[test]
fn a_block_ends_the_approver_links_and_a_removal_ends_the_budget() {
    let (_folder, state) = private_folder();
    let lab = Lab::new(&state);
    lab.enroll();
    let approvals = &lab.broker.fill_approvals;
    let token = lab.token(json!({"action": "approver-remove"}));
    approvals.revoke_pairings();
    assert!(matches!(approvals.approve(Some(ORIGIN), &token), Approved::Gone));
    let token = lab.token(json!({"action": "approver-remove"}));
    assert!(matches!(approvals.approve(Some(ORIGIN), &token), Approved::Page { .. }));
    assert!((0..5).all(|n| lab.fill(n, true) == Ok(None)));
    assert_eq!(lab.ask(json!({"action": "approver-status"}))["enrolled"], false);
}

#[test]
fn all_vaults_together_keep_a_limited_number_of_uses() {
    let mut state = State::new();
    for n in 0..3 {
        let used = (0..3000).map(|k| (format!("{n}-{k}"), f64::from(k))).collect();
        state.insert(format!("vault {n}"), Record { used, ..Default::default() });
    }
    note_used(&mut state, "vault 0", "now", 5000.0);
    assert_eq!(state.values().map(|record| record.used.len()).sum::<usize>(), MAX_USED);
    assert_eq!(state["vault 0"].used["now"], 5000.0);
    let kept = &state["vault 2"].used;
    assert!(!kept.contains_key("2-1000") && kept.contains_key("2-2999"));
}
