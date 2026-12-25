use super::*;
use crate::quick_unlock::{MAX_RECORDS, MAX_STORED, NewSetup, SavedKeys};

const RP: &str = "node.example";
const ROUTE: &str = "/quick-unlock";

fn locked() -> Lab {
    Lab::with(Setup { is_open: false, ..Setup::default() })
}

fn first_key() -> Key {
    Key::new(1, b"synthetic-credential")
}

fn unlock(lab: &Lab) -> Answer {
    lab.post(&lab.link(), &[("password", MASTER)]).check(200, &["Vault unlocked"]).clone()
}

fn setup_token(page: &Answer) -> String {
    page.attribute("data-token")
}

fn set_up(lab: &Lab, page: &Answer, key: &Key) -> Answer {
    lab.post(
        ROUTE,
        &[
            ("action", "setup"),
            ("token", &setup_token(page)),
            ("credential", &b64u(key.id)),
            ("prf", &b64u(&key.prf)),
            ("public_key", &key.public()),
            ("alg", "-7"),
        ],
    )
}

fn touch(lab: &Lab, page: &Answer, key: &Key, prf: &[u8], origin: &str) -> Answer {
    let [client, auth, signature] = key.answer(&page.attribute("data-challenge"), origin, 5);
    let fields = [
        ("quick_credential", b64u(key.id)),
        ("quick_prf", b64u(prf)),
        ("quick_client", client),
        ("quick_auth", auth),
        ("quick_signature", signature),
    ];
    let fields: Vec<(&str, &str)> = fields.iter().map(|(name, value)| (*name, value.as_str())).collect();
    lab.post(&lab.link(), &fields)
}

fn change(lab: &Lab, token: &str, fields: &[(&str, &str)]) -> Answer {
    let all: Vec<(&str, &str)> = [("token", token)].iter().chain(fields).copied().collect();
    lab.post(ROUTE, &all)
}

#[test]
fn a_security_key_unlocks_after_its_setup() {
    let (lab, key) = (locked(), first_key());
    let page = unlock(&lab);
    check_page(&page);
    page.check(200, &["Set up a security key"]);
    assert_eq!(page.attribute("data-rp"), RP);
    let done = set_up(&lab, &page, &key);
    done.check(200, &["Security key set up", "Set up another security key"]);
    assert_eq!(set_up(&lab, &page, &key).status, 403, "the token worked once");
    let saved = std::fs::read(lab.folder.join("state/notifications.json.quick-unlock")).unwrap();
    assert!(!saved.windows(MASTER.len()).any(|part| part == MASTER.as_bytes()));

    lab.broker.lock();
    let page = lab.get(&lab.link());
    check_page(&page);
    page.check(200, &["Unlock with a security key"]);
    let known: Value = serde_json::from_str(&page.attribute("data-quick-credentials")).unwrap();
    assert_eq!(known[0]["id"], b64u(key.id));
    // A touch on another page of this host name, and another key's signature, are failed attempts.
    touch(&lab, &page, &key, &key.prf, "https://node.example:9999").check(401, &["did not unlock the vault"]);
    let page = lab.get(&lab.link());
    assert_eq!(touch(&lab, &page, &Key::new(9, key.id), &key.prf, BASE).status, 401);
    assert_eq!(lab.remaining(), 1);
    // The right key with another secret, a fault of the browser, is none.
    let page = lab.get(&lab.link());
    touch(&lab, &page, &key, &[0; 32], BASE).check(409, &["different secret"]);
    let page = lab.get(&lab.link());
    let open = touch(&lab, &page, &key, &key.prf, BASE);
    open.check(200, &["Vault unlocked"]);
    assert!(!open.sheet().contains("data-token"), "a held key adds no more keys");
    assert_eq!(lab.login()["title"], "Site");
    lab.broker.lock();
    touch(&lab, &page, &key, &key.prf, BASE).check(409, &["expired"]);
    assert_eq!(lab.remaining(), 3);
}

#[test]
fn a_setup_follows_the_seed_of_the_vault_file() {
    let (lab, key) = (locked(), first_key());
    assert_eq!(set_up(&lab, &unlock(&lab), &key).status, 200);
    let saved = || {
        let quick = &lab.broker.link().unwrap().quick;
        quick.open(RP, key.id, &key.prf).unwrap().derived.unwrap()
    };
    let state = lab.folder.join("state/notifications.json.quick-unlock");
    let touch = || {
        lab.broker.lock();
        touch(&lab, &lab.get(&lab.link()), &key, &key.prf, BASE).check(200, &["Vault unlocked"]);
        assert!(lab.broker.vault().unwrap().vault.derived_key().unwrap() == saved());
        std::fs::read(&state).unwrap()
    };
    let (first, before) = (saved(), std::fs::read(&state).unwrap());
    assert!(touch() == before, "nothing new to save");
    // Another program saved the file with the same password and a new seed.
    vault_file(&lab.path, Some(MASTER), None, |_| {});
    let after = touch();
    assert!(after != before && saved() != first);
    assert!(touch() == after);
}

#[test]
fn a_setup_never_gets_the_key_file_of_the_broker() {
    let [first, second] = [1, 2].map(|byte| [byte; 32]);
    let lab =
        Lab::with(Setup { is_open: false, keyfile: Some(&first), own_keyfile: true, ..Setup::default() });
    let key = first_key();
    // The setup is from before the vault had a key file.
    let quick = &lab.broker.link().unwrap().quick;
    let public = key.key.verifying_key().to_public_key_der().unwrap();
    let setup = NewSetup {
        credential: key.id,
        prf: &key.prf,
        salt: &[7; 32],
        public_key: public.as_bytes(),
        alg: -7,
    };
    let keys = SavedKeys { password: Some(MASTER.to_owned().into()), ..SavedKeys::default() };
    assert!(quick.enroll(RP, &setup, &keys).is_ok());
    for keyfile in [first, second] {
        std::fs::write(lab.folder.join("own.key"), keyfile).unwrap();
        vault_file(&lab.path, Some(MASTER), Some(&keyfile), |_| {});
        touch(&lab, &lab.get(&lab.link()), &key, &key.prf, BASE).check(200, &["Vault unlocked"]);
        lab.broker.lock();
        let saved = quick.open(RP, key.id, &key.prf).unwrap();
        assert!(saved.material.is_none() && saved.derived.is_none());
    }
}

#[test]
fn a_setup_for_an_old_password_is_removed_and_uses_no_attempt() {
    let (lab, key) = (locked(), first_key());
    assert_eq!(set_up(&lab, &unlock(&lab), &key).status, 200);
    lab.broker.lock();
    vault_file(&lab.path, Some("another master"), None, |_| {});
    let page = touch(&lab, &lab.get(&lab.link()), &key, &key.prf, BASE);
    page.check(409, &["no longer opens the vault", "did not count"]);
    assert!(!page.has("Unlock with a security key") && lab.remaining() == 3 && lab.broker.locked());
}

#[test]
fn one_registration_is_removed_and_the_others_stay() {
    let (lab, key, backup) = (locked(), first_key(), Key::new(2, b"backup"));
    let page = set_up(&lab, &unlock(&lab), &key);
    let page = set_up(&lab, &page, &backup);
    page.check(200, &["Remove all 2 security keys set up here"]);
    assert_eq!(page.sheet().matches("data-quick-forget=\"one\"").count(), 2);
    let (token, id) = (setup_token(&page), b64u(key.id));
    for bad in [
        &[("action", "forget-one")][..],
        &[("action", "forget-one"), ("credential", "!")],
        &[("action", "forget"), ("credential", &id)],
        &[("action", "forget-all"), ("credential", &id)],
        &[("action", "forget-one"), ("credential", &id), ("credential", "")],
        &[("action", "drop")],
    ] {
        assert_eq!(change(&lab, &token, bad).status, 400, "{bad:?}");
    }
    let forget = [("action", "forget-one"), ("credential", id.as_str())];
    assert_eq!(change(&lab, "invalid", &forget).status, 403);
    let page = change(&lab, &token, &forget);
    page.check(200, &["Removed 1 security key."]);
    assert_eq!(change(&lab, &token, &forget).status, 403);
    assert_eq!(change(&lab, &setup_token(&page), &forget).status, 409);
    lab.broker.lock();
    let page = lab.get(&lab.link());
    assert_eq!(touch(&lab, &page, &key, &key.prf, BASE).status, 409);
    let page = lab.get(&lab.link());
    assert_eq!(touch(&lab, &page, &backup, &backup.prf, BASE).status, 200);
}

#[test]
fn the_forms_are_strict_and_a_change_needs_the_token_of_the_unlock() {
    let (lab, key) = (locked(), first_key());
    let (id, prf) = (b64u(key.id), b64u(&key.prf));
    let good = [
        ("quick_credential", id.as_str()),
        ("quick_prf", &prf),
        ("quick_client", "e30"),
        ("quick_auth", "AA"),
        ("quick_signature", "AA"),
    ];
    let with = |name: &str, value: &'static str| {
        good.map(|(known, old)| (known, if known == name { value } else { old }))
    };
    assert_eq!(lab.post(&lab.link(), &good[..1]).status, 400);
    assert_eq!(lab.post(&lab.link(), &with("quick_prf", "AAAA")).status, 400);
    assert_eq!(lab.post(&lab.link(), &with("quick_credential", "!!")).status, 400);
    let both: Vec<_> = good.into_iter().chain([("password", MASTER)]).collect();
    assert_eq!(lab.post(&lab.link(), &both).status, 400);
    assert_eq!(lab.post(&lab.link(), &good).status, 409);
    assert_eq!(lab.remaining(), 3);
    assert_eq!(change(&lab, "guess", &[("action", "forget")]).status, 409, "a locked broker");
    let page = unlock(&lab);
    assert_eq!(change(&lab, "guess", &[("action", "forget")]).status, 403);
    // A key that the broker cannot use gets the page of the open vault again, with a new token.
    let token = setup_token(&page);
    let bad = [("action", "setup"), ("credential", &id), ("prf", &prf), ("public_key", "bm8"), ("alg", "-7")];
    let page = change(&lab, &token, &bad);
    page.check(400, &["cannot use"]);
    assert_ne!(setup_token(&page), token);
    let page = set_up(&lab, &page, &key);
    page.check(200, &["Remove the security key set up here"]);
    assert_eq!(lab.get(ROUTE).status, 404);
    let page = change(&lab, &setup_token(&page), &[("action", "forget")]);
    page.check(200, &["Removed 1 security key."]);
    assert!(!page.sheet().contains("Remove the security key"));
}

#[test]
fn a_setup_needs_a_saved_state_and_a_host_name() {
    for setup in [
        Setup { has_state: false, ..Setup::default() },
        Setup { base: "https://100.64.0.1:9443", ..Setup::default() },
    ] {
        let lab = Lab::with(Setup { is_open: false, ..setup });
        assert!(!unlock(&lab).sheet().contains("security key"));
    }
}

#[test]
fn a_full_broker_offers_to_remove_the_setups_of_other_addresses() {
    let (lab, key) = (locked(), first_key());
    let page = unlock(&lab);
    let quick = &lab.broker.link().unwrap().quick;
    let public = key.key.verifying_key().to_public_key_der().unwrap();
    let keys = SavedKeys { password: Some(MASTER.to_owned().into()), ..SavedKeys::default() };
    for number in 0..MAX_STORED {
        let id = [number as u8];
        let new = NewSetup {
            credential: &id,
            prf: &[7; 32],
            salt: &[8; 32],
            public_key: public.as_bytes(),
            alg: -7,
        };
        let address = format!("old{}.example", number / MAX_RECORDS);
        assert!(quick.enroll(&address, &new, &keys).is_ok());
    }
    let page = change(&lab, &setup_token(&page), &[("action", "forget")]);
    page.check(200, &["Removed 0 security keys.", "its limit"]);
    assert!(!page.sheet().contains("data-quick-setup "));
    let page = change(&lab, &setup_token(&page), &[("action", "forget-all")]);
    page.check(200, &[&format!("Removed {MAX_STORED} security keys.")]);
    assert_eq!(set_up(&lab, &page, &key).status, 200);
}

#[test]
fn a_damaged_setup_offers_only_the_removal_of_all() {
    let (lab, key) = (locked(), first_key());
    assert_eq!(set_up(&lab, &unlock(&lab), &key).status, 200);
    let file = lab.folder.join("state/notifications.json.quick-unlock");
    std::fs::write(&file, std::fs::read_to_string(&file).unwrap().replace("\"salt\"", "\"other\"")).unwrap();
    lab.broker.lock();
    assert!(!lab.get(&lab.link()).has("Unlock with a security key"));
    let page = unlock(&lab);
    page.check(200, &["A saved security key setup is damaged.", "data-quick-forget=\"all\""]);
    assert!(
        !page.sheet().contains("data-quick-setup ") && !page.sheet().contains("data-quick-forget=\"one\"")
    );
    let page = change(&lab, &setup_token(&page), &[("action", "forget-all")]);
    assert_eq!(set_up(&lab, &page, &key).status, 200);
}

#[test]
fn a_hidden_setup_shows_only_after_an_unlock_that_asked_for_it() {
    let lab = locked();
    let page = change(&lab, &setup_token(&unlock(&lab)), &[("action", "hide")]);
    page.check(200, &["Security key setup is hidden from now on."]);
    lab.broker.lock();
    lab.get(&lab.link())
        .check(200, &["name=\"show_key_setup\"", "Show security key setup after this unlock"]);
    assert!(!unlock(&lab).sheet().contains("security key"));
    lab.broker.lock();
    // A failed attempt keeps the choice.
    lab.post(&lab.link(), &[("password", "wrong"), ("show_key_setup", "on")])
        .check(401, &["name=\"show_key_setup\" value=\"on\" checked"]);
    let page = lab.post(&lab.link(), &[("password", MASTER), ("show_key_setup", "on")]);
    page.check(200, &["data-quick-setup ", "data-quick-offer"]);
    change(&lab, &setup_token(&page), &[("action", "show")])
        .check(200, &["Security key setup shows after each master-password unlock again."]);
    lab.broker.lock();
    unlock(&lab).check(200, &["Set up a security key"]);
}

#[test]
fn a_lock_ends_the_setup_tokens_of_earlier_pages() {
    let lab = locked();
    let old = unlock(&lab);
    lab.broker.lock();
    let new = unlock(&lab);
    assert_eq!(set_up(&lab, &old, &first_key()).status, 403);
    assert_eq!(set_up(&lab, &new, &first_key()).status, 200);
}
