use super::*;
use crate::fill_approvals::Approved;

fn lab() -> Lab {
    Lab::with(Setup {
        fill: |vault| {
            let root = vault.root_group().unwrap();
            for number in 0..5 {
                let (title, url) = (format!("Entry {number}"), format!("https://site{number}.example"));
                let entry = NewEntry { title: &title, username: "u", url: Some(&url), ..NewEntry::default() };
                vault.add_entry(root, entry);
            }
        },
        ..Setup::default()
    })
}

/// The token of the page that sets up a passkey, after the master password.
fn setup_token(lab: &Lab) -> String {
    let (_, path) = lab.stage(json!({"action": "approver-enroll"}));
    match lab.broker.fill_approvals.approve(Some(BASE), token_of(&path)) {
        Approved::Page { body, .. } => between(&body, "data-token=\"", "\"").unwrap().to_owned(),
        _ => panic!("no page"),
    }
}

fn set_up(lab: &Lab, token: &str, key: &Key) -> Answer {
    let fields =
        [("token", token), ("credential", &b64u(key.id)), ("public_key", &key.public()), ("alg", "-7")];
    lab.post(&format!("/approver/setup?token={token}"), &fields)
}

fn passkey() -> Key {
    Key::new(5, b"a phone's passkey")
}

fn enrolled(lab: &Lab) -> Value {
    lab.ask(json!({"action": "approver-status"}))["enrolled"].clone()
}

fn request(lab: &Lab, number: usize) -> String {
    let entry =
        lab.ask(json!({"action": "search", "query": format!("Entry {number}")}))["entries"][0].clone();
    let (answer, path) = lab.stage(json!({"action": "approve", "handles": [entry["handle"]], "minutes": 30,
        "label": "sign in <b>"}));
    assert_eq!((&answer["entries"], &answer["minutes"]), (&json!(1), &json!(30)));
    path
}

fn approve(lab: &Lab, path: &str, key: &Key, challenge: &str, origin: &str, flags: u8) -> Answer {
    let [client, auth, signature] = key.answer(challenge, origin, flags);
    let fields = [
        ("token", token_of(path)),
        ("credential", &b64u(key.id)),
        ("client", &client),
        ("auth", &auth),
        ("signature", &signature),
    ];
    lab.post(path, &fields)
}

#[test]
fn an_approval_page_names_the_entries_and_needs_the_passkey() {
    let (lab, key) = (lab(), passkey());
    let done = set_up(&lab, &setup_token(&lab), &key);
    check_page(&done);
    done.check(200, &["Approval passkey set up"]);
    assert_eq!(enrolled(&lab), true);
    let path = request(&lab, 3);
    let page = lab.get(&path);
    check_page(&page);
    page.check(
        200,
        &[
            "Login <strong>Entry 3</strong>, u https://site3.example",
            "sign in &lt;b&gt;",
            "30 minutes",
            "class=\"portal-broker\">akdbx on <strong>",
        ],
    );
    // A form that no page sends is refused before its token is looked at, without the broker's name.
    let bad = [
        ("token", "made-up"),
        ("credential", "AAAA"),
        ("client", "!"),
        ("auth", "AAAA"),
        ("signature", "AA"),
    ];
    let refused = lab.post("/approve?token=made-up", &bad);
    assert!(refused.status == 400 && !refused.has("class=\"portal-broker\""));
    let challenge = page.attribute("data-challenge");
    // Without a check of the user, or for another address, the answer approves nothing.
    approve(&lab, &path, &key, &challenge, BASE, 1).check(409, &["Not approved"]);
    approve(&lab, &path, &key, &challenge, "https://node.example:1", 5).check(409, &["Not approved"]);
    approve(&lab, &path, &key, &challenge, BASE, 5).check(200, &["Approved"]);
    assert_eq!(lab.ask(json!({"action": "approver-status"}))["approvals"][0]["label"], "sign in <b>");
    assert_eq!(approve(&lab, &path, &key, &challenge, BASE, 5).status, 409, "the link works once");
    // Three bad answers end a link.
    let path = request(&lab, 4);
    let challenge = lab.get(&path).attribute("data-challenge");
    for _ in 0..3 {
        assert_eq!(approve(&lab, &path, &key, &challenge, "https://node.example:1", 5).status, 409);
    }
    assert_eq!(lab.get(&path).status, 404);
}

#[test]
fn a_setup_token_works_once_and_its_form_is_strict() {
    let (lab, key) = (lab(), passkey());
    let token = setup_token(&lab);
    let path = format!("/approver/setup?token={token}");
    let public = key.public();
    let id = b64u(key.id);
    let good = [("token", token.as_str()), ("credential", &id), ("public_key", &public), ("alg", "-7")];
    assert_eq!(lab.post(&path, &good[..3]).status, 400);
    assert_eq!(lab.post(&path, &[good[0], ("credential", "="), good[2], good[3]]).status, 400);
    assert_eq!(set_up(&lab, "made-up", &key).status, 403);
    assert_eq!(enrolled(&lab), false);
    assert_eq!(set_up(&lab, &token, &key).status, 200);
    assert_eq!(set_up(&lab, &token, &key).status, 403);
}

#[test]
fn a_passkey_that_the_vault_holds_approves_nothing() {
    let key = passkey();
    let lab = Lab::with(Setup {
        fill: |vault| {
            let root = vault.root_group().unwrap();
            let entry = vault.add_entry(root, NewEntry { title: "Passkey", ..NewEntry::default() });
            let id = b64u(b"a phone's passkey");
            let fields = [
                ("KPEX_PASSKEY_CREDENTIAL_ID", id.as_str()),
                ("KPEX_PASSKEY_PRIVATE_KEY_PEM", "test-key"),
                ("KPEX_PASSKEY_RELYING_PARTY", "node.example"),
            ];
            for (name, value) in fields {
                entry.set_field(vault, name, value, Some(true));
            }
        },
        ..Setup::default()
    });
    set_up(&lab, &setup_token(&lab), &key).check(409, &["saved in the vault"]);
    assert_eq!(enrolled(&lab), false);
}
