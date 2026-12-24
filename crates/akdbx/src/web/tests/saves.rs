use super::*;
use crate::totp::parse_setup;
use akdbx_kdbx::Vault;

const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const PASSWORD: [(&str, &str); 3] =
    [("password", "chosen é"), ("confirmation", "chosen é"), ("confirmed", "yes")];
const CARD: [(&str, &str); 6] = [
    ("name", "Synthetic Holder"),
    ("number", "4111 1111 1111 1111"),
    ("month", "09"),
    ("year", "2099"),
    ("csc", "123"),
    ("confirmed", "yes"),
];

fn update(lab: &Lab) -> (Value, String) {
    let login = lab.login();
    let metadata = json!({"title": login["title"], "username": login["username"], "url": login["url"], "group": login["group"]});
    lab.stage(json!({"action": "update-password", "handle": login["handle"], "metadata": metadata}))
}

fn totp(lab: &Lab) -> (Value, String) {
    let login = lab.login();
    let metadata = json!({"title": login["title"], "username": login["username"], "url": login["url"], "group": login["group"]});
    lab.stage(json!({"action": "setup-totp", "handle": login["handle"], "metadata": metadata}))
}

fn card(lab: &Lab) -> (Value, String) {
    lab.stage(
        json!({"action": "create-card", "card_protocol": 1, "metadata": {"title": "Visa", "group": "Web"}}),
    )
}

fn identity(lab: &Lab) -> (Value, String) {
    lab.stage(json!({"action": "create-identity", "identity_protocol": 1, "fields": ["email"],
        "metadata": {"title": "Me", "group": "Web"}}))
}

fn field<'a>(vault: &'a Vault, title: &str, name: &str) -> Option<&'a str> {
    let entry = vault.entries().into_iter().find(|entry| entry.title(vault) == Some(title))?;
    if name == "password" { entry.password(vault) } else { entry.field(vault, name) }
}

#[test]
fn a_password_page_saves_once_and_keeps_a_wrong_form_correctable() {
    let lab = Lab::new();
    let (staged, path) = update(&lab);
    let page = lab.get(&path);
    check_page(&page);
    page.check(
        200,
        &[
            "Confirm password",
            "data-save-form",
            "ann",
            "Save only after the website has accepted this password.",
        ],
    );
    assert!(!page.has("old secret"));
    let before = lab.bytes();
    let mismatch = lab.post(&path, &[PASSWORD[0], ("confirmation", "other"), PASSWORD[2]]);
    check_page(&mismatch);
    mismatch.check(409, &["data-save-result=\"rejected\""]);
    let long = "p".repeat(9000);
    lab.post(&path, &[("password", &long), ("confirmation", &long), PASSWORD[2]])
        .check(400, &["data-save-result=\"rejected\"", "The entered details are too long."]);
    lab.post(&path, &[PASSWORD[0], PASSWORD[0], PASSWORD[1], PASSWORD[2]])
        .check(400, &["data-save-result=\"rejected\"", "nothing was saved"]);
    assert_eq!((lab.bytes(), &lab.state(&staged)["state"]), (before, &json!("pending")));
    let saved = lab.post(&path, &PASSWORD);
    check_page(&saved);
    saved.check(200, &["Password saved to vault. You may close this page.", ">Success</h1>"]);
    assert_eq!(field(&lab.saved(), "Site", "password"), Some("chosen é"));
    // The same form again, for example after a lost reply, tells of the earlier save.
    let again = lab.post(&path, &PASSWORD);
    again.check(
        404,
        &["data-save-result=\"saved\"", "This password was already saved to vault.", ">Success</h1>"],
    );
    assert_eq!(lab.get(&path).status, 404);
}

#[test]
fn a_new_login_takes_its_details_from_the_page() {
    let lab = Lab::new();
    let (_, path) = lab.stage(json!({"action": "create-entry"}));
    lab.get(&path)
        .check(200, &["New Credential", "name=\"title\"", "name=\"group\"", "<option value=\"Web\""]);
    let mut form = PASSWORD.to_vec();
    form.extend([
        ("title", "Typed <b>"),
        ("username", "someone"),
        ("url", "https://typed.example"),
        ("group", "Web"),
    ]);
    assert_eq!(lab.post(&path, &form).status, 200);
    assert_eq!(field(&lab.saved(), "Typed <b>", "password"), Some("chosen é"));
}

#[test]
fn a_save_needs_a_login_or_the_origin_of_the_listener() {
    let mut lab = Lab::new();
    let (staged, path) = update(&lab);
    let body = encode(&PASSWORD);
    let login = ("Tailscale-User-Login", LOGIN);
    let form = ("Content-Type", FORM);
    for headers in [&[form, ("Origin", BASE)][..], &[login, ("Content-Type", "text/plain"), ("Origin", BASE)]]
    {
        let answer = lab.send("POST", &path, headers, body.as_bytes());
        assert!(answer.status >= 400 && !answer.has("data-save-result=\"saved\""), "{headers:?}");
    }
    assert_eq!(lab.send("GET", &path, &[], b"").status, 404);
    lab.pages.0.local_origin = Some(BASE.to_owned());
    for origins in [&[("Origin", "https://evil.example")][..], &[("Origin", BASE), ("Origin", BASE)]] {
        let headers = [&[login, form], origins].concat();
        assert_eq!(lab.send("POST", &path, &headers, body.as_bytes()).status, 404, "{origins:?}");
    }
    assert_eq!(lab.state(&staged)["state"], "pending");
}

#[test]
fn a_card_page_saves_a_checked_card() {
    let lab = Lab::new();
    let (staged, path) = card(&lab);
    let page = lab.get(&path);
    check_page(&page);
    page.check(200, &["name=\"number\"", "name=\"csc\""]);
    let mut wrong = CARD;
    wrong[1].1 = "4111 1111 1111 1112";
    let refused = lab.post(&path, &wrong);
    check_page(&refused);
    refused.check(409, &["data-save-result=\"rejected\""]);
    assert!(!refused.has("4111") && lab.state(&staged)["state"] == "pending");
    lab.post(&path, &CARD).check(200, &["Card saved to vault.", "Saved as “Visa” in Web."]);
    assert_eq!(lab.ask(json!({"action": "search-cards", "card_protocol": 1}))["entries"][0]["title"], "Visa");
    lab.get(&path).check(404, &["This card was already saved."]);
}

#[test]
fn an_identity_page_saves_its_fields_and_tells_why_it_ended() {
    let lab = Lab::new();
    let (_, path) = identity(&lab);
    let page = lab.get(&path);
    check_page(&page);
    page.check(200, &["name=\"email\""]);
    lab.post(&path, &[("email", "a@example.test"), ("confirmed", "yes")])
        .check(200, &["Identity saved to vault."]);
    let (staged, path) = identity(&lab);
    lab.ask(json!({"action": "cancel-write", "write_handle": staged["write_handle"]}));
    lab.post(&path, &[("email", "a@example.test"), ("confirmed", "yes")])
        .check(404, &["data-save-result=\"cancelled\"", ">Failure</h1>"]);
    assert_eq!(lab.get(&path).status, 404);
}

#[test]
fn an_authenticator_page_saves_the_setup_key() {
    let lab = Lab::new();
    let (_, path) = totp(&lab);
    let page = lab.get(&path);
    check_page(&page);
    page.check(200, &["name=\"setup\"", "/totp/import?token="]);
    lab.post(&path, &[("setup", SECRET), ("confirmed", "yes")])
        .check(200, &["Authenticator saved to vault."]);
    let vault = lab.saved();
    let setup = parse_setup(field(&vault, "Site", "otp").unwrap(), "").unwrap();
    assert_eq!(setup.secret, parse_setup(SECRET, "").unwrap().secret);
}

#[test]
fn a_page_works_for_its_lifetime_and_shows_it() {
    let lab = Lab::new();
    for (request, minutes) in [(json!({}), 5), (json!({"valid_minutes": 25}), 25)] {
        let mut create =
            json!({"action": "create-card", "card_protocol": 1, "metadata": {"title": "V", "group": ""}});
        create.as_object_mut().unwrap().extend(request.as_object().unwrap().clone());
        let (staged, path) = lab.stage(create);
        assert_eq!(staged["expires_in"], minutes * 60);
        lab.get(&path)
            .check(200, &["This page works until <time datetime=\"", "It stops sooner if the vault locks."]);
        lab.wait(f64::from(minutes) * 60.0 - 1.0);
        assert_eq!(lab.get(&path).status, 200);
        lab.wait(2.0);
        let late = lab.post(&path, &CARD);
        late.check(404, &["data-save-result=\"expired\"", "expired"]);
    }
    assert!(
        lab.ask(json!({"action": "search-cards", "card_protocol": 1}))["entries"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_vault_change_and_a_lock_end_the_page() {
    let lab = Lab::new();
    let (_, path) = card(&lab);
    let (_, other) = update(&lab);
    assert_eq!(lab.post(&other, &PASSWORD).status, 200);
    lab.post(&path, &CARD).check(404, &["data-save-result=\"stale\""]);
    let (_, path) = card(&lab);
    lab.broker.lock();
    assert_eq!(lab.post(&path, &CARD).status, 404);
}
