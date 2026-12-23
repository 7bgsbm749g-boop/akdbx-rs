//! The list of the popup and the values of a chosen row.

use super::*;
use crate::protocol::MAX_MESSAGE;
use crate::sms::{Message, SmsInbox, Wait};

const REFUSED: &str = "extension request refused; page, frame or field not supported";
const TEXT: &str = "G-482913 is your Google verification code.";

fn link(id: &str, url: &str) -> Value {
    json!({"document_id": id, "url": url})
}

/// The place of a field in the last document of a chain.
fn place(tab: i64, chain: &[Value]) -> Value {
    json!({"tab_id": tab, "document_id": chain.last().unwrap()["document_id"], "top_url": chain[0]["url"],
           "chain": chain})
}

fn login_page() -> Value {
    place(3, &[link("TOP", LOGIN)])
}

/// The rows of a list, after a check of the facts in its seal.
fn rows(lab: &Lab, browser: &Browser, kind: &str, place: &Value) -> Result<Vec<Value>, Value> {
    let mut request = with(place.clone(), json!({"kind": kind}));
    if kind == "totp" {
        request["probe_id"] = json!("a".repeat(32));
    }
    let answer = lab.popup(browser, "match", request.clone());
    if answer["ok"] != true {
        return Err(answer);
    }
    assert_eq!(answer.as_object().unwrap().len(), 2);
    let opened = browser.open(&answer["sealed"], "match").unwrap();
    request.as_object_mut().unwrap().shift_remove("top_url");
    assert_eq!(opened["facts"], request);
    Ok(opened["values"]["entries"].as_array().unwrap().clone())
}

fn release(lab: &Lab, browser: &Browser, handle: &Value, place: &Value, more: Value) -> Value {
    let request = with(place.clone(), json!({"handle": handle, "formats": {}}));
    lab.popup(browser, "release", with(request, more))
}

/// The sealed values and facts of a release.
fn opened(browser: &Browser, handle: &Value, answer: &Value) -> Value {
    let keys: Vec<_> = answer.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["ok", "sealed"], "{answer}");
    browser.open(&answer["sealed"], &format!("release:{}", handle.as_str().unwrap())).unwrap()
}

fn refused() -> Value {
    json!({"ok": false, "error": REFUSED})
}

#[test]
fn a_release_is_bound_to_the_document_of_its_list() {
    let lab = Lab::new();
    lab.add(|vault| login(vault, "Other", "other", "x", "https://other.example.org/"));
    let (browser, place) = (lab.attach(&[]), login_page());
    let list = || rows(&lab, &browser, "login", &place).unwrap();
    let found = list();
    assert_eq!(found, [json!({"title": "Login", "username": USERNAME, "handle": found[0]["handle"]})]);
    let handle = &found[0]["handle"];
    let password = json!({"roles": ["password"]});
    let elsewhere = with(place.clone(), json!({"tab_id": 4}));
    assert_eq!(release(&lab, &browser, handle, &elsewhere, password.clone()), refused());
    // The refused try used the handle up.
    assert_eq!(release(&lab, &browser, handle, &place, password), refused());
    let handle = &list()[0]["handle"];
    let answer = release(&lab, &browser, handle, &place, json!({"roles": ["username", "password"]}));
    assert_eq!(
        opened(&browser, handle, &answer),
        json!({"values": {"username": USERNAME, "password": PASSWORD},
               "facts": {"tab_id": 3, "document_id": "TOP", "kind": "login", "chain": [link("TOP", LOGIN)],
                         "roles": ["username", "password"], "formats": {}}})
    );
    assert!(browser.open(&answer["sealed"], "release:other").is_none());
}

#[test]
fn a_list_ends_with_its_time_and_belongs_to_its_browser() {
    let lab = Lab::new();
    let (browser, other, place) = (lab.attach(&[]), lab.attach(&[]), login_page());
    let password = json!({"roles": ["password"]});
    let handle = &rows(&lab, &browser, "login", &place).unwrap()[0]["handle"];
    assert_eq!(release(&lab, &other, handle, &place, password.clone()), refused());
    let handle = &rows(&lab, &browser, "login", &place).unwrap()[0]["handle"];
    lab.bench.wait(MATCH_TTL);
    assert_eq!(release(&lab, &browser, handle, &place, password), refused());
}

#[test]
fn an_entry_below_the_recycle_bin_is_not_listed() {
    let lab = Lab::empty();
    lab.add(|vault| {
        let bin = vault.recycle_bin_or_create().unwrap();
        let nested = vault.add_group(bin, "Nested");
        let entry = NewEntry { title: "Login", url: Some(LOGIN), ..NewEntry::default() };
        vault.add_entry(nested, entry);
    });
    let browser = lab.attach(&[]);
    assert_eq!(rows(&lab, &browser, "login", &login_page()), Ok(Vec::new()));
}

#[test]
fn a_vault_with_an_uncertain_save_gives_only_the_state() {
    let lab = Lab::new();
    let (browser, place) = (lab.attach(&[]), login_page());
    let handle = &rows(&lab, &browser, "login", &place).unwrap()[0]["handle"];
    // The bench changes only the open vault, so the store comes back for this test.
    let store = Arc::new(crate::persistence::VaultStore::new(&lab.bench.path).unwrap());
    store.require_recovery();
    lab.bench.use_store(store);
    assert_eq!(rows(&lab, &browser, "login", &place).unwrap_err()["ok"], false);
    let answer = release(&lab, &browser, handle, &place, json!({"roles": ["password"]}));
    assert_eq!(answer["ok"], false);
    assert_eq!(lab.popup(&browser, "state", json!({}))["ok"], true);
}

#[test]
fn a_locked_vault_shows_its_link_and_gives_nothing() {
    let lab = Lab::new();
    let browser = lab.attach(&[]);
    lab.bench.broker.lock();
    lab.state().approved.push(browser.channel.digest);
    let answer = rows(&lab, &browser, "login", &login_page()).unwrap_err();
    assert_eq!((&answer["ok"], &answer["error"]), (&json!(false), &json!("vault locked")));
    let state = lab.popup(&browser, "state", json!({}));
    assert_eq!(
        (&state["ok"], &state["locked"], &state["paired"]),
        (&json!(true), &json!(true), &json!(true))
    );
}

#[test]
fn a_frame_of_another_site_gets_no_login() {
    let lab = Lab::empty();
    lab.add(|vault| login(vault, "Login", USERNAME, PASSWORD, "https://evil.example.net/"));
    let browser = lab.attach(&[]);
    let evil = place(3, &[link("TOP", LOGIN), link("EVIL", "https://evil.example.net/login")]);
    assert_eq!(rows(&lab, &browser, "login", &evil), Err(refused()));
}

#[test]
fn a_card_is_listed_in_every_frame_of_the_rule() {
    let lab = Lab::cards();
    let browser = lab.attach(&[]);
    let (element, habanero) = (stripe("card"), stripe("habanero"));
    let top = link("TOP", TOP);
    for chain in [
        vec![top.clone(), link("C", &element)],
        vec![top.clone(), link("C", &habanero)],
        vec![top.clone(), link("C", "https://pay.example.com/card")],
        vec![top.clone(), link("SAME", "https://shop.example.com/pay"), link("C", &element)],
        vec![link("C", &element)],
    ] {
        let place = place(3, &chain);
        let found = rows(&lab, &browser, "card", &place).unwrap();
        let handle = &found[0]["handle"];
        let row = json!({"title": "Card", "brand": "Visa", "last_four": "1111", "handle": handle});
        assert_eq!(found, [row]);
        let more = json!({"roles": ["cc-number", "cc-exp", "cc-csc"], "formats": {"cc-exp": "MM/YY"}});
        let answer = release(&lab, &browser, handle, &place, more);
        assert_eq!(
            opened(&browser, handle, &answer)["values"],
            json!({"cc-number": NUMBER, "cc-exp": "09/99", "cc-csc": CARD_VALUES[4]})
        );
    }
}

#[test]
fn a_card_is_not_listed_outside_the_rule() {
    let lab = Lab::cards();
    let browser = lab.attach(&[]);
    let habanero = stripe("habanero");
    let lookalike = habanero.replace("js.stripe.com", "js.stripe.com.evil.test");
    let top = link("TOP", TOP);
    let deep: Vec<_> = (0..16).map(|number| link(&format!("S{number}"), TOP)).collect();
    for chain in [
        vec![top.clone(), link("C", "https://pay.attacker.example/")],
        vec![top.clone(), link("C", &lookalike)],
        vec![top.clone(), link("W", "https://ads.example.net/"), link("C", &habanero)],
        vec![link("TOP", "http://shop.example.com/checkout"), link("C", &habanero)],
        [vec![top.clone()], deep, vec![link("C", &habanero)]].concat(),
    ] {
        assert_eq!(rows(&lab, &browser, "card", &place(3, &chain)), Err(refused()));
        assert!(lab.state().selections.is_empty());
    }
}

struct Approving(Mutex<Vec<String>>);

impl Services for Approving {
    fn approved_processors(&self, _vault: &Vault) -> Vec<String> {
        self.0.lock().clone()
    }
}

#[test]
fn a_release_checks_the_frame_of_a_card_again() {
    let lab = Lab::cards();
    let browser = lab.attach(&[]);
    let approved = Arc::new(Approving(Mutex::new(vec!["https://hosted.example.net".to_owned()])));
    lab.hub().set_services(approved.clone());
    let place = place(3, &[link("TOP", TOP), link("C", "https://hosted.example.net/pay")]);
    let handle = &rows(&lab, &browser, "card", &place).unwrap()[0]["handle"];
    approved.0.lock().clear();
    assert_eq!(release(&lab, &browser, handle, &place, json!({"roles": ["cc-number"]})), refused());
}

#[test]
fn a_card_that_is_over_is_not_listed() {
    let lab = Lab::cards();
    lab.add(|vault| {
        let entry = crate::testing::titled(vault, "Card")[0];
        entry.set_field(vault, cards::FIELDS[3], "2020", Some(true));
    });
    let browser = lab.attach(&[]);
    assert_eq!(rows(&lab, &browser, "card", &place(3, &[link("TOP", TOP)])), Ok(Vec::new()));
}

#[test]
fn a_birthday_and_a_national_number_need_a_pin() {
    let lab = Lab::empty();
    lab.add(|vault| identity(vault, "Home", &[("bday", "1987-03-09"), ("tel", "+1 (555) 010-0128")]));
    let (browser, place) = (lab.attach(&[]), login_page());
    for (role, released) in [
        ("tel", true),
        ("bday", false),
        ("bday-day", false),
        ("bday-month", false),
        ("bday-year", false),
        ("tel-national", false),
    ] {
        let found = rows(&lab, &browser, "identity", &place).unwrap();
        let handle = &found[0]["handle"];
        assert_eq!(found, [json!({"title": "Home", "handle": handle})]);
        let answer = release(&lab, &browser, handle, &place, json!({"roles": [role]}));
        assert_eq!(answer["ok"], released, "{role}");
    }
}

#[test]
fn a_long_list_stays_within_one_message() {
    let lab = Lab::empty();
    lab.add(|vault| {
        for number in 0..20 {
            // JSON text has six bytes for each of these characters.
            let title = format!("{}{number}", "é".repeat(500));
            login(vault, &title, USERNAME, PASSWORD, LOGIN);
        }
    });
    let browser = lab.attach(&[]);
    let answer = lab.popup(&browser, "match", with(login_page(), json!({"kind": "login"})));
    let framed = json!({"type": "response", "id": "p1", "result": answer});
    assert!(crate::json::compact(&framed).len() <= MAX_MESSAGE);
    let listed = rows(&lab, &browser, "login", &login_page()).unwrap().len();
    assert!(0 < listed && listed < 20);
    assert_eq!(lab.state().selections.len(), 2 * listed);
}

#[test]
fn a_request_of_a_wrong_shape_is_refused() {
    let lab = Lab::new();
    let (browser, place) = (lab.attach(&[]), login_page());
    let known = with(place.clone(), json!({"kind": "login"}));
    for (op, request) in [
        ("other", json!({})),
        ("state", json!({"extra": 1})),
        ("match", with(known.clone(), json!({"extra": 1}))),
        ("match", with(known.clone(), json!({"kind": "other"}))),
        ("match", with(known.clone(), json!({"kind": "totp"}))),
        ("match", with(known.clone(), json!({"tab_id": true}))),
        ("match", with(known.clone(), json!({"document_id": "OTHER"}))),
        ("restore", json!({"token": 7})),
        ("restore", json!({"token": "a".repeat(64)})),
    ] {
        assert_eq!(lab.popup(&browser, op, request.clone()), refused(), "{op} {request}");
    }
    for roles in [json!([]), json!("password"), json!(["password", "password"]), json!(["cc-number"])] {
        let handle = &rows(&lab, &browser, "login", &place).unwrap()[0]["handle"];
        let answer = release(&lab, &browser, handle, &place, json!({"roles": roles}));
        assert_eq!(answer, refused(), "{roles}");
    }
}

// ----- texted codes -----

struct Texts(SmsInbox);

impl Services for Texts {
    fn texts(&self) -> Vec<Value> {
        let receipt = self.0.wait_receipt(&Wait::default(), &|| true).unwrap();
        receipt["messages"].as_array().unwrap().clone()
    }

    fn take_text(&self, id: &str) -> Option<HeldText> {
        let message = self.0.take(id).ok()?;
        Some(HeldText { code: message.code.clone(), message: Box::new(message) })
    }

    fn restore_text(&self, text: HeldText) {
        if let Ok(message) = text.message.downcast::<Message>() {
            self.0.restore(*message);
        }
    }
}

struct Phone {
    lab: Lab,
    texts: Arc<Texts>,
    token: String,
}

impl Phone {
    fn new() -> Phone {
        let lab = Lab::new();
        let broker = &lab.bench.broker;
        let inbox = SmsInbox::open(None, broker.clock.clone(), broker.wall_clock.clone()).unwrap();
        let token = inbox.add_source("iphone", "shortcut", false).unwrap().to_string();
        let texts = Arc::new(Texts(inbox));
        lab.hub().set_services(texts.clone());
        Phone { lab, texts, token }
    }

    fn receive(&self) -> Vec<String> {
        self.texts.0.receive(&self.token, "Google", TEXT);
        self.inbox()
    }

    fn inbox(&self) -> Vec<String> {
        self.texts.texts().iter().map(|text| text["id"].as_str().unwrap().to_owned()).collect()
    }

    fn rows(&self, browser: &Browser) -> Vec<Value> {
        rows(&self.lab, browser, "totp", &code_page()).unwrap()
    }

    fn release(&self, browser: &Browser, handle: &Value) -> Value {
        release(&self.lab, browser, handle, &code_page(), json!({"roles": ["totp"]}))
    }

    fn restore(&self, browser: &Browser, token: &Value) -> Value {
        self.lab.popup(browser, "restore", json!({"token": token}))
    }
}

fn code_page() -> Value {
    place(5, &[link("TOP", TOP)])
}

#[test]
fn a_text_is_offered_without_its_code_and_only_for_a_code_field() {
    let phone = Phone::new();
    let browser = phone.lab.attach(&[]);
    let kept = phone.receive();
    let found = phone.rows(&browser);
    assert_eq!(
        found,
        [json!({"kind": "sms", "source": "iphone", "sender": "Google", "code_length": 6, "age_seconds": 0,
                "preview": "[code] is your Google verification code.", "handle": found[0]["handle"]})]
    );
    let logins = rows(&phone.lab, &browser, "login", &login_page()).unwrap();
    assert!(logins.len() == 1 && logins[0].get("kind").is_none());
    let old = phone.lab.attach_as(As { version: Some("0.14.1.7"), ..As::default() }, &[]);
    assert!(phone.rows(&old).is_empty());
    assert_eq!(phone.inbox(), kept);
}

#[test]
fn a_text_is_used_once_and_only_its_sealed_token_puts_it_back() {
    let phone = Phone::new();
    let (browser, other) = (phone.lab.attach(&[]), phone.lab.attach(&[]));
    let kept = phone.receive();
    let handle = &phone.rows(&browser)[0]["handle"];
    let wrong = release(&phone.lab, &browser, handle, &code_page(), json!({"roles": ["code"]}));
    assert_eq!((wrong, phone.inbox()), (refused(), kept.clone()));

    let handle = &phone.rows(&browser)[0]["handle"];
    let released = opened(&browser, handle, &phone.release(&browser, handle));
    let token = &released["values"]["restore"];
    assert_eq!(
        released,
        json!({"values": {"code": "482913", "restore": token},
               "facts": {"tab_id": 5, "document_id": "TOP", "kind": "sms", "chain": [link("TOP", TOP)],
                         "roles": ["totp"], "formats": {}}})
    );
    assert!(phone.inbox().is_empty() && phone.rows(&browser).is_empty());
    assert_eq!(phone.release(&browser, handle), refused());
    // The relay sees the handle and not the token.
    assert_eq!(phone.restore(&browser, handle), refused());
    assert_eq!(phone.restore(&other, token), refused());
    assert!(phone.inbox().is_empty());
    assert_eq!(phone.restore(&browser, token), json!({"ok": true}));
    assert_eq!(phone.inbox(), kept);
    assert_eq!(phone.restore(&browser, token), refused());

    let handle = &phone.rows(&browser)[0]["handle"];
    let released = opened(&browser, handle, &phone.release(&browser, handle));
    phone.lab.bench.wait(RESTORE_TTL);
    assert_eq!(phone.restore(&browser, &released["values"]["restore"]), refused());
    assert!(phone.inbox().is_empty());
}

#[test]
fn a_text_that_is_gone_is_not_released_and_a_lock_ends_every_restore() {
    let phone = Phone::new();
    let browser = phone.lab.attach(&[]);
    let kept = phone.receive();
    let handle = &phone.rows(&browser)[0]["handle"];
    assert!(phone.texts.0.take(&kept[0]).is_ok());
    let gone = json!({"ok": false, "error": "text expired or already used; open akdbx again"});
    assert_eq!(phone.release(&browser, handle), gone);
    // The same text again counts as a repeat for a short time.
    phone.lab.bench.wait(crate::sms::DUPLICATE_WINDOW);
    phone.receive();
    let handle = &phone.rows(&browser)[0]["handle"];
    assert_eq!(phone.release(&browser, handle)["ok"], true);
    assert_eq!(phone.lab.state().restores.len(), 1);
    phone.lab.bench.broker.lock();
    assert!(phone.lab.state().restores.is_empty());
}
