//! A page that loses the reply to its form asks for it again.

use super::*;
use crate::page_results::{KEEP, REQUEST_HEADER, RESULT_HEADER};
use std::sync::mpsc;
use std::thread;

const CHOSEN: &str = "chosen password";

/// A pending page that saves a new login, and its form.
fn page(lab: &Lab) -> (Value, String, String) {
    let title = format!("New {}", lab.times.lock().0);
    let new = json!({"title": title, "username": title.clone(), "url": "https://new.example", "group": ""});
    let (staged, path) = lab.stage(json!({"action": "create-entry", "metadata": new}));
    let form = encode(&[("password", CHOSEN), ("confirmation", CHOSEN), ("confirmed", "yes")]);
    (staged, path, form)
}

fn id(number: usize) -> String {
    format!("{number:032x}")
}

fn wire(path: &str, form: &str, id: &str) -> Wire {
    let headers =
        [("Tailscale-User-Login", LOGIN), ("Origin", BASE), ("Content-Type", FORM), (REQUEST_HEADER, id)];
    Wire::new(message("POST", path, &headers, form.as_bytes()))
}

/// Ask for the reply to a request: its status, how it ended, and the page.
fn ask(lab: &Lab, path: &str, id: &str) -> (u16, String, String) {
    ask_as(lab, path, id, LOGIN)
}

fn ask_as(lab: &Lab, path: &str, id: &str, login: &str) -> (u16, String, String) {
    let answer = lab.send("GET", path, &[("Tailscale-User-Login", login), (RESULT_HEADER, id)], b"");
    (answer.status, answer.header(RESULT_HEADER).unwrap().to_owned(), answer.body)
}

fn unknown() -> (u16, String, String) {
    (404, "unknown".to_owned(), String::new())
}

fn nothing() -> (u16, String, String) {
    (200, "none".to_owned(), String::new())
}

#[test]
fn a_page_whose_connection_closed_gets_the_saved_result() {
    let lab = Lab::new();
    let (staged, path, form) = page(&lab);
    let mut cut = wire(&path, &form, &id(1));
    cut.is_cut = true;
    assert_eq!(lab.serve(cut), None);
    assert_eq!(lab.state(&staged)["state"], "saved");
    let (status, ended, body) = ask(&lab, &path, &id(1));
    assert_eq!((status, ended.as_str()), (200, "done"));
    assert!(body.contains("data-save-result=\"saved\"") && !body.contains(CHOSEN));
    assert_eq!(ask(&lab, &path, &id(1)).2, body, "the reply stays for another ask");
    // Without an ID nothing is kept.
    let (_, path, form) = page(&lab);
    let answer = lab.post_raw(&path, FORM, form.as_bytes());
    assert!(answer.status == 200 && answer.header(RESULT_HEADER).is_none());
}

#[test]
fn an_unlock_page_asks_with_its_old_token_and_waits_for_running_work() {
    let (entered, start) = mpsc::channel();
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let lab = Lab::locked(move |_| {
        entered.send(()).unwrap();
        let _ = gate.lock().recv();
        Ok(())
    });
    let link = lab.link();
    let pages =
        Pages(Site { broker: lab.broker.clone(), local_origin: None, parts: lab.pages.0.parts.clone() });
    let mut request = wire(&link, "password=x", &id(1));
    request.is_cut = true;
    thread::scope(|scope| {
        scope.spawn(move || pages.handle(&mut request));
        start.recv().unwrap();
        scope.spawn(move || {
            thread::sleep(Duration::from_millis(100));
            drop(release);
        });
        let (status, ended, body) = ask(&lab, &link, &id(1));
        assert_eq!((status, ended.as_str()), (200, "done"));
        assert!(body.contains("Vault unlocked"));
    });
    lab.get(&link).check(404, &["This unlock request is invalid"]);
}

#[test]
fn a_request_runs_once() {
    let lab = Lab::new();
    let login = lab.login();
    let (staged, path) = lab.stage(json!({"action": "request-cross-site-url", "cross_site_url_protocol": 1,
        "handle": login["handle"], "url": "https://login.other-company.test"}));
    let wrong = encode(&[("decision", "approve"), ("password", "wrong")]);
    assert_eq!(lab.serve(wire(&path, &wrong, &id(1))).unwrap().status, 401);
    let right = encode(&[("decision", "approve"), ("password", MASTER)]);
    lab.serve(wire(&path, &right, &id(1))).unwrap().check(409, &["Request rejected."]);
    assert_eq!(lab.state(&staged)["state"], "pending");
    assert_eq!((lab.remaining(), ask(&lab, &path, &id(1)).0), (2, 401));
}

#[test]
fn a_form_that_did_no_work_changed_nothing() {
    let lab = Lab::new();
    let (staged, path, form) = page(&lab);
    let mut cut = wire(&path, &form, &id(1));
    let length = cut.input.get_ref().len();
    cut.input.get_mut().truncate(length - 3);
    assert_eq!(lab.serve(cut).unwrap().status, 400);
    assert_eq!(ask(&lab, &path, &id(1)), nothing());
    // The time of the connection is over when the form is in.
    let late = wire(&path, &form, &id(2));
    late.expired.store(true, Ordering::SeqCst);
    assert_eq!(lab.serve(late), None);
    assert_eq!(ask(&lab, &path, &id(2)), nothing());
    assert_eq!(lab.state(&staged)["state"], "pending");
    lab.get(&path).check(200, &["data-save-form"]);
}

#[test]
fn a_reply_belongs_to_its_page_and_its_caller() {
    let lab = Lab::new();
    let (_, other, _) = page(&lab);
    let (_, path, form) = page(&lab);
    assert_eq!(lab.serve(wire(&path, &form, &id(10))).unwrap().status, 200);
    assert_eq!(ask(&lab, &path, &id(11)), unknown());
    assert_eq!(ask(&lab, &other, &id(10)), unknown());
    assert_eq!(ask(&lab, &path.replace("/write", "/card"), &id(10)), unknown());
    assert_eq!(ask_as(&lab, &path, &id(10), "someone-else@example.test"), unknown());
    assert_eq!(ask_as(&lab, &path, &id(10), ""), unknown());
    assert_eq!(ask(&lab, &path, "not-an-id"), unknown());
    assert_eq!(ask(&lab, &path, &id(10).to_uppercase()), unknown());
    assert_eq!(ask(&lab, &path, &id(10)).1, "done");
}

#[test]
fn invented_tokens_never_push_out_a_kept_reply() {
    let lab = Lab::new();
    let (_, path, form) = page(&lab);
    assert_eq!(lab.serve(wire(&path, &form, &id(0))).unwrap().status, 200);
    for (at, route) in ["/card", "/", "/url", "/quick-unlock", "/totp/import", "/approve"].iter().enumerate()
    {
        for number in 0..KEEP + 4 {
            let made_up = format!("{route}?token={}", "x".repeat(43));
            assert!(lab.serve(wire(&made_up, "password=x", &id(1000 * (at + 1) + number))).is_some());
        }
    }
    assert_eq!(ask(&lab, &path, &id(0)).1, "done");
}

#[test]
fn only_a_token_that_still_works_keeps_a_reply() {
    let lab = Lab::new();
    let link = lab.broker.link().unwrap();
    let issued = |path: &str, token: &str| link.issued(&lab.broker, path, token);
    let (_, path, form) = page(&lab);
    let token = token_of(&path);
    let current = link.url();
    assert!(issued("/write", token) && issued("/", token_of(&current)));
    assert!(!issued("/", token) && !issued("/identity", token) && !issued("/elsewhere", token));
    assert!(!issued("/write", &token[1..]) && !issued("/write", "") && !issued("/write", &"é".repeat(8)));
    assert!(!issued("/", &"x".repeat(200)));
    assert_eq!(lab.serve(wire(&path, &form, &id(1))).unwrap().status, 200);
    assert!(!issued("/write", token), "a finished save does no more work");
    let (staged, path, _) = page(&lab);
    lab.ask(json!({"action": "cancel-write", "write_handle": staged["write_handle"]}));
    assert!(!issued("/write", token_of(&path)));
    // The check waits for no lock that a save holds.
    let (_, path, _) = page(&lab);
    let (setup, _) = link.quick.new_setup("node.example", 300.0);
    let _vault = lab.broker.lock_vault();
    thread::scope(|scope| {
        let check = scope.spawn(|| issued("/write", token_of(&path)) && issued("/quick-unlock", &setup));
        assert!(check.join().unwrap());
    });
}
