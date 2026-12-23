use super::*;
use crate::processor_list::{KEY_TITLE, LIST_TITLE, SUBMITTERS_FILE, create_key, public_line};
use crate::processor_records;
use crate::testing::TestBroker;
use akdbx_kdbx::Vault;

const PROCESSOR: &str = "https://pay.processor.test";
const SHOP: &str = "https://shop.example.test/checkout?cart=synthetic";

fn plain() -> TestBroker {
    TestBroker::new(|_| {}, |_| {})
}

/// A broker whose vault has a submission key that it trusts.
fn trusted() -> TestBroker {
    let mut line = None;
    let fill = |vault: &mut Vault| {
        create_key(vault).unwrap();
        line = public_line(vault).unwrap();
    };
    let mut test = TestBroker::new(fill, |_| {});
    let submitters = format!("owner {}\n", line.unwrap());
    std::sync::Arc::get_mut(&mut test.broker).unwrap().writes.submitters = submitters.leak();
    test
}

fn stage_at(test: &TestBroker, origin: &str, shop: &str) -> Value {
    test.dispatch(json!({"action": "request-processor-approval", "origin": origin, "shop": shop,
                         "card_processor_approval_protocol": 1}))
}

fn stage(test: &TestBroker, origin: &str) -> Value {
    stage_at(test, origin, SHOP)
}

fn send(test: &TestBroker, origin: &str, remove: bool) -> Value {
    test.dispatch(json!({"action": "request-processor-submission", "origin": origin, "remove": remove,
                         "card_processor_submission_protocol": 1}))
}

fn approve(test: &TestBroker, page: &Value, send: bool) -> Value {
    assert_eq!(page["ok"], true, "{page}");
    test.broker.writes.approve_processor(&test.broker, page["write_handle"].as_str().unwrap(), send)
}

fn status(test: &TestBroker, page: &Value) -> Value {
    test.dispatch(json!({"action": "write-status", "write_handle": page["write_handle"]}))
}

fn saved() -> Value {
    json!({"ok": true, "state": "saved"})
}

#[test]
fn an_approval_adds_one_line_to_the_vault() {
    let test = plain();
    let page = stage(&test, PROCESSOR);
    assert_eq!((&page["origin"], &page["shop"]), (&json!(PROCESSOR), &json!("https://shop.example.test")));
    assert!(page["private_url"].as_str().unwrap().starts_with("https://node.example:9443/processor?token="));
    assert!(test.saved().entries().is_empty());
    assert_eq!(approve(&test, &page, false), saved());
    assert_eq!(status(&test, &page), saved());
    assert_eq!(test.broker.approved_processors(), [PROCESSOR]);
    let vault = test.saved();
    let entry = list::list_entry(&vault).unwrap();
    assert_eq!(entry.title(&vault), Some(LIST_TITLE));
    let notes = entry.notes(&vault).unwrap();
    assert!(notes.ends_with(", first seen on https://shop.example.test)") && !notes.contains("cart"));
    // One page is good for one approval.
    let again =
        test.broker.writes.approve_processor(&test.broker, page["write_handle"].as_str().unwrap(), false);
    assert_eq!(again["error"], "unknown or expired request; start again");
    assert_eq!(stage(&test, PROCESSOR)["error"], "processor is already on your approved list");
    let covered = "processor's site is already on your approved list; no approval needed";
    assert_eq!(stage(&test, "https://cards.processor.test")["error"], covered);

    // A second line is a new version of the same entry, with a later time.
    test.pass(10.0);
    let second = stage(&test, "https://cards.processor.test:8443");
    assert_eq!(approve(&test, &second, false), saved());
    let vault = test.saved();
    let entry = list::list_entry(&vault).unwrap();
    let history = entry.history(&vault);
    assert_eq!(history.len(), 1);
    assert!(entries::modified(&vault, entry) > entries::modified(&vault, history[0]));
    let shown = test.dispatch(json!({"action": "processor-list"}));
    assert_eq!(shown["approved"], json!([PROCESSOR, "https://cards.processor.test:8443"]));
    assert_eq!(shown["list_entry"], LIST_TITLE);
}

#[test]
fn a_request_that_needs_no_approval_or_cannot_get_one_is_refused() {
    let test = plain();
    let exact = "processor must be an exact HTTPS origin on a registrable domain, such as https://pay.example.com (no \
                 path, no IP address)";
    let shop = "shop must be the HTTPS checkout page where the card frame was met";
    for (origin, page, error) in [
        ("https://pay.processor.test/", SHOP, exact),
        ("https://192.0.2.10", SHOP, exact),
        (PROCESSOR, "http://shop.example.test", shop),
        (PROCESSOR, "https://192.0.2.10/", shop),
        (
            "https://pay.shop.example.test",
            "https://www.shop.example.test",
            "processor is on the shop's own site; card frames there need no approval",
        ),
        (&PROCESSOR_ORIGINS[0], SHOP, BUILT_IN),
    ] {
        assert_eq!(stage_at(&test, origin, page), json!({"ok": false, "error": error}));
    }
}

#[test]
fn a_declined_an_expired_and_a_stale_page_write_nothing() {
    let test = plain();
    let before = std::fs::read(&test.path).unwrap();
    let declined = stage(&test, PROCESSOR);
    assert!(test.broker.writes.decline_approval(&test.broker, declined["write_handle"].as_str().unwrap()));
    let expected = json!({"ok": true, "state": "cancelled", "error": "declined on the approval page"});
    assert_eq!(status(&test, &declined), expected);
    let expired = stage(&test, PROCESSOR);
    test.pass(301.0);
    let stale = stage(&test, PROCESSOR);
    test.broker.writes.invalidate_revision(&test.broker, None);
    for page in [declined, expired, stale] {
        assert_eq!(approve(&test, &page, false)["error"], "unknown or expired request; start again");
    }
    assert_eq!(std::fs::read(&test.path).unwrap(), before);
}

#[test]
fn the_submission_key_is_made_once_and_only_its_public_part_leaves() {
    let test = plain();
    let shown = test.dispatch(json!({"action": "processor-list"}));
    let expected = json!({"ok": true, "built_in": *PROCESSOR_ORIGINS, "approved": [], "list_entry": null,
                          "submission_key": null, "submission_key_trusted": false});
    assert_eq!(shown, expected);
    let made = test.dispatch(json!({"action": "processor-key"}));
    assert_eq!((&made["created"], &made["list_file"]), (&json!(true), &json!(SUBMITTERS_FILE)));
    let again = test.dispatch(json!({"action": "processor-key"}));
    assert_eq!((&again["created"], &again["submission_key"]), (&json!(false), &made["submission_key"]));
    let shown = test.dispatch(json!({"action": "processor-list"}));
    assert_eq!(shown["submission_key"], made["submission_key"]);
    assert!(!format!("{made}{again}{shown}").contains("PRIVATE"));
    // It is no SSH key for logins.
    assert_eq!(test.dispatch(json!({"action": "ssh-list"}))["keys"], json!([]));
    let vault = test.saved();
    assert_eq!(vault.entries()[0].title(&vault), Some(KEY_TITLE));
}

#[test]
fn an_approval_can_also_sign_a_submission() {
    let test = trusted();
    let page = stage(&test, PROCESSOR);
    assert_eq!(approve(&test, &page, true), saved());
    let submission = status(&test, &page)["submission"].clone();
    let submission = submission.as_object().unwrap();
    assert_eq!(submission.keys().collect::<Vec<_>>(), ["action", "origin", "added", "signature"]);
    assert!(!json!(submission).to_string().contains("shop"));
    let base = processor_records::List { origins: vec![], removed: vec![] }.dump();
    let head = processor_records::apply(&base, submission).unwrap();
    assert_eq!(processor_records::change(&base, &head).as_ref(), Ok(submission));
    #[cfg(unix)]
    if std::process::Command::new("ssh-keygen").arg("-?").output().is_ok() {
        let when = submission["added"].as_str().unwrap();
        let data = processor_records::message(Action::Add, PROCESSOR, when).unwrap();
        let signature = submission["signature"].as_str().unwrap();
        let signer = processor_records::ssh_verify(test.broker.writes.submitters, &data, signature);
        assert_eq!(signer, Ok("owner".to_owned()));
    }
    // The page's own time is over, but its signature stays readable for a while.
    test.pass(SUBMISSION_KEEP - 1.0);
    assert!(status(&test, &page)["submission"].is_object());
    test.pass(2.0);
    assert_eq!(status(&test, &page)["ok"], false);
}

#[test]
fn an_approval_stays_when_its_submission_cannot_be_signed() {
    let test = plain();
    let page = stage(&test, PROCESSOR);
    assert_eq!(approve(&test, &page, true), saved());
    let expected = json!({"ok": true, "state": "saved",
                          "submission_error": "this vault has no trusted submission key"});
    assert_eq!(status(&test, &page), expected);
    assert_eq!(test.broker.approved_processors(), [PROCESSOR]);
}

#[test]
fn only_an_approved_origin_is_sent_to_the_built_in_list() {
    let test = plain();
    let untrusted = send(&test, PROCESSOR, false)["error"].clone();
    assert!(untrusted.as_str().unwrap().starts_with("this vault has no trusted submission key; "));
    let test = trusted();
    let unlisted = "send only a processor that is on your approved list in the vault";
    assert_eq!(send(&test, PROCESSOR, false)["error"], unlisted);
    assert_eq!(approve(&test, &stage(&test, PROCESSOR), false), saved());
    for origin in [PROCESSOR, "https://cards.processor.test"] {
        let page = send(&test, origin, false);
        assert_eq!((&page["origin"], &page["submission_action"]), (&json!(origin), &json!("add")));
        assert!(status(&test, &page).get("submission").is_none());
        assert_eq!(approve(&test, &page, false), saved());
        assert_eq!(status(&test, &page)["submission"]["origin"], origin);
    }
    assert_eq!(send(&test, "https://cards.other.test", false)["error"], unlisted);
    let listed = "this processor is already on the built-in list";
    assert_eq!(send(&test, &PROCESSOR_ORIGINS[0], false)["error"], listed);
    // The repository's list decides about a removal.
    for origin in [PROCESSOR, &PROCESSOR_ORIGINS[0]] {
        let page = send(&test, origin, true);
        assert_eq!(page["submission_action"], "remove");
        assert_eq!(approve(&test, &page, false), saved());
        assert!(status(&test, &page)["submission"]["removed"].is_string());
    }
}

#[test]
fn a_submission_names_one_exact_origin() {
    let test = trusted();
    let request = |changes: Value| {
        let mut request = json!({"action": "request-processor-submission", "origin": PROCESSOR, "remove": true,
                                 "card_processor_submission_protocol": 1});
        request.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
        test.dispatch(request)["error"].clone()
    };
    let arguments = "processor submissions accept only one origin, remove and valid_minutes";
    for changes in
        [json!({"remove": 1}), json!({"extra": 1}), json!({"card_processor_submission_protocol": 2})]
    {
        assert_eq!(request(changes), arguments);
    }
    let exact =
        "processor must be an exact HTTPS origin on a registrable domain, such as https://pay.example.com";
    for origin in [json!(null), json!(1), json!(""), json!("https://pay.processor.test/")] {
        assert_eq!(request(json!({"origin": origin})), exact);
    }
}
