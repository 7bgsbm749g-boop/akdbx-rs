use super::*;
use crate::writes::App;

const OTHER: &str = "https://login.other-company.test";
const PROCESSOR: &str = "https://pay.processor.test";
const APPROVE: [(&str, &str); 2] = [("decision", "approve"), ("password", MASTER)];
const WRONG: [(&str, &str); 2] = [("decision", "approve"), ("password", "a wrong guess")];
const DECLINED: &str = "declined on the approval page";

fn website(lab: &Lab, url: &str) -> (Value, String) {
    lab.stage(json!({"action": "request-cross-site-url", "cross_site_url_protocol": 1,
        "handle": lab.login()["handle"], "url": url}))
}

fn processor(lab: &Lab, origin: &str) -> (Value, String) {
    lab.stage(json!({"action": "request-processor-approval", "card_processor_approval_protocol": 1,
        "origin": origin, "shop": "https://shop.example.test/pay?cart=synthetic"}))
}

fn app(lab: &Lab) -> (Value, String) {
    lab.wait(1.0);
    let request = json!({"action": "android-request-app-approval", "device": "d", "handle": lab.login()["handle"],
        "android_protocol": 1, "android_app_approval_protocol": 1});
    let app = App { package: "com.example.app".into(), signer: "AB".repeat(32), label: "App <b>".into() };
    let _vault = lab.broker.lock_vault();
    let staged = lab.broker.writes.stage_app(&lab.broker, request.as_object().unwrap(), app);
    let staged = staged.unwrap_or_else(|error| panic!("{}", error.answer("other")));
    let path = local(staged["private_url"].as_str().unwrap());
    (staged, path)
}

fn site_field(lab: &Lab) -> Option<String> {
    let vault = lab.saved();
    let site = vault.entries().into_iter().find(|entry| entry.title(&vault) == Some("Site")).unwrap();
    site.field(&vault, "KP2A_URL").map(str::to_owned)
}

#[test]
fn a_website_page_shows_the_login_and_saves_the_exact_origin() {
    let lab = Lab::new();
    let before = lab.bytes();
    let (staged, path) = website(&lab, OTHER);
    assert!(path.starts_with("/url?token="));
    let page = lab.get(&path);
    check_page(&page);
    page.check(
        200,
        &[
            "Site",
            "ann",
            "https://example.test/login",
            OTHER,
            "<dt>Group</dt><dd>“Web”</dd>",
            "Approve",
            "Decline",
            "name=\"password\"",
            "class=\"portal-broker\">akdbx on <strong>",
        ],
    );
    assert!(!page.has("old secret") && lab.bytes() == before);
    assert_eq!(lab.send("GET", &path, &[], b"").status, 404);
    let saved = lab.post(&path, &APPROVE);
    check_page(&saved);
    saved.check(200, &["Approved"]);
    assert_eq!(site_field(&lab), Some(format!("{OTHER}/")));
    assert_eq!(lab.state(&staged)["state"], "saved");
    lab.post(&path, &APPROVE).check(404, &["already approved"]);
}

#[test]
fn a_decline_needs_no_password_and_writes_nothing() {
    let lab = Lab::new();
    let before = lab.bytes();
    for (staged, path) in [website(&lab, OTHER), processor(&lab, PROCESSOR), app(&lab)] {
        let page = lab.post(&path, &[("decision", "decline")]);
        check_page(&page);
        page.check(200, &["Declined"]);
        let state = lab.state(&staged);
        assert_eq!((&state["state"], state["error"].as_str()), (&json!("cancelled"), Some(DECLINED)));
        assert_eq!(lab.post(&path, &APPROVE).status, 404);
    }
    assert_eq!(lab.bytes(), before);
}

#[test]
fn an_approval_needs_the_password_and_the_brokers_page() {
    let lab = Lab::new();
    let before = lab.bytes();
    for make in [|lab: &Lab| website(lab, OTHER), |lab: &Lab| processor(lab, PROCESSOR), app] {
        let lab_fresh = Lab::new();
        let (staged, path) = make(&lab_fresh);
        for bad in [
            &[("decision", "approve")][..],
            &[("decision", "approve"), ("password", "")],
            &[APPROVE[0], APPROVE[1], ("extra", "x")],
            &[("decision", "yes"), APPROVE[1]],
            // The page offers no box to send the origin on.
            &[APPROVE[0], APPROVE[1], ("send", "yes")],
        ] {
            assert_eq!(lab_fresh.post(&path, bad).status, 400, "{bad:?}");
        }
        let body = encode(&APPROVE);
        let headers =
            [("Tailscale-User-Login", LOGIN), ("Content-Type", FORM), ("Origin", "https://evil.example")];
        assert_eq!(lab_fresh.send("POST", &path, &headers[..2], body.as_bytes()).status, 400, "no origin");
        assert_eq!(lab_fresh.send("POST", &path, &headers, body.as_bytes()).status, 400);
        let wrong = lab_fresh.post(&path, &WRONG);
        check_page(&wrong);
        wrong.check(401, &["not correct"]);
        assert_eq!((lab_fresh.remaining(), &lab_fresh.state(&staged)["state"]), (2, &json!("pending")));
        assert_eq!(lab_fresh.post(&path, &APPROVE).status, 200);
    }
    assert_eq!(lab.bytes(), before);
}

#[test]
fn three_wrong_passwords_block_the_link_and_end_every_page() {
    let lab = Lab::new();
    let before = lab.bytes();
    let (first, path) = website(&lab, OTHER);
    let (second, _) = website(&lab, "https://auth.third-party.test");
    for status in [401, 401, 403] {
        assert_eq!(lab.post(&path, &WRONG).status, status);
    }
    let link = lab.broker.link().unwrap();
    assert!(link.is_blocked());
    for staged in [&first, &second] {
        let ended =
            json!({"ok": true, "state": "failed", "error": "unlock link blocked or replaced; start again"});
        assert_eq!(lab.state(staged), ended);
    }
    lab.post(&path, &APPROVE).check(404, &["unlock link was blocked"]);
    assert!(link.new_link(&lab.broker).unwrap().is_some());
    assert_eq!(lab.post(&path, &APPROVE).status, 404);
    assert_eq!(lab.bytes(), before);
}

#[test]
fn an_expired_page_a_changed_vault_and_a_locked_vault_write_nothing() {
    let lab = Lab::new();
    let (_, path) = website(&lab, OTHER);
    lab.wait(301.0);
    lab.get(&path).check(404, &["expired"]);
    assert_eq!(lab.post(&path, &APPROVE).status, 404);
    let (staged, path) = website(&lab, OTHER);
    let (_, other) = website(&lab, "https://auth.third-party.test");
    assert_eq!(lab.post(&other, &APPROVE).status, 200);
    let before = lab.bytes();
    lab.post(&path, &APPROVE).check(404, &["vault changed"]);
    assert_eq!(lab.state(&staged)["state"], "failed");
    let (_, path) = website(&lab, OTHER);
    lab.broker.lock();
    assert_eq!(lab.post(&path, &APPROVE).status, 404);
    assert_eq!(lab.bytes(), before);
}

#[test]
fn a_login_without_a_site_gets_its_first_one_from_an_approval() {
    let lab = Lab::with(Setup {
        fill: |vault| {
            let root = vault.root_group().unwrap();
            vault.add_entry(
                root,
                NewEntry { title: "Bare", username: "u", password: "p", ..NewEntry::default() },
            );
        },
        ..Setup::default()
    });
    let entry = lab.ask(json!({"action": "search", "query": "Bare"}))["entries"][0].clone();
    let (_, path) = lab.stage(json!({"action": "request-cross-site-url", "cross_site_url_protocol": 1,
        "handle": entry["handle"], "url": "https://x.com/"}));
    let page = lab.get(&path);
    page.check(
        200,
        &["set the website", "None yet", "https://x.com", "<dt>Group</dt><dd>Top level (no folder)</dd>"],
    );
    assert_eq!(lab.post(&path, &APPROVE).status, 200);
    assert_eq!(lab.ask(json!({"action": "search", "query": "Bare"}))["entries"][0]["url"], "https://x.com/");
}

#[test]
fn a_processor_page_tells_which_addresses_it_approves() {
    let lab = Lab::new();
    let (_, path) = processor(&lab, PROCESSOR);
    assert!(path.starts_with("/processor?token="));
    let page = lab.get(&path);
    check_page(&page);
    page.check(
        200,
        &[
            "Approve a payment processor",
            PROCESSOR,
            "https://shop.example.test",
            "every HTTPS address of <strong>processor.test</strong>",
        ],
    );
    assert!(!page.has("name=\"send\"") && !page.has("cart=synthetic"));
    lab.post(&path, &APPROVE).check(200, &["Approved"]);
    // An address with a port is approved alone.
    let (_, path) = processor(&lab, "https://cards.processor.test:8443");
    let page = lab.get(&path);
    page.check(200, &["https://cards.processor.test:8443</strong> only"]);
    assert!(!page.has("every HTTPS address"));
    let done = lab.post(&path, &APPROVE);
    done.check(200, &["frames from https://cards.processor.test:8443."]);
    let list = lab.ask(json!({"action": "processor-list"}));
    assert_eq!(list["approved"], json!([PROCESSOR, "https://cards.processor.test:8443"]));
}

#[test]
fn an_app_page_shows_the_package_and_its_signer() {
    let lab = Lab::new();
    let (_, path) = app(&lab);
    let page = lab.get(&path);
    check_page(&page);
    let signer = ["AB"; 32].join(":");
    page.check(
        200,
        &[
            "Approve an Android app",
            "com.example.app",
            &signer,
            "App &lt;b&gt;",
            "Site",
            "ann",
            "can read what goes into its own web view",
            "class=\"portal-broker\">akdbx on <strong>",
        ],
    );
    let unknown = lab.get("/app?token=not-a-token");
    assert!(unknown.status == 404 && !unknown.has("class=\"portal-broker\""));
    assert_eq!(lab.post(&path, &APPROVE).status, 200);
}
