use super::*;
use crate::protocol::{receive_message, send_message};
use crate::web::serve_capture_connection;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::os::unix::net::UnixStream;
use std::time::Instant;

const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const SOURCE: &str = "https://example.test/setup";

fn uri(name: &str) -> String {
    format!("otpauth://totp/Example:{name}?secret={SECRET}&issuer=Example")
}

/// One frame of an export with several accounts.
fn export(names: &[&str]) -> String {
    let field = |number: u8, data: &[u8]| [&[number << 3 | 2, data.len() as u8][..], data].concat();
    let accounts = names.iter().flat_map(|name| {
        let account =
            [field(1, b"12345678901234567890"), field(2, name.as_bytes()), field(3, b"Example")].concat();
        field(1, &[account, vec![0x20, 1, 0x28, 1, 0x30, 2]].concat())
    });
    let frame: Vec<u8> = accounts.chain([0x10, 1, 0x18, 1, 0x20, 0]).collect();
    format!("otpauth-migration://offline?{}", encode(&[("data", &STANDARD.encode(frame))]))
}

/// A page that sets up the authenticator of the login: the handle of its write and the query of its address.
fn prepared(lab: &Lab) -> (Value, String) {
    let login = lab.login();
    let metadata = json!({"title": login["title"], "username": login["username"], "url": login["url"], "group": login["group"]});
    let (staged, path) =
        lab.stage(json!({"action": "setup-totp", "handle": login["handle"], "metadata": metadata}));
    (staged, path.split_once('?').unwrap().1.to_owned())
}

fn submit(lab: &Lab, query: &str, payloads: &Value) -> Answer {
    lab.post(&format!("/totp/import?{query}"), &[("payloads", &payloads.to_string())])
}

fn confirm(lab: &Lab, query: &str, choice: &str, nonce: &str) -> Answer {
    lab.post(&format!("/totp/review?{query}"), &[("choice", choice), ("nonce", nonce), ("confirmed", "yes")])
}

fn nonce(page: &Answer) -> String {
    between(&page.body, "name=\"nonce\" value=\"", "\"").unwrap().to_owned()
}

fn candidates(lab: &Lab, staged: &Value) -> usize {
    lab.broker
        .writes
        .get(&lab.broker, staged.get("write_handle"))
        .map_or(0, |write| write.import_candidates.len())
}

fn saved_setup(lab: &Lab) -> Option<String> {
    let vault = lab.saved();
    let site = vault.entries().into_iter().find(|entry| entry.title(&vault) == Some("Site")).unwrap();
    site.field(&vault, "otp").map(str::to_owned)
}

#[test]
fn an_import_shows_the_accounts_and_saves_the_chosen_one() {
    let lab = Lab::new();
    let (staged, query) = prepared(&lab);
    let page = lab.get(&format!("/totp/import?{query}"));
    check_page(&page);
    page.check(200, &["Review accounts", "maxlength=\"8192\""]);
    assert!(page.header("Content-Security-Policy").unwrap().contains("script-src 'self' "));
    for name in ["jsQR.js", "import.js"] {
        let script = lab.get(&format!("/totp/assets/{name}?{query}"));
        assert_eq!((script.status, script.header("Content-Type")), (200, Some("application/javascript")));
        assert!(!script.body.is_empty());
    }
    let review = submit(&lab, &query, &json!([export(&["ann", "second <b>"])]));
    check_page(&review);
    review.check(200, &["Choose exactly one account", "second &lt;b&gt;"]);
    assert!(!review.has("GEZDGNBV") && saved_setup(&lab).is_none());
    assert_eq!(lab.state(&staged), json!({"ok": true, "state": "pending"}));
    let nonce = nonce(&review);
    let longest = "0".repeat(4300);
    assert_eq!(confirm(&lab, &query, &format!("{longest}7"), &nonce).status, 400);
    assert_eq!(confirm(&lab, &query, "1", "é").status, 400);
    assert_eq!(confirm(&lab, &query, &format!("7{}", &longest[1..]), &nonce).status, 409);
    check_page(&confirm(&lab, &query, "1", &nonce).check(200, &["Authenticator saved to vault."]).clone());
    assert!(saved_setup(&lab).unwrap().contains("GEZDGNBV"));
    assert_eq!(confirm(&lab, &query, "1", &nonce).status, 400);
    // A key without a label gets the one of the login.
    let (_, query) = prepared_again(&lab);
    submit(&lab, &query, &json!([SECRET])).check(200, &["ann"]);
}

fn prepared_again(lab: &Lab) -> (Value, String) {
    let login = lab.login();
    let metadata = json!({"title": login["title"], "username": login["username"], "url": login["url"], "group": login["group"]});
    let (staged, path) = lab.stage(
        json!({"action": "setup-totp", "handle": login["handle"], "metadata": metadata, "replace": true}),
    );
    (staged, path.split_once('?').unwrap().1.to_owned())
}

#[test]
fn an_import_needs_a_login_and_the_brokers_page() {
    let lab = Lab::new();
    let (staged, query) = prepared(&lab);
    let body = encode(&[("payloads", &json!([SECRET]).to_string())]);
    let (login, form) = (("Tailscale-User-Login", LOGIN), ("Content-Type", FORM));
    for headers in
        [&[login, form][..], &[login, form, ("Origin", "https://evil.test")], &[form, ("Origin", BASE)]]
    {
        let answer = lab.send("POST", &format!("/totp/import?{query}"), headers, body.as_bytes());
        assert_eq!(answer.status, 400, "{headers:?}");
    }
    assert_eq!(candidates(&lab, &staged), 0);
}

#[test]
fn a_wrong_choice_ends_the_import_and_nothing_is_saved() {
    let lab = Lab::new();
    let before = lab.bytes();
    let (staged, query) = prepared(&lab);
    let review = submit(&lab, &query, &json!([SECRET]));
    assert_eq!(confirm(&lab, &query, "0", "wrong").status, 409);
    assert_eq!(confirm(&lab, &query, "99", &nonce(&review)).status, 409);
    assert_eq!(confirm(&lab, &query, "x", &nonce(&review)).status, 400);
    assert_eq!(submit(&lab, &query, &json!([SECRET])).status, 400, "one import for each page");
    lab.ask(json!({"action": "cancel-write", "write_handle": staged["write_handle"]}));
    assert_eq!((candidates(&lab, &staged), lab.get(&format!("/totp/review?{query}")).status), (0, 400));
    let (staged, query) = prepared(&lab);
    assert_eq!(submit(&lab, &query, &json!([SECRET])).status, 200);
    lab.wait(301.0);
    assert_eq!((lab.get(&format!("/totp/review?{query}")).status, candidates(&lab, &staged)), (400, 0));
    assert_eq!(lab.bytes(), before);
}

#[test]
fn a_refused_import_never_repeats_the_key() {
    let lab = Lab::new();
    let (staged, query) = prepared(&lab);
    let deep = format!("{}{SECRET}{}", "[".repeat(2000), "]".repeat(2000));
    let long = format!("[\"{SECRET}\"]{}", "x".repeat(70000));
    let object = format!("{{\"payloads\":\"{SECRET}\"}}");
    for payload in [deep, long, object, format!("[\"otpauth://hotp/{SECRET}\"]")] {
        let page = lab.post(&format!("/totp/import?{query}"), &[("payloads", &payload)]);
        page.check(400, &["Import rejected"]);
        assert!(!page.has(SECRET));
    }
    assert_eq!(candidates(&lab, &staged), 0);
}

#[test]
fn the_capture_route_takes_one_setup_from_this_user_and_from_no_browser() {
    let lab = Lab::new();
    let (staged, query) = prepared(&lab);
    let path = format!("/totp/capture?{query}");
    let good = json!({"payloads": [uri("ann")], "source_url": SOURCE}).to_string();
    let send = |headers: &[(&str, &str)], body: &str, uid: Option<u32>| {
        let mut wire = Wire::new(message("POST", &path, headers, body.as_bytes()));
        wire.uid = uid;
        lab.serve(wire).unwrap()
    };
    let own = Some(rustix::process::getuid().as_raw());
    let json = ("Content-Type", "application/json");
    assert_eq!(send(&[json, ("Tailscale-User-Login", LOGIN)], &good, own).status, 400);
    assert_eq!(send(&[json, ("Origin", BASE)], &good, own).status, 400);
    assert_eq!(send(&[json], &good, own.map(|uid| uid + 1)).status, 400);
    assert_eq!(send(&[json], &good, None).status, 400);
    assert_eq!(send(&[json], &good.replace("example.test/setup", "evil.test"), own).status, 400);
    assert_eq!(candidates(&lab, &staged), 0);
    let receipt = send(&[json], &good, own);
    assert_eq!(receipt.body, r#"{"ok":true,"state":"awaiting-private-confirmation"}"#);
    assert_eq!(send(&[json], &good, own).status, 400, "one capture for each page");
    // Nothing is saved until the user confirms it on the private page.
    assert!(saved_setup(&lab).is_none());
    let review = lab.get(&format!("/totp/review?{query}"));
    assert_eq!(confirm(&lab, &query, "0", &nonce(&review)).status, 200);
}

fn capture(lab: &Lab, request: &Value, deadline: Instant) -> Value {
    let (mut client, mut server) = UnixStream::pair().unwrap();
    send_message(&mut client, request).unwrap();
    serve_capture_connection(&mut server, &lab.broker, deadline);
    Value::Object(receive_message(&mut client, None).unwrap())
}

#[test]
fn the_capture_pipe_takes_one_setup_in_time() {
    let lab = Lab::new();
    let (staged, query) = prepared(&lab);
    let request = json!({"type": "totp-capture", "token": token_of(&query), "source_url": SOURCE,
        "payloads": [uri("ann")]});
    let with = |name: &str, value: Value| {
        let mut request = request.clone();
        request[name] = value;
        request
    };
    let soon = || Instant::now() + Duration::from_secs(20);
    let refused = json!({"ok": false});
    for bad in [
        with("source_url", json!("https://evil.test")),
        with("type", json!("search")),
        with("token", json!("invalid")),
        with("payloads", json!([uri("ann"), uri("ann")])),
        with("payloads", json!([SECRET])),
        with("extra", json!(true)),
    ] {
        assert_eq!(capture(&lab, &bad, soon()), refused, "{bad}");
    }
    assert_eq!(capture(&lab, &request, Instant::now()), refused, "after its deadline");
    assert_eq!(candidates(&lab, &staged), 0);
    let receipt = capture(&lab, &request, soon());
    assert_eq!(receipt, json!({"ok": true, "state": "awaiting-private-confirmation"}));
    assert_eq!(capture(&lab, &request, soon()), refused);
    assert_eq!(candidates(&lab, &staged), 1);
}
