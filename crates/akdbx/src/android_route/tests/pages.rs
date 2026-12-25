//! Pages of Chrome and of web views, read over DevTools.

use super::super::delivery::check_text;
use super::super::webview::page_key;
use super::*;

const LOGIN: &str = "https://example.com/login";

fn code_pin() -> Value {
    json!({"mode": "totp", "field": "#app_totp"})
}

fn password_pin() -> Value {
    json!({"mode": "password", "field": "#password"})
}

fn login_pin() -> Value {
    json!({"mode": "login", "field": "#password", "username_field": "#login"})
}

#[test]
fn a_chrome_field_gets_the_value_only_after_it_shows_the_typed_check() {
    let url = "https://example.com/sessions/two-factor/app";
    let (phone, browser) = Phone::chrome(url, json!("example.com"));
    browser.lock().prepared = json!([6, "text"]);
    let shown = phone.inspect(json!({})).unwrap();
    assert_eq!(shown["site"], json!({"origin": "https://example.com", "source": "chrome"}));
    assert_eq!(shown["fields"][0]["field"], "#app_totp");
    let shown = Value::Object(shown).to_string();
    // The answer has neither the page's address nor a fact that is not on the list.
    assert!(!shown.contains(url) && !shown.contains(SECRET));
    // Only the tab with the address bar's host is asked: frozen tabs answer nothing.
    let attached = ("Target.attachToTarget".to_owned(), json!({"targetId": "T2", "flatten": true}));
    assert!(!browser.lock().calls.contains(&attached));

    let pinned = phone.pin(code_pin()).unwrap();
    assert_eq!(pinned["android_delivery"], CHROME_DELIVERY);
    assert_eq!(pinned["origin"], "https://example.com");
    assert!(!pinned.contains_key("app_proof"));
    let pin = phone.take(&pinned);
    assert_eq!(pin.check_entry(&[origin("https://other.example/")], &[]), Err(AndroidMismatch));
    drop(pin);
    assert_eq!(browser.lock().connections, 0);
    assert!(phone.scene.lock().typed().is_empty());

    let pinned = phone.pin(code_pin()).unwrap();
    phone.fill(&pinned, &["482913"]).unwrap();
    // The helper typed a random text, never the code: shorter than the field's limit and with a letter, so a page
    // that submits a complete code never submits it.
    let request = phone.scene.lock().of("type").pop().unwrap();
    let check = request["value"].as_str().unwrap().to_owned();
    assert!(check.len() == 5 && !check.bytes().all(|c| c.is_ascii_digit()));
    let expected =
        json!({"op": "type", "boot_id": BOOT, "task_id": 12, "address_bar": "example.com", "value": check});
    assert_eq!(request, expected);
    assert_eq!(browser.lock().arguments_of("this.set("), ["482913"]);
    assert_eq!(browser.lock().arguments_of("this.prepare("), [json!(11000.0)]);
    assert!(!json!(phone.scene.lock().requests).to_string().contains("482913"));
    assert_eq!(browser.lock().connections, 0);
}

#[test]
fn a_peer_that_cannot_show_the_typed_check_never_gets_the_value() {
    // Any app could hold the socket's name, and the focus could move: then the pinned element does not hold the
    // text that only the app received. The peer never learns the expected text, so a guess does not help.
    let peers: [fn(&mut Browser); 4] = [
        |browser| browser.shows_typed = false,
        |browser| browser.guess = Some(json!(true)),
        |browser| browser.guess = Some(json!("a".repeat(16))),
        |browser| browser.guess = Some(json!(null)),
    ];
    for peer in peers {
        let chrome = Phone::chrome(LOGIN, json!("example.com"));
        let web_view = Phone::web_view(&[("P1", LOGIN)], linked);
        for (phone, browser) in [chrome, web_view] {
            peer(&mut browser.lock());
            let pinned = phone.pin(password_pin()).unwrap();
            assert_eq!(phone.fill(&pinned, &[SECRET]), Err(DeliveryError { started: false }));
            let typed = phone.scene.lock().typed();
            assert_eq!(typed.len(), 1);
            assert!(browser.lock().arguments_of("this.set(").is_empty());
            let browser = browser.lock();
            assert!(!browser.received(SECRET) && !browser.received(&typed[0]));
        }
    }
}

#[test]
fn a_typed_check_never_looks_like_a_complete_code() {
    // Five characters even without a maximum: a page may submit at six.
    for (max_length, kind, digits) in
        [(-1, "text", false), (6, "tel", false), (11, "text", false), (-1, "number", true)]
    {
        for _ in 0..50 {
            let check = check_text(Mode::Totp, max_length, kind).unwrap();
            assert_eq!((check.len(), check.bytes().all(|c| c.is_ascii_digit())), (5, digits));
        }
    }
    assert_eq!(check_text(Mode::Totp, 5, "tel"), None);
    assert_eq!(check_text(Mode::Password, -1, "password").unwrap().len(), 16);
    assert_eq!(check_text(Mode::Password, 6, "password").unwrap().len(), 6);
    assert_eq!(check_text(Mode::Password, 5, "password"), None);
}

#[test]
fn a_page_login_checks_each_field_before_its_value() {
    let (phone, browser) = Phone::chrome(LOGIN, json!("example.com"));
    let pinned = phone.pin(login_pin()).unwrap();
    let selectors: Vec<_> = browser.lock().objects.values().map(|object| object.1.clone()).collect();
    assert_eq!(selectors, ["#login", "#password"]);
    // The start deadline bounds the start, not the second field.
    let started = std::cell::Cell::new(0);
    let ready = || started.replace(started.get() + 1) < 2;
    let checks = Checks { ready: &ready, connected: &|| true, valid: &|| true };
    phone.targets.deliver(phone.take(&pinned), Mode::Login, &["synthetic-user", SECRET], &checks).unwrap();
    assert_eq!(browser.lock().arguments_of("this.set("), ["synthetic-user", SECRET]);
    let typed = phone.scene.lock().typed();
    assert!(typed.len() == 2 && typed[0] != typed[1]);
}

#[test]
fn a_failed_page_fill_says_whether_a_value_may_have_arrived() {
    let incomplete = json!({"ok": true, "complete": false, "started": true});
    let refused = json!({"ok": false, "error": "Chrome is not the focused app in the pinned task"});
    let cases: [(Value, Value, Option<Value>, bool); 8] = [
        // The page cleared or cut the value: it may have seen it.
        (json!("changed"), json!([-1, "text"]), None, true),
        (json!(false), json!([-1, "text"]), None, false),
        (json!(true), json!([4, "text"]), None, false),
        (json!(true), json!([5, "tel"]), None, false),
        (json!(true), json!([-1.5, "text"]), None, false),
        (json!(true), json!(null), None, false),
        (json!(true), json!([-1, "text"]), Some(incomplete), false),
        (json!(true), json!([-1, "text"]), Some(refused), false),
    ];
    for (set, prepared, typed, started) in cases {
        let (phone, browser) = Phone::chrome(LOGIN, json!("example.com"));
        let pinned = phone.pin(password_pin()).unwrap();
        browser.lock().set_answer = set;
        browser.lock().prepared = prepared;
        if let Some(typed) = typed {
            phone.scene.lock().answers.insert("type", typed);
        }
        assert_eq!(phone.fill(&pinned, &[SECRET]), Err(DeliveryError { started }));
        assert_eq!(browser.lock().connections, 0);
    }
}

#[test]
fn a_failure_after_the_first_value_is_uncertain() {
    let (phone, browser) = Phone::chrome(LOGIN, json!("example.com"));
    let pinned = phone.pin(login_pin()).unwrap();
    let calls = std::cell::Cell::new(0);
    // The caller leaves after the first value.
    let connected = || calls.replace(calls.get() + 1) < 1;
    let checks = Checks { ready: &|| true, connected: &connected, valid: &|| true };
    let failed = phone.targets.deliver(phone.take(&pinned), Mode::Login, &["user", SECRET], &checks);
    assert_eq!(failed, Err(DeliveryError { started: true }));
    assert_eq!(browser.lock().arguments_of("this.set("), ["user"]);

    // A code that ends during the check is not sent.
    let pinned = phone.pin(code_pin()).unwrap();
    let checks = Checks { ready: &|| true, connected: &|| true, valid: &|| false };
    let failed = phone.targets.deliver(phone.take(&pinned), Mode::Totp, &["482913"], &checks);
    assert_eq!(failed, Err(DeliveryError { started: false }));
    assert!(!browser.lock().received("482913"));
}

#[test]
fn chrome_pages_that_cannot_be_pinned_are_refused() {
    let refusal = |url: &str, bar: Value, change: fn(&mut Browser), field: &str| {
        let (phone, browser) = Phone::chrome(url, bar);
        change(&mut browser.lock());
        let refusal = phone.pin_refusal(json!({"mode": "totp", "field": field}));
        assert_eq!(browser.lock().connections, 0);
        refusal
    };
    let bar = || json!("example.com");
    let same: fn(&mut Browser) = |_| {};
    assert!(refusal(LOGIN, bar(), |b| b.pages[0].shown = false, "#code").contains("no single visible"));
    assert!(refusal(LOGIN, json!("other.example"), same, "#code").contains("no single visible"));
    assert!(refusal("http://example.com/login", bar(), same, "#code").contains("no single visible"));
    assert!(refusal(LOGIN, bar(), |b| b.focused = false, "#code").contains("tap the field first"));
    assert!(refusal(LOGIN, bar(), same, "#missing").contains("page code field refused"));
    assert!(refusal(LOGIN, bar(), same, "").contains("CSS selectors"));
    assert!(refusal(LOGIN, Value::Null, same, "#code").contains("address bar is not shown"));

    let (mut phone, _) = Phone::chrome(LOGIN, bar());
    assert!(phone.pin_refusal(with(code_pin(), json!({"page": "a".repeat(16)}))).contains("address bar"));
    assert!(
        phone.pin_refusal(with(code_pin(), json!({"app_site": "https://example.com"}))).contains("for apps")
    );
    phone.targets.limits.attach = Duration::ZERO;
    assert!(phone.pin_refusal(code_pin()).contains("too many tabs"));

    let (phone, _) = Phone::chrome("https://www.example.com/login", bar());
    assert_eq!(phone.pin(code_pin()).unwrap()["origin"], "https://www.example.com");

    // Another window of Chrome, or another app with its name, has no page.
    let google = answers::GOOGLE_SIGNER;
    for change in [
        json!({"activity": "com.android.chrome/.Other", "signers": [google], "signer_lineage": [google]}),
        json!({"activity": answers::CHROME_ACTIVITIES[0]}),
    ] {
        let context = context(with(change, json!({"package": CHROME_PACKAGE})));
        let phone = Phone::new(context, vec![field("1", true, json!({"package": CHROME_PACKAGE}))], linked);
        assert!(phone.pin_refusal(json!({"mode": "password", "field": "1"})).contains("not in a tab"));
        assert!(phone.inspect(json!({})).unwrap()["site_note"].as_str().unwrap().contains("not in a tab"));
    }
}

// ----- web views -----

fn user_pin(page: Option<String>) -> Value {
    json!({"mode": "username", "field": "#i0116", "page": page})
}

#[test]
fn a_web_view_of_the_sites_own_app_is_proven_over_its_own_socket() {
    for debuggable in [false, true] {
        let (phone, browser) = Phone::web_view(&[("P1", LOGIN)], linked);
        phone.scene.lock().context["debuggable"] = json!(debuggable);
        let shown = phone.inspect(json!({})).unwrap();
        let site = json!({"origin": "https://example.com", "source": "webview", "app_proof": "asset-links"});
        assert_eq!((&shown["site"], &shown["app"]["debuggable"]), (&site, &json!(debuggable)));
        assert!(!shown.contains_key("site_note") && !shown.contains_key("pages"));
        assert_eq!(shown["fields"][0]["kind"], "page");
        assert_eq!(phone.scene.lock().opened, [SOCKET]);

        let pinned = phone.pin(password_pin()).unwrap();
        assert_eq!(pinned["android_delivery"], WEBVIEW_DELIVERY);
        assert_eq!(
            (&pinned["site_source"], &pinned["app_proof"]),
            (&json!("webview"), &json!("asset-links"))
        );
        let pin = phone.take(&pinned);
        // The page's exact origin decides, as in Chrome.
        assert_eq!(pin.check_entry(&[origin("https://other.example/")], &[]), Err(AndroidMismatch));
        assert_eq!(pin.check_entry(&[origin(LOGIN)], &[]), Ok(()));
        phone.targets.deliver(pin, Mode::Password, &[SECRET], &Checks::ready(&|| true)).unwrap();
        assert_eq!(browser.lock().arguments_of("this.set("), [SECRET]);
        // The keys go only to the pinned app in the pinned task; there is no address bar.
        let request = phone.scene.lock().of("type").pop().unwrap();
        let app = json!({"package": PACKAGE, "signers": [signer()], "activity": "com.example.app/.Login"});
        assert_eq!((&request["app"], &request["task_id"]), (&app, &json!(12)));
        assert!(request.get("address_bar").is_none());
        assert!(!json!(phone.scene.lock().requests).to_string().contains(SECRET));
    }
}

#[test]
fn an_app_that_shows_a_sites_address_needs_the_sites_links_or_an_approval() {
    // The app controls its own web view: it can load its own page under any address and read the fields.
    let (phone, _) = Phone::web_view(&[("P1", LOGIN)], unlinked);
    let shown = phone.inspect(json!({})).unwrap();
    assert_eq!(shown["site"]["app_proof"], "approval");
    assert_eq!(shown["site_note"], WEBVIEW_NOT_LINKED);
    let pinned = phone.pin(password_pin()).unwrap();
    assert_eq!(pinned["site_note"], WEBVIEW_NOT_LINKED);
    let pin = phone.take(&pinned);
    let approved = [(PACKAGE.to_owned(), signer())];
    assert_eq!(pin.check_entry(&[origin(LOGIN)], &[]), Err(AndroidMismatch));
    assert_eq!(pin.check_entry(&[origin(LOGIN)], &approved), Ok(()));
    // Another site's page in the approved app gets nothing.
    assert_eq!(pin.check_entry(&[origin("https://other.example/")], &approved), Err(AndroidMismatch));
    // The page's site can be read, so a field ID cannot choose the approval alone.
    let refusal = phone.pin_refusal(json!({"mode": "password", "field": "22"}));
    assert!(refusal.contains("selectors from android inspect"));
}

#[test]
fn several_pages_are_listed_and_chosen_by_key() {
    let microsoft = "https://login.microsoftonline.com";
    let pages = [("P1", "https://login.microsoftonline.com/saml2"), ("P2", "https://dogile.example/")];
    let (phone, browser) = Phone::web_view(&pages, unlinked);
    let shown = phone.inspect(json!({})).unwrap();
    let key = page_key(SOCKET, "P1");
    // The pages come in the order of their answers.
    let list = json!([{"page": page_key(SOCKET, "P2"), "origin": "https://dogile.example"},
                      {"page": key, "origin": microsoft}]);
    assert_eq!((&shown["site"], &shown["pages"]), (&Value::Null, &list));
    assert!(shown["site_note"].as_str().unwrap().contains("more than one"));
    assert!(!shown.contains_key("fields") && !Value::Object(shown).to_string().contains("/saml2"));
    assert_eq!(browser.lock().connections, 0);

    let one = phone.inspect(json!({"page": key})).unwrap();
    assert_eq!(
        (&one["site"]["origin"], &one["fields"][0]["field"]),
        (&json!(microsoft), &json!("#app_totp"))
    );
    assert!(!one.contains_key("pages"));
    let refusal = phone.pin_refusal(user_pin(None));
    assert!(refusal.contains("more than one") && refusal.len() <= 300);
    // An accessibility field does not get past the check of the page's site.
    assert!(phone.pin_refusal(json!({"mode": "password", "field": "22"})).contains("more than one"));
    assert_eq!(phone.pin(user_pin(Some(key.clone()))).unwrap()["origin"], microsoft);
    assert!(phone.pin_refusal(user_pin(Some("0".repeat(16)))).contains("gone or not shown"));
    assert!(phone.pin_refusal(user_pin(Some("NOTHEX".into()))).contains("invalid --page"));

    // The key names only the target: the pin reads the live page.
    browser.lock().pages[0].url = "https://evil.example/".into();
    assert_eq!(phone.pin(user_pin(Some(key.clone()))).unwrap()["origin"], "https://evil.example");
    browser.lock().pages.remove(0);
    assert!(phone.pin_refusal(user_pin(Some(key))).contains("gone or not shown"));
}

#[test]
fn a_page_key_names_one_target_of_one_socket() {
    let url = "https://login.example/";
    let (phone, browser) = Phone::web_view(&[("P1", url), ("P2", url)], unlinked);
    phone.pin(user_pin(Some(page_key(SOCKET, "P2")))).unwrap();
    let sessions: Vec<_> = browser.lock().objects.values().map(|object| object.0.clone()).collect();
    assert_eq!(sessions, ["S-P2"]);

    let phone = Phone::new(context(json!({})), web_fields(), unlinked);
    let first = phone.add_socket("webview_devtools_remote_10", Browser::new(&[("P1", url)]));
    let second = phone.add_socket("webview_devtools_remote_20", Browser::new(&[("P1", url)]));
    assert_eq!(phone.inspect(json!({})).unwrap()["pages"].as_array().unwrap().len(), 2);
    let pinned = phone.pin(user_pin(Some(page_key("webview_devtools_remote_20", "P1")))).unwrap();
    assert!(first.lock().objects.is_empty() && second.lock().objects.len() == 1);
    assert_eq!((first.lock().connections, second.lock().connections), (0, 1));
    drop(phone.take(&pinned));
    assert_eq!(second.lock().connections, 0);
}

#[test]
fn an_incomplete_or_too_large_scan_is_refused() {
    let url = "https://login.example/";
    let note = |phone: &Phone| phone.inspect(json!({})).unwrap()["site_note"].as_str().unwrap().to_owned();
    // A page that is not HTTPS cannot be filled, so it does not count.
    let (phone, _) = Phone::web_view(&[("P1", url), ("P2", "about:blank")], unlinked);
    assert_eq!(phone.inspect(json!({})).unwrap()["site"]["origin"], "https://login.example");

    let (mut phone, browser) = Phone::web_view(&[("P1", url)], unlinked);
    phone.scene.lock().sockets.insert("webview_devtools_remote_20".into(), None);
    assert!(note(&phone).contains("could not scan"));
    assert_eq!(browser.lock().connections, 0);
    phone.scene.lock().sockets.shift_remove("webview_devtools_remote_20");
    phone.targets.limits.attach = Duration::ZERO;
    assert!(note(&phone).contains("could not scan"));

    let pages: Vec<_> = (0..4).map(|n| (format!("P{n}"), format!("https://p{n}.example/"))).collect();
    let pages: Vec<_> = pages.iter().map(|(id, url)| (id.as_str(), url.as_str())).collect();
    let (mut phone, _) = Phone::web_view(&pages, unlinked);
    phone.targets.limits.pages = 3;
    assert!(note(&phone).contains("too many web pages"));
    phone.targets.limits.pages = 32;
    phone.targets.limits.reply = 10;
    assert!(note(&phone).contains("too many web pages"));

    // A page of a web view has the focus only after a tap in it.
    let (phone, browser) = Phone::web_view(&[("P1", url)], unlinked);
    browser.lock().pages[0].shown = false;
    assert!(note(&phone).contains("tap a field"));
    assert!(phone.pin_refusal(password_pin()).contains("tap a field"));
}

#[test]
fn a_malformed_socket_list_opens_no_socket() {
    let phone = Phone::new(context(json!({})), web_fields(), linked);
    let refusal = phone.pin_refusal(password_pin());
    assert!(refusal.contains("no web view with a debugging connection") && refusal.contains("approve-app"));
    for sockets in [
        json!(["chrome_devtools_remote"]),
        json!(["webview_devtools_remote_x"]),
        json!(["@webview_devtools_remote_1"]),
        json!([1]),
        json!(vec!["webview_devtools_remote_1"; 9]),
        json!(null),
    ] {
        let answer = json!({"ok": true, "context": context(json!({})), "sockets": sockets});
        phone.scene.lock().answers.insert("webviews", answer);
        assert_eq!(phone.pin_refusal(password_pin()), MALFORMED);
    }
    let moved = json!({"ok": true, "context": context(json!({"task_id": 13})), "sockets": [SOCKET]});
    phone.scene.lock().answers.insert("webviews", moved);
    assert!(phone.pin_refusal(password_pin()).contains("focused app changed"));
    assert!(phone.scene.lock().opened.is_empty());

    let (phone, _) = Phone::web_view(&[("P1", LOGIN)], linked);
    let card = json!({"mode": "card", "field": "#cc", "purpose": "cc-number"});
    assert!(phone.pin_refusal(card).contains("only login, username, password and totp"));
    let site = with(password_pin(), json!({"app_site": "https://example.com"}));
    assert!(phone.pin_refusal(site).contains("--app-site is for native"));
}
