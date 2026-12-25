use super::fake::{DevTools, TOP, connector, hang_up, plain_tab, tab, write_private};
use super::*;
use crate::testing::private_folder;
use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::time::Instant;

fn object(value: Value) -> Object {
    value.as_object().unwrap().clone()
}

fn request(mode: &str) -> Object {
    object(
        json!({"action": "pin-password-target", "password_protocol": 1, "page_id": "page", "frame_id": "frame",
               "top_url": TOP, "selector": "#password", "mode": mode}),
    )
}

fn with(mut request: Object, changes: Value) -> Object {
    request.extend(object(changes));
    request
}

fn read_request() -> Object {
    with(request("read"), json!({"capture_protocol": 1}))
}

fn route(tab: &fake::SharedTab) -> BrowserPasswords {
    let profile = Some(Profile::Folder("/synthetic".into()));
    BrowserPasswords::with_connector(profile, None, Clock::monotonic(), connector(tab))
}

fn origins() -> Vec<Origin> {
    vec![site_url::https_origin(TOP).unwrap()]
}

fn soon() -> f64 {
    Clock::monotonic().now() + 4.0
}

/// Pin a field and take the pin.
fn pinned(passwords: &BrowserPasswords, request: &Object) -> PasswordPin {
    let answer = passwords.pin(request, None).unwrap();
    assert_eq!(answer["expires_in"], 30);
    assert_eq!(answer["target_delivery"], DELIVERY);
    let token = answer["target"].as_str().unwrap();
    assert_eq!(token.len(), 64);
    let pin = passwords.consume(token).unwrap();
    assert!(passwords.consume(token).is_err());
    pin
}

const NOT_STARTED: DeliveryError = DeliveryError { started: false };
const UNCERTAIN: DeliveryError = DeliveryError { started: true };

#[test]
fn a_fill_goes_through_a_real_loopback_connection() {
    let (_keep, folder) = private_folder();
    let tab = plain_tab();
    let browser = DevTools::for_tab(&tab);
    browser.publish(&folder);
    let passwords = BrowserPasswords::new(Some(Profile::Folder(folder)), None, Clock::monotonic());
    let mut pin = pinned(&passwords, &with(request("login"), json!({"username_selector": "#user"})));
    passwords.deliver(&mut pin, Mode::Login, "user", "secret", &origins(), &|| true, soon()).unwrap();
    drop(pin);
    assert_eq!(tab.lock().delivered, [json!(["login", "user", "secret"])]);
    assert_eq!(*browser.accepted.lock(), 1);
    let listed =
        object(json!({"action": "list-password-frames", "password_protocol": 1, "frame_protocol": 1,
                               "top_url": TOP}));
    let frames = passwords.frames(&listed, None).unwrap();
    assert_eq!(frames["frames"][0]["visible_fields"], json!({"password": 1, "text": 1}));
    assert_eq!(frames["main_frame_id"], "frame");
}

#[test]
fn a_late_reply_refuses_and_the_connection_still_works() {
    let tab = tab(|method, _| {
        if method == "Slow" {
            std::thread::sleep(Duration::from_millis(150));
        }
        (method == "Slow" || method == "Next").then(|| json!({"method": method}))
    });
    let browser = DevTools::for_tab(&tab);
    let endpoint = endpoint::Endpoint { port: browser.port, path: fake::PATH.into() };
    let mut connection =
        cdp::Connection::open(cdp::connect(browser.port).unwrap(), &endpoint.to_string(), PASSWORD_LIMITS)
            .unwrap();
    let start = Instant::now();
    assert!(connection.call_within("Slow", json!({}), None, Duration::from_millis(40)).is_err());
    assert!(start.elapsed() < Duration::from_millis(140));
    // The late reply has the ID of the first call, so the second call skips it.
    assert_eq!(connection.call("Next", json!({}), None).unwrap()["method"], "Next");
}

#[test]
fn messages_have_a_limit_in_size_and_number() {
    let serve = |messages: usize, size: usize| {
        DevTools::new(move |connection| {
            let mut socket = tungstenite::accept(connection).unwrap();
            let _ = socket.read();
            let event = json!({"method": "x".repeat(size)}).to_string();
            for _ in 0..messages {
                if socket.send(tungstenite::Message::text(event.clone())).is_err() {
                    return;
                }
            }
            let _ = socket.send(tungstenite::Message::text(r#"{"id": 1, "result": {}}"#));
            let _ = socket.read();
        })
    };
    let limits = cdp::Limits { messages: 4, message: 100, timeout: Duration::from_secs(5) };
    for (messages, size, works) in [(3, 10, true), (4, 10, false), (1, 85, true), (1, 100, false)] {
        let browser = serve(messages, size);
        let endpoint = endpoint::Endpoint { port: browser.port, path: fake::PATH.into() };
        let socket = cdp::connect(browser.port).unwrap();
        let mut connection = cdp::Connection::open(socket, &endpoint.to_string(), limits).unwrap();
        assert_eq!(connection.call("Any", json!({}), None).is_ok(), works, "{messages} {size}");
    }
}

#[test]
fn a_redirect_or_another_answer_is_no_connection() {
    let other = DevTools::new(|connection| hang_up(&connection));
    for answer in [
        format!(
            "HTTP/1.1 302 Found\r\nLocation: ws://127.0.0.1:{}/x\r\nContent-Length: 0\r\n\r\n",
            other.port
        ),
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: AAAA\r\n\r\n"
            .to_owned(),
        String::new(),
    ] {
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let sent = seen.clone();
        let browser = DevTools::new(move |mut connection| {
            let mut data = vec![0; 4096];
            let size = connection.read(&mut data).unwrap();
            sent.lock().extend_from_slice(&data[..size]);
            connection.write_all(answer.as_bytes()).unwrap();
        });
        let endpoint = endpoint::Endpoint { port: browser.port, path: fake::PATH.into() };
        assert!(
            cdp::Connection::open(
                cdp::connect(browser.port).unwrap(),
                &endpoint.to_string(),
                PASSWORD_LIMITS
            )
            .is_err()
        );
        drop(browser);
        let sent = String::from_utf8(seen.lock().clone()).unwrap().to_lowercase();
        assert!(sent.starts_with(&format!("get {} http/1.1\r\n", fake::PATH)) && !sent.contains("origin:"));
    }
    assert_eq!(*other.accepted.lock(), 0);
}

#[test]
fn only_a_private_profile_with_a_strict_port_file_has_an_endpoint() {
    let (_keep, folder) = private_folder();
    let profile = folder.join("profile");
    std::fs::create_dir(&profile).unwrap();
    let mode = |path: &Path, mode| std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    mode(&profile, 0o700);
    let port_file = profile.join("DevToolsActivePort");
    assert!(endpoint(&profile, &[]).is_err());
    for (text, valid) in [
        ("1234\n/devtools/browser/synthetic-id", true),
        ("1234\n/devtools/browser/synthetic-id\n", true),
        ("80\nhttp://evil.test", false),
        ("0\n/devtools/browser/id", false),
        ("65536\n/devtools/browser/id", false),
        ("12\n/devtools/page/id", false),
        ("12\n/devtools/browser/id\nextra", false),
        ("\u{ff11}\u{ff12}\n/devtools/browser/id", false),
        ("12\r\n/devtools/browser/id", false),
    ] {
        write_private(&port_file, text);
        assert_eq!(endpoint(&profile, &[]).is_ok(), valid, "{text}");
    }
    write_private(&port_file, &format!("12\n/devtools/browser/{}", "a".repeat(300)));
    assert!(endpoint(&profile, &[]).is_err());

    write_private(&port_file, "1234\n/devtools/browser/synthetic-id");
    let found = endpoint(&profile, &[]).unwrap();
    assert_eq!(found.to_string(), "ws://127.0.0.1:1234/devtools/browser/synthetic-id");
    mode(&port_file, 0o666);
    assert!(endpoint(&profile, &[]).is_err());
    mode(&port_file, 0o600);
    for bad in [0o770, 0o750, 0o777] {
        mode(&profile, bad);
        assert!(endpoint(&profile, &[]).is_err());
    }
    mode(&profile, 0o700);
    mode(&folder, 0o770);
    assert!(endpoint(&profile, &[]).is_err());
    mode(&folder, 0o700);
    let link = folder.join("link");
    symlink(&profile, &link).unwrap();
    assert!(endpoint(&link, &[]).is_err());
    std::fs::rename(&port_file, folder.join("port")).unwrap();
    symlink(folder.join("port"), &port_file).unwrap();
    assert!(endpoint(&profile, &[]).is_err());
}

#[test]
fn a_live_browser_gives_its_own_connection_and_is_released() {
    struct Lent {
        browser: DevTools,
        released: parking_lot::Mutex<usize>,
        fails: bool,
    }
    impl LiveBrowser for Lent {
        fn endpoint(&self) -> Result<endpoint::Endpoint> {
            Ok(endpoint::Endpoint { port: 1, path: fake::PATH.into() })
        }
        fn open_socket(&self) -> Result<Option<std::net::TcpStream>> {
            if self.fails { Err(REFUSED) } else { cdp::connect(self.browser.port).map(Some) }
        }
        fn release(&self) {
            *self.released.lock() += 1;
        }
    }
    for fails in [false, true] {
        let browser = DevTools::for_tab(&plain_tab());
        let lent = Arc::new(Lent { browser, released: parking_lot::Mutex::new(0), fails });
        let passwords = BrowserPasswords::new(Some(Profile::Live(lent.clone())), None, Clock::monotonic());
        assert_eq!(passwords.pin(&request("password"), None).is_err(), fails);
        assert_eq!(*lent.released.lock(), 1);
    }
}

#[test]
fn every_refusal_of_a_pin_has_its_reason_or_none() {
    let refusal = |method: &'static str, reply: Value, request: &Object| {
        let tab = tab(move |called, _| (called == method).then(|| reply.clone()));
        let answer = route(&tab).pin(request, None);
        assert!(tab.lock().delivered.is_empty());
        answer.unwrap_err()
    };
    let named = |reason| PinError::Target(TargetError::Refused(reason));
    let page = |kind: &str, url: &str| json!({"targetInfo": {"type": kind, "url": url, "targetId": "page"}});
    let frame = |id: &str, url: &str| json!({"frameTree": {"frame": {"id": id, "url": url}}});
    let plain = request("password");
    let generic = PinError::Target(REFUSED);
    let info = "Target.getTargetInfo";
    assert_eq!(refusal(info, page("page", "https://example.com/"), &plain), named("page-changed"));
    assert_eq!(refusal(info, page("iframe", TOP), &plain), generic);
    assert_eq!(refusal("Page.getFrameTree", frame("other", TOP), &plain), named("frame-changed"));
    let changed = refusal("Page.getFrameTree", frame("frame", "https://example.com/"), &plain);
    assert_eq!(changed, named("frame-changed"));
    let evaluate = "Runtime.evaluate";
    let threw = |value: Value| json!({"result": {}, "exceptionDetails": {"exception": {"value": value}}});
    assert_eq!(refusal(evaluate, threw(json!("field-kind")), &plain), named("field-kind"));
    assert_eq!(refusal(evaluate, threw(json!("a page's text")), &plain), generic);
    assert_eq!(refusal(evaluate, threw(json!(0)), &plain), generic);
    assert_eq!(refusal(evaluate, json!({"result": {"type": "object", "subtype": "null"}}), &plain), generic);
    assert_eq!(refusal(evaluate, json!("error"), &plain), generic);
    // The focus check gives only false or true; it runs before the frame.
    assert_eq!(refusal(evaluate, json!({"result": {"value": false}}), &plain), named("page-focus"));
}

#[test]
fn explain_lists_the_reasons_and_keeps_no_pin() {
    let explain = |answer: fn(&str, &Value) -> Option<Value>| {
        let tab = tab(answer);
        let passwords = route(&tab);
        let answer = passwords.pin(&with(request("password"), json!({"explain": true})), None);
        assert!(passwords.pins.is_empty());
        answer
    };
    let found = explain(|method, params| {
        let focus = params["expression"].as_str().is_some_and(|script| script.starts_with(FOCUS_STATE));
        (method == "Runtime.evaluate").then(|| {
            if focus {
                json!({"result": {"value": false}})
            } else {
                json!({"result": {"value": {"explain": ["token-off", "page-focus", "other"]}}})
            }
        })
    });
    assert_eq!(found.unwrap(), reasons::explained(["page-focus", "token-off"]));
    // The later checks cannot run past a changed page.
    let changed = explain(|method, _| {
        (method == "Target.getTargetInfo").then(
            || json!({"targetInfo": {"type": "page", "url": "https://example.com/", "targetId": "page"}}),
        )
    });
    assert_eq!(changed.unwrap(), reasons::explained(["page-changed"]));
    assert!(explain(|method, _| (method == "Runtime.evaluate").then(|| json!("error"))).is_err());
}

#[test]
fn a_delivery_is_uncertain_only_after_it_started() {
    let deliver = |reply: Option<(&'static str, Value)>, ready: bool, origins: &[Origin], left: f64| {
        let tab = tab(move |method, params| match &reply {
            Some((function, reply)) if method == "Runtime.callFunctionOn" => {
                (params["functionDeclaration"] == *function).then(|| reply.clone())
            }
            Some((name, reply)) if method == *name => Some(reply.clone()),
            _ => None,
        });
        let passwords = route(&plain_tab());
        let mut pin = pinned(&passwords, &request("password"));
        pin.connection = Box::new(fake::Direct(tab.clone()));
        let deadline = Clock::monotonic().now() + left;
        let result = passwords.deliver(&mut pin, Mode::Password, "", "x", origins, &|| ready, deadline);
        drop(pin);
        let fills = tab.lock().methods.iter().filter(|method| *method == "Runtime.callFunctionOn").count();
        (result, fills)
    };
    let own = origins();
    let other = [site_url::https_origin("https://example.com:8443").unwrap()];
    // A time sample, one fill and the end of the pin: never a second fill.
    assert_eq!(deliver(None, true, &own, 4.0), (Ok(()), 3));
    let answer = |value: Value| Some((FILL, value));
    assert_eq!(deliver(answer(json!({"result": {"value": true}})), true, &own, 4.0), (Ok(()), 3));
    assert_eq!(deliver(answer(json!({"result": {"value": false}})), true, &own, 4.0), (Err(NOT_STARTED), 3));
    assert_eq!(
        deliver(answer(json!({"result": {}, "exceptionDetails": {}})), true, &own, 4.0),
        (Err(UNCERTAIN), 3)
    );
    assert_eq!(deliver(answer(json!("error")), true, &own, 4.0), (Err(UNCERTAIN), 3));
    assert_eq!(deliver(None, true, &other, 4.0), (Err(NOT_STARTED), 1));
    assert_eq!(deliver(None, true, &[], 4.0), (Err(NOT_STARTED), 1));
    assert_eq!(deliver(None, false, &own, 4.0), (Err(NOT_STARTED), 1));
    assert_eq!(deliver(None, true, &own, 0.0), (Err(NOT_STARTED), 2));
    let moved = json!({"targetInfo": {"type": "page", "url": "https://example.com/", "targetId": "page"}});
    assert_eq!(deliver(Some(("Target.getTargetInfo", moved)), true, &own, 4.0), (Err(NOT_STARTED), 1));
}

#[test]
fn a_code_pin_takes_only_a_whole_code() {
    let tab = plain_tab();
    let passwords = route(&tab);
    for (username, code, works) in [
        ("", "123456", true),
        ("", "12345678", true),
        ("", "1234567", false),
        ("", "12345x", false),
        ("u", "123456", false),
    ] {
        let mut pin = pinned(&passwords, &request("totp"));
        let result = passwords.deliver(&mut pin, Mode::Totp, username, code, &origins(), &|| true, soon());
        assert_eq!(result.is_ok(), works, "{code}");
    }
    assert_eq!(tab.lock().delivered.len(), 2);
}

#[test]
fn a_read_pin_only_reads_and_a_fill_pin_only_fills() {
    let passwords = route(&plain_tab());
    let mut read = pinned(&passwords, &read_request());
    assert_eq!(read.read_kind(), "text");
    for mode in [Mode::Read, Mode::Password] {
        let result = passwords.deliver(&mut read, mode, "", "x", &origins(), &|| true, soon());
        assert_eq!(result, Err(NOT_STARTED));
    }
    assert_eq!(*passwords.read(&mut read, &origins(), &|| true, soon()).unwrap(), "synthetic");
    let mut fill = pinned(&passwords, &request("password"));
    assert!(passwords.read(&mut fill, &origins(), &|| true, soon()).is_err());
    let qr = pinned(&passwords, &with(read_request(), json!({"read_kind": "qr"})));
    assert_eq!(qr.read_kind(), "qr");
}

#[test]
fn a_dropped_pin_removes_its_listeners() {
    let tab = plain_tab();
    let passwords = route(&tab);
    passwords.pin(&request("password"), None).unwrap();
    tab.lock().methods.clear();
    passwords.clear();
    assert_eq!(tab.lock().methods, ["Runtime.callFunctionOn", "Runtime.releaseObject"]);
    passwords.close();
    assert!(passwords.pin(&request("password"), None).is_err());
}

#[test]
fn no_debug_text_has_a_page_or_a_value() {
    let passwords = route(&plain_tab());
    let pin = pinned(&passwords, &request("password"));
    assert!(!format!("{pin:?}").contains("example"));
}
