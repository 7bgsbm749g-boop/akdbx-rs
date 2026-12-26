//! Status, pairing, the connection of a native host, and the versions of the extension.

use super::*;
use crate::extension_route::versions::{Status, valid_extension_version, version_status};
use crate::protocol::{receive_message, send_message};

#[cfg(unix)]
type HostSide = std::os::unix::net::UnixStream;
#[cfg(windows)]
type HostSide = crate::windows::pipe::PipeConnection;

/// Both ends of a connection of a native host.
#[cfg(unix)]
fn ends() -> (SocketHost, HostSide) {
    let (broker_side, host_side) = HostSide::pair().unwrap();
    (SocketHost::new(broker_side).unwrap(), host_side)
}

/// Both ends of a connection of a native host.
#[cfg(windows)]
fn ends() -> (PipeHost, HostSide) {
    use crate::windows::{handle::Event, pipe};
    let name = format!(r"\\.\pipe\akdbx-test-{}", random::hex(16));
    let listener = pipe::Listener::new(&name).unwrap();
    let host_side = pipe::connect(&name, None).unwrap();
    let (stop, mut broker_side) = (Event::new().unwrap(), None);
    let accepted = listener.accept(Some(&stop), |connection| {
        broker_side = Some(PipeHost::new(&connection).unwrap());
        stop.set();
    });
    accepted.unwrap();
    (broker_side.unwrap(), host_side)
}

fn ping(lab: &Lab) -> Value {
    lab.bench.ask(json!({"action": "ping"}))
}

/// The token of the private approval page.
fn token(status: &Value) -> String {
    let url = status["extension_pairing"][0]["url"].as_str().unwrap();
    url.strip_prefix("https://node.example:9443/extension/pair?token=").unwrap().to_owned()
}

#[test]
fn the_status_names_the_route_without_a_connection() {
    let status = ping(&Lab::new());
    assert_eq!((&status["extension_protocol"], &status["extension_delivery"]), (&json!(1), &json!(DELIVERY)));
    assert_eq!(status["fill_routes"], json!(["cdp", "extension"]));
    assert_eq!(status["default_fill_route"], if cfg!(target_os = "macos") { "extension" } else { "cdp" });
    assert_eq!((&status["extension_connected"], &status["extension_paired"]), (&json!(false), &json!(false)));
    assert_eq!(status["extension_id"], EXTENSION_ID);
    assert!(status.get("extension_pairing").is_none());
    assert_eq!(status["extension_version_expected"], built_version());
    assert_eq!(status["extension_browsers"], json!([]));
    assert_eq!(status["extension_capture_protocol"], 1);
    assert_eq!(status["extension_capture_delivery"], "extension-dom-read-v1");
    assert_eq!(status["passkey_window_protocol"], 1);
    for (key, version) in [
        ("extension_code_min_version", "0.13.0"),
        ("extension_popup_sms_min_version", "0.15.0"),
        ("extension_qr_capture_min_version", "0.14.0"),
        ("extension_qr_capture_firefox_min_version", "0.14.2"),
        ("extension_read_focus_min_version", "0.25.0"),
        ("extension_totp_alternation_min_version", "0.25.1"),
        ("extension_totp_split_min_version", "0.33.0"),
        ("extension_focus_refusal_min_version", "0.26.0"),
        ("extension_passkey_min_version", "0.22.0"),
        ("extension_passkey_page_methods_min_version", "0.25.2"),
        ("extension_passkey_window_min_version", "0.23.0"),
    ] {
        assert_eq!(status[key], version, "{key}");
    }
}

#[test]
fn a_connection_that_is_not_paired_gets_no_pin_and_no_list() {
    let lab = Lab::new();
    let browser = lab.attach_as(As { paired: false, ..As::default() }, &[(7, vec![page("TOP", LOGIN)])]);
    let status = ping(&lab);
    assert_eq!((&status["extension_connected"], &status["extension_paired"]), (&json!(true), &json!(false)));
    let code = status["extension_pairing"][0]["code"].as_str().unwrap();
    assert!(code.len() == 9 && code.as_bytes()[4] == b'-');
    assert_eq!(lab.pin_password(&browser, 7, "TOP", LOGIN, json!({})), failure(false));
    assert!(browser.model().calls.is_empty());
    let list = lab.popup(&browser, "match", json!({}));
    assert!(list["ok"] == false && list["error"].as_str().unwrap().contains("paired"));
}

#[test]
fn a_page_pairs_only_the_key_that_it_shows_and_once() {
    let lab = Lab::new();
    lab.attach_as(As { paired: false, ..As::default() }, &[]);
    let (hub, broker) = (lab.hub(), &lab.bench.broker);
    let status = ping(&lab);
    let token = token(&status);
    assert_eq!(
        hub.pairing_code(&token).map(Value::from),
        Some(status["extension_pairing"][0]["code"].clone())
    );
    assert!(hub.pairing_issued(&token) && !hub.pairing_issued("wrong"));
    assert_eq!(hub.pairing_code("wrong"), None);
    assert!(hub.approve(broker, &token));
    assert!(!hub.approve(broker, &token));
    let paired = ping(&lab);
    assert_eq!(paired["extension_paired"], true);
    assert!(paired.get("extension_pairing").is_none());

    // A key that the last broker of this unit had paired is paired after a hand-over.
    let next = Lab::new();
    next.hub().restore_approved(&hub.approved());
    assert_eq!(next.hub().approved(), hub.approved());
}

#[test]
fn an_approval_page_ends_with_its_time_a_lock_and_a_revocation() {
    let lab = Lab::new();
    lab.attach_as(As { paired: false, ..As::default() }, &[]);
    let (hub, broker) = (lab.hub(), &lab.bench.broker);
    let late = token(&ping(&lab));
    lab.bench.wait(PAIRING_TTL);
    assert!(hub.pairing_code(&late).is_none() && !hub.approve(broker, &late));
    let revoked = token(&ping(&lab));
    hub.revoke_pairings();
    assert!(!hub.approve(broker, &revoked));
    let locked = token(&ping(&lab));
    broker.lock();
    assert!(!hub.approve(broker, &locked) && hub.approved().is_empty());
}

fn request(more: Value) -> Value {
    let key = b64u(&ExtensionKeys::new().public);
    let request = json!({"action": "extension-attach", "extension_protocol": 1, "extension_id": EXTENSION_ID,
                         "browser": "helium", "public_key": key});
    with(request, more)
}

fn receive(host: &mut HostSide) -> Value {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    Value::Object(receive_message(host, Some(deadline)).unwrap())
}

/// Attach over a socket or a pipe and run the native host's side.
fn attached(lab: &Lab, request: &Value, host: impl FnOnce(&mut HostSide)) {
    let (broker_side, mut host_side) = ends();
    std::thread::scope(|scope| {
        let connection = Box::new(broker_side);
        let request = request.as_object().unwrap();
        scope.spawn(move || lab.hub().attach(&lab.bench.broker, connection, request));
        host(&mut host_side);
        drop(host_side);
    });
    assert!(lab.state().channels.is_empty());
}

#[test]
fn an_attach_with_another_extension_key_or_protocol_is_refused() {
    let lab = Lab::new();
    for more in [
        json!({"extension_id": "a".repeat(32)}),
        json!({"public_key": "short"}),
        json!({"public_key": "A".repeat(87)}),
        json!({"extension_protocol": 2}),
        json!({"browser": "other"}),
        json!({"extra": true}),
        json!({"extension_version": "1.0"}),
        json!({"extension_version": 7}),
        json!({"extension_version": "1.0.0".repeat(10)}),
        json!({"extension_version": built_version(), "extension_stale": false}),
        json!({"extension_version": built_version(), "extension_stale": 1}),
        json!({"extension_version": built_version(), "extension_stale": "true"}),
    ] {
        attached(&lab, &request(more.clone()), |host| {
            assert_eq!(
                receive(host),
                json!({"type": "error", "error": "extension attach refused"}),
                "{more}"
            );
        });
    }
}

#[test]
fn one_connection_serves_calls_and_requests() {
    let lab = Lab::new();
    let request = request(json!({"browser": "edge"}));
    attached(&lab, &request, |host| {
        let state = receive(host);
        assert_eq!((&state["type"], &state["paired"]), (&json!("attached"), &json!(false)));
        let key = unb64u(request["public_key"].as_str().unwrap(), 65).unwrap();
        let digest: hub::Digest =
            sha2::Digest::finalize(<Sha256 as sha2::Digest>::new_with_prefix(&key)).into();
        assert_eq!(state["pairing"]["code"], pairing_code(&digest));
        lab.state().approved.push(digest);
        let channel = lab.state().paired_channels().next().unwrap().clone();
        std::thread::scope(|scope| {
            let call =
                scope.spawn(|| channel.call("frames", 20.0, json!({"top_url": LOGIN, "tab_id": null})));
            let sent = receive(host);
            assert_eq!((&sent["type"], &sent["op"]), (&json!("call"), &json!("frames")));
            let reply = json!({"type": "reply", "id": sent["id"], "result": {"ok": true, "tabs": []}});
            send_message(host, &reply).unwrap();
            assert_eq!(Value::Object(call.join().unwrap().unwrap()), json!({"ok": true, "tabs": []}));
        });
        send_message(host, &json!({"type": "request", "id": "p1", "op": "state"})).unwrap();
        let answer = receive(host);
        assert_eq!((&answer["type"], &answer["id"]), (&json!("response"), &json!("p1")));
        assert_eq!(answer["result"]["paired"], true);
    });
}

#[test]
fn a_closed_connection_wakes_its_reader_and_keeps_what_it_sent() {
    let (broker_side, mut host_side) = ends();
    let time = Duration::from_secs(20);
    assert!(!broker_side.wait_readable(Duration::from_millis(30)));
    broker_side.send(&json!({"type": "last"}), time).unwrap();
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| broker_side.receive(time).is_err());
        std::thread::sleep(Duration::from_millis(50));
        let start = std::time::Instant::now();
        broker_side.close();
        assert!(reader.join().unwrap() && start.elapsed() < Duration::from_secs(5));
    });
    assert!(broker_side.wait_readable(time) && broker_side.send(&json!({}), time).is_err());
    assert_eq!(receive(&mut host_side), json!({"type": "last"}));
    assert!(receive_message(&mut host_side, None).is_err());
}

#[test]
fn a_call_on_a_closed_connection_names_it() {
    let lab = Lab::new();
    let browser = lab.attach(&[]);
    browser.channel.close();
    let refused = browser.channel.call("pin", 1.0, json!({"kind": "passkey"}));
    assert_eq!(refused.unwrap_err(), ExtensionError::Reason("channel-closed"));
}

#[test]
fn a_version_has_three_or_four_plain_numbers() {
    for version in ["1.2.3", "99999.0.0", "1.2.3.4", "99999.99999.99999.99999", "0.15.1.123456789"] {
        assert!(valid_extension_version(version), "{version}");
    }
    for version in [
        "1.2",
        "1.2.3.4.5",
        "1.2.3.04",
        "01.2.3",
        "1.2.3 ",
        "1.2.3\n",
        "99999.99999.999999",
        "1.2.3.",
        "1.2.3.1234567890",
        "99999.99999.99999.123456789",
        "١.٢.٣",
        "",
    ] {
        assert!(!valid_extension_version(version), "{version}");
    }
}

#[test]
fn the_status_compares_each_loaded_extension() {
    let shipped = EXTENSION_VERSION.as_str();
    for (version, stale, expected) in [
        (Some(built_version()), false, Status::Current),
        (Some("0.0.9"), false, Status::Outdated),
        (Some("0.0.9.7"), false, Status::Outdated),
        (Some("999.0.0"), false, Status::Newer),
        (Some(other_build().as_str()), false, Status::Mismatch),
        (Some(shipped), false, Status::Mismatch),
        (Some(format!("{shipped}.112579001").as_str()), false, Status::Mismatch),
        (Some(built_version()), true, Status::Stale),
        (None, false, Status::Outdated),
    ] {
        assert_eq!(version_status(version, stale), expected, "{version:?}");
        let more = json!({"extension_version": version, "extension_stale": stale.then_some(true)});
        let lab = Lab::new();
        attached(&lab, &request(more), |host| {
            assert_eq!(receive(host)["type"], "attached");
            assert_eq!(
                ping(&lab)["extension_browsers"],
                json!([{"browser": "helium", "paired": false, "version": version,
                        "version_status": expected.name()}])
            );
        });
    }
}
