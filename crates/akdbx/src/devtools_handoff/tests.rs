use super::*;
use crate::browser_card;
use crate::browser_password::endpoint::Profile;
use crate::browser_password::fake::{DevTools, PATH, TOP, plain_tab};
use crate::browser_password::{BrowserPasswords, Mode};
use crate::clock::Clock;
use crate::runtime::own_uid;
use crate::site_url;
use crate::testing::private_folder;
use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The account of a broker that is not this test's own user.
fn other() -> Option<u32> {
    Some(own_uid() + 1000)
}

fn object(value: Value) -> Object {
    value.as_object().unwrap().clone()
}

/// A connected loopback pair of this user: the client's end and the server's end.
fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    (client, listener.accept().unwrap().0)
}

/// Every copy of the other end is closed, and nothing was written there.
fn is_closed(mut witness: &TcpStream) -> bool {
    witness.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    matches!(witness.read(&mut [0]), Ok(0))
}

fn password_pin(changes: Value) -> Object {
    let mut request =
        object(json!({"action": "pin-password-target", "password_protocol": 1, "page_id": "page",
                                    "frame_id": "frame", "top_url": TOP, "selector": "#password",
                                    "mode": "password", "route": "cdp", FIELD: PATH}));
    request.extend(object(changes));
    request.retain(|_, value| !value.is_null());
    request
}

// ----- the broker's side

#[test]
fn a_request_without_socket_or_path_passes_unchanged() {
    let request = password_pin(json!({ FIELD: null }));
    let (found, passed) = accept(request.clone(), &mut Vec::new(), "cdp").unwrap();
    assert!(found == request && passed.is_none());
}

#[test]
fn only_one_socket_with_a_path_for_a_browser_pin_is_taken() {
    let read = json!({"mode": "read", "route": null, "frame_origin": "https://example.com"});
    for (request, default, sockets, takes) in [
        (password_pin(json!({})), "cdp", 1, true),
        (password_pin(json!({})), "extension", 1, true),
        (password_pin(json!({"route": null})), "cdp", 1, true),
        (password_pin(json!({"action": "capture-page-shape", "route": "extension"})), "extension", 1, true),
        (password_pin(read.clone()), "extension", 1, true),
        (password_pin(json!({"mode": "read", "route": null})), "extension", 1, false),
        (password_pin(json!({"route": null})), "extension", 1, false),
        (password_pin(json!({"route": "extension"})), "cdp", 1, false),
        (password_pin(json!({"route": 1})), "cdp", 1, false),
        (password_pin(json!({"action": "search"})), "cdp", 1, false),
        (password_pin(json!({"action": 1})), "cdp", 1, false),
        (password_pin(json!({ FIELD: null })), "cdp", 1, false),
        (password_pin(json!({FIELD: "/devtools/page/synthetic"})), "cdp", 1, false),
        (password_pin(json!({FIELD: format!("{PATH}/../json")})), "cdp", 1, false),
        (password_pin(json!({FIELD: format!("{PATH}\n")})), "cdp", 1, false),
        (password_pin(json!({ FIELD: 1 })), "cdp", 1, false),
        (password_pin(json!({ HANDLE_FIELD: 7 })), "cdp", 1, false),
        (password_pin(json!({})), "cdp", 0, false),
        (password_pin(json!({})), "cdp", 2, false),
    ] {
        let (clients, servers): (Vec<_>, Vec<_>) = (0..sockets).map(|_| tcp_pair()).unzip();
        let mut fds: Vec<OwnedFd> = clients.into_iter().map(Into::into).collect();
        let found = accept(request.clone(), &mut fds, default);
        if takes {
            let (rest, passed) = found.unwrap();
            assert!(fds.is_empty() && !rest.contains_key(FIELD), "{request:?}");
            assert_eq!(rest.len(), request.len() - 1);
            drop(passed);
        } else {
            assert_eq!(found.unwrap_err(), HandoffRefused, "{request:?}");
            // The caller closes what stays.
            assert_eq!(fds.len(), sockets, "{request:?}");
            drop(fds);
        }
        assert!(servers.iter().all(is_closed), "{request:?}");
    }
}

#[test]
fn a_lent_handle_is_copied_once_for_a_browser_pin() {
    let lent = |changes: Value| {
        let mut request = password_pin(json!({ HANDLE_FIELD: 0x1f4 }));
        request.extend(object(changes));
        request.retain(|_, value| !value.is_null());
        request
    };
    let mut fds = Vec::new();
    let (client, server) = tcp_pair();
    let request = take_lent(lent(json!({})), &mut fds, "cdp", |handle| {
        assert_eq!(handle, 0x1f4);
        Ok(client.into())
    });
    let (request, passed) = accept(request.unwrap(), &mut fds, "cdp").unwrap();
    assert!(passed.is_some() && !request.contains_key(HANDLE_FIELD) && !request.contains_key(FIELD));
    drop(passed);
    assert!(is_closed(&server));
    for changes in [
        json!({HANDLE_FIELD: 0}),
        json!({HANDLE_FIELD: -1}),
        json!({HANDLE_FIELD: true}),
        json!({HANDLE_FIELD: "500"}),
        json!({HANDLE_FIELD: 4294967296_u64}),
        json!({FIELD: null}),
        json!({"route": "extension"}),
        json!({"action": "search"}),
    ] {
        let copy = |_| -> std::io::Result<PassedSocket> { panic!("copied") };
        assert!(take_lent(lent(changes.clone()), &mut fds, "cdp", copy).is_err(), "{changes}");
    }
    let failed = |_| Err(std::io::ErrorKind::PermissionDenied.into());
    assert!(take_lent(lent(json!({})), &mut fds, "cdp", failed).is_err() && fds.is_empty());
    let without = password_pin(json!({}));
    let copy = |_| -> std::io::Result<PassedSocket> { panic!("copied") };
    assert_eq!(take_lent(without.clone(), &mut fds, "cdp", copy).unwrap(), without);
}

#[test]
fn a_passed_connection_serves_one_pin_only() {
    let (client, server) = tcp_pair();
    let port = server.local_addr().unwrap().port();
    let passed = PassedDevTools::new(client.into(), PATH.into());
    assert_eq!(passed.endpoint().unwrap(), Endpoint { port, path: PATH.into() });
    assert!(passed.endpoint().is_err());
    // No connection comes out before its checks.
    let (client, unchecked) = tcp_pair();
    let passed_early = PassedDevTools::new(client.into(), PATH.into());
    assert!(passed_early.open_socket().is_err());
    assert!(is_closed(&unchecked));
    assert!(passed.open_socket().unwrap().is_some());
    assert!(passed.open_socket().is_err() && passed.endpoint().is_err());
    assert!(is_closed(&server));
}

#[test]
fn a_taken_socket_blocks_and_belongs_to_its_pin() {
    let (client, mut server) = tcp_pair();
    client.set_nonblocking(true).unwrap();
    let passed = PassedDevTools::new(client.into(), PATH.into());
    passed.endpoint().unwrap();
    let mut taken = passed.open_socket().unwrap().unwrap();
    assert!(passed.open_socket().is_err());
    passed.close();
    drop(passed);
    // The mode is of the connection, and the sender can have changed it.
    taken.write_all(b"x").unwrap();
    server.read_exact(&mut [0]).unwrap();
    // A read waits for its time instead of an immediate error.
    taken.set_read_timeout(Some(Duration::from_millis(60))).unwrap();
    let start = Instant::now();
    assert!(taken.read(&mut [0]).is_err() && start.elapsed() >= Duration::from_millis(50));
    drop(taken);
    assert!(is_closed(&server));
}

#[test]
fn a_connection_that_no_pin_takes_closes() {
    let (client, server) = tcp_pair();
    drop(PassedDevTools::new(client.into(), PATH.into()));
    assert!(is_closed(&server));
    let (client, server) = tcp_pair();
    let passed = PassedDevTools::new(client.into(), PATH.into());
    passed.endpoint().unwrap();
    passed.close();
    assert!(is_closed(&server) && passed.endpoint().is_err());
}

#[test]
fn every_other_descriptor_refuses_and_closes() {
    let refused = |fd: OwnedFd| checked_socket(fd).is_err();
    let (pipe, mut witness) = std::io::pipe().unwrap();
    assert!(refused(pipe.into()));
    assert_eq!(witness.write(b"x").unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    let (one, mut two) = UnixStream::pair().unwrap();
    assert!(refused(one.into()));
    assert_eq!(two.read(&mut [0]).unwrap(), 0);
    // A datagram socket with the two ports of a real connection: the table of connections has a row for them.
    let (client, _server) = tcp_pair();
    let twin = UdpSocket::bind(client.local_addr().unwrap()).unwrap();
    twin.connect(client.peer_addr().unwrap()).unwrap();
    assert!(refused(twin.into()));
    assert!(checked_socket(client.into()).is_ok());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    assert!(refused(listener.into()));
    assert!(refused(std::fs::File::open("/dev/null").unwrap().into()));
    use rustix::net::{AddressFamily, SocketType, socket};
    assert!(refused(socket(AddressFamily::INET, SocketType::STREAM, None).unwrap()));
    for address in ["[::1]:0", "127.0.0.2:0"] {
        let Ok(listener) = TcpListener::bind(address) else { continue };
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        assert!(refused(client.into()), "{address}");
        assert!(is_closed(&server), "{address}");
    }
}

#[test]
fn a_pin_and_its_fill_use_the_passed_connection() {
    let tab = plain_tab();
    let chrome = DevTools::for_tab(&tab);
    let pass = || {
        let socket = cdp::connect(chrome.port).unwrap();
        let mut fds: Vec<OwnedFd> = vec![socket.into()];
        let (request, passed) = accept(password_pin(json!({})), &mut fds, "extension").unwrap();
        (request, Arc::new(passed.unwrap()))
    };
    let (mut request, passed) = pass();
    request.shift_remove("route");
    let passwords = BrowserPasswords::new(Some(Profile::Live(passed)), None, Clock::monotonic());
    let pinned = passwords.pin(&request, None).unwrap();
    let mut pin = passwords.consume(pinned["target"].as_str().unwrap()).unwrap();
    let origins = [site_url::https_origin(TOP).unwrap()];
    let deadline = Clock::monotonic().now() + 4.0;
    passwords.deliver(&mut pin, Mode::Password, "", "synthetic", &origins, &|| true, deadline).unwrap();
    assert_eq!((*chrome.accepted.lock(), tab.lock().delivered.len()), (1, 1));
    // The connection served its pin.
    assert!(passwords.pin(&request, None).is_err());
    assert_eq!(*chrome.accepted.lock(), 1);
    drop(pin);
    // The card transport makes its own handshake on such a connection.
    let (_, passed) = pass();
    let mut browser = browser_card::connect(&Profile::Live(passed)).unwrap();
    assert_eq!(cdp::attach(&mut *browser, "page").unwrap(), "session");
    assert_eq!(*chrome.accepted.lock(), 2);
}

#[test]
fn a_broker_of_the_desktop_user_offers_and_refuses_nothing() {
    let status = object(json!({"native_field_supported": true, "target_slot_protocol": 1}));
    assert_eq!(restrict(status.clone()), status);
    assert!(capabilities(&Profiles::default()).is_empty());
    assert!(refusal("pin-target").is_none() && !accepts_from(own_uid()));
    assert_eq!(default_route("cdp", false), "cdp");
}

// ----- the command line's side

/// A private Chrome profile with a port file.
fn published(chrome: &DevTools, folder: &Path) -> PathBuf {
    let profile = folder.join("chrome");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::set_permissions(&profile, PermissionsExt::from_mode(0o700)).unwrap();
    chrome.publish(&profile);
    profile
}

fn caps(action: &str, profile: &Path) -> Object {
    let profiles = json!({action: profile.to_str().unwrap()});
    object(json!({"cdp_handoff_protocol": 1, "cdp_handoff_profiles": profiles}))
}

/// A listener that keeps what it got before each connection closed.
fn silent() -> (DevTools, Arc<Mutex<Vec<Vec<u8>>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let got = seen.clone();
    let chrome = DevTools::new(move |mut connection| {
        let mut data = Vec::new();
        let _ = connection.read_to_end(&mut data);
        got.lock().push(data);
    });
    (chrome, seen)
}

#[test]
fn the_command_passes_a_connection_and_writes_nothing() {
    let (_keep, folder) = private_folder();
    let (chrome, seen) = silent();
    let profile = published(&chrome, &folder);
    for action in ACTIONS {
        let mut payload = object(json!({ "action": action }));
        let found = client_handoff(other(), &caps(action, &profile), &mut payload, "cdp").unwrap().unwrap();
        assert_eq!(found.peer_addr().unwrap().port(), chrome.port);
        let mut expected = json!({"action": action, FIELD: PATH});
        if action != "capture-page-shape" {
            expected["route"] = json!("cdp");
        }
        assert_eq!(Value::Object(payload), expected);
    }
    // An explicit route stays as it is.
    let mut payload = object(json!({"action": "pin-card-target", "route": "cdp"}));
    drop(client_handoff(other(), &caps("pin-card-target", &profile), &mut payload, "cdp").unwrap().unwrap());
    assert_eq!(payload["route"], "cdp");
    let end = Instant::now() + Duration::from_secs(5);
    while seen.lock().len() <= ACTIONS.len() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*seen.lock(), vec![Vec::<u8>::new(); ACTIONS.len() + 1]);
}

#[test]
fn the_command_sends_nothing_without_a_checked_connection() {
    let (_keep, folder) = private_folder();
    let (chrome, _) = silent();
    let action = "pin-password-target";
    let profile = published(&chrome, &folder);
    let port_file = profile.join("DevToolsActivePort");
    let try_with = |caps: &Object| {
        let mut payload = object(json!({ "action": action }));
        let found = client_handoff(other(), caps, &mut payload, "cdp");
        assert_eq!(payload, object(json!({ "action": action })));
        found.map(|socket| socket.is_some()).map_err(|error| error.0)
    };
    let good = caps(action, &profile);
    for old in [json!({}), json!({"cdp_handoff_protocol": 2}), json!({"cdp_handoff_protocol": true})] {
        assert_eq!(try_with(&object(old)), Err(OLD_BROKER));
    }
    std::fs::set_permissions(&port_file, PermissionsExt::from_mode(0o622)).unwrap();
    assert_eq!(try_with(&good), Err(PROFILE_REFUSAL));
    std::fs::remove_file(&port_file).unwrap();
    assert_eq!(try_with(&good), Err(PROFILE_REFUSAL));
    // A port where nothing listens.
    let free = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    crate::browser_password::fake::write_private(&port_file, &format!("{free}\n{PATH}\n"));
    assert_eq!(try_with(&good), Err(PORT_REFUSAL));
    // Without a usable profile name, the broker answers with its own message.
    for named in [json!({}), json!({action: "chrome"}), json!({ action: 1 }), json!([])] {
        let caps = object(json!({"cdp_handoff_protocol": 1, "cdp_handoff_profiles": named}));
        assert_eq!(try_with(&caps), Ok(false));
    }
    assert_eq!(*chrome.accepted.lock(), 0);
}

#[test]
fn another_route_action_or_account_passes_nothing() {
    let good = caps("pin-password-target", Path::new("/nonexistent"));
    for (uid, action, route) in [
        (other(), "pin-password-target", "extension"),
        (Some(own_uid()), "pin-password-target", "cdp"),
        (None, "pin-password-target", "cdp"),
        (other(), "search", "cdp"),
    ] {
        let mut payload = object(json!({ "action": action }));
        assert!(client_handoff(uid, &good, &mut payload, route).unwrap().is_none());
        assert_eq!(payload.len(), 1);
    }
}

#[test]
fn a_slot_names_a_profile_below_the_brokers_root() {
    let (_keep, folder) = private_folder();
    let (chrome, _) = silent();
    let slot = published(&chrome, &folder).with_file_name("slot2");
    std::fs::rename(folder.join("chrome"), &slot).unwrap();
    let mut caps = caps("pin-card-target", Path::new("/nonexistent"));
    caps.insert("browser_profile_root".into(), json!(folder.to_str().unwrap()));
    let try_with = |caps: &Object, slot: Value| {
        let mut payload = object(json!({"action": "pin-card-target", "browser_slot": slot}));
        client_handoff(other(), caps, &mut payload, "cdp")
            .map(|found| found.is_some())
            .map_err(|error| error.0)
    };
    assert_eq!(try_with(&caps, json!("slot2")), Ok(true));
    assert_eq!(try_with(&caps, json!("slot3")), Err(PROFILE_REFUSAL));
    for name in [json!("../slot2"), json!("slot0"), json!(2), json!(null)] {
        assert_eq!(try_with(&caps, name.clone()), Ok(false), "{name}");
    }
    caps.insert("browser_profile_root".into(), json!("relative"));
    assert_eq!(try_with(&caps, json!("slot2")), Ok(false));
}

#[test]
fn the_checks_of_the_card_transport_apply_to_its_requests() {
    let (_keep, folder) = private_folder();
    let (chrome, _) = silent();
    let profile = published(&chrome, &folder);
    std::fs::hard_link(profile.join("DevToolsActivePort"), folder.join("second-name")).unwrap();
    for action in ACTIONS {
        let mut payload = object(json!({ "action": action }));
        let found = client_handoff(other(), &caps(action, &profile), &mut payload, "cdp");
        if CARD_ACTIONS.contains(&action) || cfg!(target_os = "macos") {
            assert_eq!(found.unwrap_err(), NoConnection(PROFILE_REFUSAL), "{action}");
        } else {
            assert!(found.unwrap().is_some(), "{action}");
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn only_the_brokers_account_may_write_above_the_profile() {
    use crate::posix_acl::grant;

    for (writer, allowed) in [(other(), true), (other().map(|uid| uid + 1), false), (None, false)] {
        for action in ["pin-password-target", "pin-card-target"] {
            let (_keep, folder) = private_folder();
            let (chrome, _) = silent();
            let above = folder.join("vault");
            std::fs::create_dir(&above).unwrap();
            std::fs::set_permissions(&above, PermissionsExt::from_mode(0o700)).unwrap();
            let profile = published(&chrome, &above);
            match writer {
                None => std::fs::set_permissions(&above, PermissionsExt::from_mode(0o770)).unwrap(),
                Some(uid) => {
                    if grant(std::fs::File::open(&above).unwrap(), uid, 7, false).is_err() {
                        eprintln!("skipped: this file system keeps no POSIX ACL");
                        return;
                    }
                }
            }
            // The mask makes the folder look writable by its group.
            assert_eq!(std::fs::metadata(&above).unwrap().permissions().mode() & 0o070, 0o070);
            let mut payload = object(json!({ "action": action }));
            let found = client_handoff(other(), &caps(action, &profile), &mut payload, "cdp");
            assert_eq!(found.is_ok(), allowed, "{action} {writer:?}");
        }
    }
}

#[test]
fn a_brokers_status_tells_its_account() {
    let test = |value: Value| {
        let caps = object(value);
        (own_account(&caps), broker_refuses_cdp(&caps))
    };
    assert_eq!(test(json!({})), (false, false));
    assert_eq!(test(json!({"cdp_handoff_protocol": 1})), (true, false));
    assert_eq!(test(json!({"cdp_handoff_protocol": true})), (false, false));
    assert_eq!(test(json!({"broker_own_account": true})), (true, true));
    assert_eq!(test(json!({"broker_own_account": 1})), (false, false));
    assert_eq!(test(json!({"broker_own_account": true, "cdp_handoff_protocol": 1})), (true, false));
}
