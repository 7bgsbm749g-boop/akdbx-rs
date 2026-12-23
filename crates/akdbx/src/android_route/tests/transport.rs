//! adb's protocols against synthetic servers, and the programs and files of the route.

use super::super::adb::{HELPER_SHA256, PeerCheck};
use super::super::asset_links::{fetch_with, read_response};
use super::super::{devtools, process};
use super::*;
use rustls::pki_types::PrivateKeyDer;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Command;
use std::thread;

fn anyone() -> PeerCheck {
    Arc::new(|_: &TcpStream| true)
}

/// What a synthetic adb server received.
#[derive(Default)]
struct Received {
    services: Vec<String>,
    input: Vec<Vec<u8>>,
    connections: usize,
}

fn read_exact(stream: &mut impl Read, size: usize) -> io::Result<Vec<u8>> {
    let mut data = vec![0; size];
    stream.read_exact(&mut data).map(|()| data)
}

fn service(stream: &mut (impl Read + Write)) -> io::Result<String> {
    let size = String::from_utf8(read_exact(stream, 4)?).unwrap();
    let service = String::from_utf8(read_exact(stream, usize::from_str_radix(&size, 16).unwrap())?).unwrap();
    stream.write_all(b"OKAY")?;
    Ok(service)
}

fn send(stream: &mut impl Write, kind: u8, data: &[u8]) -> io::Result<()> {
    stream.write_all(&[&[kind], &(data.len() as u32).to_le_bytes()[..], data].concat())
}

fn packet(stream: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let header = read_exact(stream, 5)?;
    let size = u32::from_le_bytes(header[1..].try_into().unwrap());
    Ok((header[0], read_exact(stream, size as usize)?))
}

type Script = dyn Fn(usize, &mut TcpStream, &Mutex<Received>) -> io::Result<()> + Send + Sync;

/// An adb server on loopback. Each shell session runs the script; the first argument counts the sessions.
fn adb_server(script: Box<Script>) -> (u16, Arc<Mutex<Received>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Received::default()));
    let shared = received.clone();
    thread::spawn(move || {
        let mut count = 0;
        for stream in listener.incoming() {
            shared.lock().connections += 1;
            let mut stream = stream.unwrap();
            let session = (|| {
                for _ in 0..2 {
                    let name = service(&mut stream)?;
                    shared.lock().services.push(name);
                }
                count += 1;
                script(count, &mut stream, &shared)
            })();
            // A connection without a request only checks the owner.
            drop(session);
        }
    });
    (port, received)
}

fn read_input(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    loop {
        match packet(stream)? {
            (0, part) => data.extend(part),
            (4, _) => return Ok(data),
            other => panic!("unexpected packet {other:?}"),
        }
    }
}

fn answers(answer: &'static str) -> Box<Script> {
    Box::new(move |_, stream, received| {
        let input = read_input(stream)?;
        received.lock().input.push(input);
        send(stream, 1, format!("noise\nAKDBX-ANDROID-RESULT {answer}\n").as_bytes())?;
        send(stream, 3, &[0])
    })
}

/// A device whose adb program is a script that records its arguments.
fn device(folder: &Path, port: u16, body: &str) -> Device {
    let program = folder.join("adb");
    let log = folder.join("adb.log");
    let script = format!(
        "#!/bin/sh\nprintf '%s %s\\n' \"$ANDROID_ADB_SERVER_PORT\" \"$*\" >> '{}'\n{body}\n",
        log.display()
    );
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, PermissionsExt::from_mode(0o700)).unwrap();
    let adb = program.to_str().unwrap().to_owned();
    Device { name: "phone".into(), adb, port, serial: "emulator-5584".into(), managed: None }
}

fn log(folder: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(folder.join("adb.log")).unwrap_or_default();
    text.lines().map(str::to_owned).collect()
}

fn fill_request() -> Request {
    Request::new(json!({"op": "fill", "fields": [{"value": SECRET}]}))
}

#[test]
fn values_reach_the_device_only_on_the_input_of_the_checked_connection() {
    let (_guard, folder) = private_folder();
    let (port, received) = adb_server(answers(r#"{"ok":true,"protocol":1}"#));
    let adb = Adb::new(device(&folder, port, "exit 1"), anyone());
    assert_eq!(adb.helper(&fill_request(), false, HELPER_TIMEOUT, None).unwrap()["ok"], true);
    let received = received.lock();
    assert_eq!(received.services[0], "host:transport:emulator-5584");
    assert!(received.services[1].starts_with("shell,v2,raw:p=/data/local/tmp/akdbx/helper-"));
    assert!(received.services[1].contains(HELPER_SHA256) && !received.services.concat().contains(SECRET));
    let expected = format!("{{\"op\":\"fill\",\"fields\":[{{\"value\":\"{SECRET}\"}}]}}\n");
    assert_eq!(received.input, [expected.as_bytes()]);
    assert!(log(&folder).is_empty());
}

#[test]
fn a_server_of_another_account_receives_nothing() {
    let (_guard, folder) = private_folder();
    let (port, received) = adb_server(answers("{}"));
    let adb = Adb::new(device(&folder, port, "exit 0"), Arc::new(|_| false));
    let refused = |result: Result<Object>| result.unwrap_err().message().unwrap().contains("another account");
    assert!(refused(adb.helper(&fill_request(), true, HELPER_TIMEOUT, None)));
    assert!(adb.server_running().unwrap_err().message().unwrap().contains("another account"));
    assert!(adb.forward_devtools(CHROME_SOCKET).is_err());
    assert!(received.lock().services.is_empty() && log(&folder).is_empty());
}

#[test]
fn bad_results_of_the_helper_are_refused() {
    let (_guard, folder) = private_folder();
    for (answer, text) in [
        (r#"{"ok":true,"protocol":2}"#, "Android helper protocol mismatch"),
        (r#"{"ok":true}"#, "Android helper protocol mismatch"),
        ("[]", "Android helper protocol mismatch"),
        ("{", "Android helper gave no answer"),
        ("{}\nAKDBX-ANDROID-RESULT {}", "Android helper gave no answer"),
    ] {
        let (port, _) = adb_server(answers(answer));
        let adb = Adb::new(device(&folder, port, ""), anyone());
        let failed = adb.helper(&fill_request(), false, HELPER_TIMEOUT, None).unwrap_err();
        assert_eq!(failed.message(), Some(text), "{answer}");
    }
}

#[test]
fn a_missing_helper_is_pushed_once_and_checked() {
    let (_guard, folder) = private_folder();
    let missing_first = |stream_answers: Box<Script>| -> Box<Script> {
        Box::new(move |count, stream, received| {
            if count > 1 {
                return stream_answers(count, stream, received);
            }
            read_input(stream)?;
            send(stream, 3, &[86])
        })
    };
    let (port, _) = adb_server(missing_first(answers(r#"{"ok":true,"protocol":1}"#)));
    // The pushed file must be the bundled helper.
    let body = format!("[ \"$3\" != push ] || cp \"$4\" '{}'", folder.join("pushed").display());
    let adb = Adb::new(device(&folder, port, &body), anyone());
    adb.helper(&fill_request(), true, HELPER_TIMEOUT, None).unwrap();
    let pushed = std::fs::read(folder.join("pushed")).unwrap();
    assert_eq!(
        crate::versions::hex(&sha2::Digest::finalize(<sha2::Sha256 as sha2::Digest>::new_with_prefix(
            pushed
        ))),
        HELPER_SHA256
    );
    let log = log(&folder);
    let start = format!("{port} -s emulator-5584");
    let target = format!("/data/local/tmp/akdbx/helper-{}.dex", &HELPER_SHA256[..16]);
    assert_eq!(
        log[0],
        format!("{start} shell mkdir -p /data/local/tmp/akdbx && chmod 700 /data/local/tmp/akdbx")
    );
    assert!(log[1].starts_with(&format!("{start} push ")) && log[2].ends_with(&target) && log.len() == 3);
    let source = log[1].split(' ').nth(4).unwrap();
    assert!(!Path::new(source).exists());

    let (port, _) = adb_server(missing_first(answers("{}")));
    let adb = Adb::new(device(&folder, port, ""), anyone());
    let failed = adb.helper(&fill_request(), false, HELPER_TIMEOUT, None).unwrap_err();
    assert_eq!(failed.message(), Some("akdbx helper missing on the device"));
    let (port, _) = adb_server(missing_first(answers("{}")));
    let adb = Adb::new(device(&folder, port, "[ \"$3\" != push ]"), anyone());
    let failed = adb.helper(&fill_request(), true, HELPER_TIMEOUT, None).unwrap_err();
    assert_eq!(failed.message(), Some("could not copy the akdbx helper to the device"));
}

#[test]
fn the_helper_gets_an_answer_when_it_asks() {
    let (_guard, folder) = private_folder();
    let script: Box<Script> = Box::new(|_, stream, received| {
        let (_, request) = packet(stream)?;
        send(stream, 1, b"noise\nAKDBX-ANDR")?;
        send(stream, 1, b"OID-NEED code\n")?;
        let (kind, reply) = packet(stream)?;
        assert_eq!(kind, 0);
        received.lock().input.extend([request, reply]);
        send(stream, 1, b"AKDBX-ANDROID-RESULT {\"protocol\":1}\n")?;
        send(stream, 3, &[0])
    });
    let (port, received) = adb_server(script);
    let adb = Adb::new(device(&folder, port, ""), anyone());
    let mut asked = Vec::new();
    let mut answer = |need: &str| {
        asked.push(need.to_owned());
        Ok(Some(zeroize::Zeroizing::new(b"{\"code\": \"1\"}\n".to_vec())))
    };
    adb.helper(&fill_request(), false, HELPER_TIMEOUT, Some(&mut answer)).unwrap();
    assert_eq!(asked, ["code"]);
    assert_eq!(received.lock().input[1], b"{\"code\": \"1\"}\n");
}

#[test]
fn a_silent_device_ends_at_the_time_limit() {
    let (_guard, folder) = private_folder();
    let (port, _) = adb_server(Box::new(|_, stream, _| read_exact(stream, 1 << 20).map(drop)));
    let adb = Adb::new(device(&folder, port, ""), anyone());
    let start = Instant::now();
    let failed = adb.helper(&fill_request(), false, Duration::from_millis(300), None);
    assert_eq!(failed, Err(AndroidError::Failed));
    assert!(start.elapsed() < Duration::from_secs(5));
}

// ----- DevTools sockets -----

/// A connection that only records that it was opened.
struct Opened;

impl PageConnection for Opened {
    fn call_within(
        &mut self,
        _: &str,
        _: Value,
        _: Option<&str>,
        _: Duration,
    ) -> std::result::Result<Object, TargetError> {
        Ok(Object::new())
    }

    fn post(&mut self, _: &str, _: Value, _: &str) -> std::result::Result<u64, TargetError> {
        Ok(0)
    }

    fn receive(&mut self, _: Instant) -> std::result::Result<Object, TargetError> {
        Err(TargetError::Unavailable)
    }

    fn retained_node(&mut self, _: &str, _: &str) -> std::result::Result<i64, TargetError> {
        Ok(0)
    }

    fn hit(&mut self, _: &str, _: &Value, _: i64, _: &str) -> std::result::Result<bool, TargetError> {
        Ok(false)
    }
}

fn handshake(urls: &Arc<Mutex<Vec<String>>>) -> Handshake {
    let urls = urls.clone();
    Arc::new(move |url: &str, mut stream: AdbStream| {
        let greeting = read_exact(&mut stream, 5).map_err(|_| TargetError::Unavailable)?;
        assert_eq!(greeting, b"hello");
        urls.lock().push(url.to_owned());
        Ok(Box::new(Opened) as Box<dyn PageConnection>)
    })
}

#[test]
fn a_forwarded_devtools_port_exists_only_until_the_connection_opens() {
    let (_guard, folder) = private_folder();
    let (port, _) = adb_server(answers("{}"));
    let forward = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let forwarded = forward.local_addr().unwrap().port();
    thread::spawn(move || {
        while let Ok((mut stream, _)) = forward.accept() {
            let _ = stream.write_all(b"hello");
        }
    });
    let body = format!("[ \"$4\" = --remove ] || echo {forwarded}");
    let urls = Arc::new(Mutex::new(Vec::new()));
    let adb = Adb::new(device(&folder, port, &body), anyone());
    devtools::connect(&adb, CHROME_SOCKET, &handshake(&urls)).unwrap();
    assert_eq!(*urls.lock(), [format!("ws://127.0.0.1:{forwarded}/devtools/browser")]);
    let start = format!("{port} -s emulator-5584 forward");
    let expected = [
        format!("{start} tcp:0 localabstract:chrome_devtools_remote"),
        format!("{start} --remove tcp:{forwarded}"),
    ];
    assert_eq!(log(&folder), expected);

    // A forward of another account gets no handshake, and it ends too.
    let foreign: PeerCheck = Arc::new(move |stream| stream.peer_addr().unwrap().port() != forwarded);
    let adb = Adb::new(device(&folder, port, &body), foreign);
    let refused = devtools::connect(&adb, CHROME_SOCKET, &handshake(&urls)).err().unwrap();
    assert!(refused.message().unwrap().contains("another account"));
    assert_eq!(urls.lock().len(), 1);
    assert_eq!(log(&folder)[2..], expected);

    for name in ["other_socket", "webview_devtools_remote_1;x", "webview_devtools_remote_", ""] {
        assert!(devtools::connect(&adb, name, &handshake(&urls)).is_err());
        assert!(adb.forward_devtools(name).is_err());
    }
    assert_eq!(log(&folder).len(), 4);
    // Without Chrome, adb prints no port.
    let adb = Adb::new(device(&folder, port, "echo error; exit 1"), anyone());
    assert!(
        adb.forward_devtools(CHROME_SOCKET).unwrap_err().message().unwrap().contains("is Chrome running?")
    );
}

#[test]
fn a_managed_device_uses_only_its_private_socket() {
    let (_guard, folder) = private_folder();
    let managed = Managed {
        avd: "test".into(),
        sdk: "/opt/sdk".into(),
        avd_home: "/opt/avd".into(),
        idle_seconds: 120,
    };
    let device = Device { managed: Some(managed), ..device(&folder, 5043, "") };
    let socket = folder.join("adb-socket");
    let adb = Adb::new(device, Arc::new(|_| panic!("a TCP connection"))).with_socket(socket.clone());
    assert_eq!(adb.server_running(), Ok(false));
    let environment = adb.environment();
    let find = |name: &str| {
        environment.iter().filter(|item| item.0 == name).map(|item| item.1.clone()).collect::<Vec<_>>()
    };
    assert_eq!(find("ADB_SERVER_SOCKET"), [format!("localfilesystem:{}", socket.display()).as_str()]);
    assert!(find("ADBHOST").is_empty() && find("ANDROID_ADB_SERVER_PORT").is_empty());

    let listener = UnixListener::bind(&socket).unwrap();
    let server = thread::spawn(move || {
        let mut stream = listener.accept().unwrap().0;
        let services = [service(&mut stream).unwrap(), service(&mut stream).unwrap()];
        stream.write_all(b"hello").unwrap();
        services
    });
    let urls = Arc::new(Mutex::new(Vec::new()));
    devtools::connect(&adb, SOCKET, &handshake(&urls)).unwrap();
    assert_eq!(server.join().unwrap(), ["host:transport:emulator-5584", &format!("localabstract:{SOCKET}")]);
    assert_eq!(*urls.lock(), ["ws://127.0.0.1/devtools/browser"]);
}

#[test]
fn adb_runs_only_with_a_running_server_and_a_time_limit() {
    let (_guard, folder) = private_folder();
    let free = TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
    let adb = Adb::new(device(&folder, free, ""), anyone());
    let refused = |adb: &Adb| adb.run(&["devices"]).err().unwrap().message().unwrap().to_owned();
    assert_eq!(refused(&adb), "adb server not running on the configured port");
    let missing = Device { adb: folder.join("none").to_str().unwrap().into(), ..adb.device().clone() };
    assert_eq!(refused(&Adb::new(missing, anyone())), "configured adb executable not found");
    assert!(log(&folder).is_empty());

    let start = Instant::now();
    let slow = process::run(Command::new("/bin/sh").args(["-c", "sleep 20"]), Duration::from_millis(200));
    assert_eq!(slow.err().unwrap().kind(), io::ErrorKind::TimedOut);
    assert!(start.elapsed() < Duration::from_secs(10));
    let done =
        process::run(Command::new("/bin/sh").args(["-c", "echo out; exit 3"]), Duration::from_secs(10))
            .unwrap();
    assert_eq!((done.success, done.stdout.as_slice()), (false, &b"out\n"[..]));
}

// ----- Digital Asset Links over HTTPS -----

#[test]
fn a_links_file_comes_only_from_a_full_answer_with_status_200() {
    let read = |answer: &str| read_response(&mut BufReader::new(answer.as_bytes())).ok();
    let body = |text: &str| Some(text.as_bytes().to_vec());
    assert_eq!(read("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]more"), body("[]"));
    assert_eq!(read("HTTP/1.0 200\r\n\r\n[1]"), body("[1]"));
    let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n";
    assert_eq!(
        read(&format!("{chunked}2;x=y\r\n[1\r\nA\r\n,\"three\"  \r\n1\r\n]\r\n0\r\n\r\n")),
        body("[1,\"three\"  ]")
    );
    for bad in [
        "HTTP/1.1 301 Moved\r\nLocation: https://other.example/\r\n\r\n[]",
        "HTTP/1.1 204 No Content\r\n\r\n",
        "HTTP/1.1 404 Not Found\r\n\r\n[]",
        "HTTP/2 200\r\n\r\n[]",
        "HTTP/1.1 200 OK\r\nbroken\r\n\r\n[]",
        "HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n[]",
        "HTTP/1.1 200 OK\r\n",
        "",
        &format!("{chunked}5\r\n[]"),
        &format!("{chunked}2\r\n[]x\r\n0\r\n\r\n"),
        &format!("{chunked}ffffffffffffffff\r\n[]"),
        &format!("{chunked}40001\r\n{}", " ".repeat(0x40001)),
        &format!("HTTP/1.1 200 OK\r\n\r\n{}", " ".repeat(256 * 1024 + 1)),
        &format!("HTTP/1.1 200 OK\r\n{}\r\n[]", "a: b\r\n".repeat(200)),
    ] {
        assert_eq!(read(bad), None, "{}", clip(bad));
    }
}

#[test]
fn a_links_file_comes_over_a_verified_connection() {
    let certified = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let key = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)
        .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(config);
    let server = thread::spawn(move || {
        let mut requests = Vec::new();
        for stream in listener.incoming().take(2) {
            let mut stream =
                StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), stream.unwrap());
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                match read_exact(&mut stream, 1) {
                    Ok(byte) => request.extend(byte),
                    Err(_) => break,
                }
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]");
            requests.push(String::from_utf8(request).unwrap());
        }
        requests
    });
    let site = Origin { secure: true, host: "localhost".into(), port };
    let mut roots = RootCertStore::empty();
    roots.add(certified.cert.der().clone()).unwrap();
    assert_eq!(fetch_with(&site, roots).unwrap(), b"[]");
    assert!(fetch_with(&site, RootCertStore::empty()).is_err());
    let requests = server.join().unwrap();
    assert!(requests[0].starts_with("GET /.well-known/assetlinks.json HTTP/1.1\r\n"));
    assert!(requests[0].contains(&format!("\r\nHost: localhost:{port}\r\n")));
    assert!(requests[1].is_empty());
    assert!(fetch_with(&Origin { secure: false, ..site }, RootCertStore::empty()).is_err());
}

// ----- the device file -----

#[test]
fn a_device_file_is_read_with_exact_types() {
    let (_guard, folder) = private_folder();
    let load = |devices: Value| load_devices(Some(&write_config(&folder, devices)));
    assert!(load_devices(None).unwrap().is_empty());
    assert!(load_devices(Some(&folder.join("none.json"))).unwrap().is_empty());
    assert!(load_devices(Some(&folder.join("none/android.json"))).unwrap().is_empty());
    let device = Device {
        name: "phone".into(),
        adb: "/opt/android/platform-tools/adb".into(),
        port: 5043,
        serial: "emulator-5584".into(),
        managed: None,
    };
    assert_eq!(load(json!({"phone": device_entry()})).unwrap()["phone"], device);
    for change in [
        json!({"adb": "adb"}),
        json!({"adb": "/opt/../adb"}),
        json!({"adb": "/opt//adb"}),
        json!({"adb_server_port": 80}),
        json!({"adb_server_port": 65536}),
        json!({"adb_server_port": true}),
        json!({"serial": "emulator 5584"}),
        json!({"serial": ""}),
        json!({"extra": 1}),
        json!({"managed": null}),
    ] {
        assert!(load(json!({"phone": with(device_entry(), change.clone())})).is_err(), "{change}");
    }
    assert!(load(json!({"Phone": device_entry()})).is_err());
    std::fs::write(folder.join("android.json"), "{").unwrap();
    let broken = load_devices(Some(&folder.join("android.json"))).unwrap_err();
    assert_eq!(broken.message(), Some("Android device configuration is not valid JSON"));
}

#[test]
fn managed_devices_share_no_port_serial_or_avd() {
    let (_guard, folder) = private_folder();
    let load = |devices: Value| load_devices(Some(&write_config(&folder, devices)));
    let managed =
        |avd: &str| json!({"avd": avd, "sdk": "/opt/sdk", "avd_home": "/home/avd", "idle_seconds": 120});
    let phone = |changes| with(with(device_entry(), json!({"managed": managed("Pixel_6_API_35")})), changes);
    let device = load(json!({"phone": phone(json!({}))})).unwrap().swap_remove("phone").unwrap();
    assert_eq!(device.managed.unwrap().to_json(), managed("Pixel_6_API_35"));
    for change in [
        json!({"managed": managed("../other")}),
        json!({"managed": with(managed("a"), json!({"idle_seconds": 119}))}),
        json!({"managed": with(managed("a"), json!({"idle_seconds": 120.0}))}),
        json!({"managed": with(managed("a"), json!({"sdk": "sdk"}))}),
        json!({"managed": with(managed("a"), json!({"other": 1}))}),
        json!({"serial": "emulator-5585"}),
        json!({"serial": "emulator-5552"}),
        json!({"serial": "R5CT1234"}),
        json!({"adb_server_port": 5585}),
    ] {
        assert!(load(json!({"phone": phone(change.clone())})).is_err(), "{change}");
    }
    for (other, conflict) in [
        (json!({"serial": "emulator-5586", "adb_server_port": 5044, "managed": managed("other")}), false),
        (json!({"serial": "emulator-5586", "adb_server_port": 5044}), true),
        (json!({"serial": "emulator-5586", "managed": managed("other")}), true),
        (json!({"adb_server_port": 5044, "managed": managed("other")}), true),
        (json!({"serial": "emulator-5586", "adb_server_port": 5584, "managed": managed("other")}), true),
    ] {
        let result = load(json!({"phone": phone(json!({})), "tablet": phone(other.clone())}));
        assert_eq!(result.is_err(), conflict, "{other}");
    }
}

#[test]
fn a_device_file_that_others_can_change_is_refused() {
    let (_guard, base) = private_folder();
    let folder = base.join("config");
    std::fs::create_dir(&folder).unwrap();
    let path = write_config(&folder, json!({"phone": device_entry()}));
    let mode = |path: &Path, mode| std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    let refusal = || load_devices(Some(&path)).unwrap_err().message().unwrap().to_owned();
    mode(&folder, 0o700);
    mode(&path, 0o620);
    assert!(refusal().contains("not writable by others"));
    mode(&path, 0o600);
    mode(&folder, 0o777);
    assert!(refusal().contains("folder is writable"));
    mode(&folder, 0o700);
    assert!(load_devices(Some(&path)).is_ok());
    std::fs::rename(&path, folder.join("other.json")).unwrap();
    std::os::unix::fs::symlink(folder.join("other.json"), &path).unwrap();
    assert_eq!(refusal(), "Android device configuration unavailable");
}
