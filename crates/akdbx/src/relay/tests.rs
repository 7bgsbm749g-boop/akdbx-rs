use super::fakes::{FakeRelay, Refusal, frame_header, now, wait_until};
use super::*;
use crate::clock::Clock;
use crate::json::{Value, json};
use crate::local_https::{Connection, ConnectionHandler, LoopbackHttpsServer, bind_local_page};
use crate::testing::private_folder;
use parking_lot::Mutex;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Instant;
use tempfile::TempDir;

const DAY: f64 = 86400.0;

struct Setup {
    relay: Arc<FakeRelay>,
    store: RelayStore,
    config: RelayConfig,
    _folder: TempDir,
}

/// A relay with one registered broker.
fn setup() -> Setup {
    let relay = FakeRelay::start();
    let (folder, path) = private_folder();
    let store = RelayStore::new(&path.join("relay"));
    let enabled = relay.enable(&store);
    assert!(enabled.created && enabled.config.enabled);
    Setup { relay, store, config: enabled.config, _folder: folder }
}

impl Setup {
    fn saved(&self) -> Vec<u8> {
        std::fs::read(self.store.config_path()).unwrap()
    }

    fn refresh(&self, config: &RelayConfig) -> Refresh {
        let endpoint = |url: &str| self.relay.endpoint_for(url);
        refresh(&self.store, config, RefreshOptions { endpoint: &endpoint, ..Default::default() })
    }

    fn rotate(&self) -> Result<Rotation, Error> {
        rotate(&self.store, &|url| self.relay.endpoint_for(url), Patience::default())
    }

    fn calls(&self) -> (usize, usize) {
        let state = self.relay.state.lock();
        (state.register_calls, state.requested.len())
    }
}

/// Answers each connection with the length of its first line.
struct Page;

impl ConnectionHandler for Page {
    fn handle(&self, connection: &mut dyn Connection) {
        let mut line = Vec::new();
        let mut byte = [0];
        while connection.read(&mut byte).is_ok_and(|count| count == 1) && byte != *b"\n" {
            line.push(byte[0]);
        }
        let _ = connection.write_all(&vec![b'p'; line.len()]);
    }
}

struct Served {
    setup: Setup,
    page: LoopbackHttpsServer,
}

fn served() -> Served {
    let setup = setup();
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let tls = setup.store.tls_path();
    let mut page =
        bind_local_page(&setup.config.origin(), Some(&tls), Some(&tls), Some(port.into())).unwrap();
    page.start(Arc::new(Page)).unwrap();
    Served { setup, page }
}

type Log = Arc<Mutex<Vec<String>>>;

impl Served {
    fn client_with(&self, change: impl FnOnce(&mut ClientOptions)) -> (Arc<RelayClient>, Log) {
        let log = Log::default();
        let lines = log.clone();
        let mut options = ClientOptions {
            log: Box::new(move |line| lines.lock().push(line.to_owned())),
            jitter: Box::new(|| 0.0),
            ..Default::default()
        };
        change(&mut options);
        let reload = self.page.reloader();
        let client = RelayClient::new(
            self.setup.relay.endpoint(),
            self.setup.config.clone(),
            self.setup.store.clone(),
            self.page.port(),
            Box::new(move |path| reload(path, path)),
            self.setup.store.certificate(&self.setup.config.name).unwrap(),
            options,
        );
        (client, log)
    }

    fn started(&self) -> (Arc<RelayClient>, Log) {
        let (client, log) = self.client_with(|_| {});
        client.start().unwrap();
        wait_until("connection", || client.connected.is_set());
        (client, log)
    }

    /// Ask the page through the relay. Return the size of its answer and its certificate.
    fn ask(&self, size: usize) -> (usize, Vec<u8>) {
        let mut phone = self.setup.relay.phone(&self.setup.config.name);
        let certificate = phone.conn.peer_certificates().unwrap()[0].to_vec();
        phone.write_all(&[vec![b'q'; size], vec![b'\n']].concat()).unwrap();
        let mut answer = Vec::new();
        phone.read_to_end(&mut answer).unwrap();
        assert!(answer.iter().all(|byte| *byte == b'p'));
        (answer.len(), certificate)
    }

    fn leaf(&self) -> Vec<u8> {
        let tls = self.setup.store.read_tls().unwrap().unwrap();
        let chain = certificate::certificates_only(&tls);
        x509_parser::pem::parse_x509_pem(&chain).unwrap().1.contents
    }
}

fn stop(client: &RelayClient) {
    client.stop(Duration::from_secs(5));
}

#[test]
fn an_endpoint_is_a_bare_https_origin() {
    for (given, url, port) in [
        ("https://relay.akdbx.link", "https://relay.akdbx.link", 443),
        ("https://relay.akdbx.link:443/", "https://relay.akdbx.link", 443),
        (" https://Relay.AKDBX.link:8443 ", OLD_DEFAULT_RELAY, 8443),
    ] {
        let endpoint = Endpoint::parse(given).unwrap();
        assert_eq!((endpoint.url.as_str(), endpoint.port, endpoint.domain()), (url, port, "akdbx.link"));
    }
    for bad in [
        "",
        "relay.akdbx.link",
        "http://relay.akdbx.link",
        "https://akdbx",
        "https://akdbx.link",
        "https://relay.akdbx.link/api",
        "https://relay.akdbx.link/?x=1",
        "https://relay.akdbx.link/#x",
        "https://user@relay.akdbx.link",
        "https://relay.akdbx.link:0",
        "https://relay.akdbx.link:99999",
        "https://relay.akdbx.link:x",
        "https://127.0.0.1",
        "https://relay..link",
        "https://-relay.akdbx.link",
    ] {
        let known = bad == "https://127.0.0.1"; // Four labels of digits have the form of a DNS name.
        assert_eq!(Endpoint::parse(bad).is_ok(), known, "{bad}");
    }
    assert!(same_relay(OLD_DEFAULT_RELAY, DEFAULT_RELAY));
    assert!(!same_relay("https://relay.example.link", DEFAULT_RELAY));
}

#[test]
fn enable_registers_once_and_gets_one_certificate() {
    let setup = setup();
    assert_eq!(setup.calls(), (1, 1));
    assert_eq!(setup.store.load().unwrap().as_ref(), Some(&setup.config));
    assert_eq!(setup.config.origin(), format!("https://{}:8443", setup.config.name));
    assert_eq!(saved_origin(&setup.store), Some(setup.config.origin()));
    let again = setup.relay.enable(&setup.store);
    assert!(!again.created);
    assert_eq!((again.config, setup.calls()), (setup.config.clone(), (1, 1)));
    let other = Endpoint::parse("https://relay.example.link").unwrap();
    let error = enable(&setup.store, &other, &Endpoint::parse, Patience::default(), &mut None).unwrap_err();
    assert!(error.to_string().starts_with("this broker is registered with https://relay.akdbx.link:"));
    assert!(!format!("{:?}", setup.config).contains(setup.config.secret.as_str()));
}

#[test]
fn a_failed_request_is_resumed_without_another_registration() {
    let relay = FakeRelay::start();
    let (_folder, path) = private_folder();
    let store = RelayStore::new(&path.join("relay"));
    let factory = |url: &str| relay.endpoint_for(url);
    relay.state.lock().certificate_errors = vec![(502, "acme_failed", None)];
    let error = enable(&store, &relay.endpoint(), &factory, Patience::default(), &mut None).unwrap_err();
    assert_eq!(error.to_string(), "the certificate authority did not issue the certificate");
    assert!(!store.load().unwrap().unwrap().enabled);
    assert_eq!(saved_origin(&store), None);
    let enabled = relay.enable(&store);
    assert!(!enabled.created && enabled.config.enabled);
    assert_eq!(relay.state.lock().register_calls, 1);
}

#[test]
fn a_command_waits_for_the_relays_limits() {
    let relay = FakeRelay::start();
    let endpoint = relay.endpoint();
    let (sleeps, notes) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()));
    let attempt = |errors: Vec<Refusal>| {
        relay.state.lock().register_errors = errors;
        sleeps.lock().clear();
        notes.lock().clear();
        let result = call_with_retry(
            Patience {
                sleep: &|seconds| sleeps.lock().push(seconds),
                notify: Some(&|note| notes.lock().push(note.to_owned())),
            },
            || register(&endpoint),
        );
        (result.map_err(|error| error.to_string()), sleeps.lock().clone(), notes.lock().clone())
    };
    let limited = |seconds| (429, "rate_limited", Some(seconds));
    let (result, sleeps_done, notes_given) = attempt(vec![limited(0), limited(200)]);
    assert!(result.is_ok());
    assert_eq!(sleeps_done, [1.0, 200.0]);
    let text = "the relay limits how often this can be done; try again in about ";
    assert_eq!(notes_given, [format!("{text}1 seconds; waiting"), format!("{text}3 minutes; waiting")]);
    // The second wait would pass five minutes in total.
    let (result, sleeps_done, _) = attempt(vec![limited(200), limited(101)]);
    assert_eq!((result.unwrap_err(), sleeps_done), (format!("{text}2 minutes"), vec![200.0]));
    let (result, sleeps_done, _) = attempt(vec![(503, "registrations_paused", None)]);
    assert_eq!(result.unwrap_err(), "the relay is not accepting new registrations now");
    assert!(sleeps_done.is_empty());
    assert_eq!(
        attempt(vec![(400, "echo me", Some(1))]).0.unwrap_err(),
        "the relay answered HTTP 400; try again in about 1 seconds"
    );
}

#[test]
fn an_invalid_registration_is_refused() {
    let relay = FakeRelay::start();
    for (key, value) in [
        ("protocol", json!(2)),
        ("name", json!("otherbrokerx.akdbx.link")),
        ("broker_id", json!("short")),
        ("secret", json!("short")),
        ("public_port", json!(0)),
        ("public_port", json!(65536)),
        ("public_port", json!(443.0)),
        ("public_port", json!(true)),
        ("public_port", json!("443")),
    ] {
        relay.state.lock().registration = [(key.to_owned(), value.clone())].into_iter().collect();
        let error = register(&relay.endpoint()).unwrap_err().to_string();
        assert_eq!(error, "the relay sent an invalid registration", "{key} {value}");
    }
    relay.state.lock().registration = [("protocol".to_owned(), json!(1.0))].into_iter().collect();
    assert!(register(&relay.endpoint()).is_ok());
}

#[test]
fn an_unusable_certificate_is_not_saved() {
    let setup = setup();
    let before = setup.store.read_tls().unwrap();
    let attempt = |chain: Option<Value>, validity| {
        let mut state = setup.relay.state.lock();
        (state.chain, state.validity) = (chain, validity);
        drop(state);
        request_certificate(&setup.relay.endpoint(), &setup.config).unwrap_err().to_string()
    };
    let invalid = "the relay sent an invalid certificate chain";
    assert_eq!(attempt(None, Some((-10 * 86400, -86400))), "the relay sent an expired certificate");
    assert_eq!(attempt(Some(json!(["x"])), None), invalid);
    assert_eq!(attempt(Some(json!("x".repeat(MAX_FILE / 2 + 1))), None), invalid);
    let stranger = setup.relay.page_authority.pair(&setup.config.name).1;
    assert_eq!(attempt(Some(stranger.into()), None), "the relay sent a certificate for another key");
    let other = setup.relay.page_authority.pair("other.akdbx.link").1;
    assert_eq!(attempt(Some(other.into()), None), "the relay sent a certificate for another name");
    assert_eq!(setup.store.read_tls().unwrap(), before);
}

/// This broker on port 443, with one change. A null value removes the key.
fn describe(setup: &Setup, key: &'static str, value: Value) {
    setup.relay.state.lock().broker_answer = Some(Box::new(move |name| {
        let mut body = json!({"protocol": 1, "name": name, "public_port": 443});
        if value.is_null() {
            body.as_object_mut().unwrap().remove(key);
        } else {
            body[key] = value.clone();
        }
        (200, body)
    }));
}

#[test]
fn a_refresh_takes_the_new_port_and_control_url() {
    let setup = setup();
    describe(&setup, "relay_url", json!("https://Relay.akdbx.link:443/"));
    let result = setup.refresh(&setup.config);
    assert_eq!(result.warning, None);
    let moved = format!("relay moved its control URL from {} to https://relay.akdbx.link", setup.relay.url());
    assert_eq!(result.changes, ["relay moved the public port from 8443 to 443".to_owned(), moved]);
    let saved = setup.store.load().unwrap().unwrap();
    assert_eq!(saved, result.config);
    assert_eq!((saved.relay.as_str(), saved.origin()), (DEFAULT_RELAY, format!("https://{}", saved.name)));
    assert!(saved.is_same_registration(&setup.config) && saved.enabled);
    let written = setup.saved();
    let again = setup.refresh(&saved);
    assert!(again.changes.is_empty() && again.warning.is_none() && setup.saved() == written);
}

#[test]
fn a_refresh_can_leave_the_save_to_the_caller() {
    let setup = setup();
    describe(&setup, "public_port", json!(443));
    let written = setup.saved();
    let endpoint = |url: &str| setup.relay.endpoint_for(url);
    let options = RefreshOptions { endpoint: &endpoint, save: false, ..Default::default() };
    let fetched = refresh(&setup.store, &setup.config, options);
    assert_eq!((fetched.config.public_port, setup.saved()), (443, written.clone()));
    // Without a usable folder the saved values stay in use.
    let missing = RelayStore::new(std::path::Path::new("/dev/null/relay"));
    let kept = commit(&missing, &setup.config, fetched.clone());
    assert_eq!((&kept.config, kept.changes.len()), (&setup.config, 0));
    let warning = kept.warning.unwrap();
    assert!(
        warning.starts_with("the relay moved this broker, but the change could not be saved ("),
        "{warning}"
    );
    assert_eq!(commit(&setup.store, &setup.config, fetched.clone()), fetched);
    assert_ne!(setup.saved(), written);
}

#[test]
fn a_bad_description_keeps_the_saved_values() {
    let setup = setup();
    let written = setup.saved();
    let check = |what: &str| {
        let result = setup.refresh(&setup.config);
        assert_eq!((&result.config, result.changes.len()), (&setup.config, 0), "{what}");
        let warning = result.warning.unwrap();
        assert!(warning.starts_with("could not check the public port with the relay"), "{what}: {warning}");
        assert!(
            warning.ends_with("keeping the saved one") && !warning.contains(setup.config.secret.as_str())
        );
        assert_eq!(setup.saved(), written);
        warning
    };
    for (key, value) in [
        ("name", json!("otherbrokerx.akdbx.link")),
        ("name", Value::Null),
        ("public_port", json!(0)),
        ("public_port", json!(65536)),
        ("public_port", json!("443")),
        ("public_port", json!(true)),
        ("public_port", json!(443.0)),
        ("public_port", Value::Null),
        ("protocol", json!(2)),
        ("relay_url", json!("https://relay.attacker.example")),
        ("relay_url", json!("https://other.akdbx.link")),
        ("relay_url", json!("http://relay.akdbx.link")),
        ("relay_url", json!("https://relay.akdbx.link/api")),
        ("relay_url", json!("https://relay.akdbx.link/?x=1")),
        ("relay_url", json!("https://user@relay.akdbx.link")),
        ("relay_url", json!("https://relay.akdbx.link:0")),
        ("relay_url", json!(443)),
    ] {
        describe(&setup, key, value.clone());
        check(&format!("{key} {value}"));
    }
    setup.relay.state.lock().broker_answer = Some(Box::new(|_| (200, json!(["not", "an", "object"]))));
    assert!(check("a list").contains("the relay sent an invalid response"));
    // A code from the relay could be the secret, so it is never shown.
    let secret = setup.config.secret.to_string();
    setup.relay.state.lock().broker_answer = Some(Box::new(move |_| (503, json!({"error": secret}))));
    assert!(check("an error").contains("HTTP 503"));
    let redirect =
        b"HTTP/1.1 302 Found\r\nLocation: https://relay.attacker.example/\r\nContent-Length: 0\r\n\r\n";
    setup.relay.state.lock().raw_answer = Some(redirect.to_vec());
    assert!(check("a redirect").contains("HTTP 302 (a redirect, not followed)"));
    let huge =
        [b"HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\n\r\n".to_vec(), vec![b' '; 2_000_000]].concat();
    setup.relay.state.lock().raw_answer = Some(huge);
    assert!(check("a huge answer").contains("too large"));
    setup.relay.state.lock().raw_answer =
        Some(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a".to_vec());
    assert!(check("a cut answer").contains("IncompleteRead"));
}

#[test]
fn a_refresh_reports_an_old_relay_a_wrong_secret_and_no_network() {
    let setup = setup();
    let warning = setup.refresh(&setup.config).warning.unwrap();
    assert!(warning.contains("cannot report a new public port (an older relay); keeping the saved one"));
    describe(&setup, "public_port", json!(443));
    let stranger = RelayConfig { secret: Zeroizing::new("B".repeat(43)), ..setup.config.clone() };
    let warning = setup.refresh(&stranger).warning.unwrap();
    assert!(warning.contains("did not accept this broker's secret") && !warning.contains("BBB"));
    // The saved port is closed: ask at the default URL of the same host only.
    let dialled = Mutex::new(Vec::new());
    let closed = || Ok(Endpoint { port: 1, ..setup.relay.endpoint() });
    let endpoint = |url: &str| {
        dialled.lock().push(url.to_owned());
        if url == setup.config.relay { closed() } else { setup.relay.endpoint_for(url) }
    };
    let result =
        refresh(&setup.store, &setup.config, RefreshOptions { endpoint: &endpoint, ..Default::default() });
    assert_eq!(result.warning, None);
    assert_eq!(*dialled.lock(), [setup.config.relay.as_str(), DEFAULT_RELAY]);
    let saved = setup.store.load().unwrap().unwrap();
    assert_eq!((saved.relay.as_str(), saved.public_port), (DEFAULT_RELAY, 443));
    let options = RefreshOptions {
        endpoint: &|_| closed(),
        alternate: Some("https://relay.example.link"),
        ..Default::default()
    };
    let warning = refresh(&setup.store, &saved, options).warning.unwrap();
    assert!(
        warning.contains("(could not reach the relay at") && warning.contains("(ConnectionRefusedError)")
    );
}

#[test]
fn a_rotation_switches_to_a_new_name() {
    let setup = setup();
    let rotation = setup.rotate().unwrap();
    assert!(!rotation.resumed && rotation.previous == setup.config);
    let saved = setup.store.load().unwrap().unwrap();
    assert!(saved == rotation.config && saved.name != setup.config.name && saved.enabled);
    assert!(setup.store.certificate(&saved.name).unwrap().is_some());
    assert!(setup.store.certificate(&setup.config.name).unwrap().is_none());
    assert_eq!((setup.calls(), setup.store.load_rotation().unwrap()), ((2, 2), None));
    let (_folder, path) = private_folder();
    let empty = RelayStore::new(&path.join("relay"));
    let error = rotate(&empty, &Endpoint::parse, Patience::default()).unwrap_err();
    assert_eq!(error.to_string(), "this broker has no relay registration; run 'akdbx relay enable' first");
}

#[test]
fn an_unfinished_rotation_is_resumed() {
    let setup = setup();
    setup.relay.state.lock().certificate_errors = vec![(502, "acme_failed", None)];
    assert!(setup.rotate().is_err());
    let pending = setup.store.load_rotation().unwrap().unwrap();
    assert_eq!(setup.store.load().unwrap().as_ref(), Some(&setup.config));
    // A certificate for the old name could replace the new one.
    let relay = &setup.relay;
    let error = enable(
        &setup.store,
        &relay.endpoint(),
        &|url| relay.endpoint_for(url),
        Patience::default(),
        &mut None,
    );
    let text = "an earlier 'akdbx relay rotate' did not finish; run 'akdbx relay rotate' again";
    assert_eq!(error.unwrap_err().to_string(), text);
    let rotation = setup.rotate().unwrap();
    assert!(rotation.resumed);
    assert_eq!((rotation.config.name, setup.calls()), (pending.name.clone(), (2, 2)));

    // Stopped between tls.pem and relay.json: only the switch is left.
    setup.store.save(&setup.config).unwrap();
    setup.store.save_rotation(&pending).unwrap();
    let rotation = setup.rotate().unwrap();
    assert!(rotation.resumed && rotation.config.name == pending.name);
    assert_eq!(setup.calls(), (2, 2));

    // Stopped between relay.json and the end: only rotate.json is left.
    setup.store.save_rotation(&rotation.config).unwrap();
    let last = setup.rotate().unwrap();
    assert!(last.resumed && last.previous == last.config && last.config == rotation.config);
    assert_eq!((setup.calls(), setup.store.load_rotation().unwrap()), ((2, 2), None));

    // A registration of another relay is not used.
    let other = Endpoint::parse("https://relay.example.link").unwrap();
    let foreign = RelayConfig::new(
        &other,
        "abcdefghijkl.example.link",
        "abcdefghijkl",
        443,
        false,
        Zeroizing::new("A".repeat(43)),
    );
    setup.store.save_rotation(&foreign.unwrap()).unwrap();
    assert!(!setup.rotate().unwrap().resumed);
    assert_eq!(setup.calls(), (3, 3));
}

#[test]
fn saved_files_that_fail_a_check_are_refused() {
    let setup = setup();
    let path = setup.store.config_path();
    let good: Value = serde_json::from_slice(&setup.saved()).unwrap();
    assert_eq!(setup.saved(), (crate::json::indented(&good, 2) + "\n").as_bytes());
    for (key, value) in [
        ("version", json!(2)),
        ("relay", json!("http://relay.akdbx.link")),
        ("name", json!("x.akdbx.link")),
        ("broker_id", json!("abc")),
        ("public_port", json!(0)),
        ("public_port", json!(8443.0)),
        ("origin", json!("https://other.akdbx.link")),
        ("enabled", json!(1)),
        ("secret", json!("short")),
        ("secret", Value::Null),
    ] {
        let mut bad = good.clone();
        bad[key] = value.clone();
        std::fs::write(&path, bad.to_string()).unwrap();
        let error = setup.store.load().unwrap_err().to_string();
        assert_eq!(error, "the saved relay configuration is malformed", "{key} {value}");
        assert_eq!(saved_origin(&setup.store), None);
    }
    std::fs::write(&path, "{\"version\": 1, \"secret\": \"not json").unwrap();
    assert!(setup.store.load().is_err());
    // Nothing is read before the files are deleted.
    setup.store.forget().unwrap();
    assert!(!setup.store.folder.directory.exists());
    setup.store.forget().unwrap();
}

#[test]
fn streams_reach_the_page_and_other_messages_are_ignored() {
    let served = served();
    let (client, log) = served.started();
    let sizes = [0, 1000, 2000, 3000, 4000, 5000];
    let answers = thread::scope(|scope| {
        let asks = sizes.map(|size| {
            let served = &served;
            scope.spawn(move || served.ask(size).0)
        });
        asks.map(|ask| ask.join().unwrap())
    });
    assert_eq!(answers, sizes);
    assert_eq!(client.streams_opened(), 6);
    let control = served.setup.relay.control();
    for text in [
        r#"{"type":"future","stream":"x"}"#,
        r#"{"type":"open","stream":"../../etc"}"#,
        r#"{"type":["open"]}"#,
        "[]",
        "not json",
        r#"{"type":"ping"}"#,
    ] {
        control.send_text(text);
    }
    wait_until("pong", || served.setup.relay.state.lock().control_messages == [json!({"type": "pong"})]);
    let status = client.status();
    assert_eq!(status["connected"], true);
    assert_eq!(status["origin"], served.setup.config.origin());
    stop(&client);
    let log = log.lock();
    assert_eq!(*log, [format!("connected; the private pages are at {}", served.setup.config.origin())]);
}

#[test]
fn a_large_answer_and_a_waiting_phone_share_the_relay() {
    let served = served();
    let (client, _) = served.started();
    let mut waiting = served.setup.relay.phone(&served.setup.config.name);
    assert_eq!(served.ask(1_000_000).0, 1_000_000);
    waiting.write_all(b"abc\n").unwrap();
    let mut answer = Vec::new();
    waiting.read_to_end(&mut answer).unwrap();
    assert_eq!(answer, b"ppp");
    stop(&client);
}

#[test]
fn a_dropped_connection_is_opened_again() {
    let served = served();
    let (client, log) = served.started();
    served.setup.relay.control().close(1001);
    wait_until("second connection", || {
        served.setup.relay.state.lock().control_connects == 2 && client.connected.is_set()
    });
    assert_eq!(served.ask(5).0, 5);
    stop(&client);
    assert_eq!(log.lock()[1], "control connection lost (ConnectionError); reconnecting");
}

#[test]
fn the_wait_between_connections_doubles_to_a_minute() {
    let served = served();
    served.setup.relay.state.lock().reject_connects = 8;
    let waits = Arc::new(Mutex::new(Vec::new()));
    let (client, log) = {
        let waits = waits.clone();
        served.client_with(|options| {
            options.jitter = Box::new(|| 1.0);
            options.wait = Some(Box::new(move |seconds| waits.lock().push(seconds)));
        })
    };
    client.start().unwrap();
    wait_until("connection", || client.connected.is_set());
    stop(&client);
    assert_eq!(*waits.lock(), [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0]);
    // A relay that stays down is reported once.
    let url = served.setup.relay.url();
    assert_eq!(log.lock()[0], format!("cannot connect to {url} (WebSocketBadStatusException 401); retrying"));
    assert!(log.lock()[1].starts_with("connected; "));
}

#[test]
fn a_stable_connection_resets_the_wait() {
    let served = served();
    served.setup.relay.state.lock().reject_connects = 3;
    let (waits, time) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(0.0)));
    let (client, _) = {
        let (waits, time) = (waits.clone(), time.clone());
        served.client_with(|options| {
            options.jitter = Box::new(|| 1.0);
            options.wait = Some(Box::new(move |seconds| waits.lock().push(seconds)));
            options.monotonic = Clock::new(move || *time.lock());
        })
    };
    client.start().unwrap();
    for (connects, later) in [(1, 29.0), (2, 30.0)] {
        wait_until("connection", || {
            served.setup.relay.state.lock().control_connects == connects && client.connected.is_set()
        });
        *time.lock() += later;
        served.setup.relay.control().close(1001);
    }
    wait_until("third connection", || served.setup.relay.state.lock().control_connects == 3);
    stop(&client);
    assert_eq!(*waits.lock(), [1.0, 2.0, 4.0, 8.0, 1.0]);
}

#[test]
fn a_redirect_is_not_followed_and_a_huge_answer_is_cut() {
    let served = served();
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let relay = &served.setup.relay;
    relay.state.lock().redirect = Some(format!("ws://{}", target.local_addr().unwrap()));
    let waits = Arc::new(Mutex::new(0));
    let (client, log) = {
        let waits = waits.clone();
        served.client_with(|options| {
            options.wait = Some(Box::new(move |_| {
                *waits.lock() += 1;
                thread::sleep(Duration::from_millis(20));
            }));
        })
    };
    client.start().unwrap();
    wait_until("attempts", || *waits.lock() >= 2);
    assert!(log.lock()[0].ends_with("(ConnectionError); retrying"));
    assert!(target.accept().is_err());
    stop(&client);

    let mut state = relay.state.lock();
    (state.redirect, state.oversize_upgrades) = (None, 1);
    drop(state);
    let (client, log) = served.started();
    assert!(log.lock()[0].ends_with("(UpgradeTooLarge); retrying"));
    assert_eq!(served.ask(3).0, 3);
    stop(&client);
}

#[test]
fn messages_over_the_limits_end_their_connection_only() {
    let served = served();
    let (client, log) = served.started();
    let relay = &served.setup.relay;
    let endless =
        [frame_header(2, 1, false), vec![22], [frame_header(0, 1, false), vec![3]].concat().repeat(300)];
    for data in [frame_header(2, 1 << 40, true), endless.concat()] {
        let stream = relay.open_stream();
        let start = Instant::now();
        let _ = stream.socket.send(&data);
        while stream.recv().is_ok_and(|message| message.0 != 8) {}
        // The page itself ends a silent connection only after five seconds.
        assert!(start.elapsed() < Duration::from_secs(4));
    }
    assert_eq!(relay.state.lock().control_connects, 1);
    let control = relay.control();
    let _ = control.socket.send(&frame_header(1, 4097, true));
    wait_until("second connection", || relay.state.lock().control_connects == 2 && client.connected.is_set());
    let _ = relay.control().send(2, b"x");
    wait_until("third connection", || relay.state.lock().control_connects == 3 && client.connected.is_set());
    stop(&client);
    let lost: Vec<_> = log.lock().iter().filter(|line| line.contains("lost")).cloned().collect();
    let text = |name| format!("control connection lost ({name}); reconnecting");
    assert_eq!(lost, [text("MessageTooLarge"), text("ConnectionError")]);
}

#[test]
fn streams_over_the_limit_are_not_opened() {
    let served = served();
    let (client, _) = served.client_with(|options| options.max_streams = 1);
    client.start().unwrap();
    wait_until("connection", || client.connected.is_set());
    let relay = &served.setup.relay;
    let first = relay.open_stream();
    let before = relay.state.lock().upgrade_requests;
    relay.control().send_text(&json!({"type": "open", "stream": "0".repeat(32)}).to_string());
    relay.control().send_text(r#"{"type":"ping"}"#);
    wait_until("pong", || !relay.state.lock().control_messages.is_empty());
    assert_eq!(relay.state.lock().upgrade_requests, before);
    first.close(1000);
    wait_until("end", || first.recv().is_err());
    wait_until("free slot", || {
        relay.control().send_text(&json!({"type": "open", "stream": "0".repeat(32)}).to_string());
        relay.state.lock().upgrade_requests > before
    });
    stop(&client);
}

#[test]
fn a_stop_ends_waiting_connections_at_once() {
    let served = served();
    let (client, _) = served.started();
    let stream = served.setup.relay.open_stream();
    wait_until("stream", || client.streams_opened() == 1);
    let start = Instant::now();
    stop(&client);
    assert!(start.elapsed() < Duration::from_secs(2));
    while stream.recv().is_ok_and(|message| message.0 != 8) {}
    assert!(!client.connected.is_set());
}

#[test]
fn a_renewal_reloads_the_page_and_keeps_open_connections() {
    let served = served();
    let (client, log) = {
        let info = served.setup.store.certificate(&served.setup.config.name).unwrap().unwrap();
        served.client_with(|options| options.clock = Clock::new(move || info.renew_at() + 1.0))
    };
    let old = served.leaf();
    let (connected, _) = served.started();
    let mut held = served.setup.relay.phone(&served.setup.config.name);
    let next = client.renew_if_due();
    assert_eq!(next, 60.0, "the replaced clock is past the new renewal time too");
    let new = served.leaf();
    assert_ne!(old, new);
    assert_eq!(served.ask(4), (4, new));
    held.write_all(b"ab\n").unwrap();
    let mut answer = Vec::new();
    held.read_to_end(&mut answer).unwrap();
    assert_eq!((answer.as_slice(), held.conn.peer_certificates().unwrap()[0].to_vec()), (&b"pp"[..], old));
    stop(&connected);
    let name = &served.setup.config.name;
    let until = rfc3339(client.certificate().unwrap().not_after);
    assert_eq!(*log.lock(), [format!("renewed the certificate for {name}; valid until {until}")]);
}

#[test]
fn a_failed_renewal_waits_longer_each_time_and_keeps_the_certificate() {
    let served = served();
    let info = served.setup.store.certificate(&served.setup.config.name).unwrap().unwrap();
    // Not due: at least a minute and at most six hours.
    let (client, _) = served.client_with(|_| {});
    assert_eq!(client.renew_if_due(), 6.0 * 3600.0);
    let (client, _) = served.client_with(|options| options.clock = Clock::new(move || info.renew_at() - 5.0));
    assert_eq!(client.renew_if_due(), 60.0);
    let (client, log) =
        served.client_with(|options| options.clock = Clock::new(move || info.renew_at() + DAY));
    let old = served.setup.store.read_tls().unwrap();
    let state = &served.setup.relay.state;
    state.lock().certificate_errors = vec![(503, "issuance_paused", Some(7200)), (502, "acme_failed", None)];
    assert_eq!(client.renew_if_due(), 7200.0);
    assert_eq!(served.setup.store.read_tls().unwrap(), old);
    let text = "the relay cannot issue certificates now; try again in about 2 hours";
    assert_eq!(client.status()["renewal_error"], text);
    assert_eq!(log.lock()[0], format!("certificate renewal failed ({text}); next try in about 2 hours"));
    assert_eq!(client.renew_if_due(), 600.0);
    client.renew_if_due();
    assert!(!client.status().contains_key("renewal_error"));
    // No certificate, or an expired one: at once.
    let expired = CertificateInfo { not_before: now() - 91 * 86400, not_after: now() - 86400 };
    for certificate in [None, Some(expired)] {
        let client = RelayClient::new(
            served.setup.relay.endpoint(),
            served.setup.config.clone(),
            served.setup.store.clone(),
            served.page.port(),
            Box::new(|_| Err(std::io::ErrorKind::NotFound.into())),
            certificate,
            ClientOptions { log: Box::new(|_| {}), moved: vec!["moved".into()], ..Default::default() },
        );
        assert_eq!(client.renew_if_due(), 300.0);
        assert_eq!(client.status()["renewal_error"], "FileNotFoundError");
        assert_eq!(client.status()["moved"], json!(["moved"]));
    }
}

#[test]
fn errors_name_the_failure_and_not_the_secret() {
    let setup = setup();
    setup.relay.state.lock().certificate_errors = vec![(401, "unauthorized", None)];
    let error = request_certificate(&setup.relay.endpoint(), &setup.config).unwrap_err();
    assert!(error.to_string().contains("relay disable --forget"));
    assert_eq!((error.status, error.code), (Some(401), Some("unauthorized")));
    let endpoint = Endpoint {
        connect_host: Some("127.0.0.1".into()),
        ..Endpoint::parse("https://relay.akdbx.link:1").unwrap()
    };
    let error = register(&endpoint).unwrap_err();
    assert!(error.unreachable);
    assert_eq!(
        error.to_string(),
        "could not reach the relay at https://relay.akdbx.link:1 (ConnectionRefusedError)"
    );
    // Another authority than the ones that this computer trusts.
    let endpoint = Endpoint { tls: None, ..setup.relay.endpoint() };
    assert!(register(&endpoint).unwrap_err().to_string().ends_with("(SSLCertVerificationError)"));
}
