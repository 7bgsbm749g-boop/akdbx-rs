//! The broker's own client with the relay: from the registration to a page, and after a restart of the relay.

#![cfg(unix)]

#[path = "support/program.rs"]
#[allow(dead_code, reason = "each test program uses a part")]
mod program;
mod support;

use akdbx::local_https::{Connection, ConnectionHandler, bind_local_page};
use akdbx::relay::{ClientOptions, Endpoint, Patience, RelayClient, RelayStore, broker_info, enable};
use program::{HOST, Program, connect, exchange, free_port, wait_until};
use rustix::process::Signal;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;
use support::{Acme, Cloudflare};

/// Answers each connection with the line that it sent, many times.
struct Page;

const REPEATS: usize = 20_000;

impl ConnectionHandler for Page {
    fn handle(&self, connection: &mut dyn Connection) {
        let mut line = Vec::new();
        let mut byte = [0];
        while connection.read(&mut byte).is_ok_and(|count| count == 1) && byte != *b"\n" {
            line.push(byte[0]);
        }
        let _ = connection.write_all(&line.repeat(REPEATS));
    }
}

#[test]
fn a_broker_registers_serves_a_page_and_comes_back_after_a_restart() {
    let dns = Cloudflare::start();
    let acme = Acme::start(&dns);
    let directory = acme.url("directory");
    // All pages of the test come from one address at one time.
    let mut settings = vec![("ACME_DIRECTORY", directory.as_str()), ("MAX_HANDSHAKES_PER_IP", "64")];
    let of_dns = dns.settings();
    settings.extend(of_dns.iter().map(|(name, value)| (*name, value.as_str())));
    let private = PermissionsExt::from_mode(0o700);
    let folder = tempfile::Builder::new().permissions(private).tempdir().unwrap();
    let port = free_port();
    let relay = Program::start(folder.path(), port, &settings);
    wait_until("the relay's own certificate", || relay.log().contains("installed a control certificate"));

    // The registration and the certificate.
    let tls = acme.authority.client();
    let make = |url: &str| {
        let (tls, connect_host) = (Some(tls.clone()), Some("127.0.0.1".to_owned()));
        Ok(Endpoint { tls, connect_host, ..Endpoint::parse(url)? })
    };
    let endpoint = make(&format!("https://{HOST}:{port}")).unwrap();
    let store = RelayStore::new(&folder.path().canonicalize().unwrap().join("broker"));
    let enabled = enable(&store, &endpoint, &make, Patience::default(), &mut None).unwrap();
    let config = enabled.config;
    assert_eq!(
        (config.public_port, config.name.as_str()),
        (port, &*format!("{}.akdbx.link", config.broker_id))
    );
    assert_eq!(dns.counts(), [0, 2, 2]);
    let info = broker_info(&endpoint, &config, Duration::from_secs(10)).unwrap();
    assert_eq!((info.public_port, info.relay_url), (port, Some(endpoint.url.clone())));

    // The page.
    let tls_file = store.tls_path();
    let mut page =
        bind_local_page(&config.origin(), Some(&tls_file), Some(&tls_file), Some(free_port().into()))
            .unwrap();
    page.start(Arc::new(Page)).unwrap();
    let certificate = store.certificate(&config.name).unwrap();
    let options = ClientOptions { log: Box::new(|_| {}), jitter: Box::new(|| 0.0), ..Default::default() };
    let client = RelayClient::new(
        endpoint,
        config.clone(),
        store,
        page.port(),
        Box::new(|_| Ok(())),
        certificate,
        options,
    );
    client.start().unwrap();
    let ask = |line: &str| {
        let answer = exchange(connect(port, &config.name, tls.clone()), format!("{line}\n").as_bytes());
        assert!(answer.unwrap() == line.repeat(REPEATS).as_bytes());
    };
    wait_until("the control channel", || client.connected.is_set());
    ask("first");
    std::thread::scope(|scope| {
        for number in 0..10 {
            scope.spawn(move || ask(&format!("page {number}")));
        }
    });
    assert_eq!(client.streams_opened(), 11);

    // A restart uses the same state, and the broker comes back by itself.
    let (status, first_log) = relay.stop(Signal::TERM);
    assert!(status.success(), "{first_log}");
    wait_until("the end of the control channel", || !client.connected.is_set());
    let relay = Program::start(folder.path(), port, &settings);
    wait_until("the new control channel", || client.connected.is_set());
    ask("after the restart");
    assert_eq!(dns.counts(), [0, 2, 2]);
    client.stop(Duration::from_secs(5));
    let (status, second_log) = relay.stop(Signal::TERM);
    assert!(status.success(), "{second_log}");

    // The log has no secret, no certificate, no name of a broker and no address of a client.
    let key = std::fs::read_to_string(&tls_file).unwrap();
    let secret = std::fs::read_to_string(folder.path().join("broker/relay.json")).unwrap();
    let secret = secret.split('"').find(|text| text.len() == 43).unwrap();
    let certificate = key.split("-----BEGIN CERTIFICATE-----\n").nth(1).unwrap().lines().next().unwrap();
    for log in [first_log, second_log] {
        for private in [secret, certificate, &config.broker_id, support::TOKEN] {
            assert!(!log.contains(private), "{log}");
        }
        assert!(log.lines().all(|line| !line.contains("127.0.0.1:")), "{log}");
    }
}
