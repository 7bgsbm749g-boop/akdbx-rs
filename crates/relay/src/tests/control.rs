//! The control channel, and the limits and the TLS of the control host name.

use super::*;

#[tokio::test]
async fn silence_ends_a_control_channel() {
    let bench = Bench::start(&[("CONTROL_PING_INTERVAL", "0.1"), ("CONTROL_PONG_TIMEOUT", "0.4")]).await;
    let broker = bench.register().await;
    let mut channel = bench.channel(&broker).await;
    for _ in 0..2 {
        assert_eq!(channel.frame().await, (1, br#"{"type":"ping"}"#.to_vec()));
        channel.text(r#"{"type":"pong"}"#).await;
    }
    assert_eq!(channel.closed().await, (4001, "pong timeout".into()));
    wait_until("the channel to go", || bench.relay().channel_number(&broker.id).is_none()).await;
}

#[tokio::test]
async fn a_channel_that_answers_stays() {
    let bench = Bench::start(&[("CONTROL_PING_INTERVAL", "0.1"), ("CONTROL_PONG_TIMEOUT", "0.3")]).await;
    let mut channel = bench.channel(&bench.register().await).await;
    for _ in 0..10 {
        assert_eq!(channel.frame().await.0, 1);
        channel.text(r#"{"type":"pong"}"#).await;
    }
}

#[tokio::test]
async fn a_new_control_channel_replaces_the_old_one() {
    let bench = Bench::start(&[]).await;
    let broker = bench.register().await;
    let mut first = bench.channel(&broker).await;
    let mut second = bench.channel(&broker).await;
    assert_eq!(first.closed().await, (4000, "replaced by a new control connection".into()));
    first.close(4000).await;
    second.text(r#"{"type":"ping"}"#).await;
    assert_eq!(second.frame().await, (1, br#"{"type":"pong"}"#.to_vec()));
    wait_until("the end of the first", || bench.relay().counts()[1] == 1).await;
    assert!(bench.relay().channel_number(&broker.id).is_some());
}

#[tokio::test]
async fn wrong_messages_close_the_control_channel() {
    let bench = Bench::start(&[]).await;
    let broker = bench.register().await;
    let mut channel = bench.channel(&broker).await;
    // Messages that this version does not know are left alone.
    for text in [r#"{"type":"later"}"#, "[]", "5", r#"{"type":7}"#] {
        channel.text(text).await;
    }
    channel.binary(&[0, 1]).await;
    let reason = "binary frames are not allowed on the control channel";
    assert_eq!(channel.closed().await, (1003, reason.into()));
    let mut channel = bench.channel(&broker).await;
    channel.text("{").await;
    assert_eq!(channel.closed().await, (1007, "invalid JSON".into()));
}

#[tokio::test]
async fn a_stop_tells_the_brokers() {
    let bench = Bench::start(&[]).await;
    let mut channel = bench.channel(&bench.register().await).await;
    let started = Instant::now();
    let closed = async {
        let closed = channel.closed().await;
        channel.close(1001).await;
        drop(channel);
        closed
    };
    let (_, closed) = tokio::join!(bench.stop(), closed);
    assert_eq!(closed, (1001, "relay shutting down".into()));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn a_stop_does_not_wait_for_a_silent_broker() {
    let bench = Bench::start(&[]).await;
    let _channel = bench.channel(&bench.register().await).await;
    let started = Instant::now();
    bench.stop().await;
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn control_connections_are_limited_per_address() {
    let bench = Bench::start(&[("MAX_CONTROL_CONNECTIONS_PER_IP", "2")]).await;
    let held = [bench.control().await.unwrap(), bench.control().await.unwrap()];
    wait_until("two connections", || bench.relay().counts()[1] == 2).await;
    assert!(bench.control().await.is_err());
    drop(held);
    wait_until("no connection", || bench.relay().counts() == [0; 5]).await;
}

#[tokio::test]
async fn only_the_control_name_reaches_the_tls_of_the_relay() {
    let bench = Bench::start(&[]).await;
    for name in ["abcdefghijkl.akdbx.link", "relay.akdbx.link.evil.com", "akdbx.link"] {
        assert!(is_dropped(bench.phone(name).await).await);
    }
}

#[tokio::test]
async fn without_a_certificate_the_control_name_is_closed() {
    let folder = Arc::new(tempfile::tempdir().unwrap());
    let config = configure(folder.path(), true, &[]);
    let bench = Bench::run(folder, config, Box::new(wall_clock), CHECKS, |_, _| None).await.unwrap();
    assert!(is_dropped(bench.phone(HOST).await).await);
}

#[tokio::test]
async fn the_certificate_of_the_operator_must_name_the_control_host() {
    let folder = Arc::new(tempfile::tempdir().unwrap());
    let config = configure(folder.path(), false, &[]);
    let (chain, key) = config.control_tls_files();
    let pair = CONTROL.pair("other.akdbx.link", 30);
    std::fs::write(chain, pair.0).unwrap();
    std::fs::write(key, pair.1).unwrap();
    let started = Bench::run(folder, config, Box::new(wall_clock), CHECKS, |_, _| None).await;
    let Err(StartError::Certificate(error)) = started else { panic!("the relay started") };
    assert_eq!(
        error,
        "cannot use the control certificate: the control certificate does not name relay.akdbx.link"
    );
}

#[tokio::test]
async fn a_handshake_takes_one_round_trip_with_every_first_choice() {
    use rustls::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
    use rustls::{HandshakeKind, NamedGroup};
    let bench = Bench::start(&[]).await;
    for (groups, expected) in [
        (vec![X25519, SECP256R1, SECP384R1], NamedGroup::X25519),
        (vec![SECP256R1, SECP384R1, X25519], NamedGroup::secp256r1),
        (vec![SECP384R1, X25519, SECP256R1], NamedGroup::secp384r1),
        (vec![SECP384R1], NamedGroup::secp384r1),
    ] {
        #[allow(deprecated)] // The replacement needs another cryptography library.
        let mut provider = rustls::crypto::ring::default_provider();
        provider.kx_groups = groups;
        let config = CONTROL.client_with(provider);
        let name = ServerName::try_from(HOST).unwrap();
        for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
            let connector = TlsConnector::from(config.clone());
            let mut stream = connector.connect(name.clone(), bench.tcp().await).await.unwrap();
            let state = stream.get_ref().1;
            assert_eq!(state.handshake_kind(), Some(kind), "{expected:?}");
            assert_eq!(state.negotiated_key_exchange_group().map(|group| group.name()), Some(expected));
            // The answer brings the session tickets.
            stream.write_all(b"GET /api/v1/health HTTP/1.1\r\n\r\n").await.unwrap();
            read_head(&mut stream).await;
        }
    }
}
