//! The control API.

use super::*;
use tokio::net::TcpListener;

#[tokio::test]
async fn the_health_check_shows_the_state() {
    let bench = Bench::start(&[]).await;
    let reply = bench.api("GET", "/api/v1/health", &[], "").await;
    assert_eq!(reply.status, 200);
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(
        reply.body,
        json!({"status": "ok", "protocol": 1, "version": version, "registrations": "open"})
    );
    assert_eq!(reply.headers["cache-control"], "no-store");
}

#[tokio::test]
async fn a_registration_gives_a_name_and_keeps_only_the_hash_of_the_secret() {
    let bench = Bench::start(&[("ADVERTISED_PORT", "8443")]).await;
    let reply = bench.api("POST", "/api/v1/register", &[], r#"{"protocol": 1}"#).await;
    assert_eq!(reply.status, 201);
    let text = |name: &str| reply.body[name].as_str().unwrap();
    assert_eq!(text("name"), format!("{}.akdbx.link", text("broker_id")));
    assert_eq!((&reply.body["protocol"], &reply.body["public_port"]), (&json!(1), &json!(8443)));
    let secret = text("secret").to_owned();
    assert_eq!(secret.len(), 43);
    let folder = bench.stop().await;
    for file in std::fs::read_dir(folder.path()).unwrap() {
        let data = std::fs::read(file.unwrap().path()).unwrap();
        assert!(!data.windows(43).any(|part| part == secret.as_bytes()));
    }
}

#[tokio::test]
async fn bad_registrations_are_refused() {
    let bench = Bench::start(&[]).await;
    let long = json!({"protocol": 1, "client": "x".repeat(65)}).to_string();
    let bodies = [
        (r#"{"protocol": 2}"#, (400, "unsupported_protocol")),
        ("{}", (400, "unsupported_protocol")),
        ("", (400, "unsupported_protocol")),
        (r#"{"protocol": 1, "client": 5}"#, (400, "bad_request")),
        (&long, (400, "bad_request")),
        ("[1, 2]", (400, "bad_request")),
        ("{nope", (400, "bad_request")),
        (&"x".repeat(5000), (413, "body_too_large")),
    ];
    for (body, expected) in bodies {
        let reply = bench.api("POST", "/api/v1/register", &[], body).await;
        assert_eq!(reply.error(), expected);
    }
    let twice = ["Authorization: Bearer a", "authorization: Bearer b"];
    let reply = bench.api("POST", "/api/v1/register", &twice, r#"{"protocol": 1}"#).await;
    assert_eq!(reply.status, 400);
}

#[tokio::test]
async fn a_chunked_body_is_read() {
    let bench = Bench::start(&[]).await;
    let body = "f\r\n{\"protocol\": 1}\r\n0\r\n\r\n";
    let reply = bench.api("POST", "/api/v1/register", &["Transfer-Encoding: chunked"], body).await;
    assert_eq!(reply.status, 201, "{}", reply.body);
}

#[tokio::test]
async fn unknown_routes_and_methods_are_refused() {
    let bench = Bench::start(&[]).await;
    assert_eq!(bench.api("GET", "/nope", &[], "").await.status, 404);
    for (method, path) in [("GET", "register"), ("POST", "connect"), ("POST", "broker")] {
        let reply = bench.api(method, &format!("/api/v1/{path}"), &[], "").await;
        assert_eq!(reply.error(), (405, "method_not_allowed"));
    }
}

#[tokio::test]
async fn bad_request_heads_are_refused() {
    let bench = Bench::start(&[]).await;
    let long = format!("GET /api/v1/health HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(20000));
    for (head, status) in [(long.as_str(), 431), ("NONSENSE\r\n\r\n", 400)] {
        let mut stream = bench.control().await.unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        let reply = String::from_utf8(read_all(&mut stream).await).unwrap();
        assert_eq!(Reply::read(&reply).status, status);
    }
}

#[tokio::test]
async fn registrations_are_limited_by_the_address_of_the_connection() {
    let bench = Bench::start(&[("REGISTRATIONS_PER_IP_DAY", "2")]).await;
    bench.register().await;
    let body = r#"{"protocol": 1}"#;
    // No proxy is trusted, so a header does not change the address.
    let register = async |header| bench.api("POST", "/api/v1/register", &[header], body).await;
    assert_eq!(register("CF-Connecting-IP: 198.51.100.1").await.status, 201);
    for header in ["CF-Connecting-IP: 198.51.100.2", "X-Forwarded-For: 198.51.100.3"] {
        let reply = register(header).await;
        assert_eq!(reply.error(), (429, "rate_limited"));
        let wait = reply.body["retry_after"].as_i64().unwrap();
        assert!(wait > 0 && reply.headers["retry-after"] == wait.to_string());
    }
}

#[tokio::test]
async fn a_used_budget_stops_registrations_but_not_certificates() {
    let settings = [("CERT_BUDGET", "2"), ("CERT_HARD_LIMIT", "3")];
    let bench = Bench::with(Some(Arc::new(FakeIssuer::new())), &settings).await;
    let brokers = [bench.register().await, bench.register().await];
    // Two registrations without a certificate hold the budget already.
    let register = async || bench.api("POST", "/api/v1/register", &[], r#"{"protocol": 1}"#).await;
    let reply = register().await;
    assert_eq!(reply.error(), (503, "registrations_paused"));
    let wait = reply.body["retry_after"].as_i64().unwrap();
    assert!(wait >= 60 && reply.headers["retry-after"] == wait.to_string());
    let health = bench.api("GET", "/api/v1/health", &[], "").await;
    assert_eq!(health.body["registrations"], "paused");
    // Both can get their first certificate, and renew it.
    for broker in [&brokers[0], &brokers[1], &brokers[0]] {
        let reply = bench.certificate(broker).await;
        assert_eq!(reply.status, 200, "{}", reply.body);
        assert!(reply.body["certificate"].as_str().unwrap().starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(reply.body["not_after"].as_str().unwrap().ends_with('Z'));
    }
    assert_eq!(register().await.status, 503);
}

#[tokio::test]
async fn a_first_certificate_waits_at_the_hard_limit() {
    let issuer = Arc::new(FakeIssuer::new());
    let bench = Bench::with(Some(issuer.clone()), &[("CERT_BUDGET", "1"), ("CERT_HARD_LIMIT", "1")]).await;
    let broker = bench.register().await;
    let store = &bench.relay().store;
    store.add_broker("zzzzzzzzzzzz", "h", "t").unwrap();
    store.record_certificate("zzzzzzzzzzzz", 0.0).unwrap();
    let reply = bench.certificate(&broker).await;
    assert_eq!(reply.error(), (503, "issuance_paused"));
    assert!(reply.body["retry_after"].as_i64().unwrap() > 0 && issuer.names().is_empty());
}

#[tokio::test]
async fn the_hard_limit_counts_running_orders() {
    let issuer = Arc::new(FakeIssuer::new());
    *issuer.delay.lock() = millis(300);
    let bench = Bench::with(Some(issuer), &[("CERT_BUDGET", "1"), ("CERT_HARD_LIMIT", "1")]).await;
    let first = bench.register().await;
    let id = "bbbbbbbbbbbb";
    let second = Registered { name: format!("{id}.akdbx.link"), id: id.into(), secret: "b".repeat(43) };
    let hash = crate::names::hash_secret(&second.secret);
    bench.relay().store.add_broker(&second.id, &hash, "").unwrap();
    let (first, second) = tokio::join!(bench.certificate(&first), bench.certificate(&second));
    let mut statuses = [first.status, second.status];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 503]);
}

#[tokio::test]
async fn certificates_of_one_broker_are_limited() {
    let issuer = Arc::new(FakeIssuer::new());
    let bench = Bench::with(Some(issuer.clone()), &[("CERTS_PER_BROKER_WEEK", "2")]).await;
    let broker = bench.register().await;
    for expected in [200, 200, 429] {
        assert_eq!(bench.certificate(&broker).await.status, expected);
    }
    assert_eq!(issuer.names().len(), 2);
}

#[tokio::test]
async fn requests_without_a_good_secret_are_refused() {
    let bench = Bench::with(Some(Arc::new(FakeIssuer::new())), &[]).await;
    bench.register().await;
    let mut wrong: Vec<String> =
        ["Bearer", "Basic abc", "Bearer a b c"].map(|value| format!("Authorization: {value}")).into();
    wrong.push(format!("Authorization: Bearer {}", "w".repeat(43)));
    wrong.push(format!("Authorization: Bearer {}", "é".repeat(43)));
    wrong.push("X: y".into());
    for header in &wrong {
        let reply = bench.api("POST", "/api/v1/certificate", &[header], r#"{"csr": "x"}"#).await;
        assert_eq!(reply.error(), (401, "unauthorized"), "{header}");
        for path in ["broker", "connect"] {
            let reply = bench.api("GET", &format!("/api/v1/{path}"), &[header], "").await;
            assert_eq!(reply.error(), (401, "unauthorized"), "{header}");
        }
    }
}

#[tokio::test]
async fn a_bad_signing_request_is_refused() {
    let issuer = Arc::new(FakeIssuer::new());
    let bench = Bench::with(Some(issuer.clone()), &[]).await;
    let broker = bench.register().await;
    for csr in [json!("junk"), json!(request("bbbbbbbbbbbb.akdbx.link")), Value::Null] {
        let body = json!({ "csr": csr }).to_string();
        let reply = bench.api("POST", "/api/v1/certificate", &[&broker.authorization()], &body).await;
        assert_eq!(reply.error(), (400, "bad_csr"));
    }
    assert!(issuer.names().is_empty());
}

#[tokio::test]
async fn failures_of_the_certificate_authority_are_told() {
    let issuer = Arc::new(FakeIssuer::new());
    let bench = Bench::with(Some(issuer.clone()), &[("CERTS_PER_BROKER_WEEK", "1")]).await;
    let broker = bench.register().await;
    *issuer.fail.lock() = Some(IssueError::Failed("boom".into()));
    assert_eq!(bench.certificate(&broker).await.error(), (502, "acme_failed"));
    *issuer.fail.lock() = Some(IssueError::RateLimited(1800));
    let reply = bench.certificate(&broker).await;
    assert_eq!((reply.error(), &reply.body["retry_after"]), ((503, "issuance_paused"), &json!(1800)));
    // Failed orders do not count.
    *issuer.fail.lock() = None;
    assert_eq!(bench.certificate(&broker).await.status, 200);
}

#[tokio::test]
async fn without_an_issuer_there_are_no_certificates() {
    let bench = Bench::start(&[]).await;
    let broker = bench.register().await;
    assert_eq!(bench.certificate(&broker).await.error(), (503, "issuance_paused"));
}

#[tokio::test]
async fn one_deadline_covers_the_wait_and_the_order() {
    let issuer = Arc::new(FakeIssuer::new());
    *issuer.delay.lock() = Duration::from_secs(5);
    let settings = [("MAX_CONCURRENT_ISSUANCE", "1")];
    let bench =
        Bench::tuned(Some(issuer.clone()), &settings, |config| config.certificate_deadline = 1.0).await;
    let brokers = [bench.register().await, bench.register().await];
    let started = Instant::now();
    let second = async {
        wait_until("the first order", || !issuer.names().is_empty()).await;
        bench.certificate(&brokers[1]).await
    };
    let (first, second) = tokio::join!(bench.certificate(&brokers[0]), second);
    assert_eq!(second.error(), (503, "issuance_paused"));
    assert_eq!(first.error(), (502, "acme_failed"));
    assert!(started.elapsed() < millis(2500));
    let limit = issuer.calls.lock()[0].1;
    assert!(limit > millis(900) && limit <= millis(1000), "{limit:?}");
}

#[tokio::test]
async fn a_broker_learns_the_port_and_the_address_of_the_relay() {
    for (port, url) in [("8443", "https://relay.akdbx.link:8443"), ("443", "https://relay.akdbx.link")] {
        let bench = Bench::start(&[("ADVERTISED_PORT", port)]).await;
        let broker = bench.register().await;
        let reply = bench.api("GET", "/api/v1/broker", &[&broker.authorization()], "").await;
        assert_eq!(reply.status, 200);
        let port: u16 = port.parse().unwrap();
        let expected = json!({"protocol": 1, "name": broker.name, "public_port": port, "relay_url": url});
        assert_eq!(reply.body, expected);
    }
}

#[tokio::test]
async fn websocket_routes_need_an_upgrade_and_a_known_stream() {
    let bench = Bench::start(&[]).await;
    let header = &bench.register().await.authorization();
    let none = "0".repeat(32);
    for (path, expected) in [
        ("connect", (400, "websocket_required")),
        (&format!("stream/{none}"), (404, "unknown_stream")),
        ("stream/../../x", (404, "unknown_stream")),
    ] {
        assert_eq!(bench.api("GET", &format!("/api/v1/{path}"), &[header], "").await.error(), expected);
    }
    let headers = [header, UPGRADE.trim_end(), "X: \x01"];
    let reply = bench.api("GET", "/api/v1/connect", &headers, "").await;
    assert_eq!(reply.error(), (500, "internal_error"));
}

#[tokio::test]
async fn the_plain_port_answers_only_the_health_check() {
    let bench = Bench::start(&[]).await;
    let header = &bench.register().await.authorization();
    let plain = async |method, path: &str| {
        let stream = TcpStream::connect(bench.running.health.unwrap()).await.unwrap();
        exchange(stream, method, &format!("/api/v1/{path}"), &[header], "").await.status
    };
    assert_eq!(plain("GET", "health").await, 200);
    let stream = format!("stream/{}", "0".repeat(32));
    for (method, path) in
        [("POST", "register"), ("POST", "certificate"), ("GET", "connect"), ("GET", &stream)]
    {
        assert_eq!(plain(method, path).await, 404);
    }
}

#[tokio::test]
async fn the_plain_port_can_be_off() {
    let bench = Bench::start(&[("HEALTH_HOST", "")]).await;
    assert_eq!(bench.running.health, None);
    assert_eq!(bench.api("GET", "/api/v1/health", &[], "").await.status, 200);
}

#[tokio::test]
async fn another_listener_serves_the_same() {
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let bench = Bench::start(&[("PUBLIC_EXTRA_LISTEN", &free.to_string())]).await;
    let tcp = TcpStream::connect(free).await.unwrap();
    let name = ServerName::try_from(HOST).unwrap();
    let stream = TlsConnector::from(CONTROL.client()).connect(name, tcp).await.unwrap();
    assert_eq!(exchange(stream, "GET", "/api/v1/health", &[], "").await.status, 200);
    bench.stop().await;
}
