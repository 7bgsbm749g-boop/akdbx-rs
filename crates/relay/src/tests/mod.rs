//! Tests of the whole relay in this program, over real connections on the loopback address.

mod api;
mod certificates;
mod control;
mod streams;
#[path = "../../tests/support/mod.rs"]
mod support;

use crate::config::{Config, tests::environment};
use crate::control_tls::{CHECKS, Checks};
use crate::csr::tests::request;
use crate::hello::tests::client_hello;
use crate::issuer::{Issue, IssueError, Pending};
use crate::relay::{Relay, Running, StartError};
use crate::store::{Clock, Store, wall_clock};
use crate::websocket::tests::frame;
use parking_lot::Mutex;
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use support::Authority;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const HOST: &str = "relay.akdbx.link";
/// Nothing in the tests takes this long unless it is stuck.
const LONG: Duration = Duration::from_secs(10);

/// Signs the relay's own certificate in the tests.
static CONTROL: LazyLock<Authority> = LazyLock::new(Authority::new);

fn millis(count: u64) -> Duration {
    Duration::from_millis(count)
}

async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < LONG, "still waiting: {what}");
        sleep(millis(5)).await;
    }
}

/// Signs requests with a local authority.
struct FakeIssuer {
    authority: Authority,
    /// The names that were asked, with the time to the deadline.
    calls: Mutex<Vec<(String, Duration)>>,
    fail: Mutex<Option<IssueError>>,
    delay: Mutex<Duration>,
    days: u64,
    /// What `cleanup` answers.
    recheck_after: Option<Duration>,
    rechecks: Mutex<usize>,
}

impl FakeIssuer {
    fn new() -> Self {
        FakeIssuer {
            authority: Authority::new(),
            calls: Mutex::default(),
            fail: Mutex::default(),
            delay: Mutex::default(),
            days: 90,
            recheck_after: None,
            rechecks: Mutex::default(),
        }
    }

    fn names(&self) -> Vec<String> {
        self.calls.lock().iter().map(|(name, _)| name.clone()).collect()
    }
}

impl Issue for FakeIssuer {
    fn issue<'a>(
        &'a self,
        name: &'a str,
        csr: &'a [u8],
        deadline: Instant,
    ) -> Pending<'a, Result<String, IssueError>> {
        Box::pin(async move {
            self.calls.lock().push((name.to_owned(), deadline - Instant::now()));
            let delay = *self.delay.lock();
            sleep(delay).await;
            if let Some(error) = self.fail.lock().clone() {
                return Err(error);
            }
            Ok(self.authority.sign(csr, self.days))
        })
    }

    fn cleanup(&self) -> Pending<'_, Option<Duration>> {
        Box::pin(async { self.recheck_after })
    }

    fn recheck(&self) -> Pending<'_, ()> {
        Box::pin(async { *self.rechecks.lock() += 1 })
    }
}

/// A running relay with its state in a temporary folder.
struct Bench {
    running: Running,
    folder: Arc<tempfile::TempDir>,
}

fn configure(folder: &Path, managed: bool, settings: &[(&str, &str)]) -> Config {
    let path = |name: &str| folder.join(name).to_str().unwrap().to_owned();
    let (chain, key) = (path("operator-chain.pem"), path("operator-key.pem"));
    let (state, account) = (path("relay.sqlite3"), path("acme-account.pem"));
    let mut all = vec![
        ("PUBLIC_HOSTS", "127.0.0.1"),
        ("PUBLIC_PORT", "0"),
        ("HEALTH_PORT", "0"),
        ("STATE_PATH", &state),
        ("ACME_ACCOUNT_KEY_FILE", &account),
        ("DNS_PROPAGATION_SECONDS", "0"),
    ];
    if !managed {
        let pair = CONTROL.pair(HOST, 30);
        std::fs::write(&chain, pair.0).unwrap();
        std::fs::write(&key, pair.1).unwrap();
        all.extend([("CONTROL_CERT_FILE", chain.as_str()), ("CONTROL_KEY_FILE", key.as_str())]);
    }
    all.extend_from_slice(settings);
    Config::from_env(&environment(&all)).unwrap()
}

impl Bench {
    async fn start(settings: &[(&str, &str)]) -> Self {
        Self::with(None, settings).await
    }

    async fn with(issuer: Option<Arc<FakeIssuer>>, settings: &[(&str, &str)]) -> Self {
        Self::tuned(issuer, settings, |_| {}).await
    }

    /// With values that the settings do not allow, for tests that take less time.
    async fn tuned(
        issuer: Option<Arc<FakeIssuer>>,
        settings: &[(&str, &str)],
        tune: impl FnOnce(&mut Config),
    ) -> Self {
        let folder = Arc::new(tempfile::tempdir().unwrap());
        let mut config = configure(folder.path(), false, settings);
        tune(&mut config);
        let issuer = issuer.map(|issuer| issuer as Arc<dyn Issue>);
        Self::run(folder, config, Box::new(wall_clock), CHECKS, |_, _| issuer).await.unwrap()
    }

    async fn run(
        folder: Arc<tempfile::TempDir>,
        config: Config,
        clock: Clock,
        checks: Checks,
        issuer: impl FnOnce(Arc<Config>, Arc<Store>) -> Option<Arc<dyn Issue>>,
    ) -> Result<Self, StartError> {
        let store = Arc::new(Store::open(&config.state_path, clock).unwrap());
        let config = Arc::new(config);
        let issuer = issuer(config.clone(), store.clone());
        let mut relay = Relay::new(config, store, issuer);
        relay.checks = checks;
        Ok(Bench { running: Running::start(relay).await?, folder })
    }

    fn relay(&self) -> &Arc<Relay> {
        &self.running.relay
    }

    async fn tcp(&self) -> TcpStream {
        TcpStream::connect(self.running.public).await.unwrap()
    }

    /// A TLS connection to the control host name.
    async fn control(&self) -> std::io::Result<TlsStream<TcpStream>> {
        self.tls(&CONTROL, HOST).await
    }

    async fn tls(&self, authority: &Authority, name: &str) -> std::io::Result<TlsStream<TcpStream>> {
        let name = ServerName::try_from(name.to_owned()).unwrap();
        TlsConnector::from(authority.client()).connect(name, self.tcp().await).await
    }

    async fn api(&self, method: &str, path: &str, headers: &[&str], body: &str) -> Reply {
        exchange(self.control().await.unwrap(), method, path, headers, body).await
    }

    async fn register(&self) -> Registered {
        let reply = self.api("POST", "/api/v1/register", &[], r#"{"protocol": 1}"#).await;
        assert_eq!(reply.status, 201, "{}", reply.body);
        let text = |name: &str| reply.body[name].as_str().unwrap().to_owned();
        Registered { name: text("name"), id: text("broker_id"), secret: text("secret") }
    }

    async fn certificate(&self, broker: &Registered) -> Reply {
        let body = json!({ "csr": request(&broker.name) }).to_string();
        self.api("POST", "/api/v1/certificate", &[&broker.authorization()], &body).await
    }

    async fn websocket(&self, broker: &Registered, path: &str) -> Peer<TlsStream<TcpStream>> {
        let mut stream = self.control().await.unwrap();
        let head =
            format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\n{}\r\n{UPGRADE}\r\n", broker.authorization());
        stream.write_all(head.as_bytes()).await.unwrap();
        let head = read_head(&mut stream).await;
        assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
        Peer(stream)
    }

    /// The control channel of the broker, when the relay knows it.
    async fn channel(&self, broker: &Registered) -> Peer<TlsStream<TcpStream>> {
        let before = self.relay().channel_number(&broker.id);
        let channel = self.websocket(broker, "/api/v1/connect").await;
        wait_until("a channel", || self.relay().channel_number(&broker.id) != before).await;
        channel
    }

    /// A phone that has sent its ClientHello for the name.
    async fn phone(&self, name: &str) -> TcpStream {
        let mut phone = self.tcp().await;
        phone.write_all(&client_hello(name)).await.unwrap();
        phone
    }

    async fn stop(self) -> Arc<tempfile::TempDir> {
        self.running.stop().await;
        self.folder
    }
}

const UPGRADE: &str = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                       Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

struct Registered {
    name: String,
    id: String,
    secret: String,
}

impl Registered {
    fn authorization(&self) -> String {
        format!("Authorization: Bearer {}", self.secret)
    }
}

#[derive(Debug)]
struct Reply {
    status: u16,
    headers: HashMap<String, String>,
    body: Value,
}

impl Reply {
    fn read(raw: &str) -> Self {
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
        let headers = lines.map(|line| line.split_once(": ").unwrap());
        Reply {
            status,
            headers: headers.map(|(name, value)| (name.to_lowercase(), value.to_owned())).collect(),
            body: serde_json::from_str(body).unwrap_or_else(|_| body.into()),
        }
    }

    fn error(&self) -> (u16, &str) {
        (self.status, self.body["error"].as_str().unwrap_or("none"))
    }
}

async fn exchange(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    method: &str,
    path: &str,
    headers: &[&str],
    body: &str,
) -> Reply {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {HOST}\r\n");
    for header in headers {
        head += &format!("{header}\r\n");
    }
    if method == "POST" && !headers.iter().any(|header| header.starts_with("Transfer-Encoding")) {
        head += &format!("Content-Length: {}\r\n", body.len());
    }
    stream.write_all(format!("{head}\r\n{body}").as_bytes()).await.unwrap();
    Reply::read(&String::from_utf8(read_all(&mut stream).await).unwrap())
}

/// Everything until the other side closes, or as much as came before a reset.
async fn read_all(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut data = Vec::new();
    let _ = timeout(LONG, stream.read_to_end(&mut data)).await.expect("the connection is still open");
    data
}

async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(timeout(LONG, stream.read_u8()).await.unwrap().unwrap());
    }
    String::from_utf8(head).unwrap()
}

/// The broker's end of a WebSocket.
struct Peer<S>(S);

impl<S: AsyncRead + AsyncWrite + Unpin> Peer<S> {
    async fn send(&mut self, first: u8, payload: &[u8]) {
        self.0.write_all(&frame(first, payload)).await.unwrap();
        self.0.flush().await.unwrap();
    }

    async fn text(&mut self, text: &str) {
        self.send(0x81, text.as_bytes()).await;
    }

    async fn binary(&mut self, data: &[u8]) {
        self.send(0x82, data).await;
    }

    /// The opcode and the payload of the next frame.
    async fn frame(&mut self) -> (u8, Vec<u8>) {
        timeout(LONG, self.read_frame()).await.expect("no frame came").expect("the connection ended")
    }

    async fn read_frame(&mut self) -> std::io::Result<(u8, Vec<u8>)> {
        let first = self.0.read_u8().await?;
        let length = match self.0.read_u8().await? {
            126 => u64::from(self.0.read_u16().await?),
            127 => self.0.read_u64().await?,
            length => u64::from(length),
        };
        let mut payload = vec![0; length as usize];
        self.0.read_exact(&mut payload).await?;
        Ok((first & 15, payload))
    }

    /// The identifier of the stream that the relay asks for next.
    async fn asked(&mut self) -> String {
        loop {
            let (_, text) = self.frame().await;
            let message: Value = serde_json::from_slice(&text).unwrap();
            if message["type"] == "open" {
                return message["stream"].as_str().unwrap().to_owned();
            }
        }
    }

    /// Read until the close code and the reason.
    async fn closed(&mut self) -> (u16, String) {
        loop {
            if let (8, payload) = self.frame().await {
                let code = u16::from_be_bytes([payload[0], payload[1]]);
                return (code, String::from_utf8(payload[2..].to_vec()).unwrap());
            }
        }
    }

    async fn close(&mut self, code: u16) {
        self.send(0x88, &code.to_be_bytes()).await;
    }
}

/// Whether the relay closes the connection without an answer.
async fn is_dropped(mut stream: TcpStream) -> bool {
    read_all(&mut stream).await.is_empty()
}
