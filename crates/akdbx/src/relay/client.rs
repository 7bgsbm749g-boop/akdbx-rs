//! The outbound connections of a broker that serves its private pages through the relay.

use super::api::{Endpoint, RelayError, wait_text};
use super::certificate::{CertificateInfo, rfc3339};
use super::folder::{FolderError, os_error_name};
use super::request_certificate;
use super::store::{RelayConfig, RelayStore};
use super::tls::TlsSocket;
use super::websocket::{self, CONNECT_TIMEOUT, Received, SocketError, WebSocket};
use crate::clock::Clock;
use crate::json::{Object, Value};
use parking_lot::{Condvar, Mutex};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub const MAX_STREAMS: usize = 64;
/// A control message has at most 4 KiB, a stream message at most 256 KiB.
pub const CONTROL_MESSAGE_LIMIT: usize = 4096;
pub const STREAM_MESSAGE_LIMIT: usize = 256 * 1024;
/// The relay pings every 30 s; with no frame for this long the connection is dead.
const CONTROL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// The relay pings idle streams every 30 s and closes them after 5 minutes.
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(330);
const MAX_BACKOFF: f64 = 60.0;
/// A control connection that stayed up this long resets the back-off to 1 s.
const STABLE_CONNECTION: f64 = 30.0;
const RENEW_CHECK: f64 = 6.0 * 3600.0;
const RENEW_RETRY_MIN: f64 = 300.0;
const RENEW_CHECK_MIN: f64 = 60.0;

/// A flag that threads wait for.
#[derive(Default)]
pub struct Event {
    set: Mutex<bool>,
    changed: Condvar,
}

impl Event {
    pub fn set(&self) {
        *self.set.lock() = true;
        self.changed.notify_all();
    }

    pub fn clear(&self) {
        *self.set.lock() = false;
    }

    pub fn is_set(&self) -> bool {
        *self.set.lock()
    }

    /// Wait at most `timeout`. Return whether the flag is set.
    pub fn wait(&self, timeout: Duration) -> bool {
        let deadline = Instant::now().checked_add(timeout);
        let mut set = self.set.lock();
        while !*set {
            match deadline {
                Some(deadline) if self.changed.wait_until(&mut set, deadline).timed_out() => break,
                Some(_) => {}
                None => self.changed.wait(&mut set),
            }
        }
        *set
    }
}

/// Runs its closure when it goes out of scope, also after a panic.
struct Finally<F: FnMut()>(F);

impl<F: FnMut()> Drop for Finally<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

fn seconds(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or(Duration::ZERO)
}

/// Loads the renewed `tls.pem` into the running page. Open connections keep their TLS session, and new ones get
/// the new certificate.
pub type ReloadTls = Box<dyn Fn(&Path) -> io::Result<()> + Send + Sync>;

/// What a test can replace.
pub struct ClientOptions {
    pub log: Box<dyn Fn(&str) + Send + Sync>,
    pub clock: Clock,
    pub monotonic: Clock,
    /// A number from 0 to 1 for each back-off.
    pub jitter: Box<dyn Fn() -> f64 + Send + Sync>,
    /// Waits a back-off in seconds instead of the client's own wait, which ends early at a stop.
    pub wait: Option<Box<dyn Fn(f64) + Send + Sync>>,
    pub max_streams: usize,
    /// What the refresh at the start changed (fixed text).
    pub moved: Vec<String>,
}

impl Default for ClientOptions {
    fn default() -> Self {
        ClientOptions {
            log: Box::new(|message| eprintln!("akdbx relay: {message}")),
            clock: Clock::wall(),
            monotonic: Clock::monotonic(),
            jitter: Box::new(|| {
                (u64::from_le_bytes(crate::random::bytes()) >> 11) as f64 / (1u64 << 53) as f64
            }),
            wait: None,
            max_streams: MAX_STREAMS,
            moved: Vec::new(),
        }
    }
}

/// A connection of a stream, for an abort from another thread.
enum Live {
    Relay(Arc<TlsSocket>),
    Page(Arc<TcpStream>),
}

impl Live {
    fn abort(&self) {
        match self {
            Live::Relay(socket) => socket.abort(),
            Live::Page(socket) => drop(socket.shutdown(Shutdown::Both)),
        }
    }
}

#[derive(Default)]
struct Connections {
    control: Option<Arc<TlsSocket>>,
    live: HashMap<u64, Live>,
}

struct Renewal {
    certificate: Option<CertificateInfo>,
    failures: u32,
    last_error: Option<String>,
}

/// Keeps the control WebSocket up, joins each stream to the loopback page and renews the certificate.
pub struct RelayClient {
    endpoint: Endpoint,
    config: RelayConfig,
    store: RelayStore,
    local_port: u16,
    reload_tls: ReloadTls,
    options: ClientOptions,
    stop: Event,
    pub connected: Event,
    connections: Mutex<Connections>,
    renewal: Mutex<Renewal>,
    streams: AtomicUsize,
    next: AtomicU64,
    opened: AtomicUsize,
    /// Set by each of the client's own threads when it ends.
    threads: Mutex<Vec<Arc<Event>>>,
}

impl RelayClient {
    /// `certificate` is the validity of the saved certificate; `None` renews at once.
    pub fn new(
        endpoint: Endpoint,
        config: RelayConfig,
        store: RelayStore,
        local_port: u16,
        reload_tls: ReloadTls,
        certificate: Option<CertificateInfo>,
        options: ClientOptions,
    ) -> Arc<Self> {
        Arc::new(RelayClient {
            endpoint,
            config,
            store,
            local_port,
            reload_tls,
            options,
            stop: Event::default(),
            connected: Event::default(),
            connections: Mutex::default(),
            renewal: Mutex::new(Renewal { certificate, failures: 0, last_error: None }),
            streams: AtomicUsize::new(0),
            next: AtomicU64::new(0),
            opened: AtomicUsize::new(0),
            threads: Mutex::default(),
        })
    }

    fn log(&self, message: &str) {
        (self.options.log)(message);
    }

    pub fn start(self: &Arc<Self>) -> io::Result<()> {
        self.spawn("akdbx-relay-control", Self::control_loop)?;
        self.spawn("akdbx-relay-renew", |client| {
            while !client.stop.is_set() {
                let delay = client.renew_if_due();
                client.stop.wait(seconds(delay));
            }
        })
    }

    fn spawn(self: &Arc<Self>, name: &str, run: fn(&Arc<Self>)) -> io::Result<()> {
        let (client, ended) = (self.clone(), Arc::new(Event::default()));
        let signal = ended.clone();
        thread::Builder::new().name(name.to_owned()).spawn(move || {
            let _ended = Finally(|| signal.set());
            run(&client);
        })?;
        self.threads.lock().push(ended);
        Ok(())
    }

    /// End every connection. Wait at most `timeout` for each of the client's threads.
    pub fn stop(&self, timeout: Duration) {
        self.stop.set();
        {
            let connections = self.connections.lock();
            if let Some(control) = &connections.control {
                control.abort();
            }
            connections.live.values().for_each(Live::abort);
        }
        let threads = self.threads.lock().clone();
        for thread in threads {
            thread.wait(timeout);
        }
    }

    pub fn streams_opened(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }

    pub fn certificate(&self) -> Option<CertificateInfo> {
        self.renewal.lock().certificate
    }

    /// Non-secret facts for a status answer.
    pub fn status(&self) -> Object {
        let mut status = Object::new();
        status.insert("connected".into(), self.connected.is_set().into());
        status.insert("name".into(), self.config.name.clone().into());
        status.insert("origin".into(), self.config.origin().into());
        let renewal = self.renewal.lock();
        for (key, value) in renewal.certificate.iter().flat_map(CertificateInfo::facts) {
            status.insert(key.into(), value);
        }
        if let Some(error) = &renewal.last_error {
            status.insert("renewal_error".into(), error.clone().into());
        }
        if !self.options.moved.is_empty() {
            status.insert("moved".into(), self.options.moved.clone().into());
        }
        status
    }

    fn open(&self, path: &str, timeout: Duration) -> websocket::Result<WebSocket> {
        websocket::open(&self.endpoint, path, &self.config.secret, timeout)
    }

    fn control_loop(self: &Arc<Self>) {
        let mut delay = 1.0;
        let mut down_reported = false;
        while !self.stop.is_set() {
            let mut started = None;
            match self.open("/api/v1/connect", CONTROL_IDLE_TIMEOUT) {
                Err(error) => {
                    // A relay that stays down is reported once, not at each attempt.
                    if !down_reported {
                        self.log(&format!("cannot connect to {} ({error}); retrying", self.endpoint.url));
                        down_reported = true;
                    }
                }
                Ok(ws) => {
                    {
                        let mut connections = self.connections.lock();
                        if self.stop.is_set() {
                            ws.socket.abort();
                            break;
                        }
                        connections.control = Some(ws.socket.clone());
                    }
                    started = Some(self.options.monotonic.now());
                    self.connected.set();
                    self.log(&format!("connected; the private pages are at {}", self.config.origin()));
                    let error = self.control_session(&ws);
                    down_reported = !self.stop.is_set();
                    if down_reported {
                        self.log(&format!("control connection lost ({error}); reconnecting"));
                    }
                    self.connected.clear();
                    self.connections.lock().control = None;
                    ws.socket.abort();
                }
            }
            if self.stop.is_set() {
                break;
            }
            if started.is_some_and(|started| self.options.monotonic.now() - started >= STABLE_CONNECTION) {
                delay = 1.0;
            }
            let wait = delay * (0.5 + 0.5 * (self.options.jitter)());
            match &self.options.wait {
                Some(own) => own(wait),
                None => drop(self.stop.wait(seconds(wait))),
            }
            delay = f64::min(delay * 2.0, MAX_BACKOFF);
        }
    }

    /// Follow the relay's messages until the connection ends.
    fn control_session(self: &Arc<Self>, ws: &WebSocket) -> SocketError {
        loop {
            let data = match ws.receive(CONTROL_MESSAGE_LIMIT) {
                Ok(Received::Text(data)) => data,
                Ok(_) => return SocketError::Ended,
                Err(error) => return error,
            };
            // Other text and unknown message types are ignored, as the protocol requires.
            let Ok(Value::Object(message)) = serde_json::from_slice(&data) else { continue };
            let text = |key| message.get(key).and_then(Value::as_str);
            let result = match (text("type"), text("stream")) {
                (Some("ping"), _) => ws.send_text(r#"{"type":"pong"}"#),
                (Some("open"), Some(stream)) if is_stream_id(stream) => self.open_stream(stream),
                _ => Ok(()),
            };
            if let Err(error) = result {
                return error;
            }
        }
    }

    fn open_stream(self: &Arc<Self>, stream: &str) -> websocket::Result<()> {
        let limit = self.options.max_streams;
        let free = |count| (count < limit).then_some(count + 1);
        if self.streams.try_update(Ordering::SeqCst, Ordering::SeqCst, free).is_err() {
            return Ok(()); // Too many streams: the relay times this one out.
        }
        let (client, stream) = (self.clone(), stream.to_owned());
        let run = move || {
            let _slot = Finally(|| {
                client.streams.fetch_sub(1, Ordering::SeqCst);
            });
            // The phone sees a closed connection; there is nothing to report.
            let _ = client.stream(&stream);
        };
        thread::Builder::new().name("akdbx-relay-stream".to_owned()).spawn(run).map(drop).map_err(|_| {
            self.streams.fetch_sub(1, Ordering::SeqCst);
            SocketError::Thread
        })
    }

    /// Remember a connection until the guard ends, which aborts it.
    fn track(&self, connection: Live) -> websocket::Result<impl Drop + '_> {
        let mut connections = self.connections.lock();
        if self.stop.is_set() {
            connection.abort();
            return Err(SocketError::Ended);
        }
        let number = self.next.fetch_add(1, Ordering::SeqCst);
        connections.live.insert(number, connection);
        Ok(Finally(move || {
            if let Some(connection) = self.connections.lock().live.remove(&number) {
                connection.abort();
            }
        }))
    }

    fn stream(&self, stream: &str) -> websocket::Result<()> {
        let ws = Arc::new(self.open(&format!("/api/v1/stream/{stream}"), STREAM_IDLE_TIMEOUT)?);
        let _relay = self.track(Live::Relay(ws.socket.clone()))?;
        let page = || -> io::Result<TcpStream> {
            let page =
                TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, self.local_port).into(), CONNECT_TIMEOUT)?;
            page.set_nodelay(true)?;
            page.set_read_timeout(Some(STREAM_IDLE_TIMEOUT))?;
            page.set_write_timeout(Some(STREAM_IDLE_TIMEOUT))?;
            Ok(page)
        };
        let page = Arc::new(page().map_err(|error| SocketError::Net(error.into()))?);
        let _page = self.track(Live::Page(page.clone()))?;
        self.opened.fetch_add(1, Ordering::SeqCst);
        let ended = Arc::new(Event::default());
        let upstream = {
            let (ws, page, ended) = (ws.clone(), page.clone(), ended.clone());
            move || {
                let _ended = Finally(|| ended.set());
                page_to_relay(&page, &ws);
            }
        };
        thread::Builder::new()
            .name("akdbx-relay-stream-up".to_owned())
            .spawn(upstream)
            .map_err(|_| SocketError::Thread)?;
        let result = relay_to_page(&ws, &page);
        let _ = page.shutdown(Shutdown::Both);
        if result.is_ok() {
            ended.wait(Duration::from_secs(10));
        }
        result
    }

    /// Renew when less than a third of the lifetime remains. Return the seconds until the next check.
    pub fn renew_if_due(&self) -> f64 {
        let next_check = |info: &CertificateInfo| {
            (info.renew_at() - self.options.clock.now()).min(RENEW_CHECK).max(RENEW_CHECK_MIN)
        };
        if let Some(info) = self.certificate().filter(|info| self.options.clock.now() < info.renew_at()) {
            return next_check(&info);
        }
        match self.renew() {
            Ok(info) => {
                *self.renewal.lock() = Renewal { certificate: Some(info), failures: 0, last_error: None };
                self.log(&format!(
                    "renewed the certificate for {}; valid until {}",
                    self.config.name,
                    rfc3339(info.not_after)
                ));
                next_check(&info)
            }
            Err((reason, retry_after)) => {
                let delay = {
                    let mut renewal = self.renewal.lock();
                    renewal.failures = renewal.failures.saturating_add(1);
                    renewal.last_error = Some(reason.clone());
                    let doubled = RENEW_RETRY_MIN * 2f64.powi(renewal.failures.min(64) as i32 - 1);
                    f64::max(retry_after as f64, doubled.min(RENEW_CHECK))
                };
                self.log(&format!("certificate renewal failed ({reason}); next try in {}", wait_text(delay)));
                delay
            }
        }
    }

    /// The new certificate, or the reason for the failure and the relay's wait in seconds.
    fn renew(&self) -> Result<CertificateInfo, (String, u64)> {
        let (tls, info) = request_certificate(&self.endpoint, &self.config)
            .map_err(|error: RelayError| (error.to_string(), error.retry_after.unwrap_or(0)))?;
        self.store.save_tls(&tls).map_err(|error| match error {
            FolderError::Refused(message) => (message, 0),
            FolderError::Io(error) => (os_error_name(&error).to_owned(), 0),
        })?;
        (self.reload_tls)(&self.store.tls_path()).map_err(|error| (os_error_name(&error).to_owned(), 0))?;
        Ok(info)
    }
}

fn is_stream_id(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A close ends the stream. A text message is a protocol error and also ends it.
fn relay_to_page(ws: &WebSocket, mut page: &TcpStream) -> websocket::Result<()> {
    while let Received::Binary(data) = ws.receive(STREAM_MESSAGE_LIMIT)? {
        page.write_all(&data).map_err(|error| SocketError::Net(error.into()))?;
    }
    Ok(())
}

fn page_to_relay(mut page: &TcpStream, ws: &WebSocket) {
    let mut data = vec![0; 65536];
    loop {
        match page.read(&mut data) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Ok(0) | Err(_) => break,
            Ok(count) => {
                if ws.send_binary(data[..count].to_vec()).is_err() {
                    break;
                }
            }
        }
    }
    // Ask the relay to close; its close reply ends the reading side.
    let _ = ws.send_close();
}
