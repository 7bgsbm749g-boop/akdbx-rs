//! The control API for brokers, on the control host name, and the health check on a loopback port.

use crate::csr;
use crate::handshake::{Refusal, accept};
use crate::http::{Connection, HttpError, Request, Response, finish};
use crate::issuer::{IssueError, blocking, not_after};
use crate::json::{self, Members, Value};
use crate::limits::Address;
use crate::log::{debug, info, warning};
use crate::names;
use crate::relay::{BrokerStream, ChannelEnds, CloseReason, Relay, STOP_TIMEOUT, Slot};
use crate::store::Broker;
use crate::text::{self, is_printable, seconds};
use crate::tls::ControlStream;
use crate::websocket::{CLOSE_TIMEOUT, Message, WebSocket};
use serde_json::json;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, sleep_until, timeout_at};
use zeroize::Zeroizing;

const NAME: &str = "akdbx_relay";
pub const PROTOCOL: u32 = 1;
const REGISTER_MAX_BODY: usize = 4096;
const CERTIFICATE_MAX_BODY: usize = 64 * 1024;
const CONTROL_MAX_MESSAGE: usize = 4096;
const STREAM_MAX_MESSAGE: usize = 256 * 1024;
const MAX_CLIENT: usize = 64;
/// A certificate order needs at least this long after the wait for DNS.
const MIN_ORDER: f64 = 15.0;
/// The id of the relay's own certificate in the log. It is never the id of a broker.
const CONTROL_CERTIFICATE: &str = "-control";

type Answer = Result<Response, HttpError>;

/// The brokers with a running certificate order, and how many of them have no certificate yet.
#[derive(Default)]
pub struct Issuing {
    brokers: HashSet<String>,
    first: usize,
}

enum Route {
    Health,
    Register,
    Certificate,
    Broker,
    Connect,
    Stream(String),
    WrongMethod,
}

fn health_route(method: &str, path: &str) -> Option<(Route, usize)> {
    (path == "/api/v1/health" && matches!(method, "GET" | "HEAD")).then_some((Route::Health, 0))
}

/// The route of a request with the limit of its body.
fn route(method: &str, path: &str) -> Option<(Route, usize)> {
    if let Some(route) = health_route(method, path) {
        return Some(route);
    }
    let (expected, route, max_body) = match path.strip_prefix("/api/v1/")? {
        "register" => ("POST", Route::Register, REGISTER_MAX_BODY),
        "certificate" => ("POST", Route::Certificate, CERTIFICATE_MAX_BODY),
        "broker" => ("GET", Route::Broker, 0),
        "connect" => ("GET", Route::Connect, 0),
        path => ("GET", Route::Stream(path.strip_prefix("stream/")?.to_owned()), 0),
    };
    Some(if method == expected { (route, max_body) } else { (Route::WrongMethod, 0) })
}

/// Answer the health check on a plain connection.
pub async fn serve_health(
    relay: Arc<Relay>,
    mut connection: Connection<impl AsyncRead + AsyncWrite + Unpin>,
) {
    let answer = match connection.request(health_route).await {
        Ok(Some(_)) => health(&relay).await,
        Ok(None) => return finish(connection.stream).await,
        Err(error) => Err(error),
    };
    connection.answer(&answer.unwrap_or_else(Response::from).into_bytes()).await;
}

/// Serve one request on the control host name. The slot is held until the connection ends.
pub async fn serve(relay: Arc<Relay>, stream: ControlStream, address: Address, slot: Slot) {
    let mut connection = Connection::new(stream);
    let request = match connection.request(route).await {
        Ok(Some(request)) => request,
        Ok(None) => return finish(connection.stream).await,
        Err(error) => return connection.answer(&Response::from(error).into_bytes()).await,
    };
    let answer = match &request.route {
        Route::Health => health(&relay).await,
        Route::Register => register(&relay, address, &request).await,
        Route::Certificate => certificate(&relay, &request).await,
        Route::Broker => broker(&relay, &request),
        Route::WrongMethod => Err(HttpError::plain(405, "method_not_allowed")),
        Route::Connect | Route::Stream(_) => return upgrade(relay, connection, request, slot).await,
    };
    connection.answer(&answer.unwrap_or_else(Response::from).into_bytes()).await;
}

fn authenticate<R>(relay: &Relay, request: &Request<R>) -> Result<Broker, HttpError> {
    let (scheme, token) = request.header("authorization").unwrap_or("").split_once(' ').unwrap_or_default();
    let token = text::strip(token);
    let good = scheme.eq_ignore_ascii_case("bearer")
        && (20..=128).contains(&token.len())
        && token.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte));
    let broker = if good { relay.store.broker_by_secret_hash(&names::hash_secret(token))? } else { None };
    broker.ok_or(HttpError::new(401, "unauthorized", "missing or invalid bearer secret"))
}

fn members<R>(request: &Request<R>) -> Result<Members, HttpError> {
    if request.body.is_empty() {
        return Ok(Members::new());
    }
    match std::str::from_utf8(&request.body).ok().and_then(json::parse) {
        Some(Value::Object(members)) => Ok(members),
        Some(_) => Err(HttpError::new(400, "bad_request", "body must be a JSON object")),
        None => Err(HttpError::new(400, "bad_request", "body must be JSON")),
    }
}

async fn health(relay: &Arc<Relay>) -> Answer {
    let (budget, store) = (relay.budget, relay.store.clone());
    let wait = blocking(move || budget.registration_wait(&store)).await?;
    Ok(Response::new(
        200,
        json!({
            "status": "ok",
            "protocol": PROTOCOL,
            "version": env!("CARGO_PKG_VERSION"),
            "registrations": if wait.is_some() { "paused" } else { "open" },
        }),
    ))
}

/// The name of the program that registers, if the request is good.
fn registration<R>(request: &Request<R>) -> Result<String, HttpError> {
    let mut members = members(request)?;
    let known = match members.get("protocol") {
        Some(Value::Number(number)) => *number == f64::from(PROTOCOL),
        Some(Value::Bool(value)) => *value,
        _ => false,
    };
    if !known {
        let text = format!("this relay speaks protocol {PROTOCOL}");
        return Err(HttpError::new(400, "unsupported_protocol", text));
    }
    match members.remove("client") {
        None => Ok(String::new()),
        Some(Value::Text(client))
            if client.chars().count() <= MAX_CLIENT && client.chars().all(is_printable) =>
        {
            Ok(client)
        }
        _ => Err(HttpError::new(400, "bad_request", "client must be a short printable string")),
    }
}

async fn register<R>(relay: &Arc<Relay>, address: Address, request: &Request<R>) -> Answer {
    let client = registration(request);
    let relay = relay.clone();
    blocking(move || {
        // Held for the whole registration, so that the limits count registrations that arrive together.
        let registrations = &mut *relay.registrations.lock();
        if let Some(wait) = registrations.wait(address, relay.clock()) {
            let error = HttpError::new(429, "rate_limited", "too many registrations from this address");
            return Err(error.retry_after(wait as i64 + 1));
        }
        let client = client?;
        if let Some(wait) = relay.budget.registration_wait(&relay.store)? {
            let text = "the relay's weekly certificate budget is used up";
            return Err(HttpError::new(503, "registrations_paused", text).retry_after(wait));
        }
        let secret = names::new_secret();
        let hash = names::hash_secret(&secret);
        for _ in 0..10 {
            let broker_id = names::new_broker_id();
            if !relay.store.add_broker(&broker_id, &hash, &client)? {
                continue;
            }
            registrations.record(address, relay.clock());
            info!(NAME, "registered a broker ({} in total)", relay.store.broker_count()?);
            return Ok(Response::new(
                201,
                json!({
                    "protocol": PROTOCOL,
                    "name": format!("{broker_id}.{}", relay.config.domain),
                    "broker_id": broker_id,
                    "secret": *secret,
                    "public_port": relay.config.advertised_port,
                }),
            ));
        }
        Err(HttpError::internal())
    })
    .await
}

/// Tell a broker its name, the current public port and the address of the control API. A broker asks this when it
/// starts, so it follows a move of the public port without a new registration.
fn broker<R>(relay: &Relay, request: &Request<R>) -> Answer {
    let broker = authenticate(relay, request)?;
    Ok(Response::new(
        200,
        json!({
            "protocol": PROTOCOL,
            "name": format!("{}.{}", broker.id, relay.config.domain),
            "public_port": relay.config.advertised_port,
            "relay_url": relay.config.relay_url(),
        }),
    ))
}

// Certificates

/// The place of a broker in `Issuing`. It ends when it is dropped.
struct Running<'a> {
    relay: &'a Relay,
    broker: &'a Broker,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        let issuing = &mut *self.relay.issuing.lock();
        issuing.brokers.remove(&self.broker.id);
        issuing.first -= usize::from(!self.broker.has_certificate);
    }
}

fn start_issuing<'a>(relay: &'a Relay, broker: &'a Broker) -> Result<Running<'a>, HttpError> {
    let issuing = &mut *relay.issuing.lock();
    if issuing.brokers.contains(&broker.id) {
        let error = HttpError::new(429, "rate_limited", "a certificate request for this broker is running");
        return Err(error.retry_after(30));
    }
    if let Some(wait) = relay.budget.broker_wait(&relay.store, &broker.id)? {
        let error = HttpError::new(429, "rate_limited", "too many certificates for this broker this week");
        return Err(error.retry_after(wait));
    }
    if !broker.has_certificate {
        if let Some(wait) = relay.budget.first_certificate_wait(&relay.store, issuing.first)? {
            let text = "the relay's weekly certificate budget is used up";
            return Err(HttpError::new(503, "issuance_paused", text).retry_after(wait));
        }
        issuing.first += 1;
    }
    issuing.brokers.insert(broker.id.clone());
    Ok(Running { relay, broker })
}

async fn certificate<R>(relay: &Arc<Relay>, request: &Request<R>) -> Answer {
    let broker = authenticate(relay, request)?;
    let name = format!("{}.{}", broker.id, relay.config.domain);
    let csr = match members(request)?.remove("csr") {
        Some(Value::Text(pem)) => csr::validate(&pem, &name),
        _ => Err("csr must be a PEM string"),
    };
    let csr = csr.map_err(|why| HttpError::new(400, "bad_csr", why))?;
    if relay.issuer.is_none() {
        let error = HttpError::new(503, "issuance_paused", "certificate issuance is not configured");
        return Err(error.retry_after(3600));
    }
    let running = start_issuing(relay, &broker)?;
    let chain = issue(relay, &name, &csr).await?;
    let end = not_after(&chain).ok_or_else(HttpError::internal)?;
    let first = record(relay, &broker.id, end).await?;
    drop(running);
    info!(NAME, "issued a {} certificate", if first { "first" } else { "renewal" });
    let end = chrono::DateTime::from_timestamp(end, 0).ok_or_else(HttpError::internal)?;
    let end = end.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    Ok(Response::new(200, json!({ "certificate": chain, "not_after": end })))
}

async fn record(relay: &Arc<Relay>, id: &str, end: i64) -> rusqlite::Result<bool> {
    let (store, id) = (relay.store.clone(), id.to_owned());
    blocking(move || store.record_certificate(&id, end as f64)).await
}

/// Wait for a place and run the order, all within one deadline that starts now.
///
/// A request that cannot start its order early enough gets an answer that the relay is busy, instead of an order
/// that could not end in time.
async fn issue(relay: &Relay, name: &str, csr: &[u8]) -> Result<String, HttpError> {
    let Some(issuer) = &relay.issuer else { return Err(HttpError::internal()) };
    let deadline = Instant::now() + seconds(relay.config.certificate_deadline);
    let half = relay.config.certificate_deadline / 2.0;
    let needed = seconds((relay.config.dns_propagation_seconds + MIN_ORDER).min(half));
    let place = timeout_at(deadline - needed, relay.issue_slots.acquire()).await.ok().and_then(Result::ok);
    let Some(_place) = place else {
        let error = HttpError::new(503, "issuance_paused", "the relay is busy issuing certificates");
        return Err(error.retry_after(60));
    };
    match timeout_at(deadline, issuer.issue(name, csr, deadline)).await {
        Ok(Ok(chain)) => Ok(chain),
        Ok(Err(IssueError::RateLimited(wait))) => {
            warning!(NAME, "ACME rate limit reached");
            let text = "the certificate authority's rate limit was reached";
            Err(HttpError::new(503, "issuance_paused", text).retry_after(wait))
        }
        Ok(Err(IssueError::Failed(why))) => {
            warning!(NAME, "certificate issuance failed: {why}");
            Err(HttpError::new(502, "acme_failed", "the certificate authority did not issue a certificate"))
        }
        Err(_) => {
            warning!(NAME, "certificate request deadline passed");
            Err(HttpError::new(502, "acme_failed", "the certificate request took too long"))
        }
    }
}

/// Order a certificate for the control host name, through the same queue and deadline, and switch to it. It
/// counts in the log like a broker's: the first one is a new certificate in the weekly budget.
pub async fn obtain_control_certificate(relay: &Arc<Relay>) -> Result<(), String> {
    let work = relay.clone();
    let csr = blocking(move || work.control_tls.request()).await?;
    let chain = issue(relay, &relay.config.control_hostname, &csr).await;
    let chain = chain.map_err(|error| format!("control certificate: {}", error.code))?;
    let end = not_after(&chain).ok_or("the issued control certificate could not be read")?;
    record(relay, CONTROL_CERTIFICATE, end).await.map_err(|error| error.to_string())?;
    let work = relay.clone();
    blocking(move || work.control_tls.install(&chain, work.store.now() as i64)).await
}

// WebSockets

/// Check a WebSocket request and hand the connection over to its channel or stream.
async fn upgrade(
    relay: Arc<Relay>,
    connection: Connection<ControlStream>,
    request: Request<Route>,
    slot: Slot,
) {
    let answer = match prepare(&relay, &request) {
        Err(error) => Response::from(error).into_bytes(),
        Ok((broker, stream)) => {
            let accepted = accept(&request.raw_head);
            // The head has the secret, and is not needed any more.
            drop(request);
            match (accepted, stream) {
                (Err(Refusal::Answer(answer)), _) => Zeroizing::new(answer),
                (Err(Refusal::Invalid), _) => Response::from(HttpError::internal()).into_bytes(),
                (Ok(answer), None) => {
                    let socket = WebSocket::new(connection, answer, CONTROL_MAX_MESSAGE);
                    let Some(ends) = relay.add_channel(&broker.id) else { return };
                    debug!(NAME, "control channel up");
                    // A task of its own: it lives for days, and is much smaller than this one.
                    tokio::spawn(channel(relay, broker.id, socket, ends, slot));
                    return;
                }
                (Ok(answer), Some(arrived)) => {
                    let socket = WebSocket::new(connection, answer, STREAM_MAX_MESSAGE);
                    if let Err(stream) = arrived.send(BrokerStream { socket, slot }) {
                        stream.socket.close(1011, "the client connection is gone", CLOSE_TIMEOUT).await;
                    }
                    return;
                }
            }
        }
    };
    connection.answer(&answer).await;
}

type Arrival = tokio::sync::oneshot::Sender<BrokerStream>;

/// The broker of the request, and for a stream the place where the stream is awaited.
fn prepare(relay: &Relay, request: &Request<Route>) -> Result<(Broker, Option<Arrival>), HttpError> {
    let broker = authenticate(relay, request)?;
    let unknown = || HttpError::plain(404, "unknown_stream");
    let stream_id = match &request.route {
        Route::Stream(id) => {
            let id = names::parse_stream_id(id).filter(|id| relay.is_pending(id, &broker.id));
            Some(id.ok_or_else(unknown)?)
        }
        _ => None,
    };
    if !request.is_websocket() {
        return Err(HttpError::new(400, "websocket_required", "this endpoint needs a WebSocket upgrade"));
    }
    let arrival = stream_id.map(|id| relay.take_pending(&id).ok_or_else(unknown)).transpose()?;
    Ok((broker, arrival))
}

/// Serve the control channel of a broker until it ends.
async fn channel(
    relay: Arc<Relay>,
    broker_id: String,
    mut socket: WebSocket<ControlStream>,
    mut ends: ChannelEnds,
    slot: Slot,
) {
    let (code, reason, limit) = run_channel(&relay, &mut socket, &mut ends).await;
    relay.remove_channel(&broker_id, ends.number);
    socket.close(code, reason, limit).await;
    drop((ends, slot));
}

/// Announce streams and exchange pings. Gives the code, the reason and the time limit for the close.
async fn run_channel(
    relay: &Relay,
    socket: &mut WebSocket<ControlStream>,
    ends: &mut ChannelEnds,
) -> (u16, &'static str, Duration) {
    let ping_interval = seconds(relay.config.control_ping_interval);
    let pong_timeout = seconds(relay.config.control_pong_timeout);
    let mut answer_by = Instant::now() + pong_timeout;
    let mut ping_at = Instant::now() + ping_interval;
    loop {
        tokio::select! {
            biased;
            reason = &mut ends.close => return match reason {
                Ok(CloseReason::Stopping) => (1001, "relay shutting down", STOP_TIMEOUT),
                _ => (4000, "replaced by a new control connection", CLOSE_TIMEOUT),
            },
            message = socket.message() => match message {
                Message::End => return (1000, "", CLOSE_TIMEOUT),
                Message::Binary => {
                    return (1003, "binary frames are not allowed on the control channel", CLOSE_TIMEOUT);
                }
                Message::Text(text) => {
                    let Some(message) = json::parse(&text) else { return (1007, "invalid JSON", CLOSE_TIMEOUT) };
                    // Other messages are for later versions of the protocol.
                    let kind = match &message {
                        Value::Object(members) => members.get("type"),
                        _ => None,
                    };
                    if let Some(Value::Text(kind)) = kind
                        && (kind == "pong" || kind == "ping")
                    {
                        answer_by = Instant::now() + pong_timeout;
                        if kind == "ping" {
                            socket.queue_text(r#"{"type":"pong"}"#);
                        }
                    }
                }
            },
            Some(stream_id) = ends.announced.recv(), if socket.has_room() => {
                socket.queue_text(&format!(r#"{{"type": "open", "stream": "{}"}}"#, names::hex(&stream_id)));
            }
            () = sleep_until(ping_at.min(answer_by)) => {
                let now = Instant::now();
                if now >= answer_by {
                    info!(NAME, "control channel did not answer pings; closing it");
                    return (4001, "pong timeout", CLOSE_TIMEOUT);
                }
                if now >= ping_at {
                    socket.queue_text(r#"{"type":"ping"}"#);
                    ping_at = now + ping_interval;
                }
            }
        }
    }
}
