//! Which page answers a request, and the start of the page servers.

use super::connection::{Connection, ConnectionHandler};
use super::exchange::Exchange;
#[cfg(unix)]
use super::listener::UnixPageServer;
use super::pairing::Approver;
use super::request::{Buffered, Input, Request};
use super::response::{JSON, Response};
use super::{Parts, Site, approvals, fill_approvals, import, pairing, quick, save, sms, unlock};
use crate::broker::Broker;
use crate::broker::link::UnlockLink;
use crate::fill_approvals::APPROVER_ROUTE;
use crate::json;
use crate::local_https::{LocalPageError, LoopbackHttpsServer, bind_local_page};
use crate::page_results::{self, Answer, REQUEST_HEADER, RESULT_HEADER, request_id};
#[cfg(unix)]
use crate::paths::expand_user;
#[cfg(unix)]
use crate::runtime::RuntimeError;
use crate::site_access::quoted;
use crate::site_url::UrlParts;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const IDENTITY_ROUTE: &str = "/.well-known/akdbx-identity";
/// The origin of the service worker of the akdbx extension. The key in its manifest fixes the ID.
const EXTENSION_ORIGIN: &str = "chrome-extension://jjoamaejjkldcjcpgncoomoaagdfimhg";
const METHODS: [&str; 7] = ["GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"];
/// The pages whose script asks again for a reply that it lost.
const RESULT_ROUTES: [&str; 15] = [
    "/",
    "/write",
    "/totp",
    "/card",
    "/identity",
    "/url",
    "/processor",
    "/app",
    "/extension/pair",
    "/android/pair",
    "/quick-unlock",
    "/totp/import",
    "/approver",
    "/approver/setup",
    "/approve",
];

/// Read a request. A bad one gets its error at once, and an empty connection gets nothing.
fn receive(stream: &mut Buffered<'_>) -> Option<Request> {
    match Request::read(stream).ok()? {
        Input::Nothing => None,
        Input::Refused(request, answer) => {
            answer.send(&request, &mut *stream.connection);
            None
        }
        Input::Request(request) if !METHODS.contains(&request.method.as_str()) => {
            unsupported(&request).send(&request, &mut *stream.connection);
            None
        }
        Input::Request(request) => Some(request),
    }
}

fn unsupported(request: &Request) -> Response {
    let reason = format!("Unsupported method ({})", quoted(&request.method));
    Response::error(501, &reason, "Server does not support this operation")
}

fn not_found() -> Response {
    Response::page(404, "Not found", "<p>Not found.</p>")
}

/// The broker's public signed statement of its origin.
///
/// The extension reads it over HTTPS from its trusted origin before it stores a first broker key, so a replaced
/// native host cannot supply its own key for that origin. The statement holds nothing private, so it needs no
/// token, and the extension's own origin may read it. A web page of another origin may not.
fn identity_statement(exchange: &Exchange<'_>) -> Option<Response> {
    let (site, request) = (exchange.site, exchange.request);
    if request.path() != IDENTITY_ROUTE {
        return None;
    }
    let is_addressed = match &site.local_origin {
        Some(origin) => request.headers("Host") == [origin.strip_prefix("https://").unwrap_or_default()],
        None => !request.header("Tailscale-User-Login").is_empty(),
    };
    let own = site.local_origin.clone().or_else(|| exchange.link.origin());
    let senders = request.headers("Origin");
    let is_known = match senders[..] {
        [] => true,
        [sender] => Some(sender) == own.as_deref() || sender == EXTENSION_ORIGIN,
        _ => false,
    };
    let identity = site.parts.routes.identity().filter(|_| is_addressed && is_known);
    Some(match identity {
        None => not_found(),
        Some(_) if !exchange.is_get() => {
            Response::empty(405, &[("Allow", "GET"), ("Content-Length", "0"), ("Cache-Control", "no-store")])
        }
        Some(identity) => Response::new(200, JSON, json::compact_sorted(&identity.message())),
    })
}

/// A page that lost the reply to its form asks for it again.
fn lost_reply(exchange: &Exchange<'_>) -> Option<Response> {
    let asked = exchange.request.headers(RESULT_HEADER);
    if asked.is_empty() {
        return None;
    }
    let path = exchange.request.path();
    let mut answer = Answer::Unknown;
    if let ([id], Some(identity)) = (&asked[..], exchange.identity())
        && RESULT_ROUTES.contains(&path)
    {
        // The wait for running work ends well within the deadline of this connection.
        answer =
            exchange.link.results.answer(Some(id), path, &exchange.token(), &identity, page_results::WAIT);
    }
    let name = answer.name();
    let response = match answer {
        Answer::Done(reply) => Response::new(reply.status, &reply.content_type, reply.body.clone()),
        Answer::Working => Response::new(202, "text/plain; charset=utf-8", ""),
        Answer::Nothing => Response::new(200, "text/plain; charset=utf-8", ""),
        Answer::Unknown => Response::new(404, "text/plain; charset=utf-8", ""),
    };
    Some(response.with_header(RESULT_HEADER, name))
}

/// Ends a kept request, also after a panic: then nobody knows how far its work got.
struct Kept<'a> {
    link: &'a UnlockLink,
    request: Arc<page_results::Request>,
    raised: bool,
    expired: bool,
}

impl Kept<'_> {
    fn finish(mut self, expired: bool) {
        (self.raised, self.expired) = (false, expired);
    }
}

impl Drop for Kept<'_> {
    fn drop(&mut self) {
        self.link.results.finish(&self.request, self.raised, self.expired);
    }
}

/// Keep the reply of a form that names its request. An error is a repeat, which never runs again.
fn keep_reply<'a>(exchange: &mut Exchange<'a>) -> Result<Option<Kept<'a>>, Response> {
    let (request, link) = (exchange.request, exchange.link);
    let path = request.path();
    let ids = request.headers(REQUEST_HEADER);
    let id = if let [id] = ids[..] { request_id(Some(id)) } else { None };
    let (Some(id), Some(identity)) = (id, exchange.identity()) else { return Ok(None) };
    let token = exchange.token();
    let is_issued =
        || link.issued(exchange.broker, path, &token) || exchange.site.parts.routes.issued(path, &token);
    if !RESULT_ROUTES.contains(&path) || !is_issued() {
        return Ok(None);
    }
    match link.results.begin(id, path, &token, &identity) {
        None => Err(Response::page(409, "Invalid request", "<p>Request rejected.</p>")),
        Some(kept) => {
            exchange.kept = Some(kept.clone());
            Ok(Some(Kept { link, request: kept, raised: true, expired: false }))
        }
    }
}

/// The answer to a GET or a POST. `None` closes the connection without one.
fn page(exchange: &mut Exchange<'_>) -> Option<Response> {
    if let Some(statement) = identity_statement(exchange) {
        return Some(statement);
    }
    let request = exchange.request;
    let path = request.path();
    if exchange.site.parts.routes.serves(path) {
        return exchange.site.parts.routes.answer(exchange);
    }
    other_page(exchange)
}

/// The answer to a path of this module. The unlock page answers every path that no page has.
pub(crate) fn other_page(exchange: &mut Exchange<'_>) -> Option<Response> {
    let path = exchange.request.path();
    match path {
        // The unlock page answers a GET for this path, as for each unknown one.
        "/quick-unlock" if exchange.is_post() => quick::answer(exchange),
        APPROVER_ROUTE => {
            let broker = exchange.broker;
            pairing::answer(exchange, &Approver(broker))
        }
        _ if import::ROUTES.contains(&path) => Some(import::answer(exchange)),
        _ if sms::serves(path) => sms::answer(exchange),
        _ if approvals::kind(path).is_some() => approvals::answer(exchange),
        _ if fill_approvals::serves(path) => fill_approvals::answer(exchange),
        _ if save::kind(path).is_some() => save::answer(exchange),
        _ if exchange.is_get() => Some(unlock::show(exchange)),
        _ => unlock::answer(exchange),
    }
}

/// Answers the requests of the pages.
pub(super) struct Pages(pub(super) Site);

impl ConnectionHandler for Pages {
    fn handle(&self, connection: &mut dyn Connection) {
        let site = &self.0;
        let Some(link) = site.broker.link() else { return };
        let mut stream = Buffered::new(connection);
        let Some(mut request) = receive(&mut stream) else { return };
        let Ok(url) = UrlParts::parse(&request.target) else { return };
        if request.no_headers {
            return;
        }
        request.url = url;
        let mut exchange =
            Exchange { site, broker: &site.broker, link, request: &request, stream, kept: None };
        let answer = match request.method.as_str() {
            "GET" => lost_reply(&exchange).or_else(|| page(&mut exchange)),
            "POST" => {
                let kept = match keep_reply(&mut exchange) {
                    Ok(kept) => kept,
                    Err(refusal) => return exchange.send(&refusal),
                };
                if let Some(answer) = page(&mut exchange) {
                    exchange.send(&answer);
                }
                if let Some(kept) = kept {
                    kept.finish(exchange.expired());
                }
                return;
            }
            _ => Some(identity_statement(&exchange).unwrap_or_else(|| unsupported(&request))),
        };
        if let Some(answer) = answer {
            exchange.send(&answer);
        }
    }

    /// Secrets whose time is over go also when nobody asks again.
    fn idle(&self) {
        let broker = &self.0.broker;
        if let Some(_vault) = broker.try_lock_vault() {
            broker.writes.prune(broker);
            broker.cards.targets.prune();
            broker.identities.targets.prune();
        }
        broker.sms.prune();
    }
}

/// End what the pages could still finish, after the last connection was accepted.
fn close_pages(broker: &Broker) {
    let _vault = broker.lock_vault();
    broker.cards.targets.close();
    broker.identities.targets.close();
    broker.writes.close();
}

/// Takes an authenticator setup from the browser's native host, and serves no page, so it cannot unlock the vault.
#[cfg(unix)]
struct Capture(Site);

#[cfg(unix)]
impl ConnectionHandler for Capture {
    fn handle(&self, connection: &mut dyn Connection) {
        let site = &self.0;
        let Some(link) = site.broker.link() else { return };
        let mut stream = Buffered::new(connection);
        let Some(mut request) = receive(&mut stream) else { return };
        if request.method != "GET" {
            let Ok(url) = UrlParts::parse(&request.target) else { return };
            request.url = url;
        }
        let mut exchange =
            Exchange { site, broker: &site.broker, link, request: &request, stream, kept: None };
        let answer = match request.method.as_str() {
            "POST" if request.path() == import::CAPTURE_ROUTE => import::answer(&mut exchange),
            "GET" | "POST" => not_found(),
            _ => identity_statement(&exchange).unwrap_or_else(|| unsupported(&request)),
        };
        exchange.send(&answer);
    }
}

fn serve_link(broker: &Broker, database: PathBuf, keyfile: Option<PathBuf>, base: String) -> String {
    let url = broker.serve_link(database.clone(), keyfile, base).url();
    broker.merges.set_database(Some(database));
    url
}

/// Serve the pages on a Unix socket, for Tailscale Serve. Return the server and the private address of the unlock
/// page.
#[cfg(unix)]
pub fn start_unlock_server(
    broker: &Arc<Broker>,
    database: PathBuf,
    keyfile: Option<PathBuf>,
    socket_path: &Path,
    public_base_url: &str,
    parts: Parts,
) -> Result<(UnixPageServer, String), RuntimeError> {
    let socket_path = expand_user(socket_path);
    if !socket_path.is_absolute() {
        return Err(RuntimeError::Refused("unlock socket path must be absolute".to_owned()));
    }
    // The process that forwards the pages runs as root.
    let mut server = UnixPageServer::bind(&socket_path, true)?;
    let url = serve_link(broker, database, keyfile, public_base_url.to_owned());
    let owner = broker.clone();
    server.on_shutdown(move || close_pages(&owner));
    let site = Site { broker: broker.clone(), local_origin: None, parts: Arc::new(parts) };
    server.start("akdbx-web-unlock", Arc::new(Pages(site)))?;
    Ok((server, url))
}

/// Where the pages are served over HTTPS.
#[derive(Clone, Copy, Default)]
pub struct LocalPage<'a> {
    pub public_base_url: &'a str,
    pub certificate: Option<&'a Path>,
    pub private_key: Option<&'a Path>,
    /// The port on 127.0.0.1 when the address is the name of a proxy.
    pub local_port: Option<i64>,
    /// The socket that takes a captured authenticator setup. On Windows it is the pipe of the broker, whose capture
    /// pipe takes the setups.
    pub capture_socket: Option<&'a Path>,
}

/// Take captured setups until the returned call.
#[cfg(unix)]
fn start_capture(
    broker: &Arc<Broker>,
    path: &Path,
    parts: &Arc<Parts>,
) -> Result<impl FnOnce() + Send + Sync + 'static, LocalPageError> {
    let mut capture = UnixPageServer::bind(path, false).map_err(LocalPageError::Runtime)?;
    let site = Site { broker: broker.clone(), local_origin: None, parts: parts.clone() };
    capture.start("akdbx-totp-capture", Arc::new(Capture(site)))?;
    Ok(move || capture.shutdown())
}

/// Take captured setups on the capture pipe of the broker's pipe until the returned call.
///
/// The name is taken here, so a pipe that another process serves fails the start. The requests run one at a time.
#[cfg(windows)]
fn start_capture(
    broker: &Arc<Broker>,
    pipe: &Path,
    _parts: &Arc<Parts>,
) -> Result<impl FnOnce() + Send + Sync + 'static, LocalPageError> {
    use crate::windows::handle::Event;
    use crate::windows::names::capture_pipe;
    use crate::windows::pipe::Listener;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::time::{Duration, Instant};
    /// For one request, and for the end of the last one.
    const TIME: Duration = Duration::from_secs(5);

    let name = capture_pipe(pipe.to_str().unwrap_or_default()).map_err(LocalPageError::Invalid)?;
    let listener = Listener::new(&name)?;
    let (stop, ended) = (Arc::new(Event::new()?), Arc::new(Event::new()?));
    let (broker, stopped, done) = (broker.clone(), stop.clone(), ended.clone());
    let serve = move || {
        let _ = listener.accept(Some(&stopped), |mut connection| {
            let answer = || import::serve_capture_connection(&mut connection, &broker, Instant::now() + TIME);
            let _ = catch_unwind(AssertUnwindSafe(answer));
        });
        done.set();
    };
    std::thread::Builder::new().name("akdbx-totp-capture".to_owned()).spawn(serve)?;
    Ok(move || {
        stop.set();
        ended.wait(TIME);
    })
}

/// Serve the pages over HTTPS on 127.0.0.1.
pub fn start_local_unlock_server(
    broker: &Arc<Broker>,
    database: PathBuf,
    keyfile: Option<PathBuf>,
    page: LocalPage<'_>,
    parts: Parts,
) -> Result<(LoopbackHttpsServer, String), LocalPageError> {
    let mut server =
        bind_local_page(page.public_base_url, page.certificate, page.private_key, page.local_port)?;
    let origin = server.origin.clone();
    broker.mobile.set_https();
    let url = serve_link(broker, database, keyfile, origin.clone());
    let owner = broker.clone();
    server.on_shutdown(move || close_pages(&owner));
    let parts = Arc::new(parts);
    if let Some(path) = page.capture_socket {
        let close = start_capture(broker, path, &parts)?;
        let owner = broker.clone();
        server.on_shutdown(move || {
            close();
            close_pages(&owner);
        });
    }
    server.start(Arc::new(Pages(Site { broker: broker.clone(), local_origin: Some(origin), parts })))?;
    Ok((server, url))
}
