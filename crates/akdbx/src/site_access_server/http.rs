//! The HTTP side of the server: one request per connection, one thread per connection.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, LazyLock};
use std::thread;
use std::time::Duration;

use icu_properties::props::GeneralCategory;

use super::headers::{Headers, LONGEST_LINE, MOST_HEADERS, Problem, latin1, read_line};
use super::limits::Kind;
use super::{App, Fault, MAX_BODY, RateLimiter, Store, ZERO, refused};
use crate::VERSION;
use crate::clock::Clock;
use crate::json::{self, Value, json};
use crate::site_access as schema;
use crate::site_url::UrlParts;
use crate::text::{category, is_space, strip, words};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8775";

/// Seconds without any data from or to a client before its request ends.
const TIMEOUT: Duration = Duration::from_secs(15);
static LANDING: LazyLock<String> = LazyLock::new(|| {
    include_str!("../../assets/site_access_landing.txt").replace("{action_help}", schema::ACTION_HELP)
});

/// The method and path, for the log. No client address reaches the log.
struct Request {
    method: String,
    path: String,
    /// The client sent no version, so the answer has no header.
    bare: bool,
    headers: Headers,
    peer: String,
}

/// The status, content type, headers and body of an answer.
struct Answer {
    status: u16,
    reason: String,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Content Too Large",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        _ => "Internal Server Error",
    }
}

impl Answer {
    fn empty(status: u16, headers: &[(&'static str, &str)]) -> Self {
        let mut headers: Vec<_> = headers.iter().map(|(name, value)| (*name, (*value).to_owned())).collect();
        headers.push(("Content-Length", "0".to_owned()));
        Answer { status, reason: reason(status).to_owned(), headers, body: Vec::new() }
    }

    fn new(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        let headers = vec![
            ("Content-Type", content_type.to_owned()),
            ("Content-Length", body.len().to_string()),
            ("Cache-Control", "no-store".to_owned()),
            ("X-Content-Type-Options", "nosniff".to_owned()),
            ("Access-Control-Allow-Origin", "*".to_owned()),
            ("Connection", "close".to_owned()),
        ];
        Answer { status, reason: reason(status).to_owned(), headers, body }
    }

    fn json(status: u16, value: &Value) -> Self {
        Answer::new(status, "application/json", json::indented(value, 1).into_bytes())
    }

    /// The page for a request that the server cannot read.
    fn page(status: u16, reason: String, explanation: &str) -> Self {
        let escape = |text: &str| text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let body = include_str!("../../assets/site_access_error.html")
            .replace("{code}", &status.to_string())
            .replace("{explain}", &escape(explanation))
            .replace("{message}", &escape(&reason))
            .into_bytes();
        let headers = vec![
            ("Connection", "close".to_owned()),
            ("Content-Type", "text/html;charset=utf-8".to_owned()),
            ("Content-Length", body.len().to_string()),
        ];
        Answer { status, reason, headers, body }
    }

    fn write(&self, request: &Request, stream: &mut impl Write) -> io::Result<()> {
        let mut head = format!("HTTP/1.0 {} {}\r\n", self.status, self.reason);
        head.push_str("Server: akdbx-site-access \r\n");
        head.push_str(&format!("Date: {}\r\n", chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S GMT")));
        for (name, value) in &self.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut data: Vec<u8> = Vec::new();
        if !request.bare {
            // The reason can hold characters of the request, one byte each.
            data.extend(head.chars().map(|c| u8::try_from(c).unwrap_or(b'?')));
        }
        if request.method != "HEAD" {
            data.extend(&self.body);
        }
        stream.write_all(&data)?;
        stream.flush()
    }
}

/// True for `HTTP/x.y` below version 2.
fn is_supported_version(version: &str) -> bool {
    let Some((major, minor)) = version.strip_prefix("HTTP/").and_then(|version| version.split_once('.'))
    else {
        return false;
    };
    let number = |text: &str| (1..=10).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
    number(major) && number(minor) && major.parse::<u64>().is_ok_and(|major| major < 2)
}

enum Input {
    Request(Request),
    /// A request with a readable first line and too many or too long headers.
    BadHeaders(Request, Answer),
}

impl Request {
    /// Read the first line and the headers. `None` for a first line that is no HTTP request: the connection
    /// then ends without an answer.
    fn read(stream: &mut impl BufRead, peer: String) -> io::Result<Option<Input>> {
        let line = read_line(stream)?;
        if line.len() > LONGEST_LINE {
            return Ok(None);
        }
        let line = latin1(&line);
        let words: Vec<&str> = words(&line).collect();
        let (method, path, version) = match words[..] {
            [method, path] if method == "GET" => (method, path, None),
            [method, path, version] if is_supported_version(version) => (method, path, Some(version)),
            _ => return Ok(None),
        };
        // An address that starts with `//` would name another host.
        let path = if path.starts_with("//") {
            &path[path.len() - path.trim_start_matches('/').len() - 1..]
        } else {
            path
        };
        let bare = version.is_none_or(|version| version == "HTTP/0.9");
        let (method, path) = (method.to_owned(), path.to_owned());
        let mut request = Request { method, path, bare, headers: Headers::default(), peer };
        if version.is_none() {
            return Ok(Some(Input::Request(request)));
        }
        request.headers = match Headers::read(stream)? {
            Ok(headers) => headers,
            Err(problem) => {
                let (reason, explanation) = match problem {
                    Problem::LongLine => (
                        "Line too long",
                        format!("got more than {LONGEST_LINE} bytes when reading header line"),
                    ),
                    Problem::TooMany => ("Too many headers", format!("got more than {MOST_HEADERS} headers")),
                };
                let answer = Answer::page(431, reason.to_owned(), &explanation);
                return Ok(Some(Input::BadHeaders(request, answer)));
            }
        };
        Ok(Some(Input::Request(request)))
    }

    /// The address of the client. Caddy sets X-Forwarded-For from Cloudflare's CF-Connecting-IP; the server
    /// listens on loopback only, so this header is the proxy's.
    fn client(&self) -> &str {
        let forwarded = strip(self.headers.get("X-Forwarded-For").split(',').next().unwrap_or_default());
        if forwarded.is_empty() { &self.peer } else { forwarded }
    }

    fn body(&self, stream: &mut impl Read) -> Result<Value, Fault> {
        let length = match self.headers.get("Content-Length") {
            "" => Some(0),
            text => whole_number(text),
        };
        let Some(length) = length else { return refused(400, "bad Content-Length") };
        let limit = MAX_BODY as i64;
        if !(1..=limit).contains(&length) {
            let status = if length > limit { 413 } else { 400 };
            return refused(status, format!("body must be 1..{MAX_BODY} bytes"));
        }
        let mut data = Vec::new();
        stream
            .take(length.unsigned_abs())
            .read_to_end(&mut data)
            .map_err(|error| Fault::Internal(if is_timeout(&error) { "TimeoutError" } else { "OSError" }))?;
        read_json(&data)
    }

    fn log(&self) {
        let path = self.path.split('?').next().unwrap_or_default();
        eprintln!("{} {}", self.method, path.chars().take(80).collect::<String>());
    }
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

/// A whole number with an optional sign, and single underscores between digits. A number that does not fit is
/// the largest or smallest one.
fn whole_number(text: &str) -> Option<i64> {
    let text = text.trim_matches(is_space);
    let (negative, digits) = match text.strip_prefix(['-', '+']) {
        Some(digits) => (text.starts_with('-'), digits),
        None => (false, text),
    };
    let groups =
        digits.split('_').all(|group| !group.is_empty() && group.bytes().all(|b| b.is_ascii_digit()));
    // Longer numbers are not converted.
    if !groups || digits.len() > 4300 {
        return None;
    }
    let number = digits.replace('_', "").parse().unwrap_or(i64::MAX);
    Some(if negative { -number } else { number })
}

/// The JSON of a body, where no object has two `action` keys: a decoder drops one of them.
fn read_json(data: &[u8]) -> Result<Value, Fault> {
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let text = std::str::from_utf8(data).ok();
    match text.and_then(|text| Some((text, serde_json::from_str(text).ok()?))) {
        Some((text, _)) if has_two_actions(text) => refused(400, "give exactly one action"),
        Some((_, value)) => Ok(value),
        None => refused(400, "body must be JSON"),
    }
}

/// True when an object of this valid JSON text has the key `action` twice.
fn has_two_actions(text: &str) -> bool {
    // For each open object or list: it has the key.
    let mut open: Vec<bool> = Vec::new();
    let mut rest = text;
    while let Some(place) = rest.find(['{', '[', '}', ']', '"']) {
        let (mark, after) = rest[place..].split_at(1);
        rest = after;
        match mark {
            "{" | "[" => open.push(false),
            "}" | "]" => drop(open.pop()),
            _ => {
                let mut escaped = false;
                let end = after.find(|c| {
                    let ends = c == '"' && !escaped;
                    escaped = c == '\\' && !escaped;
                    ends
                });
                let Some(end) = end else { return false };
                rest = &after[end + 1..];
                let is_key = rest.trim_start().starts_with(':');
                let name = || serde_json::from_str::<String>(&format!("\"{}\"", &after[..end]));
                if is_key
                    && name().is_ok_and(|name| name == "action")
                    && let Some(seen) = open.last_mut()
                    && std::mem::replace(seen, true)
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Decode percent escapes in the ASCII parts of a text. Bytes that are not UTF-8 become replacement characters.
fn unquote(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest.find(|c: char| !c.is_ascii()).unwrap_or(rest.len());
        let (ascii, after) = rest.split_at(end);
        let mut data = Vec::with_capacity(ascii.len());
        let mut bytes = ascii.as_bytes();
        while let [first, tail @ ..] = bytes {
            let digit = |place: usize| tail.get(place).and_then(|b| char::from(*b).to_digit(16));
            match (first, digit(0), digit(1)) {
                (b'%', Some(high), Some(low)) => {
                    data.push((high * 16 + low) as u8);
                    bytes = &tail[2..];
                }
                _ => {
                    data.push(*first);
                    bytes = tail;
                }
            }
        }
        output.push_str(&String::from_utf8_lossy(&data));
        let plain = after.find(|c: char| c.is_ascii()).unwrap_or(after.len());
        output.push_str(&after[..plain]);
        rest = &after[plain..];
    }
    output
}

/// A count in a query, in digits of any script. The largest number stands for all that do not fit.
fn count(text: &str) -> Option<i64> {
    let is_digit = |c: char| c.is_ascii_digit() || category(c) == GeneralCategory::DecimalNumber;
    // The digits of a script stand together, from zero to nine.
    let value = |c: char| {
        let before = (0..c as u32).rev().map_while(char::from_u32).take_while(|c| is_digit(*c)).count();
        (before % 10) as i64
    };
    let good = !text.is_empty() && text.chars().all(is_digit);
    good.then(|| text.chars().fold(0_i64, |number, c| number.saturating_mul(10).saturating_add(value(c))))
}

impl App {
    fn answer(&self, request: &Request, stream: &mut impl Read) -> Result<Answer, Fault> {
        if !request.headers.get("Transfer-Encoding").is_empty() {
            return refused(400, "Transfer-Encoding is not accepted; send Content-Length");
        }
        let url = UrlParts::parse(&request.path).map_err(|_| Fault::Internal("ValueError"))?;
        let path = match url.path.trim_end_matches('/') {
            "" => "/",
            path => path,
        };
        let pairs: Vec<(String, String)> = url
            .query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                (unquote(&name.replace('+', " ")), unquote(&value.replace('+', " ")))
            })
            .collect();
        if pairs.iter().filter(|(name, _)| name == "action").count() > 1 {
            return refused(400, "give exactly one action");
        }
        // An empty value means the same as none.
        let query = |name: &str| {
            let found = pairs.iter().rev().find(|(known, value)| known == name && !value.is_empty());
            found.map(|(_, value)| value.as_str())
        };
        let number = |name: &str, missing| match query(name) {
            None => Ok(missing),
            Some(text) => match count(text) {
                Some(number) => Ok(number),
                None => refused(400, format!("{name} must be a number")),
            },
        };
        let ok = |value: Value| Ok(Answer::json(200, &value));
        match request.method.as_str() {
            "GET" | "HEAD" => {
                self.limiter.check(Kind::Read, request.client())?;
                match path {
                    "/" => Ok(Answer::new(200, "text/plain; charset=utf-8", LANDING.as_bytes().to_vec())),
                    "/healthz" => ok(json!({"ok": true})),
                    "/v1/schema" => ok(schema::schema_description()),
                    "/v1/stats" => ok(self.stats()?),
                    "/v1/sites" => ok(self.sites(&json!(query("vendor")), number("limit", 200)?)?),
                    "/mcp" => Ok(Answer::empty(405, &[("Allow", "POST")])),
                    _ => match path.strip_prefix("/v1/sites/") {
                        Some(site) => {
                            let attempts = json!(number("attempts", 0)?);
                            ok(self.site(&unquote(site), &json!(query("action")), &Value::Null, &attempts)?)
                        }
                        None => refused(404, "not found"),
                    },
                }
            }
            "POST" => {
                match path {
                    "/v1/attempts" => return ok(self.submit(&request.body(stream)?, request.client())?),
                    "/v1/withdraw" => return ok(self.withdraw(&request.body(stream)?, request.client())?),
                    _ => self.limiter.check(Kind::Read, request.client())?,
                }
                match path {
                    "/v1/lookup" => ok(self.lookup(&request.body(stream)?)?),
                    "/mcp" => match self.mcp(&request.body(stream)?)? {
                        None => Ok(Answer::empty(202, &[])),
                        Some(answer) => ok(answer),
                    },
                    _ => refused(404, "not found"),
                }
            }
            _ => Ok(Answer::empty(
                204,
                &[
                    ("Access-Control-Allow-Origin", "*"),
                    ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
                    (
                        "Access-Control-Allow-Headers",
                        "Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
                    ),
                ],
            )),
        }
    }

    fn lookup(&self, body: &Value) -> Result<Value, Fault> {
        let known = |name: &String| ["site", "action", "default_setup", "attempts"].contains(&name.as_str());
        let body = body.as_object().filter(|body| body.keys().all(known));
        let Some((body, site)) = body.and_then(|body| Some((body, body.get("site")?.as_str()?))) else {
            return refused(400, r#"body must be {"site", "action", "default_setup"?}"#);
        };
        let value = |name: &str| body.get(name).unwrap_or(&Value::Null);
        self.site(site, value("action"), value("default_setup"), body.get("attempts").unwrap_or(&ZERO))
    }

    fn respond(&self, request: &Request, stream: &mut impl Read) -> Answer {
        match request.method.as_str() {
            "GET" | "HEAD" | "POST" | "OPTIONS" => {}
            "PUT" | "DELETE" | "PATCH" => return Answer::json(405, &json::refused("method not allowed")),
            method => {
                request.log();
                let reason = format!("Unsupported method ({})", schema::quoted(method));
                return Answer::page(501, reason, "Server does not support this operation");
            }
        }
        match self.answer(request, stream) {
            Ok(answer) => answer,
            Err(Fault::Refused(status, message)) => Answer::json(status, &json::refused(message)),
            Err(Fault::Internal(name)) => {
                eprintln!("error: {name}");
                Answer::json(500, &json::refused("internal error"))
            }
        }
    }

    /// Answer the one request of a connection: a body that the server did not read can never be parsed as a
    /// second request (request smuggling past the proxy's client address and the rate limits).
    fn serve(&self, stream: &TcpStream, peer: SocketAddr) -> io::Result<()> {
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let mut reader = BufReader::new(stream);
        let (request, answer) = match Request::read(&mut reader, peer.ip().to_string())? {
            None => return Ok(()),
            Some(Input::Request(request)) => {
                let answer = self.respond(&request, &mut reader);
                (request, answer)
            }
            Some(Input::BadHeaders(request, answer)) => {
                request.log();
                (request, answer)
            }
        };
        request.log();
        answer.write(&request, &mut &*stream)?;
        stream.shutdown(Shutdown::Write)
    }
}

/// A server that listens on its address.
pub struct Server {
    listener: TcpListener,
    app: Arc<App>,
}

impl Server {
    pub fn bind(app: App, host: &str, port: u16) -> io::Result<Server> {
        let addresses: Vec<SocketAddr> =
            (host, port).to_socket_addrs()?.filter(SocketAddr::is_ipv4).collect();
        Ok(Server { listener: TcpListener::bind(&addresses[..])?, app: Arc::new(app) })
    }

    pub fn address(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Answer requests until the process ends.
    pub fn run(&self) {
        for stream in self.listener.incoming() {
            // The other clients still need answers when one connection or thread fails.
            let Ok(stream) = stream else {
                thread::sleep(Duration::from_millis(50));
                continue;
            };
            let app = Arc::clone(&self.app);
            let _ = thread::Builder::new().name("site-access".to_owned()).spawn(move || {
                if let Ok(peer) = stream.peer_addr() {
                    let _ = app.serve(&stream, peer);
                }
            });
        }
    }
}

const USAGE: &str = "usage: akdbx-site-access-server [-h] --db DB [--listen LISTEN]";

/// The value of each option, by its full name or a unique start of it.
fn options(args: &[String]) -> Result<(String, String), String> {
    let (mut db, mut listen) = (None, DEFAULT_LISTEN.to_owned());
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let (name, value) =
            arg.split_once('=').map_or((arg.as_str(), None), |(name, value)| (name, Some(value)));
        let full = ["--db", "--listen"].into_iter().find(|full| name.len() > 2 && full.starts_with(name));
        let Some(full) = full else { return Err(format!("unrecognized arguments: {arg}")) };
        let next = || args.next().map(String::as_str).filter(|value| !value.starts_with('-'));
        let value = value.or_else(next).ok_or_else(|| format!("argument {full}: expected one argument"))?;
        if full == "--db" {
            db = Some(value.to_owned());
        } else {
            value.clone_into(&mut listen);
        }
    }
    db.map(|db| (db, listen)).ok_or_else(|| "the following arguments are required: --db".to_owned())
}

/// Serve the akdbx site-access database until an interrupt. Returns the exit code.
pub fn main(args: &[String]) -> i32 {
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        println!(
            "{USAGE}\n\nServe the akdbx site-access database.\n\noptions:\n  -h, --help       show this help message \
             and exit\n  --db DB          SQLite file (created if missing)\n  --listen LISTEN  HOST:PORT (default \
             {DEFAULT_LISTEN})"
        );
        return 0;
    }
    let (db, listen) = match options(args) {
        Ok(options) => options,
        Err(problem) => {
            eprintln!("{USAGE}\nakdbx-site-access-server: error: {problem}");
            return 2;
        }
    };
    let (host, port) = listen.rsplit_once(':').unwrap_or(("", &listen));
    let Ok(port) = port.parse::<u16>() else {
        eprintln!("error: --listen must be HOST:PORT");
        return 1;
    };
    let Ok(store) = Store::open(Path::new(&db)) else {
        eprintln!("error: the database cannot be opened");
        return 1;
    };
    let app = App::new(store, RateLimiter::default(), Clock::wall());
    let server = match Server::bind(app, if host.is_empty() { "127.0.0.1" } else { host }, port) {
        Ok(server) => server,
        Err(error) => {
            eprintln!("error: {error}");
            return 1;
        }
    };
    eprintln!("akdbx site-access {VERSION} listening on {host}:{port}");
    #[cfg(unix)]
    if let Ok(mut signals) = signal_hook::iterator::Signals::new([signal_hook::consts::SIGINT]) {
        thread::spawn(move || {
            if signals.forever().next().is_some() {
                std::process::exit(0);
            }
        });
    }
    server.run();
    0
}
