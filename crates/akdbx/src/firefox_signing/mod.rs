//! Mozilla signs the generic Firefox build of a release (addons.mozilla.org, unlisted channel).
//!
//! Firefox installs an add-on permanently only when Mozilla signed it. The extension is one generic build, the
//! same for every user: it holds no broker address and no build ID. So one signature per extension version serves
//! everybody. The release attaches the signed file.
//!
//! - The upload has the same bytes as the release's unsigned Firefox archive, and the version of the build.
//! - The service needs a new version string for every version it creates. A second run for the same release, or a
//!   later release with the same extension contents, finds that version there and resumes it: it attaches the
//!   source archive if it is missing, waits for the review and downloads the signed file. The service never gives a
//!   version string back once a version was disabled or deleted; then the extension version must change.
//! - Each request runs in a short child process ([`https`]) with a fixed time. This process signs a JSON Web Token
//!   (HS256, one minute, unique `jti`) for each request; only that token goes to the child, never the secret. No
//!   output or error text holds the issuer or the secret.
//! - The review can take minutes, sometimes hours. The whole run has a time limit and then fails with a message
//!   that says how to resume. When the service has the version and only the review still runs, the result is
//!   `pending`: the release then publishes everything else, and a later job adds the signed add-on.
//! - Each version gets a source archive, because Mozilla asks for the source of generated code.
//! - The signed file must hold exactly the submitted files and Mozilla's signature files under `META-INF/`.
//!
//! The ID of the add-on is fixed, so only the account that owns that ID can sign.

pub mod https;
#[cfg(test)]
mod tests;

#[cfg(unix)]
pub(crate) use https::get;
pub use https::{ChildCommand, Request, Response, child_main, run_child};

use crate::clock::Clock;
use crate::extension_host::build;
use crate::json::{self, Object, Value, json};
use crate::random;
use crate::site_url::UrlParts;
use crate::text;
use crate::versions;
use crate::zip;
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const API_BASE: &str = "https://addons.mozilla.org/api/v5/";
/// The ID that the native host allows.
pub const ADD_ON_ID: &str = "akdbx@akdbx.org";
const CHANNEL: &str = "unlisted";
pub const ISSUER_ENV: &str = "AMO_JWT_ISSUER";
pub const SECRET_ENV: &str = "AMO_JWT_SECRET";
/// Seconds for the whole run, review included.
pub const DEFAULT_TIMEOUT: f64 = 900.0;
/// Seconds for one request. The child ends one second later.
const REQUEST_TIMEOUT: f64 = 30.0;
const UPLOAD_TIMEOUT: f64 = 60.0;
const VALIDATION_POLL: f64 = 3.0;
const REVIEW_POLL: f64 = 10.0;
/// Further tries of a request that met a network error, status 429 or a server error.
const RETRIES: usize = 4;
/// The service allows at most 300 seconds.
const TOKEN_LIFETIME: i64 = 60;
const MAX_XPI: usize = 8 * 1024 * 1024;
const MAX_UNPACKED: u64 = 32 * 1024 * 1024;
const MAX_SOURCE: usize = 8 * 1024 * 1024;
const MAX_REDIRECTS: usize = 3;
/// 50 versions a page: the author's version list, when the version lookup finds nothing.
const MAX_VERSION_PAGES: usize = 20;
/// Mozilla signs with PKCS#7 and with COSE; a signed file holds at least one complete set.
const SIGNATURE_SETS: [&[&str]; 2] = [
    &["META-INF/manifest.mf", "META-INF/mozilla.sf", "META-INF/mozilla.rsa"],
    &["META-INF/cose.manifest", "META-INF/cose.sig"],
];
const RESUME: &str = "re-run the failed release jobs to resume this version";
const BUILD_NOTES: &str = include_str!("../../assets/firefox_signing/build_notes.md");
const REBUILD_SCRIPT: &str = include_str!("../../assets/firefox_signing/rebuild.py.txt");
const DECODER_ORIGIN: &[u8] = include_bytes!("../../assets/import_assets/VENDOR.txt");

/// A refusal without a secret in its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningError {
    Refused(String),
    /// The service has the version and still reviews it when the run ends, so the release can publish the rest and
    /// a later run resumes the same version.
    ReviewPending(String),
}

impl fmt::Display for SigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SigningError::Refused(message) | SigningError::ReviewPending(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for SigningError {}

type Result<T> = std::result::Result<T, SigningError>;

fn refuse<T>(message: impl Into<String>) -> Result<T> {
    Err(SigningError::Refused(message.into()))
}

/// The generic Firefox build and its archive.
pub struct Build {
    pub version: String,
    pub files: BTreeMap<String, Vec<u8>>,
    pub xpi: Vec<u8>,
}

impl Build {
    /// The build of this program.
    pub fn current() -> io::Result<Build> {
        let files = build::build_files("firefox");
        let xpi = build::archive(&files)?;
        Ok(Build { version: build::built_version().to_owned(), files, xpi })
    }
}

/// An API token: HS256 over the issuer, a unique `jti` and a lifetime of one minute.
fn token(issuer: &str, secret: &str, now: f64, id: &str) -> Zeroizing<String> {
    let segment = |value: &Value| BASE64_URL_SAFE_NO_PAD.encode(json::compact(value));
    let now = now as i64;
    let header = segment(&json!({"alg": "HS256", "typ": "JWT"}));
    let claims = segment(&json!({"iss": issuer, "jti": id, "iat": now, "exp": now + TOKEN_LIFETIME}));
    let mut token = Zeroizing::new(format!("{header}.{claims}"));
    // A key of any length is allowed.
    if let Ok(mut signature) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) {
        signature.update(token.as_bytes());
        let signature = BASE64_URL_SAFE_NO_PAD.encode(signature.finalize().into_bytes());
        token.push('.');
        token.push_str(&signature);
    }
    token
}

/// Words of the service, made safe to show: one short line without control characters and secrets.
fn clean(message: &str, hide: &[&str]) -> String {
    let mut message = message.to_owned();
    for value in hide.iter().filter(|value| !value.is_empty()) {
        message = message.replace(value, "[withheld]");
    }
    let message: String = message.chars().map(|c| if text::is_other(c) { ' ' } else { c }).collect();
    let message = text::words(&message).collect::<Vec<_>>().join(" ");
    let short = text::truncate(&message, 200);
    if short.len() < message.len() { format!("{short}...") } else { message }
}

/// Every text in a value, without addresses and codes.
fn collect_texts<'a>(value: &'a Value, texts: &mut Vec<&'a str>) {
    match value {
        Value::String(text) => texts.push(text),
        Value::Array(items) => items.iter().take(10).for_each(|item| collect_texts(item, texts)),
        Value::Object(members) => {
            let sorted: BTreeMap<&String, &Value> = members.iter().collect();
            for (key, item) in sorted.into_iter().take(20) {
                if !["url", "edit_url", "code"].contains(&key.as_str()) {
                    collect_texts(item, texts);
                }
            }
        }
        _ => {}
    }
}

fn texts_of(value: &Value) -> Vec<&str> {
    let mut texts = Vec::new();
    collect_texts(value, &mut texts);
    texts
}

fn body_json(response: &Response) -> Value {
    serde_json::from_slice(&response.body).unwrap_or_default()
}

fn body_object(response: &Response) -> Option<Object> {
    serde_json::from_slice(&response.body).ok()
}

fn is_whole_number(value: Option<&Value>) -> bool {
    value.is_some_and(|value| value.is_i64() || value.is_u64())
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(value) => !value,
        Value::Number(value) => value.as_f64() == Some(0.0),
        Value::String(value) => value.is_empty(),
        Value::Array(value) => value.is_empty(),
        Value::Object(value) => value.is_empty(),
    }
}

/// True for an address with a user name or a password.
fn names_user(parts: &UrlParts) -> bool {
    parts.netloc.rsplit_once('@').is_some_and(|(user, _)| !user.is_empty() && user != ":")
}

/// Host and port of an HTTPS address without a user name; `None` for any other address. The port is as typed: no
/// port and 443 differ.
fn https_place(url: &str) -> Option<(String, Option<u16>)> {
    let parts = UrlParts::parse(url).ok()?;
    if parts.scheme != "https" || names_user(&parts) {
        return None;
    }
    Some((parts.hostname()?.to_lowercase(), parts.port().ok()?))
}

/// The address that a link on a page of an HTTPS address names. `None` when either cannot be read.
fn join_url(base: &str, link: &str) -> Option<String> {
    if link.is_empty() {
        return Some(base.to_owned());
    }
    let from = UrlParts::parse(base).ok()?;
    let to = UrlParts::parse(link).ok()?;
    if !to.scheme.is_empty() && to.scheme != from.scheme {
        return Some(link.to_owned());
    }
    // A `?` or `#` counts also when nothing follows it.
    let marks = link.split('#').next().is_some_and(|link| link.contains('?'));
    let mut query = marks.then_some(&to.query);
    let mut fragment = link.contains('#').then_some(&to.fragment);
    let netloc = if to.netloc.is_empty() { &from.netloc } else { &to.netloc };
    let mut path = to.path.clone();
    if to.netloc.is_empty() {
        if path.is_empty() {
            path.clone_from(&from.path);
            if query.is_none() {
                query = base.split('#').next().is_some_and(|base| base.contains('?')).then_some(&from.query);
                if fragment.is_none() {
                    fragment = base.contains('#').then_some(&from.fragment);
                }
            }
        } else {
            path = join_path(&from.path, &path);
        }
    }
    let slash = if path.is_empty() || path.starts_with('/') { "" } else { "/" };
    let mut url = format!("{}://{netloc}{slash}{path}", from.scheme);
    for (mark, part) in [('?', query), ('#', fragment)] {
        if let Some(part) = part {
            url.push(mark);
            url.push_str(part);
        }
    }
    Some(url)
}

fn join_path(base: &str, path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    if !path.starts_with('/') {
        segments.extend(base.split('/'));
        if segments.last().is_some_and(|last| !last.is_empty()) {
            segments.pop();
        }
    }
    segments.extend(path.split('/'));
    if !path.starts_with('/') {
        let last = segments.len() - 1;
        let mut place = 0;
        segments.retain(|segment| {
            place += 1;
            place == 1 || place == last + 1 || !segment.is_empty()
        });
    }
    let mut resolved = Vec::new();
    for segment in &segments {
        match *segment {
            ".." => drop(resolved.pop()),
            "." => {}
            segment => resolved.push(segment),
        }
    }
    if matches!(segments.last(), Some(&"." | &"..")) {
        resolved.push("");
    }
    let path = resolved.join("/");
    if path.is_empty() { "/".to_owned() } else { path }
}

/// Fill in a template: `{name}` stands for a value, `{name!r}` for a value between quotes, `{{` for a brace.
fn fill_in(template: &str, values: &[(&str, &str)]) -> String {
    let mut output = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(at) = rest.find(['{', '}']) {
        output.push_str(&rest[..at]);
        let (mark, after) = rest[at..].split_at(1);
        rest = after;
        if let Some(after) = rest.strip_prefix(mark) {
            output.push_str(mark);
            rest = after;
        } else if let Some((name, after)) = rest.split_once('}') {
            let (name, quote) = name.strip_suffix("!r").map_or((name, ""), |name| (name, "'"));
            let value = values.iter().find(|(key, _)| *key == name).map_or("", |(_, value)| value);
            output.extend([quote, value, quote]);
            rest = after;
        }
    }
    output + rest
}

/// What the reviewers get for a version: the files of the add-on as they are in the repository, the parts that the
/// build fills in, `BUILD.md`, and a script that makes every submitted file and the uploaded archive from them.
pub fn source_archive(version: &str, xpi: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let hash = versions::sha256_hex(xpi);
    let values = [("version", version), ("package", crate::VERSION), ("sha256", &hash)];
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut add = |name: String, data: &[u8]| files.insert(name, data.to_vec());
    add("BUILD.md".to_owned(), fill_in(BUILD_NOTES, &values).as_bytes());
    add("rebuild.py".to_owned(), fill_in(REBUILD_SCRIPT, &values).as_bytes());
    add("config.js".to_owned(), build::config_text(version).as_bytes());
    for (name, data) in build::FILES {
        add(format!("fill_extension/{name}"), data);
    }
    for (name, part) in build::content_parts() {
        add(format!("parts/{name}.js"), part.as_bytes());
    }
    for (name, data) in build::DECODER.iter().chain(&[("VENDOR.txt", DECODER_ORIGIN)]) {
        add(format!("jsQR/{name}"), data);
    }
    let files = files.iter().map(|(name, data)| (name.as_str(), data.as_slice()));
    let data = zip::compressed(files).map_err(|error| error.to_string())?;
    if data.len() > MAX_SOURCE {
        return Err("the akdbx source archive is larger than 8 MiB".into());
    }
    Ok(data)
}

/// A `multipart/form-data` body: plain fields, then one file.
fn multipart(
    fields: &[(&str, &str)],
    name: &str,
    filename: &str,
    content_type: &str,
    data: &[u8],
    boundary: &str,
) -> https::Body {
    let mut head = String::new();
    for (key, value) in fields {
        head += &format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n{value}\r\n");
    }
    head += &format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n\
         Content-Type: {content_type}\r\n\r\n"
    );
    let end = format!("\r\n--{boundary}--\r\n");
    https::Body {
        data: [head.as_bytes(), data, end.as_bytes()].concat(),
        content_type: format!("multipart/form-data; boundary={boundary}"),
    }
}

fn boundary() -> String {
    format!("akdbx-{}", random::hex(16))
}

/// Sends one request within the given seconds. `None` stands for a network failure.
pub type Runner<'a> = &'a dyn Fn(&Request, f64) -> Option<Response>;
/// Makes the source archive of a build, or says why it cannot.
pub type Source<'a> = &'a dyn Fn(&Build) -> std::result::Result<Vec<u8>, String>;

/// Where a run sends its requests, and what it takes from its surroundings.
pub struct Setup<'a> {
    /// [`API_BASE`], except for a test server.
    pub api_base: &'a str,
    /// The only certificate authorities to trust, for a test server.
    pub ca_file: Option<&'a Path>,
    pub runner: Runner<'a>,
    pub sleep: &'a dyn Fn(f64),
    pub clock: Clock,
    pub wall_clock: Clock,
    pub source: Source<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Lookup,
    Upload,
    Validation,
    Submit,
    Source,
    Review,
    Download,
}

impl Stage {
    fn name(self) -> &'static str {
        match self {
            Stage::Lookup => "lookup",
            Stage::Upload => "upload",
            Stage::Validation => "validation",
            Stage::Submit => "submit",
            Stage::Source => "source",
            Stage::Review => "review",
            Stage::Download => "download",
        }
    }
}

/// One request before its address, token and time are set.
struct Call<'a> {
    method: &'a str,
    url: String,
    body: Option<https::Body>,
    timeout: f64,
    auth: bool,
}

/// A version as the service shows it.
struct Known {
    id: Value,
    needs_source: bool,
}

/// One signing run for one build, limited in time.
struct Signer<'a> {
    issuer: &'a str,
    secret: &'a str,
    setup: &'a Setup<'a>,
    build: &'a Build,
    timeout: f64,
    deadline: f64,
    stage: Stage,
    /// The service has this version: the lookup found it, or this run created it.
    is_listed: bool,
}

fn with_detail(message: String, detail: &str, end: &str) -> SigningError {
    let mark = if detail.is_empty() { "" } else { ": " };
    SigningError::Refused(format!("{message}{mark}{detail}; {end}"))
}

impl<'a> Signer<'a> {
    fn new(issuer: &'a str, secret: &'a str, timeout: f64, setup: &'a Setup<'a>, build: &'a Build) -> Self {
        let deadline = setup.clock.now() + timeout;
        Signer { issuer, secret, setup, build, timeout, deadline, stage: Stage::Lookup, is_listed: false }
    }

    fn messages(&self, response: &Response) -> String {
        clean(&texts_of(&body_json(response)).join("; "), &[self.issuer, self.secret])
    }

    fn is_late(&self, seconds: f64) -> bool {
        self.setup.clock.now() + seconds > self.deadline
    }

    fn out_of_time(&self) -> SigningError {
        let version = &self.build.version;
        let place = if self.is_listed {
            format!("the version stays on AMO; {RESUME}")
        } else {
            format!("AMO has no version {version} from this run; re-run the failed release jobs")
        };
        let message = format!(
            "AMO has not signed {version} within {} seconds (stage {}); {place}",
            self.timeout as i64,
            self.stage.name()
        );
        if self.is_listed && self.stage == Stage::Review {
            SigningError::ReviewPending(message)
        } else {
            SigningError::Refused(message)
        }
    }

    /// The time for a request that ends, with the second in which its child stops, by the end of the run.
    fn budget(&self, limit: f64) -> f64 {
        limit.min(self.deadline - self.setup.clock.now() - 1.0)
    }

    fn api_url(&self, path: &str) -> String {
        join_url(self.setup.api_base, path).unwrap_or_default()
    }

    fn add_on_url(&self, path: &str) -> String {
        self.api_url(&format!("addons/addon/{ADD_ON_ID}/{path}"))
    }

    fn get(&self, url: String) -> Result<Response> {
        self.call(Call { method: "GET", url, body: None, timeout: REQUEST_TIMEOUT, auth: true })
    }

    fn send(&self, method: &str, url: String, body: https::Body, timeout: f64) -> Result<Response> {
        self.call(Call { method, url, body: Some(body), timeout, auth: true })
    }

    fn call(&self, call: Call<'_>) -> Result<Response> {
        // No request outlasts the run: the child ends one second after its time, by the end of the run.
        let timeout = self.budget(call.timeout);
        if timeout < 1.0 {
            return Err(self.out_of_time());
        }
        let mut request = Request {
            method: call.method.to_owned(),
            url: call.url,
            timeout,
            body: call.body,
            ca_file: self.setup.ca_file.map(Path::to_owned),
            token: None,
        };
        let mut pause = 2.0;
        let mut attempt = 0;
        let response = loop {
            if call.auth {
                request.token =
                    Some(token(self.issuer, self.secret, self.setup.wall_clock.now(), &random::hex(16)));
            }
            let response = (self.setup.runner)(&request, request.timeout + 1.0);
            let status = response.as_ref().map(|response| response.status);
            match response {
                Some(response) if response.status != 429 && response.status < 500 => break response,
                _ => {}
            }
            if attempt == RETRIES || self.is_late(pause + 2.0) {
                return refuse(match status {
                    None => format!("AMO could not be reached (network error or timeout); {RESUME}"),
                    Some(status) => format!("AMO is busy or failed (HTTP {status}); {RESUME}"),
                });
            }
            (self.setup.sleep)(pause);
            attempt += 1;
            pause *= 2.0;
            // At least one second: two were left before the pause.
            request.timeout = self.budget(request.timeout);
        };
        if response.status == 401 {
            return refuse(format!(
                "AMO refused the API key (HTTP 401): check the {ISSUER_ENV} and {SECRET_ENV} secrets and this \
                 runner's clock; nothing signed"
            ));
        }
        Ok(response)
    }

    fn owner_refusal(&self, response: &Response) -> SigningError {
        let detail = self.messages(response);
        let detail = if detail.is_empty() { detail } else { format!(". AMO says: {detail}") };
        SigningError::Refused(format!(
            "AMO refused add-on ID {ADD_ON_ID} (HTTP {}): another AMO account owns this ID (only that account can \
             sign akdbx), or this API key cannot manage it{detail}; nothing signed",
            response.status
        ))
    }

    /// The service's record of this version, or `None` when it has no such version (or no such add-on).
    ///
    /// The lookup by version string (with `v` before it) comes first. The service does not document that it shows an
    /// unlisted version there, so a miss is checked in the author's list of all versions before the version counts as
    /// new.
    fn find_version(&self) -> Result<Option<Known>> {
        let version = &self.build.version;
        if let Some(record) = self.record(&format!("v{version}"))? {
            return Ok(Some(record));
        }
        let mut url = self.add_on_url("versions/?filter=all_with_unlisted&page_size=50");
        for _ in 0..MAX_VERSION_PAGES {
            let response = self.get(url)?;
            match response.status {
                // No add-on with this ID yet: the first upload creates it.
                404 => return Ok(None),
                403 => return Err(self.owner_refusal(&response)),
                _ => {}
            }
            let page = body_object(&response).filter(|_| response.status == 200);
            let results = page.as_ref().and_then(|page| page.get("results")).and_then(Value::as_array);
            let (Some(page), Some(results)) = (&page, results) else {
                return refuse(format!(
                    "AMO refused the version list (HTTP {}); nothing signed",
                    response.status
                ));
            };
            let is_wanted =
                |item: &&Value| item["version"] == json!(version) && is_whole_number(item.get("id"));
            if let Some(item) = results.iter().find(is_wanted) {
                return match self.record(&item["id"].to_string())? {
                    None => {
                        refuse(format!("AMO lists version {version} but does not show it; nothing signed"))
                    }
                    record => Ok(record),
                };
            }
            match page.get("next") {
                None | Some(Value::Null) => return Ok(None),
                // Pages come from the API's own origin only, so the token never goes elsewhere.
                Some(Value::String(next)) if self.is_api_origin(next) => url = next.clone(),
                Some(_) => {
                    return refuse("AMO named a version list page on another origin; nothing signed");
                }
            }
        }
        refuse(format!(
            "AMO lists more than {} versions of {ADD_ON_ID}; nothing signed",
            MAX_VERSION_PAGES * 50
        ))
    }

    /// One version record by its number or version string, or `None` when it does not exist.
    fn record(&self, key: &str) -> Result<Option<Known>> {
        let version = &self.build.version;
        let response = self.get(self.add_on_url(&format!("versions/{key}/")))?;
        match response.status {
            404 => return Ok(None),
            403 => return Err(self.owner_refusal(&response)),
            _ => {}
        }
        let is_wanted = |record: &Object| {
            response.status == 200
                && is_whole_number(record.get("id"))
                && record.get("version").and_then(Value::as_str) == Some(version)
        };
        match body_object(&response).filter(is_wanted) {
            Some(mut record) => Ok(Some(Known {
                id: record["id"].take(),
                // The service shows the source to the author: nothing until an archive is attached.
                needs_source: record.get("source").is_some_and(is_empty),
            })),
            None => refuse(format!(
                "AMO refused the version lookup of {version} (HTTP {}); nothing signed",
                response.status
            )),
        }
    }

    fn is_api_origin(&self, url: &str) -> bool {
        https_place(url).is_some_and(|place| https_place(self.setup.api_base) == Some(place))
    }

    fn upload(&mut self) -> Result<String> {
        let version = &self.build.version;
        self.stage = Stage::Upload;
        let filename = format!("akdbx-firefox-{version}.xpi");
        let form = multipart(
            &[("channel", CHANNEL)],
            "upload",
            &filename,
            "application/x-xpinstall",
            &self.build.xpi,
            &boundary(),
        );
        let response = self.send("POST", self.api_url("addons/upload/"), form, UPLOAD_TIMEOUT)?;
        let upload = body_object(&response).filter(|_| matches!(response.status, 200..=202));
        let upload = upload.as_ref().and_then(|data| data.get("uuid")).and_then(Value::as_str);
        let Some(upload) = upload.filter(|id| is_upload_id(id)) else {
            let message = format!("AMO refused the upload of {version} (HTTP {})", response.status);
            return Err(with_detail(message, &self.messages(&response), "nothing signed"));
        };
        self.stage = Stage::Validation;
        let result = loop {
            let response = self.get(self.api_url(&format!("addons/upload/{upload}/")))?;
            let Some(data) = body_object(&response).filter(|_| response.status == 200) else {
                return refuse(format!(
                    "AMO refused the upload status (HTTP {}); nothing signed",
                    response.status
                ));
            };
            if data.get("processed") == Some(&Value::Bool(true)) {
                break Value::Object(data);
            }
            if self.is_late(VALIDATION_POLL + REQUEST_TIMEOUT) {
                return Err(self.out_of_time());
            }
            (self.setup.sleep)(VALIDATION_POLL);
        };
        if result["valid"] == Value::Bool(true) {
            return Ok(upload.to_owned());
        }
        let messages = result["validation"]["messages"].as_array().map(Vec::as_slice).unwrap_or_default();
        let errors = messages.iter().filter(|message| message["type"] == "error").take(3);
        let errors: Vec<String> = errors
            .map(|message| [texts_of(&message["message"]), texts_of(&message["file"])].concat().join(" "))
            .collect();
        let detail = clean(&errors.join("; "), &[self.issuer, self.secret]);
        Err(with_detail(format!("AMO validation failed for {version}"), &detail, "nothing signed"))
    }

    /// Create the version from the upload: its record, or `None` when the service already has that version.
    fn create(&mut self, upload: &str) -> Result<Option<Known>> {
        let version = &self.build.version;
        self.stage = Stage::Submit;
        let body = https::Body {
            data: json::spaced(&json!({"version": {"upload": upload}})).into_bytes(),
            content_type: "application/json".into(),
        };
        let response = self.send("PUT", self.add_on_url(""), body, REQUEST_TIMEOUT)?;
        let status = response.status;
        let id = &body_json(&response)["version"]["id"];
        if matches!(status, 200..=202) && is_whole_number(Some(id)) {
            return Ok(Some(Known { id: id.clone(), needs_source: true }));
        }
        let detail = self.messages(&response);
        if status == 409 && detail.contains("already exists") {
            // Another run created it first: it must be looked up again.
            return Ok(None);
        }
        if status == 409 && detail.contains("uploaded before and deleted") {
            return refuse(format!(
                "AMO had version {version} before and deleted it, so it can never be used again; bump the fill \
                 extension version (docs/releasing.md); nothing signed"
            ));
        }
        if matches!(status, 403 | 409) {
            return Err(self.owner_refusal(&response));
        }
        Err(with_detail(format!("AMO refused version {version} (HTTP {status})"), &detail, "nothing signed"))
    }

    /// Attach the source archive, which the service asks for when code is generated.
    fn attach_source(&mut self, id: &Value) -> Result<()> {
        let version = &self.build.version;
        self.stage = Stage::Source;
        let data = (self.setup.source)(self.build).map_err(|error| {
            SigningError::Refused(format!(
                "the akdbx source archive could not be built ({error}); nothing signed"
            ))
        })?;
        let filename = format!("akdbx-source-{version}.zip");
        let form = multipart(&[], "source", &filename, "application/zip", &data, &boundary());
        let response =
            self.send("PATCH", self.add_on_url(&format!("versions/{id}/")), form, UPLOAD_TIMEOUT)?;
        if matches!(response.status, 200..=202) {
            return Ok(());
        }
        let message = format!("AMO refused the source archive of {version} (HTTP {})", response.status);
        Err(with_detail(message, &self.messages(&response), RESUME))
    }

    /// Wait for the review: the address and the hash of the signed file.
    fn wait_for_review(&mut self, id: &Value) -> Result<(String, Option<String>)> {
        self.stage = Stage::Review;
        loop {
            let response = self.get(self.add_on_url(&format!("versions/{id}/")))?;
            let data = body_object(&response).filter(|_| response.status == 200);
            let file = data.as_ref().and_then(|data| data.get("file")).and_then(Value::as_object);
            let (Some(data), Some(file)) = (&data, file) else {
                return refuse(format!(
                    "AMO refused the version status (HTTP {}); {RESUME}",
                    response.status
                ));
            };
            let text = |key: &str| file.get(key).and_then(Value::as_str).map(str::to_owned);
            let status = text("status");
            if let (Some("public"), Some(url)) = (status.as_deref(), text("url")) {
                return Ok((url, text("hash")));
            }
            if status.as_deref() == Some("disabled") || data.get("is_disabled") == Some(&Value::Bool(true)) {
                return refuse(format!(
                    "Mozilla did not sign {} (file status disabled: rejected or disabled on AMO); AMO never accepts \
                     this version string again, so bump the fill extension version (docs/releasing.md); nothing signed",
                    self.build.version
                ));
            }
            if self.is_late(REVIEW_POLL + REQUEST_TIMEOUT) {
                return Err(self.out_of_time());
            }
            (self.setup.sleep)(REVIEW_POLL);
        }
    }

    fn download(&mut self, mut url: String, hash: Option<&str>) -> Result<Vec<u8>> {
        self.stage = Stage::Download;
        for _ in 0..=MAX_REDIRECTS {
            if https_place(&url).is_none() {
                return refuse("AMO named an unusable download address for the signed add-on; nothing saved");
            }
            // The token goes only to the API's own origin; a redirect elsewhere gets none.
            let auth = self.is_api_origin(&url);
            let call = Call { method: "GET", url: url.clone(), body: None, timeout: REQUEST_TIMEOUT, auth };
            let response = self.call(call)?;
            match response.location {
                Some(location)
                    if matches!(response.status, 301 | 302 | 303 | 307 | 308) && !location.is_empty() =>
                {
                    url = join_url(&url, &location).unwrap_or_default();
                }
                _ if response.status != 200 => {
                    return refuse(format!(
                        "AMO refused the signed add-on download (HTTP {}); {RESUME}",
                        response.status
                    ));
                }
                _ => {
                    verify(self.build, &response.body, hash)?;
                    return Ok(response.body);
                }
            }
        }
        refuse(format!("AMO redirected the signed add-on download too often; {RESUME}"))
    }

    /// The signed file: an existing version of the build is resumed, else one is created.
    fn sign(&mut self) -> Result<Vec<u8>> {
        let known = self.find_version()?;
        self.is_listed = known.is_some();
        let known = match known {
            Some(known) => known,
            None => {
                let upload = self.upload()?;
                let created = match self.create(&upload)? {
                    Some(created) => Some(created),
                    None => {
                        self.stage = Stage::Lookup;
                        self.find_version()?
                    }
                };
                let Some(created) = created else {
                    return refuse(format!(
                        "AMO said version {} exists but does not list it; {RESUME}",
                        self.build.version
                    ));
                };
                self.is_listed = true;
                created
            }
        };
        if known.needs_source {
            self.attach_source(&known.id)?;
        }
        let (url, hash) = self.wait_for_review(&known.id)?;
        self.download(url, hash.as_deref())
    }
}

/// An ID of an upload: a UUID with or without its dashes.
fn is_upload_id(id: &str) -> bool {
    let hex = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    match id.len() {
        32 => id.bytes().all(hex),
        36 => id.bytes().all(|byte| hex(byte) || byte == b'-'),
        _ => false,
    }
}

fn is_signature_file(name: &str) -> bool {
    name.strip_prefix("META-INF/").is_some_and(|name| {
        (1..=64).contains(&name.len())
            && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    })
}

/// The signed file must be the submitted build and Mozilla's signature files, nothing else.
pub fn verify(build: &Build, data: &[u8], hash: Option<&str>) -> Result<()> {
    let is_signed_build = || -> Option<()> {
        let require = |condition: bool| condition.then_some(());
        require(!data.is_empty() && data.len() <= MAX_XPI)?;
        if let Some(wanted) = hash.and_then(|hash| hash.strip_prefix("sha256:")) {
            let found = versions::hex(&Sha256::digest(data));
            require(wanted.to_lowercase().as_bytes().ct_eq(found.as_bytes()).into())?;
        }
        let archive = zip::Archive::open(data)?;
        let names: HashSet<&str> = archive.entries.iter().map(|entry| entry.name.as_str()).collect();
        let size = archive.entries.iter().map(|entry| u128::from(entry.size)).sum::<u128>();
        require(names.len() == archive.entries.len() && size <= MAX_UNPACKED.into())?;
        require(build.files.keys().all(|name| names.contains(name.as_str())))?;
        // An unsigned copy of the upload is refused too.
        require(SIGNATURE_SETS.iter().any(|set| set.iter().all(|name| names.contains(name))))?;
        archive.entries.iter().try_for_each(|entry| match build.files.get(&entry.name) {
            Some(content) => require(archive.read(entry)?.as_slice() == content),
            None => require(is_signature_file(&entry.name)),
        })
    };
    is_signed_build().ok_or_else(|| {
        SigningError::Refused(format!(
            "the signed add-on from AMO does not match the {} build; nothing saved",
            build.version
        ))
    })
}

enum NotSaved {
    Refused(SigningError),
    Io,
}

impl From<io::Error> for NotSaved {
    fn from(_: io::Error) -> Self {
        NotSaved::Io
    }
}

/// Save the file. One that exists is never replaced.
fn save(folder: &Path, name: &str, data: &[u8]) -> std::result::Result<(), NotSaved> {
    fs::create_dir_all(folder)?;
    let target = folder.join(name);
    match fs::File::create_new(&target) {
        Ok(mut file) => Ok(file.write_all(data)?),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let mut found = Vec::new();
            fs::File::open(&target)?.take(MAX_XPI as u64 + 1).read_to_end(&mut found)?;
            if found == data {
                return Ok(());
            }
            let message = format!("{} exists with other contents; nothing saved", target.display());
            Err(NotSaved::Refused(SigningError::Refused(message)))
        }
        Err(error) => Err(error.into()),
    }
}

/// The options of the signing step.
#[derive(Debug, Clone, PartialEq)]
pub struct Options {
    /// The folder for the signed file. It is created if it is missing.
    pub output: PathBuf,
    /// Seconds for the whole run, review included.
    pub timeout: f64,
}

const USAGE: &str = "usage: akdbx firefox-signing [-h] --output OUTPUT [--timeout TIMEOUT]";

impl Options {
    /// Read `--output FOLDER` and `--timeout SECONDS`. The error is the text for the user.
    pub fn parse(arguments: &[String]) -> std::result::Result<Options, String> {
        let error = |message: String| format!("{USAGE}\nakdbx firefox-signing: error: {message}");
        let (mut output, mut timeout) = (None, DEFAULT_TIMEOUT);
        let mut unknown = Vec::new();
        let mut rest = arguments.iter();
        while let Some(argument) = rest.next() {
            let (name, value) = argument
                .split_once('=')
                .map_or((argument.as_str(), None), |(name, value)| (name, Some(value)));
            if !matches!(name, "--output" | "--timeout") {
                unknown.push(argument.as_str());
                continue;
            }
            let value = value.or_else(|| rest.next().map(String::as_str));
            let value = value.ok_or_else(|| error(format!("argument {name}: expected one argument")))?;
            if name == "--output" {
                output = Some(PathBuf::from(value));
            } else {
                timeout = text::strip(value)
                    .parse()
                    .map_err(|_| error(format!("argument --timeout: invalid float value: '{value}'")))?;
            }
        }
        let output = output.ok_or_else(|| error("the following arguments are required: --output".into()))?;
        if !unknown.is_empty() {
            return Err(error(format!("unrecognized arguments: {}", unknown.join(" "))));
        }
        Ok(Options { output, timeout })
    }
}

/// The API key from the environment. An empty value counts as none.
pub struct ApiKey {
    pub issuer: Zeroizing<String>,
    pub secret: Zeroizing<String>,
}

impl ApiKey {
    pub fn from_environment() -> ApiKey {
        let read = |name| Zeroizing::new(std::env::var(name).unwrap_or_default());
        ApiKey { issuer: read(ISSUER_ENV), secret: read(SECRET_ENV) }
    }
}

/// Sign the build and save the signed file as `name`. Return the exit status and the result for the release.
///
/// Status 0: signed. 3: there is no API key, so the release has no signed add-on. 4: the service has the version
/// and still reviews it. 1: any other refusal, or no time left.
pub fn run(options: &Options, key: &ApiKey, name: &str, build: &Build, setup: &Setup<'_>) -> (i32, Value) {
    if key.issuer.is_empty() || key.secret.is_empty() {
        let error = format!(
            "{ISSUER_ENV} and {SECRET_ENV} are not both set, so Mozilla signs nothing; this release has no signed \
             Firefox add-on"
        );
        return (3, json!({"ok": false, "state": "unsigned", "file": name, "error": error}));
    }
    if !(60.0..=6.0 * 3600.0).contains(&options.timeout) {
        let error = "--timeout must be 60 to 21600 seconds; nothing submitted";
        return (1, json!({"ok": false, "error": error}));
    }
    let version = &build.version;
    let mut signer = Signer::new(&key.issuer, &key.secret, options.timeout, setup, build);
    let result = signer.sign().map_err(NotSaved::Refused).and_then(|data| {
        save(&options.output, name, &data)?;
        Ok(data)
    });
    let stage = signer.stage.name();
    let shown = |message: &str| clean(message, &[&key.issuer, &key.secret]);
    match result {
        Ok(data) => {
            let hash = versions::hex(&Sha256::digest(&data));
            let result = json!({
                "ok": true, "state": "signed", "addon_id": ADD_ON_ID, "version": version, "channel": CHANNEL,
                "file": name, "size": data.len(), "sha256": hash,
            });
            (0, result)
        }
        Err(NotSaved::Refused(SigningError::ReviewPending(message))) => {
            let error = shown(&message);
            (4, json!({"ok": false, "state": "pending", "version": version, "stage": stage, "error": error}))
        }
        Err(NotSaved::Refused(SigningError::Refused(message))) => {
            (1, json!({"ok": false, "version": version, "stage": stage, "error": shown(&message)}))
        }
        Err(NotSaved::Io) => {
            let folder = options.output.display();
            let error = format!("the signed add-on could not be saved in {folder}; nothing saved");
            (1, json!({"ok": false, "version": version, "error": error}))
        }
    }
}

/// The signing step of a release: read the arguments, sign and print the result. Return the exit status.
pub fn main(arguments: &[String], name: &str, build: &Build, setup: &Setup<'_>) -> i32 {
    let options = match Options::parse(arguments) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}");
            return 2;
        }
    };
    let (status, result) = run(&options, &ApiKey::from_environment(), name, build, setup);
    println!("{}", json::spaced(&result));
    status
}

/// The program that a release starts to have Mozilla sign its build.
pub fn release_main(arguments: &[String]) -> i32 {
    let (program, build) = match (crate::cli::process::own_program(), Build::current()) {
        (Ok(program), Ok(build)) => (program, build),
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("the build for Firefox cannot be made: {error}");
            return 1;
        }
    };
    let child = ChildCommand { program, arguments: vec![crate::cli::programs::SIGNING_REQUEST.to_owned()] };
    let setup = Setup {
        api_base: API_BASE,
        ca_file: None,
        runner: &|request, timeout| run_child(&child, request, timeout),
        sleep: &|seconds| std::thread::sleep(std::time::Duration::from_secs_f64(seconds.max(0.0))),
        clock: Clock::monotonic(),
        wall_clock: Clock::wall(),
        source: &|build| source_archive(&build.version, &build.xpi),
    };
    main(arguments, &build::archive_name("firefox", true), &build, &setup)
}
