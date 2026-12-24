//! The signing step against a local fake of the add-on service over TLS. No request leaves this computer, and
//! the API key is synthetic. The fake checks the token of each request and answers with the status codes and
//! messages of the real service.

use super::*;
use crate::testing::private_folder;
use parking_lot::Mutex;
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

const ISSUER: &str = "user:1234567:89";
const SECRET: &str = "synthetic-secret-synthetic-secret";
const NAME: &str = "akdbx-extension-firefox-1.2.3.4.xpi";
const VERSION: &str = "1.2.3.4";
const START: f64 = 1000.0;
const SIGNATURES: [(&str, &[u8]); 5] = [
    ("META-INF/cose.manifest", b"cose"),
    ("META-INF/cose.sig", b"\xd2synthetic"),
    ("META-INF/manifest.mf", b"Manifest-Version: 1.0\n"),
    ("META-INF/mozilla.sf", b"Signature\n"),
    ("META-INF/mozilla.rsa", b"\x30\x82synthetic"),
];

fn archive(files: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    zip::compressed(files.iter().map(|(name, data)| (name.as_str(), data.as_slice()))).unwrap()
}

fn build() -> Build {
    let files: BTreeMap<String, Vec<u8>> =
        [("content.js", "run();\n"), ("manifest.json", "{\"version\": \"1.2.3.4\"}")]
            .map(|(name, data)| (name.to_owned(), data.as_bytes().to_vec()))
            .into();
    Build { version: VERSION.into(), xpi: archive(&files), files }
}

#[derive(Clone, Copy, PartialEq, Default)]
enum Owner {
    #[default]
    Mine,
    /// Another account's add-on that everybody can see (403).
    OtherListed,
    /// Another account's add-on that nobody can see (404, then 409).
    OtherHidden,
}

#[derive(Default)]
struct Version {
    id: u64,
    xpi: Vec<u8>,
    polls: usize,
    source: Option<Vec<u8>>,
}

#[derive(Default)]
struct Uploaded {
    xpi: Vec<u8>,
    polls: usize,
    used: bool,
}

/// What the fake knows, and how it behaves.
#[derive(Default)]
struct State {
    owner: Owner,
    secret: String,
    exists: bool,
    versions: BTreeMap<String, Version>,
    /// Versions that another run creates after this run's lookup.
    taken: BTreeSet<String>,
    deleted: BTreeSet<String>,
    uploads: BTreeMap<String, Uploaded>,
    review_polls: usize,
    validation_errors: Vec<String>,
    reject: bool,
    tamper: bool,
    unsigned: bool,
    /// Another origin that serves the signed file.
    redirect: Option<String>,
    /// Another host in the links of the version list.
    next_host: Option<&'static str>,
    /// The lookup by version string finds nothing.
    misses_by_number: bool,
    claims: Vec<Value>,
    /// Method, path, and whether a token came with it.
    log: Vec<(String, String, bool)>,
    next_id: u64,
}

struct Reply {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

fn reply(status: u16, value: Value) -> Reply {
    Reply { status, location: None, body: json::spaced(&value).into_bytes() }
}

/// The parts of a multipart form.
fn form(content_type: &str, data: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mark = format!("--{}", content_type.strip_prefix("multipart/form-data; boundary=").unwrap());
    let find = |data: &[u8], wanted: &[u8]| data.windows(wanted.len()).position(|window| window == wanted);
    let mut fields = BTreeMap::new();
    let mut rest = &data[mark.len()..];
    while let Some(end) = find(rest, mark.as_bytes()) {
        let part = rest[..end].strip_suffix(b"\r\n").unwrap();
        let split = find(part, b"\r\n\r\n").unwrap();
        let head = String::from_utf8(part[..split].to_vec()).unwrap();
        let name = head.split("name=\"").nth(1).unwrap().split('"').next().unwrap();
        fields.insert(name.to_owned(), part[split + 4..].to_vec());
        rest = &rest[end + mark.len()..];
    }
    assert_eq!(rest, b"--\r\n");
    fields
}

impl State {
    fn is_authorized(&mut self, header: Option<&str>) -> bool {
        let Some(token) = header.and_then(|header| header.strip_prefix("JWT ")) else { return false };
        let parts: Vec<&str> = token.split('.').collect();
        let decode = |part: &str| BASE64_URL_SAFE_NO_PAD.decode(part).unwrap();
        let mut expected = Hmac::<Sha256>::new_from_slice(self.secret.as_bytes()).unwrap();
        expected.update(format!("{}.{}", parts[0], parts[1]).as_bytes());
        assert_eq!(decode(parts[0]), br#"{"alg":"HS256","typ":"JWT"}"#);
        let claims: Value = serde_json::from_slice(&decode(parts[1])).unwrap();
        let is_fresh = self.claims.iter().all(|other| other["jti"] != claims["jti"]);
        let is_valid = claims["iss"] == ISSUER
            && claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap() == TOKEN_LIFETIME;
        self.claims.push(claims);
        is_fresh && is_valid && expected.verify_slice(&decode(parts[2])).is_ok()
    }

    fn signed(&self, version: &Version) -> Vec<u8> {
        if self.unsigned {
            return version.xpi.clone();
        }
        let submitted = zip::Archive::open(&version.xpi).unwrap();
        let mut files: BTreeMap<String, Vec<u8>> = submitted
            .entries
            .iter()
            .map(|entry| (entry.name.clone(), submitted.read(entry).unwrap()))
            .collect();
        if self.tamper {
            files.get_mut("content.js").unwrap().extend(b"\n// not what was uploaded");
        }
        files.extend(SIGNATURES.map(|(name, data)| (name.to_owned(), data.to_vec())));
        archive(&files)
    }

    fn answer(&mut self, origin: &str, method: &str, target: &str, content_type: &str, body: &[u8]) -> Reply {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let versions = format!("/api/v5/addons/addon/{ADD_ON_ID}/versions/");
        let part = path.trim_end_matches('/').rsplit('/').next().unwrap().to_owned();
        match method {
            "POST" if path == "/api/v5/addons/upload/" => self.upload(&form(content_type, body)),
            "GET" if path.starts_with("/api/v5/addons/upload/") => self.upload_status(&part),
            "GET" if path == versions => self.list(origin, path, query),
            "GET" if path.starts_with(&versions) => self.version(origin, &part),
            "PATCH" if path.starts_with(&versions) => {
                let mut fields = form(content_type, body);
                let version =
                    self.versions.values_mut().find(|version| version.id.to_string() == part).unwrap();
                version.source = fields.remove("source");
                assert!(fields.is_empty());
                reply(200, json!({"id": version.id, "source": "archive"}))
            }
            "PUT" => {
                assert_eq!(
                    (path, content_type),
                    (versions.trim_end_matches("versions/"), "application/json")
                );
                self.create(&serde_json::from_slice(body).unwrap())
            }
            "GET" if path.starts_with("/files/") => match &self.redirect {
                Some(other) => {
                    Reply { status: 302, location: Some(format!("{other}{path}")), body: b"{}".to_vec() }
                }
                None => self.file(path),
            },
            _ => reply(404, json!({"detail": "Not found."})),
        }
    }

    fn file(&self, path: &str) -> Reply {
        let id = path.split('/').nth(2).unwrap();
        let version = self.versions.values().find(|version| version.id.to_string() == id).unwrap();
        Reply { status: 200, location: None, body: self.signed(version) }
    }

    /// The newest versions first, 50 on a page.
    fn list(&self, origin: &str, path: &str, query: &str) -> Reply {
        assert!(query.starts_with("filter=all_with_unlisted&page_size=50"));
        match self.owner {
            Owner::OtherListed => return reply(403, json!({"detail": "You do not have permission."})),
            Owner::Mine if self.exists => {}
            _ => return reply(404, json!({"detail": "Not found."})),
        }
        let mut listed: Vec<(u64, &String)> =
            self.versions.iter().map(|(name, version)| (version.id, name)).collect();
        listed.sort_by(|one, other| other.cmp(one));
        let page: usize = query.split("&page=").nth(1).map_or(1, |page| page.parse().unwrap());
        let origin = self.next_host.map_or(origin.to_owned(), |host| origin.replace("127.0.0.1", host));
        let next = (listed.len() > 50 * page)
            .then(|| format!("{origin}{path}?filter=all_with_unlisted&page_size=50&page={}", page + 1));
        let shown = listed.iter().skip(50 * (page - 1)).take(50);
        let results: Vec<Value> = shown.map(|(id, name)| json!({"id": id, "version": name})).collect();
        reply(200, json!({"count": listed.len(), "next": next, "results": results}))
    }

    fn upload(&mut self, fields: &BTreeMap<String, Vec<u8>>) -> Reply {
        assert_eq!(fields.keys().collect::<Vec<_>>(), ["channel", "upload"]);
        assert_eq!(fields["channel"], b"unlisted");
        let id = random::hex(16);
        self.uploads.insert(id.clone(), Uploaded { xpi: fields["upload"].clone(), ..Uploaded::default() });
        reply(201, json!({"uuid": id, "processed": false, "valid": false, "validation": null}))
    }

    fn upload_status(&mut self, id: &str) -> Reply {
        let errors: Vec<Value> = self
            .validation_errors
            .iter()
            .map(|message| json!({"type": "error", "message": message, "file": "manifest.json"}))
            .chain([json!({"type": "warning", "message": "unsafe assignment"})])
            .collect();
        let upload = self.uploads.get_mut(id).unwrap();
        upload.polls += 1;
        let processed = upload.polls > 1;
        let valid = processed && self.validation_errors.is_empty();
        let validation = processed.then(|| json!({"messages": errors}));
        reply(200, json!({"uuid": id, "processed": processed, "valid": valid, "validation": validation}))
    }

    fn create(&mut self, data: &Value) -> Reply {
        let upload = self.uploads.get_mut(data["version"]["upload"].as_str().unwrap()).unwrap();
        assert!(!upload.used);
        match self.owner {
            Owner::OtherListed => return reply(403, json!({"detail": "You do not have permission."})),
            Owner::OtherHidden => {
                return reply(409, json!({"version": {"upload": ["Duplicate add-on ID found."]}}));
            }
            Owner::Mine => {}
        }
        let xpi = upload.xpi.clone();
        let is_taken = self.taken.remove(VERSION);
        let message = if is_taken || self.versions.contains_key(VERSION) {
            Some("already exists.")
        } else if self.deleted.contains(VERSION) {
            Some("was uploaded before and deleted.")
        } else {
            upload.used = true;
            None
        };
        if is_taken || message.is_none() {
            self.next_id += 1;
            self.exists = true;
            let source = is_taken.then(|| b"other run".to_vec());
            self.versions.insert(VERSION.into(), Version { id: self.next_id, xpi, polls: 0, source });
        }
        match message {
            Some(message) => {
                reply(409, json!({"version": {"version": [format!("Version {VERSION} {message}")]}}))
            }
            None => reply(201, json!({"version": {"id": self.next_id, "version": VERSION}})),
        }
    }

    fn version(&mut self, origin: &str, key: &str) -> Reply {
        let name = match key.strip_prefix('v') {
            Some(name) => (!self.misses_by_number).then(|| name.to_owned()),
            None => {
                let mut all = self.versions.iter();
                all.find(|(_, version)| version.id.to_string() == key).map(|(name, _)| name.clone())
            }
        };
        let Some((name, version)) = name.and_then(|name| Some((name.clone(), self.versions.get_mut(&name)?)))
        else {
            return reply(404, json!({"detail": "Not found."}));
        };
        version.polls += 1;
        let status = match version.polls > self.review_polls {
            true if self.reject => "disabled",
            true => "public",
            false => "unreviewed",
        };
        let version = &self.versions[&name];
        let hash = versions::hex(&Sha256::digest(self.signed(version)));
        let source = version.source.as_ref().map(|_| "archive");
        let url = format!("{origin}/files/{}/akdbx-{name}.xpi", version.id);
        let file = json!({"status": status, "hash": format!("sha256:{hash}"), "url": url});
        let id = version.id;
        reply(200, json!({"id": id, "version": name, "source": source, "is_disabled": false, "file": file}))
    }
}

/// A TLS server on this computer. It ends when it is dropped.
struct Server {
    origin: String,
    port: u16,
    stopped: Arc<AtomicBool>,
}

type Handler = dyn Fn(&str, &str, &BTreeMap<String, String>, &[u8]) -> Reply + Send + Sync;

impl Server {
    fn start(config: Arc<ServerConfig>, host: &str, handler: Arc<Handler>) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = stopped.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                let connection = ServerConnection::new(config.clone()).unwrap();
                let mut stream = BufReader::new(StreamOwned::new(connection, stream.unwrap()));
                // A client that ends early gets no answer.
                let _ = serve(&mut stream, &*handler);
            }
        });
        Server { origin: format!("https://{host}:{port}"), port, stopped }
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve<T: Read + Write>(stream: &mut BufReader<T>, handler: &Handler) -> io::Result<()> {
    let mut line = String::new();
    stream.read_line(&mut line)?;
    let mut words = line.split(' ').map(str::to_owned);
    let (Some(method), Some(target)) = (words.next(), words.next()) else { return Ok(()) };
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        stream.read_line(&mut line)?;
        let Some((name, value)) = line.trim_end().split_once(": ") else { break };
        headers.insert(name.to_owned(), value.to_owned());
    }
    let mut body = vec![0; headers.get("Content-Length").map_or(0, |length| length.parse().unwrap())];
    stream.read_exact(&mut body)?;
    let reply = handler(&method, &target, &headers, &body);
    let location = reply.location.map(|url| format!("Location: {url}\r\n")).unwrap_or_default();
    let output = stream.get_mut();
    write!(
        output,
        "HTTP/1.1 {} Status\r\n{location}Content-Length: {}\r\n\r\n",
        reply.status,
        reply.body.len()
    )?;
    output.write_all(&reply.body)?;
    output.flush()
}

struct Lab {
    _keep: tempfile::TempDir,
    folder: PathBuf,
    ca_file: PathBuf,
    config: Arc<ServerConfig>,
    state: Arc<Mutex<State>>,
    server: Server,
    build: Build,
    /// The requests as the child gets them.
    requests: Mutex<Vec<String>>,
    now: Arc<Mutex<f64>>,
}

fn key(issuer: &str, secret: &str) -> ApiKey {
    ApiKey { issuer: Zeroizing::new(issuer.into()), secret: Zeroizing::new(secret.into()) }
}

impl Lab {
    fn new() -> Lab {
        let (keep, folder) = private_folder();
        let names = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
        let pair = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(names).unwrap().self_signed(&pair).unwrap();
        let ca_file = folder.join("ca.pem");
        fs::write(&ca_file, certificate.pem()).unwrap();
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pair.serialize_der()));
        let config = ServerConfig::builder_with_provider(https::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], private)
            .unwrap();
        let config = Arc::new(config);
        let state = State { secret: SECRET.into(), review_polls: 1, next_id: 100, ..State::default() };
        let state = Arc::new(Mutex::new(state));
        let shared = state.clone();
        let handler = move |method: &str, target: &str, headers: &BTreeMap<String, String>, body: &[u8]| {
            let mut state = shared.lock();
            let token = headers.get("Authorization").map(String::as_str);
            let path = target.split('?').next().unwrap();
            state.log.push((method.into(), path.into(), token.is_some()));
            assert_eq!(headers["User-Agent"], "akdbx-release-sign/1");
            if !state.is_authorized(token) {
                return reply(401, json!({"detail": "Unable to authenticate."}));
            }
            let content_type = headers.get("Content-Type").map_or("", String::as_str);
            state.answer(&format!("https://{}", headers["Host"]), method, target, content_type, body)
        };
        let server = Server::start(config.clone(), "127.0.0.1", Arc::new(handler));
        let now = Arc::new(Mutex::new(START));
        let requests = Mutex::new(Vec::new());
        Lab { _keep: keep, folder, ca_file, config, state, server, build: build(), requests, now }
    }

    fn output(&self) -> PathBuf {
        self.folder.join("ext")
    }

    fn send(&self, request: &Request, _: f64) -> Option<Response> {
        self.requests.lock().push(request.json().to_string());
        https::perform(request)
    }

    fn run_with(&self, options: &Options, key: &ApiKey, runner: Runner<'_>) -> (i32, Value) {
        let (now, sleeper) = (self.now.clone(), self.now.clone());
        *now.lock() = START;
        let setup = Setup {
            api_base: &format!("{}/api/v5/", self.server.origin),
            ca_file: Some(&self.ca_file),
            runner,
            sleep: &move |seconds| *sleeper.lock() += seconds,
            clock: Clock::new(move || *now.lock()),
            wall_clock: Clock::wall(),
            source: &|build| source_archive(&build.version, &build.xpi),
        };
        let result = run(options, key, NAME, &self.build, &setup);
        let shown = json::compact(&result.1);
        assert!(!shown.contains(SECRET) && !shown.contains(ISSUER));
        // Only short tokens reach the child.
        assert!(self.requests.lock().iter().all(|request| !request.contains(SECRET)));
        result
    }

    fn run_within(&self, timeout: f64) -> (i32, Value) {
        let options = Options { output: self.output(), timeout };
        self.run_with(&options, &key(ISSUER, SECRET), &|request, timeout| self.send(request, timeout))
    }

    fn run(&self) -> (i32, Value) {
        self.run_within(DEFAULT_TIMEOUT)
    }

    /// A run that is refused: its error.
    fn refusal(&self) -> String {
        let (status, result) = self.run();
        assert_eq!((status, &result["ok"]), (1, &json!(false)), "{result}");
        assert!(!self.output().join(NAME).exists());
        result["error"].as_str().unwrap().to_owned()
    }
}

#[test]
fn the_build_is_uploaded_unlisted_and_the_signed_file_is_saved() {
    let lab = Lab::new();
    let (status, result) = lab.run();
    assert_eq!(status, 0, "{result}");
    let data = fs::read(lab.output().join(NAME)).unwrap();
    let wanted = json!({
        "ok": true, "state": "signed", "addon_id": ADD_ON_ID, "version": VERSION, "channel": "unlisted",
        "file": NAME, "size": data.len(), "sha256": versions::hex(&Sha256::digest(&data)),
    });
    assert_eq!(json::spaced(&result), json::spaced(&wanted));
    verify(&lab.build, &data, None).unwrap();
    let state = lab.state.lock();
    let version = &state.versions[VERSION];
    assert_eq!(version.xpi, lab.build.xpi);
    // The source archive went with the version.
    let source = version.source.as_ref().unwrap();
    let source = zip::Archive::open(source).unwrap();
    let names: Vec<&str> = source.entries.iter().map(|entry| entry.name.as_str()).collect();
    assert!(["BUILD.md", "rebuild.py", "fill_extension/content.js"].iter().all(|name| names.contains(name)));
    // The lookup by version string, then the author's version list, then the upload.
    let base = format!("/api/v5/addons/addon/{ADD_ON_ID}/");
    let calls: Vec<(&str, &str)> =
        state.log.iter().map(|(method, path, _)| (method.as_str(), path.as_str())).collect();
    assert_eq!(
        calls[..3],
        [
            ("GET", format!("{base}versions/v{VERSION}/").as_str()),
            ("GET", format!("{base}versions/").as_str()),
            ("POST", "/api/v5/addons/upload/"),
        ]
    );
    assert!(calls.contains(&("PUT", &base)) && calls.contains(&("PATCH", &format!("{base}versions/101/"))));
    assert!(state.log.iter().all(|(_, _, token)| *token));
}

#[test]
fn a_later_run_resumes_the_same_version_and_uploads_nothing() {
    let lab = Lab::new();
    lab.state.lock().review_polls = 10_000;
    let (status, result) = lab.run_within(60.0);
    let error = "AMO has not signed 1.2.3.4 within 60 seconds (stage review); the version stays on AMO; re-run the \
                 failed release jobs to resume this version";
    assert_eq!(status, 4);
    assert_eq!(
        result,
        json!({"ok": false, "state": "pending", "version": VERSION, "stage": "review", "error": error})
    );
    assert!(!lab.output().exists());
    lab.state.lock().review_polls = 0;
    let first = lab.run();
    assert_eq!((first.0, &first.1["state"]), (0, &json!("signed")));
    let before = lab.state.lock().log.len();
    assert_eq!(lab.run(), first);
    let state = lab.state.lock();
    assert_eq!((state.uploads.len(), state.versions.len()), (1, 1));
    // Lookup, review and download.
    assert_eq!(state.log[before..].iter().map(|call| call.0.as_str()).collect::<Vec<_>>(), ["GET"; 3]);
}

/// Other versions, all newer than the build's.
fn add_versions(state: &mut State, count: u64) {
    state.exists = true;
    let others = (1..=count)
        .map(|number| (format!("0.0.{number}"), Version { id: 1000 + number, ..Version::default() }));
    state.versions.extend(others);
}

#[test]
fn the_version_is_found_in_the_authors_list() {
    let lab = Lab::new();
    lab.state.lock().misses_by_number = true;
    lab.state.lock().review_polls = 10_000;
    assert_eq!(lab.run_within(60.0).0, 4);
    // The build's version is now on the second page.
    add_versions(&mut lab.state.lock(), 59);
    lab.state.lock().review_polls = 0;
    assert_eq!(lab.run().0, 0);
    assert_eq!(lab.state.lock().uploads.len(), 1);
    fs::remove_file(lab.output().join(NAME)).unwrap();
    lab.state.lock().next_host = Some("localhost");
    assert_eq!(lab.refusal(), "AMO named a version list page on another origin; nothing signed");
}

#[test]
fn no_request_outlasts_the_run() {
    let lab = Lab::new();
    lab.state.lock().misses_by_number = true;
    add_versions(&mut lab.state.lock(), 119);
    let calls = Mutex::new(Vec::new());
    let options = Options { output: lab.output(), timeout: 60.0 };
    let (status, result) = lab.run_with(&options, &key(ISSUER, SECRET), &|request, stop| {
        let now = *lab.now.lock();
        calls.lock().push((request.timeout, stop, START + 60.0 - now));
        // Each answer takes 21 seconds, or the child ends first.
        *lab.now.lock() += stop.min(21.0);
        lab.send(request, stop)
    });
    // Not pending: the service may not have the version.
    let error = "AMO has not signed 1.2.3.4 within 60 seconds (stage lookup); AMO has no version 1.2.3.4 from this \
                 run; re-run the failed release jobs";
    assert_eq!(
        (status, result),
        (1, json!({"ok": false, "version": VERSION, "stage": "lookup", "error": error}))
    );
    assert!(*lab.now.lock() <= START + 60.0);
    let calls = calls.into_inner();
    assert_eq!(calls.len(), 3);
    assert!(calls.iter().all(|(asked, stop, left)| asked + 1.0 == *stop && stop <= left));
}

#[test]
fn a_missing_source_archive_is_attached_later() {
    let lab = Lab::new();
    let options = Options { output: lab.output(), timeout: DEFAULT_TIMEOUT };
    let (status, result) = lab.run_with(&options, &key(ISSUER, SECRET), &|request, stop| {
        if request.method == "PATCH" {
            let body = br#"{"source": ["Invalid source."]}"#.to_vec();
            return Some(Response { status: 400, location: None, body });
        }
        lab.send(request, stop)
    });
    assert_eq!((status, &result["stage"]), (1, &json!("source")));
    assert_eq!(
        result["error"],
        format!("AMO refused the source archive of {VERSION} (HTTP 400): Invalid source.; {RESUME}")
    );
    assert!(lab.state.lock().versions[VERSION].source.is_none());
    assert_eq!(lab.run().0, 0);
    let state = lab.state.lock();
    assert!(state.versions[VERSION].source.is_some() && state.uploads.len() == 1);
}

#[test]
fn a_version_that_another_run_created_meanwhile_is_resumed() {
    let lab = Lab::new();
    lab.state.lock().taken.insert(VERSION.into());
    assert_eq!(lab.run().0, 0);
    // The source is not attached twice.
    assert_eq!(lab.state.lock().versions[VERSION].source.as_deref(), Some(&b"other run"[..]));
}

#[test]
fn nothing_is_signed_without_a_key_or_with_a_bad_time() {
    let lab = Lab::new();
    let options = |timeout| Options { output: lab.output(), timeout };
    let never: Runner<'_> = &|_, _| panic!("a request");
    for (issuer, secret) in [("", ""), (ISSUER, ""), ("", SECRET)] {
        let error = "AMO_JWT_ISSUER and AMO_JWT_SECRET are not both set, so Mozilla signs nothing; this release has \
                     no signed Firefox add-on";
        assert_eq!(
            lab.run_with(&options(900.0), &key(issuer, secret), never),
            (3, json!({"ok": false, "state": "unsigned", "file": NAME, "error": error}))
        );
    }
    for timeout in [5.0, 59.9, 21_600.5, f64::NAN] {
        let error = "--timeout must be 60 to 21600 seconds; nothing submitted";
        assert_eq!(
            lab.run_with(&options(timeout), &key(ISSUER, SECRET), never),
            (1, json!({"ok": false, "error": error}))
        );
    }
}

#[test]
fn a_rejected_or_deleted_version_needs_a_new_version_string() {
    let lab = Lab::new();
    lab.state.lock().reject = true;
    let error = lab.refusal();
    assert_eq!(
        error,
        "Mozilla did not sign 1.2.3.4 (file status disabled: rejected or disabled on AMO); AMO never accepts this \
         version string again, so bump the fill extension version (docs/releasing.md); nothing signed"
    );
    assert_eq!(lab.refusal(), error);
    let mut state = lab.state.lock();
    assert_eq!(state.uploads.len(), 1);
    state.reject = false;
    state.versions.clear();
    state.deleted.insert(VERSION.into());
    drop(state);
    assert_eq!(
        lab.refusal(),
        "AMO had version 1.2.3.4 before and deleted it, so it can never be used again; bump the fill extension \
         version (docs/releasing.md); nothing signed"
    );
}

#[test]
fn refusals_are_clear_and_never_show_the_key() {
    let lab = Lab::new();
    let set = |change: &dyn Fn(&mut State)| change(&mut lab.state.lock());
    // Every token fails with another secret.
    set(&|state| state.secret = "e".repeat(64));
    assert!(lab.refusal().starts_with("AMO refused the API key (HTTP 401): check the AMO_JWT_ISSUER and"));
    set(&|state| {
        state.secret = SECRET.into();
        state.owner = Owner::OtherListed;
        state.exists = true;
    });
    let error = lab.refusal();
    assert!(error.contains("(HTTP 403): another AMO account owns this ID"), "{error}");
    assert!(lab.state.lock().versions.is_empty());
    set(&|state| {
        state.owner = Owner::OtherHidden;
        state.exists = false;
    });
    assert!(lab.refusal().contains("(HTTP 409): another AMO account owns this ID"));
    set(&|state| {
        state.owner = Owner::Mine;
        state.validation_errors = vec![
            "The \"version\" property must be a string.\x1b[31m".into(),
            format!("Unsupported permission {SECRET}"),
        ];
    });
    assert_eq!(
        lab.refusal(),
        "AMO validation failed for 1.2.3.4: The \"version\" property must be a string. [31m manifest.json; \
         Unsupported permission [withheld] manifest.json; nothing signed"
    );
    let changed = "the signed add-on from AMO does not match the 1.2.3.4 build; nothing saved";
    set(&|state| {
        state.validation_errors.clear();
        state.tamper = true;
    });
    assert_eq!(lab.refusal(), changed);
    set(&|state| {
        state.versions.clear();
        state.tamper = false;
        state.unsigned = true;
    });
    assert_eq!(lab.refusal(), changed);
}

#[test]
fn network_errors_and_a_busy_service_are_tried_again() {
    let lab = Lab::new();
    let tries = Mutex::new(0);
    let options = Options { output: lab.output(), timeout: DEFAULT_TIMEOUT };
    let (status, result) = lab.run_with(&options, &key(ISSUER, SECRET), &|request, stop| {
        *tries.lock() += 1;
        match *tries.lock() {
            1 => None,
            2 => Some(Response { status: 503, location: None, body: Vec::new() }),
            _ => lab.send(request, stop),
        }
    });
    assert_eq!(status, 0, "{result}");
    let busy: Runner<'_> = &|_, _| Some(Response { status: 429, location: None, body: Vec::new() });
    let result = lab.run_with(&options, &key(ISSUER, SECRET), busy).1;
    assert_eq!(result["error"], format!("AMO is busy or failed (HTTP 429); {RESUME}"));
    // 2, 4, 8 and 16 seconds.
    assert_eq!(*lab.now.lock(), START + 30.0);
    fs::remove_file(lab.output().join(NAME)).unwrap();
    lab.server.stop();
    thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(lab.refusal(), format!("AMO could not be reached (network error or timeout); {RESUME}"));
}

#[test]
fn a_redirect_to_another_origin_gets_no_token() {
    let lab = Lab::new();
    let tokens = Arc::new(Mutex::new(Vec::new()));
    let (state, seen) = (lab.state.clone(), tokens.clone());
    let handler = move |_: &str, path: &str, headers: &BTreeMap<String, String>, _: &[u8]| {
        seen.lock().push(headers.get("Authorization").cloned());
        state.lock().file(path)
    };
    let other = Server::start(lab.config.clone(), "localhost", Arc::new(handler));
    lab.state.lock().redirect = Some(other.origin.clone());
    assert_eq!(lab.run().0, 0);
    assert_eq!(*tokens.lock(), [None]);
    // A redirect that goes nowhere ends.
    fs::remove_file(lab.output().join(NAME)).unwrap();
    lab.state.lock().redirect = Some(lab.server.origin.clone());
    assert_eq!(lab.refusal(), format!("AMO redirected the signed add-on download too often; {RESUME}"));
    lab.state.lock().redirect = Some("http://127.0.0.1".into());
    assert_eq!(lab.refusal(), "AMO named an unusable download address for the signed add-on; nothing saved");
}

#[test]
fn an_existing_file_with_other_contents_is_never_replaced() {
    let lab = Lab::new();
    let target = lab.output().join(NAME);
    fs::create_dir(lab.output()).unwrap();
    fs::write(&target, "something else").unwrap();
    let (status, result) = lab.run();
    assert_eq!((status, &result["stage"]), (1, &json!("download")));
    let error = result["error"].as_str().unwrap();
    assert!(error.ends_with(" exists with other contents; nothing saved"), "{error}");
    assert_eq!(fs::read(&target).unwrap(), b"something else");
    fs::remove_dir_all(lab.output()).unwrap();
    fs::write(lab.output(), "a file in place of the folder").unwrap();
    let error = format!("the signed add-on could not be saved in {}; nothing saved", lab.output().display());
    assert_eq!(lab.run(), (1, json!({"ok": false, "version": VERSION, "error": error})));
}

#[cfg(unix)]
#[test]
fn the_child_gets_the_request_but_not_the_key() {
    let (_keep, folder) = private_folder();
    let script = |script: &str| ChildCommand {
        program: "/bin/sh".into(),
        arguments: ["-c", script, "sh", &folder.to_string_lossy()].map(str::to_owned).to_vec(),
    };
    let request = Request {
        method: "GET".into(),
        url: "https://127.0.0.1/".into(),
        timeout: 5.0,
        body: Some(https::Body { data: vec![b'x'; 300_000], content_type: "text/plain".into() }),
        ca_file: None,
        token: Some(Zeroizing::new("a.b.c".into())),
    };
    // The names are removed from the environment of the child, whether this process has them or not.
    let answer = script(
        r#"cat > "$1/input"; env > "$1/environment"; echo '{"status": 401, "location": 5, "body": "aGk="}'"#,
    );
    let response = run_child(&answer, &request, 20.0);
    assert_eq!(response, Some(Response { status: 401, location: None, body: b"hi".to_vec() }));
    assert_eq!(fs::read_to_string(folder.join("input")).unwrap(), *request.json());
    let environment = fs::read_to_string(folder.join("environment")).unwrap();
    assert!(!environment.contains("AMO_JWT_") && environment.contains("PATH="));
    for output in [
        r#"{"error": "network"}"#,
        r#"{"status": "200"}"#,
        r#"{"status": 200.5}"#,
        r#"{"status": 200, "body": "a"}"#,
        "[]",
        "",
    ] {
        assert_eq!(run_child(&script(&format!("cat >/dev/null; echo '{output}'")), &request, 20.0), None);
    }
    let start = std::time::Instant::now();
    assert_eq!(run_child(&script("exec sleep 30"), &request, 0.3), None);
    assert!(start.elapsed().as_secs() < 20);
    let absent = ChildCommand { program: folder.join("absent"), arguments: Vec::new() };
    assert_eq!(run_child(&absent, &request, 20.0), None);
}

#[test]
fn links_are_joined() {
    let base = "https://a.example/b/c/d?q#f";
    for (link, wanted) in [
        ("", base),
        ("g", "https://a.example/b/c/g"),
        ("./g/../h/.", "https://a.example/b/c/h/"),
        ("../../../g?x=1", "https://a.example/g?x=1"),
        ("/g//h", "https://a.example/g//h"),
        ("//b.example/x", "https://b.example/x"),
        ("//b.example", "https://b.example"),
        ("?", "https://a.example/b/c/d?"),
        ("#z", "https://a.example/b/c/d?q#z"),
        ("https:g", "https://a.example/b/c/g"),
        ("http://b.example/", "http://b.example/"),
    ] {
        assert_eq!(join_url(base, link).as_deref(), Some(wanted), "{link}");
    }
    assert_eq!(join_url(base, "https://[bad/"), None);
}

#[test]
fn options_are_read() {
    let parse = |arguments: &[&str]| {
        Options::parse(&arguments.iter().map(|argument| (*argument).to_owned()).collect::<Vec<_>>())
    };
    assert_eq!(parse(&["--output", "x"]), Ok(Options { output: "x".into(), timeout: 900.0 }));
    assert_eq!(parse(&["--timeout=60", "--output=y"]), Ok(Options { output: "y".into(), timeout: 60.0 }));
    for (arguments, message) in [
        (&[][..], "the following arguments are required: --output"),
        (&["--output"], "argument --output: expected one argument"),
        (&["--output", "x", "--timeout", "soon"], "argument --timeout: invalid float value: 'soon'"),
        (&["--output", "x", "y"], "unrecognized arguments: y"),
    ] {
        assert!(parse(arguments).unwrap_err().ends_with(&format!("error: {message}")), "{message}");
    }
}

#[test]
fn the_source_archive_has_the_notes_and_the_files_of_the_add_on() {
    let build = Build::current().unwrap();
    let data = source_archive(&build.version, &build.xpi).unwrap();
    let archive = zip::Archive::open(&data).unwrap();
    let files: BTreeMap<&str, Vec<u8>> =
        archive.entries.iter().map(|entry| (entry.name.as_str(), archive.read(entry).unwrap())).collect();
    let folders: BTreeSet<&str> = files.keys().map(|name| name.split('/').next().unwrap()).collect();
    assert_eq!(
        folders.into_iter().collect::<Vec<_>>(),
        ["BUILD.md", "config.js", "fill_extension", "jsQR", "parts", "rebuild.py"]
    );
    // Everything that the add-on has as it is in the source.
    for (name, data) in &build.files {
        let places = [name.clone(), format!("fill_extension/{name}"), format!("jsQR/{name}")];
        let source = places.iter().find_map(|name| files.get(name.as_str())).unwrap();
        assert_eq!(source == data, !["content.js", "manifest.json"].contains(&name.as_str()), "{name}");
    }
    let text = |name: &str| std::str::from_utf8(&files[name]).unwrap();
    let hash = versions::sha256_hex(&build.xpi);
    assert!([&build.version, crate::VERSION, &hash].iter().all(|part| text("BUILD.md").contains(*part)));
    let constants = format!("VERSION, SHA256 = '{}', '{hash}'", build.version);
    assert!(text("rebuild.py").contains(&constants) && !text("rebuild.py").contains("{{"));
}

/// The reviewers run this script with nothing but Python.
#[cfg(unix)]
#[test]
fn the_reviewers_build_the_same_add_on() {
    let Some(python) = crate::cli::process::which("python3") else { return };
    let build = Build::current().unwrap();
    let data = source_archive(&build.version, &build.xpi).unwrap();
    let (_keep, folder) = private_folder();
    let archive = zip::Archive::open(&data).unwrap();
    for entry in &archive.entries {
        let path = folder.join("source").join(&entry.name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, archive.read(entry).unwrap()).unwrap();
    }
    let output = folder.join("out");
    let arguments = [python, "-I".into(), folder.join("source/rebuild.py"), output.clone()];
    let argv = arguments.map(|word| word.into_os_string().into_string().unwrap());
    let done = crate::cli::process::run(&argv, crate::cli::process::Limits::seconds(60)).unwrap();
    assert_eq!(done.status, 0, "{}", done.stderr);
    assert_eq!(fs::read(folder.join("out.xpi")).unwrap(), build.xpi);
    let written: BTreeMap<String, Vec<u8>> = fs::read_dir(output)
        .unwrap()
        .map(|item| item.unwrap())
        .map(|item| (item.file_name().into_string().unwrap(), fs::read(item.path()).unwrap()))
        .collect();
    assert_eq!(written, build.files);
}
