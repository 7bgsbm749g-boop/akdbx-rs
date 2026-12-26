//! The behaviour of the pages, through the requests that a browser sends.

mod approvals;
mod fill_approvals;
mod import;
mod listener;
mod pairing;
mod phones;
mod quick;
mod remote;
mod results;
mod saves;
mod sms;
mod unlock;

use super::connection::{Connection, ConnectionHandler};
use super::server::Pages;
use super::{AllRoutes, Parts, Routes, Site, portal};
use crate::broker::{Broker, OpenVault, Settings};
use crate::broker_identity::{Identity, IdentityStore};
use crate::broker_name::CodenameStore;
use crate::clock::Clock;
use crate::extension_route::ExtensionRoutes;
use crate::json::{Value, json};
use crate::persistence::{OpenError, VaultStore};
use crate::quick_unlock::b64u;
use crate::testing::{MASTER, private_folder};
use akdbx_kdbx::{Cipher, Kdf, NewEntry, Vault};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tempfile::TempDir;

const BASE: &str = "https://node.example:9443";
const LOGIN: &str = "owner@example.test";
const FORM: &str = "application/x-www-form-urlencoded";

/// One request that arrived whole, and the place for its answer.
struct Wire {
    input: io::Cursor<Vec<u8>>,
    output: Vec<u8>,
    /// The client is gone: no answer can be written.
    is_cut: bool,
    expired: Arc<AtomicBool>,
    uid: Option<u32>,
    /// The key of the listener's certificate.
    tls_key: Option<&'static [u8]>,
}

impl Wire {
    fn new(input: Vec<u8>) -> Self {
        Wire {
            input: io::Cursor::new(input),
            output: Vec::new(),
            is_cut: false,
            expired: Arc::default(),
            uid: Some(rustix::process::getuid().as_raw()),
            tls_key: None,
        }
    }
}

impl Read for Wire {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.input.read(buffer)
    }
}

impl Write for Wire {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.is_cut { Err(io::ErrorKind::BrokenPipe.into()) } else { self.output.write(data) }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Connection for Wire {
    fn extend(&self, _time: Duration) {}

    fn expired(&self) -> bool {
        self.expired.load(Ordering::SeqCst)
    }

    fn peer_uid(&self) -> Option<u32> {
        self.uid
    }

    fn public_key(&self) -> Option<&[u8]> {
        self.tls_key
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Answer {
    status: u16,
    head: String,
    body: String,
}

impl Answer {
    /// `None` for a connection that closed without an answer.
    fn read(data: &[u8]) -> Option<Self> {
        let text = String::from_utf8_lossy(data);
        let (head, body) = text.split_once("\r\n\r\n")?;
        let status = head.strip_prefix("HTTP/1.0 ")?.get(..3)?.parse().ok()?;
        Some(Answer { status, head: head.to_owned(), body: body.to_owned() })
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
    }

    #[track_caller]
    fn check(&self, status: u16, parts: &[&str]) -> &Self {
        assert_eq!(self.status, status, "{}", self.sheet());
        for part in parts {
            assert!(self.body.contains(part), "{part:?} is not in {}", self.sheet());
        }
        self
    }

    fn has(&self, part: &str) -> bool {
        self.body.contains(part)
    }

    /// What the user reads.
    fn sheet(&self) -> &str {
        between(&self.body, "<section", "</section>").unwrap_or(&self.body)
    }

    /// The value of the first attribute of this name.
    #[track_caller]
    fn attribute(&self, name: &str) -> String {
        let value = between(&self.body, &format!(" {name}=\""), "\"");
        value
            .unwrap_or_else(|| panic!("no {name} in {}", self.sheet()))
            .replace("&quot;", "\"")
            .replace("&amp;", "&")
    }
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    Some(text.split_once(start)?.1.split_once(end)?.0)
}

fn encode(fields: &[(&str, &str)]) -> String {
    let escape = |text: &str| -> String {
        text.bytes()
            .map(|byte| match byte {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' => char::from(byte).to_string(),
                _ => format!("%{byte:02X}"),
            })
            .collect()
    };
    let pairs: Vec<String> = fields.iter().map(|(name, value)| format!("{name}={}", escape(value))).collect();
    pairs.join("&")
}

/// A form with files. A file has the name `keyfile`.
fn multipart(fields: &[(&str, &[u8])]) -> (String, Vec<u8>) {
    let mut body = Vec::new();
    for (name, value) in fields {
        let file = if *name == "keyfile" { "; filename=\"k.key\"\r\nContent-Type: a/b" } else { "" };
        let head = format!("--XbX\r\nContent-Disposition: form-data; name=\"{name}\"{file}\r\n\r\n");
        body.extend([head.as_bytes(), value, b"\r\n"].concat());
    }
    body.extend(b"--XbX--\r\n");
    ("multipart/form-data; boundary=XbX".to_owned(), body)
}

fn message(method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: node.example:9443\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if method == "POST" {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    [head.as_bytes(), b"\r\n", body].concat()
}

/// Pages that a test adds to those of the broker.
#[derive(Default)]
struct Extra {
    identity: Option<Arc<Identity>>,
}

impl Routes for Extra {
    fn identity(&self) -> Option<Arc<Identity>> {
        self.identity.clone()
    }
}

struct Setup<'a> {
    base: &'a str,
    /// The keys of the vault. The broker has the key file too when `own_keyfile` is set.
    password: Option<&'a str>,
    keyfile: Option<&'a [u8]>,
    own_keyfile: bool,
    is_open: bool,
    /// The broker has a folder for its state.
    has_state: bool,
    parts: Parts,
    /// Serve the pages of the browser extension too.
    extension: bool,
    fill: fn(&mut Vault),
}

impl Default for Setup<'_> {
    fn default() -> Self {
        Setup {
            base: BASE,
            password: Some(MASTER),
            keyfile: None,
            own_keyfile: false,
            is_open: true,
            has_state: true,
            parts: Parts { hardware_key: Box::new(|| false), ..Parts::default() },
            extension: false,
            fill: |_| {},
        }
    }
}

/// The pages of a broker on a synthetic vault file with one login, whose clocks move only on request.
struct Lab {
    broker: Arc<Broker>,
    pages: Pages,
    path: PathBuf,
    times: Arc<Mutex<(f64, f64)>>,
    folder: PathBuf,
    _folder: TempDir,
}

fn vault_file(path: &Path, password: Option<&str>, keyfile: Option<&[u8]>, fill: fn(&mut Vault)) {
    let kdf = Kdf::Aes { rounds: 1 };
    let mut vault = Vault::create(password, keyfile, Cipher::Aes256, kdf, 4).unwrap();
    let root = vault.root_group().unwrap();
    let web = vault.add_group(root, "Web");
    let url = Some("https://example.test/login");
    let login =
        NewEntry { title: "Site", username: "ann", password: "old secret", url, ..NewEntry::default() };
    vault.add_entry(web, login);
    fill(&mut vault);
    std::fs::write(path, vault.save().unwrap()).unwrap();
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
}

impl Lab {
    fn new() -> Self {
        Lab::with(Setup::default())
    }

    /// A locked broker whose vault opens as `open` says for the password. No file is read.
    fn locked(open: impl Fn(&str) -> Result<(), OpenError> + Send + Sync + 'static) -> Self {
        let opener = move |_: &Path,
                           password: Option<&str>,
                           _: Option<&Path>,
                           _: Option<&crate::unlock_keys::UnlockKeys>| {
            open(password.unwrap_or_default())?;
            let vault = Vault::create(Some(MASTER), None, Cipher::Aes256, Kdf::Aes { rounds: 1 }, 4).unwrap();
            Ok(OpenVault { vault: vault.into(), store: None })
        };
        let parts = Parts { opener: Box::new(opener), ..Setup::default().parts };
        Lab::with(Setup { is_open: false, parts, ..Setup::default() })
    }

    fn with(setup: Setup<'_>) -> Self {
        let (guard, folder) = private_folder();
        let path = folder.join("vault.kdbx");
        vault_file(&path, setup.password, setup.keyfile, setup.fill);
        let own_keyfile = setup.own_keyfile.then(|| folder.join("own.key"));
        if let Some(file) = &own_keyfile {
            std::fs::write(file, setup.keyfile.unwrap()).unwrap();
            std::fs::set_permissions(file, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        }
        Lab::start(guard, folder, setup, own_keyfile)
    }

    fn start(guard: TempDir, folder: PathBuf, setup: Setup<'_>, own_keyfile: Option<PathBuf>) -> Self {
        let path = folder.join("vault.kdbx");
        let state = folder.join("state");
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .create(&state)
            .unwrap();
        let times = Arc::new(Mutex::new((1000.0, crate::clock::wall().floor() + 100.0)));
        let (first, second) = (times.clone(), times.clone());
        let broker = Broker::start(Settings {
            clock: Clock::new(move || first.lock().0),
            wall_clock: Clock::new(move || second.lock().1),
            notification_state: setup.has_state.then(|| state.join("notifications.json")),
            sms_sources: Some(state.join("sms.json")),
            ..Settings::default()
        })
        .unwrap();
        broker.serve_link(path.clone(), own_keyfile, setup.base.to_owned());
        let names = CodenameStore::new(&folder.join("names"));
        let mut parts = Parts { names, ..setup.parts };
        if setup.extension {
            parts.routes =
                Arc::new(AllRoutes(vec![Arc::new(ExtensionRoutes::new(broker.clone())), parts.routes]));
        }
        let parts = Arc::new(parts);
        let pages = Pages(Site { broker: broker.clone(), local_origin: None, parts });
        let lab = Lab { broker, pages, path, times, folder, _folder: guard };
        if setup.is_open {
            lab.unlock();
        }
        lab
    }

    fn unlock(&self) {
        let store = VaultStore::new(&self.path).unwrap();
        let vault = store.open(Some(MASTER), None, None).unwrap();
        assert!(self.broker.unlock(OpenVault { vault: vault.into(), store: Some(Arc::new(store)) }));
    }

    fn wait(&self, seconds: f64) {
        let mut times = self.times.lock();
        times.0 += seconds;
        times.1 += seconds;
    }

    fn ask(&self, request: Value) -> Value {
        self.broker.dispatch(request.as_object().unwrap(), Some(&|| true))
    }

    /// The vault as the file has it now.
    fn saved(&self) -> Vault {
        Vault::open(&std::fs::read(&self.path).unwrap(), Some(MASTER), None).unwrap()
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.path).unwrap()
    }

    fn remaining(&self) -> u32 {
        self.broker.link().unwrap().remaining()
    }

    /// The path of the unlock page.
    fn link(&self) -> String {
        local(&self.broker.link().unwrap().url())
    }

    fn serve(&self, mut wire: Wire) -> Option<Answer> {
        self.pages.handle(&mut wire);
        Answer::read(&wire.output)
    }

    #[track_caller]
    fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Answer {
        self.serve(Wire::new(message(method, path, headers, body))).expect("an answer")
    }

    #[track_caller]
    fn get(&self, path: &str) -> Answer {
        self.send("GET", path, &[("Tailscale-User-Login", LOGIN)], b"")
    }

    #[track_caller]
    fn post(&self, path: &str, fields: &[(&str, &str)]) -> Answer {
        self.post_raw(path, FORM, encode(fields).as_bytes())
    }

    #[track_caller]
    fn post_raw(&self, path: &str, content_type: &str, body: &[u8]) -> Answer {
        let headers = [("Tailscale-User-Login", LOGIN), ("Origin", BASE), ("Content-Type", content_type)];
        self.send("POST", path, &headers, body)
    }

    /// The handle of the login.
    fn login(&self) -> Value {
        self.ask(json!({"action": "search", "query": "Site"}))["entries"][0].clone()
    }

    /// Ask for a private page as an agent does. Returns the answer and the path of the page.
    #[track_caller]
    fn stage(&self, request: Value) -> (Value, String) {
        // Two changes of one entry need different times.
        self.wait(1.0);
        let answer = self.ask(request);
        let url = answer["private_url"].as_str().unwrap_or_else(|| panic!("no page: {answer}"));
        let path = local(url);
        (answer, path)
    }

    fn state(&self, staged: &Value) -> Value {
        self.ask(json!({"action": "write-status", "write_handle": staged["write_handle"]}))
    }
}

/// The part of an address after the origin.
fn local(url: &str) -> String {
    format!("/{}", url.splitn(4, '/').nth(3).unwrap())
}

fn token_of(path: &str) -> &str {
    path.split_once("token=").unwrap().1
}

/// A security key or passkey that signs as an authenticator does.
struct Key {
    key: SigningKey,
    id: &'static [u8],
    prf: [u8; 32],
    count: std::cell::Cell<u32>,
}

impl Key {
    fn new(byte: u8, id: &'static [u8]) -> Self {
        Key { key: SigningKey::from_slice(&[byte; 32]).unwrap(), id, prf: [byte; 32], count: 0.into() }
    }

    fn public(&self) -> String {
        b64u(self.key.verifying_key().to_public_key_der().unwrap().as_bytes())
    }

    /// The client data, the authenticator data and the signature for a challenge.
    fn answer(&self, challenge: &str, origin: &str, flags: u8) -> [String; 3] {
        self.count.set(self.count.get() + 1);
        let rp_id = origin.trim_start_matches("https://").split(':').next().unwrap();
        let client = json!({"type": "webauthn.get", "challenge": challenge, "origin": origin}).to_string();
        let mut data = Sha256::digest(rp_id).to_vec();
        data.push(flags);
        data.extend(self.count.get().to_be_bytes());
        let signature: DerSignature = self.key.sign(&[&data[..], &Sha256::digest(&client)].concat());
        [b64u(client.as_bytes()), b64u(&data), b64u(signature.as_bytes())]
    }
}

/// What every page keeps: a strict policy, the one script, and no handler in the markup.
#[track_caller]
fn check_page(answer: &Answer) {
    let policy = answer.header("Content-Security-Policy").expect("a policy");
    for part in ["default-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'"] {
        assert!(policy.contains(part), "{policy}");
    }
    let scripts = policy.split("script-src ").nth(1).unwrap().split(';').next().unwrap();
    assert!(!scripts.contains("unsafe"));
    let script = between(&answer.body, "<script>", "</script>").expect("the script");
    let hash = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, Sha256::digest(script));
    assert!(scripts.contains(&format!("'sha256-{hash}'")));
    assert_eq!(answer.header("Cache-Control"), Some("no-store"));
    assert!(answer.has("<title>AKDBX: ") && !answer.has("KeePass "));
    let markup = answer.body.replace(script, "");
    assert!(!markup.contains(" onclick=") && !markup.contains(" onsubmit="));
    for input in markup.split("<input ").skip(1).filter(|input| input.contains("type=\"password\"")) {
        let input = input.split('>').next().unwrap();
        let id = between(input, "id=\"", "\"").unwrap();
        assert!(!input.contains("value="), "{input}");
        assert!(markup.contains(&format!("aria-controls=\"{id}\"")), "{id} has a button that shows it");
    }
}

#[test]
fn the_policy_of_the_import_page_also_allows_its_own_scripts() {
    let plain = portal::content_security_policy(false);
    let import = portal::content_security_policy(true);
    assert!(!plain.contains("script-src 'self'") && !plain.contains("img-src"));
    assert!(import.contains("script-src 'self' 'sha256-") && import.contains("img-src 'self' blob:"));
}

#[test]
fn the_script_reads_what_was_typed_only_for_the_card_check_and_the_form() {
    let page = portal::render("t", "", None);
    let script = between(&page, "<script>", "</script>").unwrap();
    assert_eq!(script.matches("new FormData(form)").count(), 1);
    for word in ["XMLHttpRequest", "console", "localStorage", "sessionStorage"] {
        assert!(!script.contains(word), "{word}");
    }
    assert!(!script.contains("__"), "every table of the card check is there");
}

#[test]
fn the_identity_statement_goes_only_to_the_broker_origin_and_the_extension() {
    const PATH: &str = "/.well-known/akdbx-identity";
    let lab = Lab::new();
    assert_eq!(lab.get(PATH).status, 404, "a broker without an identity");
    let (_folder, folder) = private_folder();
    let store = IdentityStore::new(&folder.join("identity"), "identity.json").unwrap();
    let identity = Arc::new(store.announce(BASE).unwrap());
    let routes = Arc::new(Extra { identity: Some(identity.clone()) });
    let mut lab = Lab::with(Setup { parts: Parts { routes, ..Setup::default().parts }, ..Setup::default() });
    let login = ("Tailscale-User-Login", LOGIN);
    let extension = ("Origin", "chrome-extension://jjoamaejjkldcjcpgncoomoaagdfimhg");
    for headers in [&[login][..], &[login, extension], &[login, ("Origin", BASE)]] {
        let answer = lab.send("GET", PATH, headers, b"");
        assert_eq!((answer.status, answer.header("Cache-Control")), (200, Some("no-store")));
        assert_eq!(serde_json::from_str::<Value>(&answer.body).unwrap(), identity.message());
    }
    let other = ("Origin", "https://attacker.test");
    for headers in [&[][..], &[extension], &[login, other], &[login, extension, extension]] {
        assert_eq!(lab.send("GET", PATH, headers, b"").status, 404, "{headers:?}");
    }
    assert_eq!(lab.post(PATH, &[("x", "1")]).header("Allow"), Some("GET"));
    // A listener that ends TLS itself checks the name of the host, and needs no login.
    lab.pages.0.local_origin = Some(BASE.to_owned());
    assert_eq!(lab.send("GET", PATH, &[], b"").status, 200);
    assert_eq!(lab.send("GET", PATH, &[("Host", "node.example:9443")], b"").status, 404, "two hosts");
}

#[test]
fn a_listener_with_tls_trusts_its_own_origin_and_no_login_header() {
    let mut lab = Lab::locked(|_| Ok(()));
    lab.pages.0.local_origin = Some(BASE.to_owned());
    let link = lab.link();
    let page = lab.send("GET", &link, &[("Tailscale-User-Login", "intruder")], b"");
    page.check(200, &["Unlock the vault on"]);
    assert!(!page.has("intruder"));
    let form = ("Content-Type", FORM);
    assert_eq!(
        lab.send("POST", &link, &[("Origin", "https://evil.example"), form], b"password=x").status,
        404
    );
    assert_eq!(lab.send("POST", &link, &[("Host", "evil.example"), form], b"password=x").status, 404);
    assert!(lab.broker.locked() && lab.remaining() == 3);
    assert_eq!(lab.send("POST", &link, &[("Origin", BASE), form], b"password=x").status, 200);
}
