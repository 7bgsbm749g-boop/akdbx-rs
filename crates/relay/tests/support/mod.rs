//! Fakes on this computer for tests: a certificate authority, an ACME server and the Cloudflare DNS API.

#![allow(dead_code, reason = "each test program uses a part")]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName, DnType, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rsa::{BigUint, Pkcs1v15Sign, RsaPublicKey};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateSigningRequestDer};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

/// A certificate authority.
pub struct Authority {
    params: CertificateParams,
    key: KeyPair,
    certificate: String,
}

fn valid_for(params: &mut CertificateParams, days: u64) {
    let now = SystemTime::now();
    params.not_before = (now - Duration::from_secs(300)).into();
    params.not_after = (now + Duration::from_secs(days * 86400)).into();
}

impl Authority {
    pub fn new() -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, "akdbx-relay test CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
        valid_for(&mut params, 30);
        let certificate = params.self_signed(&key).unwrap().pem();
        Authority { params, key, certificate }
    }

    pub fn pem(&self) -> &str {
        &self.certificate
    }

    fn issuer(&self) -> Issuer<'_, &KeyPair> {
        Issuer::from_params(&self.params, &self.key)
    }

    /// A chain for a signing request (DER).
    pub fn sign(&self, request: &[u8], days: u64) -> String {
        let request = CertificateSigningRequestDer::from(request);
        let mut request = CertificateSigningRequestParams::from_der(&request).unwrap();
        valid_for(&mut request.params, days);
        request.signed_by(&self.issuer()).unwrap().pem() + &self.certificate
    }

    /// A chain and a private key for a TLS server.
    pub fn pair(&self, name: &str, days: u64) -> (String, String) {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.distinguished_name = DistinguishedName::new();
        valid_for(&mut params, days);
        let certificate = params.signed_by(&key, &self.issuer()).unwrap();
        (certificate.pem() + &self.certificate, key.serialize_pem())
    }

    /// A TLS client that trusts only this authority.
    pub fn client(&self) -> Arc<ClientConfig> {
        #[allow(deprecated)] // The replacement needs another cryptography library.
        self.client_with(rustls::crypto::ring::default_provider())
    }

    pub fn client_with(&self, provider: CryptoProvider) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(self.certificate.as_bytes()).unwrap()).unwrap();
        let builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap();
        Arc::new(builder.with_root_certificates(roots).with_no_client_auth())
    }
}

pub struct Request {
    pub method: String,
    pub path: String,
    pub authorization: String,
    pub body: Vec<u8>,
}

pub struct Answer {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

fn answer(status: u16, body: &Value) -> Answer {
    Answer { status, headers: Vec::new(), body: body.to_string().into_bytes() }
}

/// Serve requests, one for each connection, until the program ends.
fn serve(answer: impl Fn(Request) -> Answer + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let answer = Arc::new(answer);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let answer = answer.clone();
            std::thread::spawn(move || exchange(stream, &*answer));
        }
    });
    address
}

fn exchange(stream: TcpStream, answer: &dyn Fn(Request) -> Answer) -> Option<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split(' ');
    let (method, path) = (parts.next()?.to_owned(), parts.next()?.to_owned());
    let (mut authorization, mut length) = (String::new(), 0);
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let Some((name, value)) = line.trim_end().split_once(": ") else { break };
        match name.to_lowercase().as_str() {
            "authorization" => authorization = value.to_owned(),
            "content-length" => length = value.parse().ok()?,
            _ => {}
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    let head_only = method == "HEAD";
    let Answer { status, headers, body } = answer(Request { method, path, authorization, body });
    let mut text = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n", body.len());
    for (name, value) in headers {
        text += &format!("{name}: {value}\r\n");
    }
    let body = if head_only { &[][..] } else { &body };
    reader.into_inner().write_all(&[text.as_bytes(), b"\r\n", body].concat()).ok()
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

#[derive(Default)]
pub struct Zone {
    /// Records by identifier.
    pub records: HashMap<String, Value>,
    pub created: usize,
    pub deleted: Vec<String>,
    pub fail_delete: bool,
    /// Before a create answers. The record is there already.
    pub create_delay: Duration,
    /// Before a delete has an effect.
    pub delete_delay: Duration,
}

/// The DNS records of one zone in the Cloudflare API.
#[derive(Clone)]
pub struct Cloudflare {
    zone: Arc<Mutex<Zone>>,
    address: SocketAddr,
}

pub const TOKEN: &str = "cf-test-token";
const ZONE: &str = "zone123";
static NUMBERS: AtomicU64 = AtomicU64::new(1);

fn number() -> String {
    NUMBERS.fetch_add(1, Ordering::Relaxed).to_string()
}

impl Cloudflare {
    pub fn start() -> Self {
        let zone: Arc<Mutex<Zone>> = Arc::default();
        let served = zone.clone();
        Cloudflare { zone, address: serve(move |request| dns_answer(&served, &request)) }
    }

    pub fn zone(&self) -> MutexGuard<'_, Zone> {
        self.zone.lock().unwrap()
    }

    /// The numbers of records that are there, were created, and were deleted.
    pub fn counts(&self) -> [usize; 3] {
        let zone = self.zone();
        [zone.records.len(), zone.created, zone.deleted.len()]
    }

    pub fn url(&self) -> String {
        format!("http://{}/client/v4", self.address)
    }

    /// Put a TXT record into the zone, as if it was created this long ago.
    pub fn add_record(&self, name: &str, content: &str, comment: &str, age: Duration) -> String {
        let created = chrono::DateTime::<chrono::Utc>::from(SystemTime::now() - age).to_rfc3339();
        let record = json!({"type": "TXT", "name": name, "content": content, "comment": comment, "created_on": created});
        let id = format!("record{}", number());
        self.zone().records.insert(id.clone(), record);
        id
    }

    /// The settings that lead a relay here.
    pub fn settings(&self) -> [(&'static str, String); 3] {
        [
            ("CLOUDFLARE_API", self.url()),
            ("CLOUDFLARE_API_TOKEN", TOKEN.into()),
            ("CLOUDFLARE_ZONE_ID", ZONE.into()),
        ]
    }
}

fn dns_answer(zone: &Mutex<Zone>, request: &Request) -> Answer {
    let failure = |status, code: u32| answer(status, &json!({"success": false, "errors": [{"code": code}]}));
    let success = |result: Value| answer(200, &json!({"success": true, "result": result}));
    if request.authorization != format!("Bearer {TOKEN}") {
        return failure(403, 10000);
    }
    let Some(rest) = request.path.strip_prefix(&format!("/client/v4/zones/{ZONE}/dns_records")) else {
        return failure(404, 7003);
    };
    match request.method.as_str() {
        "GET" => {
            let query: HashMap<&str, &str> =
                rest.trim_start_matches('?').split('&').filter_map(|pair| pair.split_once('=')).collect();
            let zone = zone.lock().unwrap();
            let mut found: Vec<Value> = zone
                .records
                .iter()
                .filter(|(_, record)| query.get("name").is_none_or(|name| record["name"] == *name))
                .map(|(id, record)| {
                    let mut record = record.clone();
                    record["id"] = id.as_str().into();
                    // The service gives the content in quotes.
                    record["content"] = format!("\"{}\"", record["content"].as_str().unwrap()).into();
                    record
                })
                .collect();
            found.sort_by_key(|record| record["id"].to_string());
            let page: usize = query["page"].parse().unwrap();
            let size: usize = query["per_page"].parse().unwrap();
            let pages = found.len().div_ceil(size).max(1);
            let part: Vec<Value> = found.into_iter().skip((page - 1) * size).take(size).collect();
            answer(200, &json!({"success": true, "result": part, "result_info": {"total_pages": pages}}))
        }
        "POST" => {
            let mut record: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(record["type"], "TXT");
            record["created_on"] = now().into();
            let id = format!("record{}", number());
            let delay = {
                let mut zone = zone.lock().unwrap();
                zone.records.insert(id.clone(), record);
                zone.created += 1;
                zone.create_delay
            };
            std::thread::sleep(delay);
            success(json!({ "id": id }))
        }
        "DELETE" => {
            let delay = zone.lock().unwrap().delete_delay;
            std::thread::sleep(delay);
            let mut zone = zone.lock().unwrap();
            let id = rest.trim_start_matches('/');
            if zone.fail_delete {
                return failure(500, 1);
            }
            if zone.records.remove(id).is_none() {
                return failure(404, 81044);
            }
            zone.deleted.push(id.to_owned());
            success(json!({ "id": id }))
        }
        _ => failure(405, 1),
    }
}

/// The state of the ACME server.
#[derive(Default)]
pub struct Directory {
    nonces: HashSet<String>,
    /// The public keys by account address.
    pub accounts: HashMap<String, Value>,
    /// Orders by their number.
    orders: HashMap<String, Value>,
    /// The number of new-account requests.
    pub registrations: usize,
    /// The contacts and the payloads that were sent.
    pub payloads: Vec<Value>,
    pub rate_limited: bool,
    pub fail_validation: bool,
    /// Before the answer to a challenge is looked at.
    pub challenge_delay: Duration,
    /// The next request gets a nonce error.
    pub refuse_nonce: bool,
    /// How often an order is shown as not ready or not finished.
    pub busy: usize,
}

/// An ACME server that checks signatures and TXT records, and signs with a local authority.
#[derive(Clone)]
pub struct Acme {
    pub authority: Arc<Authority>,
    directory: Arc<Mutex<Directory>>,
    dns: Cloudflare,
    address: SocketAddr,
}

fn encode(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn decode(value: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap()
}

fn thumbprint(key: &Value) -> String {
    let key = json!({"e": key["e"], "kty": key["kty"], "n": key["n"]});
    encode(Sha256::digest(key.to_string()))
}

fn is_signed(message: &Value, key: &Value) -> bool {
    let number = |name: &str| BigUint::from_bytes_be(&decode(&key[name]));
    let key = RsaPublicKey::new(number("n"), number("e")).unwrap();
    let text = format!("{}.{}", message["protected"].as_str().unwrap(), message["payload"].as_str().unwrap());
    // The DER header of a SHA-256 hash.
    let prefix = [0x30, 0x31, 0x30, 0x0d, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1, 5, 0, 4, 0x20];
    let padding = Pkcs1v15Sign { hash_len: Some(32), prefix: prefix.into() };
    key.verify(padding, &Sha256::digest(text), &decode(&message["signature"])).is_ok()
}

impl Acme {
    pub fn start(dns: &Cloudflare) -> Self {
        let listener: Arc<Mutex<Option<Acme>>> = Arc::default();
        let served = listener.clone();
        let address = serve(move |request| {
            let acme = served.lock().unwrap().clone().unwrap();
            acme.answer(&request)
        });
        let acme = Acme {
            authority: Arc::new(Authority::new()),
            directory: Arc::default(),
            dns: dns.clone(),
            address,
        };
        *listener.lock().unwrap() = Some(acme.clone());
        acme
    }

    pub fn directory(&self) -> MutexGuard<'_, Directory> {
        self.directory.lock().unwrap()
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}/{path}", self.address)
    }

    fn with_nonce(&self, mut answer: Answer) -> Answer {
        let nonce = format!("nonce{}", number());
        self.directory().nonces.insert(nonce.clone());
        answer.headers.push(("Replay-Nonce", nonce));
        answer
    }

    fn problem(&self, status: u16, kind: &str) -> Answer {
        self.with_nonce(answer(status, &json!({ "type": format!("urn:ietf:params:acme:error:{kind}") })))
    }

    fn answer(&self, request: &Request) -> Answer {
        let path = request.path.trim_start_matches('/');
        match path {
            "directory" => {
                let names =
                    [("newNonce", "new-nonce"), ("newAccount", "new-account"), ("newOrder", "new-order")];
                let urls = names.map(|(name, path)| (name.to_owned(), self.url(path).into()));
                return answer(200, &Value::Object(urls.into_iter().collect()));
            }
            "new-nonce" => return self.with_nonce(answer(200, &Value::Null)),
            _ => {}
        }
        let message: Value = serde_json::from_slice(&request.body).unwrap();
        let protected: Value = serde_json::from_slice(&decode(&message["protected"])).unwrap();
        let known = self.directory().nonces.remove(protected["nonce"].as_str().unwrap());
        if !known || std::mem::take(&mut self.directory().refuse_nonce) {
            return self.problem(400, "badNonce");
        }
        if protected["url"] != self.url(path) || protected["alg"] != "RS256" {
            return self.problem(400, "unauthorized");
        }
        let account = protected["kid"].as_str();
        let key = match account {
            Some(account) => self.directory().accounts.get(account).cloned(),
            None => Some(protected["jwk"].clone()),
        };
        let Some(key) = key else { return self.problem(400, "accountDoesNotExist") };
        if !is_signed(&message, &key) {
            return self.problem(400, "malformed");
        }
        let payload = serde_json::from_slice(&decode(&message["payload"])).unwrap_or(Value::Null);
        self.directory().payloads.push(payload.clone());
        if path == "new-account" {
            let url = self.url(&format!("account/{}", thumbprint(&key)));
            let mut directory = self.directory();
            directory.registrations += 1;
            let known = directory.accounts.insert(url.clone(), key).is_some();
            drop(directory);
            let mut answer = answer(if known { 200 } else { 201 }, &json!({"status": "valid"}));
            answer.headers.push(("Location", url));
            return self.with_nonce(answer);
        }
        if account.is_none() {
            return self.problem(400, "malformed");
        }
        self.order(path, &key, &payload)
    }

    /// The requests of an order. It has one name, whose number the authorization and the challenge share.
    fn order(&self, path: &str, key: &Value, payload: &Value) -> Answer {
        if path == "new-order" {
            if self.directory().rate_limited {
                return self.problem(429, "rateLimited");
            }
            let id = number();
            let order = json!({
                "status": "pending",
                "name": payload["identifiers"][0]["value"],
                "token": format!("token{}", number()),
                "authorizations": [self.url(&format!("authorization/{id}"))],
                "finalize": self.url(&format!("finalize/{id}")),
            });
            let mut answer = answer(201, &order);
            answer.headers.push(("Location", self.url(&format!("order/{id}"))));
            self.directory().orders.insert(id, order);
            return self.with_nonce(answer);
        }
        let (kind, id) = path.split_once('/').unwrap();
        let Some(mut order) = self.directory().orders.get(id).cloned() else {
            return self.problem(404, "malformed");
        };
        let challenge = |order: &Value| json!({"type": "dns-01", "url": self.url(&format!("challenge/{id}")), "token": order["token"]});
        let busy = {
            let mut directory = self.directory();
            let busy = directory.busy > 0 && matches!(kind, "finalize" | "order");
            directory.busy -= usize::from(busy);
            busy
        };
        let body = match kind {
            "authorization" => {
                let status = if order["status"] == "ready" { &json!("valid") } else { &order["status"] };
                let identifier = json!({"type": "dns", "value": order["name"]});
                let others = json!({"type": "http-01", "url": "x", "token": "x"});
                json!({"status": status, "identifier": identifier, "challenges": [others, challenge(&order)]})
            }
            "challenge" => {
                let (delay, fail) = {
                    let directory = self.directory();
                    (directory.challenge_delay, directory.fail_validation)
                };
                std::thread::sleep(delay);
                let answer = format!("{}.{}", order["token"].as_str().unwrap(), thumbprint(key));
                let expected = encode(Sha256::digest(answer));
                let name = format!("_acme-challenge.{}", order["name"].as_str().unwrap());
                let mut records = self.dns.zone().records.clone().into_values();
                let found = records.any(|record| record["name"] == name && record["content"] == expected);
                order["status"] = if found && !fail { "ready" } else { "invalid" }.into();
                challenge(&order)
            }
            "finalize" if order["status"] != "ready" || busy => return self.problem(403, "orderNotReady"),
            "finalize" => {
                order["chain"] = self.authority.sign(&decode(&payload["csr"]), 90).into();
                order["status"] = "valid".into();
                order["certificate"] = self.url(&format!("certificate/{id}")).into();
                order.clone()
            }
            "order" if busy => json!({"status": "processing"}),
            "order" => order.clone(),
            "certificate" => {
                let chain = order["chain"].as_str().unwrap().as_bytes().to_vec();
                return self.with_nonce(Answer { status: 200, headers: Vec::new(), body: chain });
            }
            _ => return self.problem(404, "malformed"),
        };
        self.directory().orders.insert(id.to_owned(), order);
        self.with_nonce(answer(200, &body))
    }
}
