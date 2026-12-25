//! A client for the ACME protocol (RFC 8555), as far as a certificate with the DNS-01 challenge needs it.
//!
//! The account key is an RSA key in a file that an installation may have had for years, so requests are signed
//! with RS256.

use crate::files;
use crate::https::{Client, Fault, Reply, Request};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsa::RsaPrivateKey;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::rand_core::{CryptoRng, RngCore};
use rsa::traits::PublicKeyParts;
use rustls::SignatureScheme;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{Instant, sleep};
use zeroize::Zeroizing;

pub const USER_AGENT: &str = concat!("akdbx-relay/", env!("CARGO_PKG_VERSION"));
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const ACCOUNT_KEY_BITS: usize = 2048;
/// The longest part of an answer's error that goes into the log.
const MAX_CODE: usize = 100;

/// The system's random numbers, for the `rsa` crate.
pub struct SystemRandom;

impl RngCore for SystemRandom {
    fn next_u32(&mut self) -> u32 {
        u32::from_le_bytes(crate::names::random())
    }

    fn next_u64(&mut self) -> u64 {
        u64::from_le_bytes(crate::names::random())
    }

    fn fill_bytes(&mut self, output: &mut [u8]) {
        getrandom::fill(output).expect("the system gives random numbers");
    }

    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
        self.fill_bytes(output);
        Ok(())
    }
}

impl CryptoRng for SystemRandom {}

/// Why there is no certificate. The text is safe for the log: no request, no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The server's error, by its short name.
    Refused(String),
    Other(String),
}

impl From<Fault> for Failure {
    fn from(fault: Fault) -> Self {
        Failure::Other(format!("ACME failure: {fault}"))
    }
}

pub fn other<T>(text: &str) -> Result<T, Failure> {
    Err(Failure::Other(text.to_owned()))
}

fn encode(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// The key of the relay's ACME account.
pub struct AccountKey {
    signer: Arc<dyn SigningKey>,
    /// The public key as a JSON object, with the members in the order of a thumbprint (RFC 7638).
    jwk: Value,
}

impl AccountKey {
    /// Read the key file, or make a key and the file. This takes long.
    pub fn load_or_create(path: &Path) -> Result<Self, Failure> {
        const UNREADABLE: &str = "the ACME account key could not be read";
        if !path.exists() {
            let key = RsaPrivateKey::new(&mut SystemRandom, ACCOUNT_KEY_BITS)
                .map_err(|_| Failure::Other("the ACME account key could not be made".into()))?;
            let pem = key.to_pkcs8_pem(LineEnding::LF).expect("an RSA key has a PKCS#8 form");
            files::write_new(path, pem.as_bytes()).map_err(|error| {
                Failure::Other(format!("the ACME account key could not be saved: {error}"))
            })?;
            crate::log::info!("akdbx_relay.issuer", "created a new ACME account key");
            return Self::new(&key).ok_or(Failure::Other(UNREADABLE.into()));
        }
        let pem = std::fs::read_to_string(path).map(Zeroizing::new);
        let pem = pem.map_err(|error| Failure::Other(format!("{UNREADABLE}: {error}")))?;
        let key =
            RsaPrivateKey::from_pkcs8_pem(&pem).ok().or_else(|| RsaPrivateKey::from_pkcs1_pem(&pem).ok());
        match key.as_ref().and_then(Self::new) {
            Some(key) => Ok(key),
            None if pem.contains("PRIVATE KEY-----") => other("the ACME account key must be an RSA key"),
            None => other(UNREADABLE),
        }
    }

    fn new(key: &RsaPrivateKey) -> Option<Self> {
        let der = key.to_pkcs8_der().ok()?;
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.as_bytes().to_vec()));
        let signer = rustls::crypto::ring::sign::any_supported_type(&der).ok()?;
        let jwk = json!({
            "e": encode(key.e().to_bytes_be()),
            "kty": "RSA",
            "n": encode(key.n().to_bytes_be()),
        });
        Some(AccountKey { signer, jwk })
    }

    /// The content of the TXT record that answers a DNS-01 challenge.
    fn txt_value(&self, token: &str) -> String {
        let thumbprint = encode(Sha256::digest(self.jwk.to_string()));
        encode(Sha256::digest(format!("{token}.{thumbprint}")))
    }

    fn sign(
        &self,
        url: &str,
        nonce: &str,
        account: Option<&str>,
        payload: Option<&Value>,
    ) -> Option<Vec<u8>> {
        let mut protected = json!({ "alg": "RS256", "nonce": nonce, "url": url });
        match account {
            Some(account) => protected["kid"] = account.into(),
            None => protected["jwk"] = self.jwk.clone(),
        }
        let protected = encode(protected.to_string());
        let payload = encode(payload.map(Value::to_string).unwrap_or_default());
        let signer = self.signer.choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])?;
        let signature = encode(signer.sign(format!("{protected}.{payload}").as_bytes()).ok()?);
        let message = json!({ "protected": protected, "payload": payload, "signature": signature });
        Some(message.to_string().into_bytes())
    }
}

/// A DNS-01 challenge that the relay has to answer.
pub struct Challenge {
    pub record_name: String,
    pub record_value: String,
    url: String,
}

pub struct Order {
    url: String,
    finalize: String,
    authorizations: Vec<String>,
}

/// The requests of one order, or of one new account.
pub struct Session<'a> {
    http: &'a Client,
    key: &'a AccountKey,
    account: Option<String>,
    deadline: Instant,
    directory: Value,
    nonce: Option<String>,
}

fn problem(reply: &Reply) -> Failure {
    let problem: Value = serde_json::from_slice(&reply.body).unwrap_or_default();
    let kind = problem["type"].as_str().unwrap_or("");
    let code = kind.strip_prefix("urn:ietf:params:acme:error:").unwrap_or(kind);
    let code: String = code.chars().filter(char::is_ascii_graphic).take(MAX_CODE).collect();
    if code.is_empty() {
        return Failure::Other(format!("ACME failure: HTTP {}", reply.status));
    }
    Failure::Refused(code)
}

fn member(value: &Value, name: &str) -> Result<String, Failure> {
    let member = value[name].as_str().map(str::to_owned);
    member.ok_or_else(|| Failure::Other(format!("ACME failure: the answer has no {name}")))
}

fn read(reply: &Reply) -> Result<Value, Failure> {
    serde_json::from_slice(&reply.body).map_err(|_| Failure::from("the answer is not valid JSON"))
}

impl<'a> Session<'a> {
    pub async fn start(
        http: &'a Client,
        key: &'a AccountKey,
        directory: &str,
        account: Option<String>,
        deadline: Instant,
    ) -> Result<Self, Failure> {
        let mut session = Session { http, key, account, deadline, directory: Value::Null, nonce: None };
        let reply = session.request("GET", directory, None).await?;
        if reply.status != 200 {
            return Err(problem(&reply));
        }
        session.directory = read(&reply)?;
        Ok(session)
    }

    async fn request(&self, method: &'static str, url: &str, body: Option<Vec<u8>>) -> Result<Reply, Fault> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        let timeout = left.clamp(Duration::from_secs(1), Duration::from_secs(30));
        let content: &[_] = if body.is_some() { &[("Content-Type", "application/jose+json")] } else { &[] };
        let headers = [&[("User-Agent", USER_AGENT)], content].concat();
        self.http.send(Request { method, url, headers: &headers, body, timeout }).await
    }

    /// Send a signed request. Without a payload it only reads the resource.
    async fn post(&mut self, url: &str, payload: Option<&Value>) -> Result<Reply, Failure> {
        let mut retried = false;
        loop {
            let nonce = match self.nonce.take() {
                Some(nonce) => nonce,
                None => {
                    let reply = self.request("HEAD", &member(&self.directory, "newNonce")?, None).await?;
                    let nonce = reply.header("Replay-Nonce").map(str::to_owned);
                    nonce.ok_or(Failure::from("the server gave no nonce"))?
                }
            };
            let message = self.key.sign(url, &nonce, self.account.as_deref(), payload);
            let message = message.ok_or(Failure::from("the request could not be signed"))?;
            let reply = self.request("POST", url, Some(message)).await?;
            self.nonce = reply.header("Replay-Nonce").map(str::to_owned);
            if reply.status < 400 {
                return Ok(reply);
            }
            match problem(&reply) {
                Failure::Refused(code) if code == "badNonce" && !retried => retried = true,
                failure => return Err(failure),
            }
        }
    }

    async fn post_json(&mut self, url: &str, payload: Option<&Value>) -> Result<Value, Failure> {
        read(&self.post(url, payload).await?)
    }

    /// Make an account for the key, or find the one it has. Gives the account's address.
    pub async fn register(&mut self, email: &str) -> Result<String, Failure> {
        let mut account = json!({});
        if !email.is_empty() {
            account["contact"] = json!([format!("mailto:{email}")]);
        }
        account["termsOfServiceAgreed"] = true.into();
        let reply = self.post(&member(&self.directory, "newAccount")?, Some(&account)).await?;
        let location = reply.header("Location").map(str::to_owned);
        location.ok_or(Failure::from("the server gave no account address"))
    }

    pub async fn new_order(&mut self, name: &str) -> Result<Order, Failure> {
        let order = json!({ "identifiers": [{ "type": "dns", "value": name }] });
        let reply = self.post(&member(&self.directory, "newOrder")?, Some(&order)).await?;
        let url =
            reply.header("Location").ok_or(Failure::from("the server gave no order address"))?.to_owned();
        let order = read(&reply)?;
        let authorizations = order["authorizations"].as_array().into_iter().flatten();
        let authorizations = authorizations.filter_map(Value::as_str).map(str::to_owned).collect();
        Ok(Order { url, finalize: member(&order, "finalize")?, authorizations })
    }

    /// The challenges of the order that are not answered yet.
    pub async fn challenges(&mut self, order: &Order, name: &str) -> Result<Vec<Challenge>, Failure> {
        let mut challenges = Vec::new();
        for url in &order.authorizations {
            let authorization = self.post_json(url, None).await?;
            if authorization["status"] == "valid" {
                continue;
            }
            let identifier = &authorization["identifier"]["value"];
            if identifier.as_str().map(str::to_lowercase).as_deref() != Some(name) {
                return other("ACME order names an unexpected identifier");
            }
            let mut offered = authorization["challenges"].as_array().into_iter().flatten();
            let Some(challenge) = offered.find(|challenge| challenge["type"] == "dns-01") else {
                return other("ACME server offered no DNS-01 challenge");
            };
            challenges.push(Challenge {
                record_name: format!("_acme-challenge.{name}"),
                record_value: self.key.txt_value(&member(challenge, "token")?),
                url: member(challenge, "url")?,
            });
        }
        Ok(challenges)
    }

    pub async fn answer(&mut self, challenge: &Challenge) -> Result<(), Failure> {
        self.post(&challenge.url, Some(&json!({}))).await.map(drop)
    }

    /// Wait until the server has checked the challenges, send the signing request, and fetch the chain.
    pub async fn finish(&mut self, order: &Order, csr: &[u8], deadline: Instant) -> Result<String, Failure> {
        let finish = self.checked_and_issued(order, csr);
        tokio::time::timeout_at(deadline, finish).await.unwrap_or_else(|_| other("ACME order timed out"))
    }

    async fn checked_and_issued(&mut self, order: &Order, csr: &[u8]) -> Result<String, Failure> {
        for url in &order.authorizations {
            loop {
                let authorization = self.post_json(url, None).await?;
                match authorization["status"].as_str() {
                    Some("pending") => sleep(POLL_INTERVAL).await,
                    Some("valid") => break,
                    _ => return other("ACME challenge validation failed"),
                }
            }
        }
        let request = json!({ "csr": encode(csr) });
        match self.post(&order.finalize, Some(&request)).await {
            // The order becomes ready a moment after its last challenge.
            Err(Failure::Refused(code)) if code == "orderNotReady" => {}
            other => drop(other?),
        }
        let mut wait = POLL_INTERVAL;
        loop {
            let reply = self.post(&order.url, None).await?;
            let state = read(&reply)?;
            match state["status"].as_str() {
                Some("valid") if state["certificate"].is_string() => {
                    let chain = self.post(&member(&state, "certificate")?, None).await?;
                    return String::from_utf8(chain.body)
                        .ok()
                        .filter(|chain| chain.is_ascii() && !chain.is_empty())
                        .ok_or(Failure::Other("ACME order returned no certificate".into()));
                }
                Some("invalid") => return other("ACME failure: the order is invalid"),
                Some("ready") => drop(self.post(&order.finalize, Some(&request)).await?),
                _ => {}
            }
            // A server that is quick has the certificate by now, so the first wait is short.
            let asked = reply.header("Retry-After").and_then(|seconds| seconds.trim().parse().ok());
            sleep(asked.map_or(wait, Duration::from_secs)).await;
            wait = POLL_INTERVAL;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_file_is_made_once_and_read_again() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("acme-account.pem");
        let made = AccountKey::load_or_create(&path).unwrap();
        let pem = std::fs::read_to_string(&path).unwrap();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert_eq!(AccountKey::load_or_create(&path).unwrap().jwk, made.jwk);
        assert_eq!(made.txt_value("token").len(), 43);
    }

    #[test]
    fn a_key_of_another_kind_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("acme-account.pem");
        for (text, error) in [
            (rcgen::KeyPair::generate().unwrap().serialize_pem(), "the ACME account key must be an RSA key"),
            ("text".into(), "the ACME account key could not be read"),
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(AccountKey::load_or_create(&path).err(), Some(Failure::Other(error.into())));
        }
    }

    #[test]
    fn errors_are_named_by_their_code() {
        let reply = |body: &str| Reply { status: 403, body: body.into(), ..Default::default() };
        let code = |body| problem(&reply(body));
        let named = r#"{"type": "urn:ietf:params:acme:error:rateLimited", "detail": "x"}"#;
        assert_eq!(code(named), Failure::Refused("rateLimited".into()));
        assert_eq!(code("{\"type\": \"a\\nb\"}"), Failure::Refused("ab".into()));
        assert_eq!(code("<html>"), Failure::Other("ACME failure: HTTP 403".into()));
    }
}
