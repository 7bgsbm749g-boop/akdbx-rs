//! The relay's own TLS certificate for the control host name.
//!
//! Brokers reach the control API at `https://<control host name>:<public port>`, and the relay ends TLS there
//! itself, so the bearer secrets pass through no third party. The certificate comes from one of two sources: the
//! operator's files, which are loaded at the start and when they change, or the relay's own ACME order with its
//! own P-256 key. The own key and chain are private files next to the state, and the relay renews the certificate
//! when less than a third of its lifetime remains.

use crate::files;
use crate::log::{info, warning};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use parking_lot::Mutex;
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{NamedGroup, ServerConfig};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

const NAME: &str = "akdbx_relay.controltls";
const ALPN: &[u8] = b"http/1.1";

/// The seconds between checks of a certificate.
#[derive(Clone, Copy)]
pub struct Checks {
    /// Between failed attempts, doubling.
    pub retry_min: f64,
    pub retry_max: f64,
    /// The longest time between checks of a good certificate.
    pub longest: f64,
}

pub const CHECKS: Checks = Checks { retry_min: 60.0, retry_max: 3600.0, longest: 12.0 * 3600.0 };
/// Between looks at the operator's files.
const FILE_CHECK: f64 = 3600.0;

/// The TLS settings with one certificate.
pub struct Configs {
    /// For most clients. It has no P-384, because the TLS library prefers that slow curve to the one that a client
    /// has sent its share for, and then the handshake takes another round trip.
    usual: Protocols,
    /// For clients whose first choice is P-384.
    p384: Protocols,
}

struct Protocols {
    http: Arc<ServerConfig>,
    /// For clients that offer only other protocols: they get a connection without a protocol name.
    unnamed: Arc<ServerConfig>,
}

impl Configs {
    /// The settings for a client with these ALPN names and key exchange groups.
    pub fn choose<'a>(
        &self,
        alpn: Option<impl Iterator<Item = &'a [u8]>>,
        groups: Option<&[NamedGroup]>,
    ) -> Arc<ServerConfig> {
        let known = [NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1];
        let first = groups.and_then(|groups| groups.iter().find(|group| known.contains(group)));
        let protocols = if first == Some(&NamedGroup::secp384r1) { &self.p384 } else { &self.usual };
        match alpn.map(|mut names| names.any(|name| name == ALPN)) {
            Some(false) => protocols.unnamed.clone(),
            _ => protocols.http.clone(),
        }
    }
}

type Stamp = (SystemTime, SystemTime);

#[derive(Default)]
struct Loaded {
    configs: Option<Arc<Configs>>,
    /// The start and end of the certificate's validity, in seconds since 1970.
    validity: Option<(i64, i64)>,
    stamp: Option<Stamp>,
}

pub struct ControlTls {
    hostname: String,
    chain_path: PathBuf,
    key_path: PathBuf,
    /// The relay gets the certificate itself.
    pub managed: bool,
    loaded: Mutex<Loaded>,
}

fn names_host(certificate: &X509Certificate, hostname: &str) -> bool {
    let names = certificate.subject_alternative_name().ok().flatten();
    let names = names.iter().flat_map(|names| &names.value.general_names);
    names.into_iter().any(|name| match name {
        GeneralName::DNSName(name) => {
            let name = name.to_lowercase();
            let wildcard = name.strip_prefix("*.").zip(hostname.split_once('.'));
            name == hostname || wildcard.is_some_and(|(domain, (_, parent))| domain == parent)
        }
        _ => false,
    })
}

fn configs(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Configs, rustls::Error> {
    let p384 = ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain.clone(), key.clone_key())?;
    let mut provider = CryptoProvider::clone(&crate::tls::provider());
    provider.kx_groups.retain(|group| group.name() != NamedGroup::secp384r1);
    let usual = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    // Brokers open a connection for each stream, so they resume sessions.
    let ticketer = rustls::crypto::ring::Ticketer::new()?;
    let protocols = |mut unnamed: ServerConfig| {
        unnamed.ticketer = ticketer.clone();
        let mut http = unnamed.clone();
        http.alpn_protocols = vec![ALPN.to_vec()];
        Protocols { http: Arc::new(http), unnamed: Arc::new(unnamed) }
    };
    Ok(Configs { usual: protocols(usual), p384: protocols(p384) })
}

impl ControlTls {
    pub fn new(hostname: &str, (chain_path, key_path): (PathBuf, PathBuf), managed: bool) -> Self {
        ControlTls { hostname: hostname.to_owned(), chain_path, key_path, managed, loaded: Mutex::default() }
    }

    /// The current settings, or `None` while there is no certificate.
    pub fn configs(&self) -> Option<Arc<Configs>> {
        self.loaded.lock().configs.clone()
    }

    pub fn not_after(&self) -> Option<i64> {
        self.loaded.lock().validity.map(|(_, end)| end)
    }

    fn stamp(&self) -> Option<Stamp> {
        let time = |path: &PathBuf| path.metadata().and_then(|file| file.modified()).ok();
        time(&self.chain_path).zip(time(&self.key_path))
    }

    pub fn files_changed(&self) -> bool {
        self.stamp() != self.loaded.lock().stamp
    }

    fn read(&self) -> Result<(Configs, (i64, i64)), String> {
        let error = |what: &str, error: &dyn std::fmt::Display| format!("{what}: {error}");
        let chain = std::fs::read(&self.chain_path).map_err(|e| error("the certificate file", &e))?;
        let chain: Vec<_> = CertificateDer::pem_slice_iter(&chain)
            .collect::<Result<_, _>>()
            .map_err(|e| error("the certificate file", &e))?;
        let leaf = chain.first().ok_or("the certificate file has no certificate")?;
        let (_, leaf) = X509Certificate::from_der(leaf).map_err(|e| error("the certificate", &e))?;
        if !names_host(&leaf, &self.hostname) {
            return Err(format!("the control certificate does not name {}", self.hostname));
        }
        let validity = (leaf.validity().not_before.timestamp(), leaf.validity().not_after.timestamp());
        let key = std::fs::read(&self.key_path).map(Zeroizing::new).map_err(|e| error("the key file", &e))?;
        // The parser's errors do not show the file.
        let key = PrivateKeyDer::from_pem_slice(&key).map_err(|_| "the key file has no usable key")?;
        Ok((configs(chain, key).map_err(|e| error("TLS", &e))?, validity))
    }

    /// Load the files. `true` when there is a certificate.
    ///
    /// For the operator's files a problem is an error. For the relay's own files it is only logged, and a new
    /// certificate is ordered.
    pub fn load(&self, now: i64) -> Result<bool, String> {
        let Some(stamp) = self.stamp() else {
            if self.managed {
                return Ok(false);
            }
            return Err("the control certificate or key file is missing".into());
        };
        let (configs, validity) = match self.read() {
            Ok(read) => read,
            Err(_) if self.managed => {
                warning!(NAME, "the stored control certificate is not usable; ordering a new one");
                return Ok(false);
            }
            Err(error) => return Err(format!("cannot use the control certificate: {error}")),
        };
        *self.loaded.lock() =
            Loaded { configs: Some(Arc::new(configs)), validity: Some(validity), stamp: Some(stamp) };
        if validity.1 <= now {
            warning!(NAME, "the control certificate has expired");
        }
        Ok(true)
    }

    /// When a third of the lifetime remains.
    fn renew_at(&self) -> Option<f64> {
        self.loaded.lock().validity.map(|(start, end)| end as f64 - (end - start) as f64 / 3.0)
    }

    pub fn needs_certificate(&self, now: i64) -> bool {
        self.renew_at().is_none_or(|time| now as f64 >= time)
    }

    /// The seconds until the next check.
    pub fn next_check(&self, now: i64, checks: Checks) -> f64 {
        if !self.managed {
            return FILE_CHECK;
        }
        let wait = self.renew_at().map_or(checks.retry_min, |time| time - now as f64);
        wait.max(checks.retry_min).min(checks.longest)
    }

    /// A signing request (DER) for the control host name, with the relay's own key. The first call makes the key.
    pub fn request(&self) -> Result<Vec<u8>, String> {
        let key = if self.key_path.exists() {
            let pem = std::fs::read_to_string(&self.key_path).map(Zeroizing::new);
            let pem = pem.map_err(|error| format!("the control TLS key could not be read: {error}"))?;
            let key = p256::SecretKey::from_pkcs8_pem(&pem).or_else(|_| p256::SecretKey::from_sec1_pem(&pem));
            key.map_err(|_| "the control TLS key must be an ECDSA P-256 key")?
        } else {
            let key = new_key();
            let pem = key.to_pkcs8_pem(LineEnding::LF).expect("a P-256 key has a PKCS#8 form");
            files::replace(&self.key_path, pem.as_bytes())
                .map_err(|error| format!("the control TLS key could not be saved: {error}"))?;
            info!(NAME, "created a new control TLS key");
            key
        };
        let der = key.to_pkcs8_der().expect("a P-256 key has a PKCS#8 form");
        let request = || {
            let key = KeyPair::try_from(der.as_bytes())?;
            let mut parameters = CertificateParams::new(vec![self.hostname.clone()])?;
            parameters.distinguished_name = DistinguishedName::new();
            parameters.serialize_request(&key)
        };
        let request = request().map_err(|error| format!("the signing request could not be made: {error}"))?;
        Ok(request.der().to_vec())
    }

    /// Save and use an issued chain.
    pub fn install(&self, chain: &str, now: i64) -> Result<(), String> {
        let leaf = CertificateDer::from_pem_slice(chain.as_bytes()).ok();
        let leaf = leaf.as_deref().and_then(|leaf| X509Certificate::from_der(leaf).ok());
        if !leaf.is_some_and(|(_, leaf)| names_host(&leaf, &self.hostname)) {
            return Err("the issued control certificate names another host".into());
        }
        files::replace(&self.chain_path, chain.as_bytes())
            .map_err(|error| format!("the control certificate could not be saved: {error}"))?;
        if !self.load(now)? {
            return Err("the issued control certificate could not be loaded".into());
        }
        let end = self.not_after().and_then(|end| chrono::DateTime::from_timestamp(end, 0));
        let end = end.map(|end| end.format("%Y-%m-%d").to_string()).unwrap_or_default();
        info!(NAME, "installed a control certificate valid until {end}");
        Ok(())
    }
}

fn new_key() -> p256::SecretKey {
    loop {
        // The chance that random bytes are outside the group is about 2^-32.
        if let Ok(key) = p256::SecretKey::from_slice(&*Zeroizing::new(crate::names::random::<32>())) {
            return key;
        }
    }
}
