//! The broker's side of the akdbx relay (protocol v1): open the private pages from any device.
//!
//! The relay forwards encrypted TLS connections. TLS ends in this broker, with a key that never leaves this
//! computer, so the relay cannot read the master password or any other value on the private pages. The broker
//! trusts nothing that the relay sends: the private pages keep every check (one-time token, `Host` and `Origin`,
//! the three-attempt link block), and the client checks each name and certificate that the relay returns.
//!
//! The bearer secret and the private key are never printed or logged. Every message here is fixed text, a name,
//! an origin, a time or the name of a failure.

mod api;
mod certificate;
mod client;
#[cfg(test)]
pub(crate) mod fakes;
mod folder;
mod store;
mod tls;
mod websocket;

pub use api::{
    API_TIMEOUT, BrokerInfo, CERTIFICATE_TIMEOUT, Endpoint, EndpointFactory, InvalidEndpoint, PROTOCOL,
    RelayError, broker_info, register, same_relay, wait_text,
};
pub(crate) use api::{equals, take_text};

pub use certificate::{
    CertificateInfo, check_chain, key_from_pem, key_to_pem, new_key, new_key_and_csr, rfc3339,
};
pub use client::{ClientOptions, Event, MAX_STREAMS, RelayClient, ReloadTls};
pub use folder::{
    FolderError, Held, LockError, MAX_FILE, Mark, PrivateFolder, os_error_name, os_error_text, path_error,
    state_directory, strerror,
};
pub use store::{RelayConfig, RelayStore, default_directory, saved_origin};
pub use tls::client_config;
pub(crate) use tls::crypto_provider;

use crate::site_url::UrlParts;
use std::fmt;
use std::time::Duration;
use zeroize::Zeroizing;

pub const DEFAULT_RELAY: &str = "https://relay.akdbx.link";
/// Brokers registered before 0.28.0 saved this URL; it names the same relay.
pub const OLD_DEFAULT_RELAY: &str = "https://relay.akdbx.link:8443";
pub const CONFIG_NAME: &str = "relay.json";
pub const TLS_NAME: &str = "tls.pem";
pub const LOCK_NAME: &str = ".relay.lock";
/// A new registration that a rotation saved before its certificate arrived.
pub const ROTATE_NAME: &str = "rotate.json";
/// The longest total wait of one command for the relay's rate limits, in seconds.
const MAX_WAIT: f64 = 300.0;

/// True for `scheme://host[:port]` with at most a `/` after it.
pub(crate) fn is_bare_origin(url: &UrlParts) -> bool {
    !url.has_userinfo()
        && matches!(url.path.as_str(), "" | "/")
        && url.query.is_empty()
        && url.fragment.is_empty()
}

/// A lower-case DNS name with at least two labels.
pub(crate) fn is_dns_name(host: &str) -> bool {
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && label.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    host.len() <= 253 && host.contains('.') && host.split('.').all(label)
}

/// A relay command failed.
#[derive(Debug)]
pub enum Error {
    Relay(RelayError),
    /// The relay folder or one of its files was not used.
    Store(FolderError),
    Endpoint(InvalidEndpoint),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Relay(error) => error.fmt(f),
            Error::Store(error) => error.fmt(f),
            Error::Endpoint(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<RelayError> for Error {
    fn from(error: RelayError) -> Self {
        Error::Relay(error)
    }
}

impl From<FolderError> for Error {
    fn from(error: FolderError) -> Self {
        Error::Store(error)
    }
}

impl From<InvalidEndpoint> for Error {
    fn from(error: InvalidEndpoint) -> Self {
        Error::Endpoint(error)
    }
}

/// The configuration to use after a [`refresh`], what changed (fixed text) and any warning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refresh {
    pub config: RelayConfig,
    pub changes: Vec<String>,
    pub warning: Option<String>,
}

/// How to ask the relay in [`refresh`].
#[derive(Clone, Copy)]
pub struct RefreshOptions<'a> {
    pub endpoint: EndpointFactory<'a>,
    /// Another URL to try when the saved one cannot be reached.
    pub alternate: Option<&'a str>,
    pub timeout: Duration,
    /// Without this, [`commit`] saves the result when the caller uses it.
    pub save: bool,
}

impl Default for RefreshOptions<'_> {
    fn default() -> Self {
        RefreshOptions {
            endpoint: &Endpoint::parse,
            alternate: Some(DEFAULT_RELAY),
            timeout: API_TIMEOUT,
            save: true,
        }
    }
}

fn fetch(config: &RelayConfig, options: &RefreshOptions<'_>) -> Result<BrokerInfo, Error> {
    match broker_info(&(options.endpoint)(&config.relay)?, config, options.timeout) {
        Err(error) if error.unreachable => {
            // Another URL of the same host only: the secret goes to no other verified host.
            let other = options
                .alternate
                .filter(|other| *other != config.relay && same_relay(&config.relay, other))
                .and_then(|other| Endpoint::parse(other).ok());
            let Some(other) = other else { return Err(error.into()) };
            let info = broker_info(&(options.endpoint)(&other.url)?, config, options.timeout)?;
            Ok(BrokerInfo { relay_url: info.relay_url.or(Some(other.url)), ..info })
        }
        result => Ok(result?),
    }
}

/// Ask the relay for this broker's public port and control URL; save them when they changed.
///
/// The relay moves brokers to a new public port with this call. When the saved URL cannot be reached (for
/// example, the old port is closed), ask once more at the alternate URL of the same host. Any failure keeps the
/// saved values and gives a warning: the broker still starts.
pub fn refresh(store: &RelayStore, config: &RelayConfig, options: RefreshOptions<'_>) -> Refresh {
    let info = match fetch(config, &options) {
        Ok(info) => info,
        Err(error) => {
            let warning = match &error {
                Error::Relay(RelayError { status: Some(404), .. }) => format!(
                    "the relay at {} cannot report a new public port (an older relay); keeping the saved one",
                    config.relay
                ),
                Error::Endpoint(_) => {
                    "could not check the public port with the relay (ValueError); keeping the saved one"
                        .to_owned()
                }
                error => {
                    format!("could not check the public port with the relay ({error}); keeping the saved one")
                }
            };
            return Refresh { config: config.clone(), changes: Vec::new(), warning: Some(warning) };
        }
    };
    let mut updated = config.clone();
    let mut changes = Vec::new();
    if info.public_port != config.public_port {
        let (old, new) = (config.public_port, info.public_port);
        changes.push(format!("relay moved the public port from {old} to {new}"));
        updated.public_port = new;
    }
    if let Some(url) = info.relay_url.filter(|url| *url != config.relay) {
        changes.push(format!("relay moved its control URL from {} to {url}", config.relay));
        updated.relay = url;
    }
    let result = Refresh { config: updated, changes, warning: None };
    if options.save { commit(store, config, result) } else { result }
}

/// Save a result that [`refresh`] fetched only. On failure keep `config`, the saved values.
pub fn commit(store: &RelayStore, config: &RelayConfig, result: Refresh) -> Refresh {
    if result.changes.is_empty() {
        return result;
    }
    let Err(error) = store.save(&result.config) else { return result };
    let reason = match error {
        FolderError::Refused(message) => message,
        FolderError::Io(error) => os_error_name(&error).to_owned(),
    };
    Refresh {
        config: config.clone(),
        changes: Vec::new(),
        warning: Some(format!(
            "the relay moved this broker, but the change could not be saved ({reason}); keeping the saved values"
        )),
    }
}

/// Get a certificate for a new key. Return the content of `tls.pem` (the key first, then the chain) and the
/// validity.
pub fn request_certificate(
    endpoint: &Endpoint,
    config: &RelayConfig,
) -> Result<(Zeroizing<Vec<u8>>, CertificateInfo), RelayError> {
    let (key, request) = new_key_and_csr(&config.name)?;
    let chain = api::certificate(endpoint, config, &request)?;
    let chain = chain.filter(|chain| chain.chars().count() <= MAX_FILE / 2);
    let chain = chain.ok_or_else(|| RelayError::new("the relay sent an invalid certificate chain"))?;
    let info = check_chain(chain.as_bytes(), &config.name, Some(&key))?;
    if info.not_after as f64 <= crate::clock::wall() {
        return Err(RelayError::new("the relay sent an expired certificate"));
    }
    let (key, chain) = (key_to_pem(&key), certificate::certificates_only(chain.as_bytes()));
    let mut tls = Zeroizing::new(Vec::with_capacity(key.len() + chain.len()));
    tls.extend_from_slice(key.as_bytes());
    tls.extend_from_slice(&chain);
    Ok((tls, info))
}

/// How a command waits for the relay's rate limits.
#[derive(Clone, Copy)]
pub struct Patience<'a> {
    /// Waits some seconds.
    pub sleep: &'a dyn Fn(f64),
    /// Tells the user about a wait.
    pub notify: Option<&'a dyn Fn(&str)>,
}

impl Default for Patience<'_> {
    fn default() -> Self {
        Patience { sleep: &|seconds| std::thread::sleep(Duration::from_secs_f64(seconds)), notify: None }
    }
}

/// Repeat a call after a 429 or 503 answer while the waits fit in five minutes in total.
pub fn call_with_retry<T>(
    patience: Patience<'_>,
    call: impl Fn() -> Result<T, RelayError>,
) -> Result<T, RelayError> {
    let mut waited = 0.0;
    loop {
        let error = match call() {
            Err(error) if matches!(error.status, Some(429 | 503)) => error,
            result => return result,
        };
        let Some(wait) = error.retry_after.map(|wait| wait as f64).filter(|wait| waited + wait <= MAX_WAIT)
        else {
            return Err(error);
        };
        if let Some(notify) = patience.notify {
            notify(&format!("{error}; waiting"));
        }
        let wait = wait.max(1.0);
        (patience.sleep)(wait);
        waited += wait;
    }
}

/// The saved certificate when it is not due for renewal.
fn current_certificate(
    store: &RelayStore,
    config: &RelayConfig,
) -> Result<Option<CertificateInfo>, FolderError> {
    Ok(store.certificate(&config.name)?.filter(|info| info.renew_at() > crate::clock::wall()))
}

/// The saved certificate, or a new one when it is missing or due for renewal.
fn usable_certificate(
    store: &RelayStore,
    endpoint: &Endpoint,
    config: &RelayConfig,
    patience: Patience<'_>,
) -> Result<CertificateInfo, Error> {
    if let Some(info) = current_certificate(store, config)? {
        return Ok(info);
    }
    let (tls, info) = call_with_retry(patience, || request_certificate(endpoint, config))?;
    store.save_tls(&tls)?;
    Ok(info)
}

#[derive(Clone, Debug)]
pub struct Enabled {
    pub config: RelayConfig,
    pub certificate: CertificateInfo,
    /// This call registered the name.
    pub created: bool,
}

/// Register (once), get a certificate when none is usable, and mark the relay enabled.
///
/// The registration is saved before the certificate request, so the next call resumes a failed request without a
/// new registration. A saved registration first asks the relay for its current public port and control URL;
/// `refreshed` gets that result, also when a later step fails. A saved URL on the same host with another port is
/// the same relay.
pub fn enable(
    store: &RelayStore,
    endpoint: &Endpoint,
    factory: EndpointFactory<'_>,
    patience: Patience<'_>,
    refreshed: &mut Option<Refresh>,
) -> Result<Enabled, Error> {
    let saved = store.load()?;
    if store.load_rotation()?.is_some() {
        // Its new name may already own tls.pem: a certificate for the old name would replace it.
        return Err(RelayError::new(
            "an earlier 'akdbx relay rotate' did not finish; run 'akdbx relay rotate' again",
        )
        .into());
    }
    let created = saved.is_none();
    let mut endpoint = endpoint.clone();
    let mut config = match saved {
        Some(config) if !same_relay(&config.relay, &endpoint.url) => {
            return Err(RelayError::new(format!(
                "this broker is registered with {}; run 'akdbx relay disable --forget' before you use another relay",
                config.relay
            ))
            .into());
        }
        Some(config) => {
            let given = endpoint.clone();
            let factory = |url: &str| if url == given.url { Ok(given.clone()) } else { factory(url) };
            let options =
                RefreshOptions { endpoint: &factory, alternate: Some(&given.url), ..Default::default() };
            let config = refreshed.insert(refresh(store, &config, options)).config.clone();
            if config.relay != endpoint.url {
                endpoint = factory(&config.relay)?;
            }
            config
        }
        None => {
            let config = call_with_retry(patience, || register(&endpoint))?;
            store.save(&config)?;
            config
        }
    };
    let certificate = usable_certificate(store, &endpoint, &config, patience)?;
    if !config.enabled {
        config.enabled = true;
        store.save(&config)?;
    }
    Ok(Enabled { config, certificate, created })
}

/// The configuration before and after a [`rotate`], and the new certificate.
#[derive(Clone, Debug)]
pub struct Rotation {
    pub previous: RelayConfig,
    pub config: RelayConfig,
    pub certificate: CertificateInfo,
    /// This call finished an earlier one.
    pub resumed: bool,
}

/// Register a new name with the saved relay, get its certificate, then switch the saved files to it.
///
/// The caller holds the relay lock, so no broker uses the files meanwhile. The new registration is saved in
/// `rotate.json` before the certificate request, so the next call resumes a failed request without another
/// registration. The switch writes `tls.pem`, then `relay.json`, then deletes `rotate.json`; each write is a
/// private temporary file and a rename. After an interruption between the two writes, the next call sees that
/// `tls.pem` already holds the new name and only finishes the switch; after one before the delete, it only
/// deletes `rotate.json`. The relay has no call to delete the old name.
pub fn rotate(
    store: &RelayStore,
    factory: EndpointFactory<'_>,
    patience: Patience<'_>,
) -> Result<Rotation, Error> {
    let missing = "this broker has no relay registration; run 'akdbx relay enable' first";
    let config = store.load()?.ok_or_else(|| RelayError::new(missing))?;
    let endpoint = factory(&config.relay)?;
    let mut pending = store.load_rotation()?;
    if let Some(found) = &pending {
        if found.is_same_registration(&config) {
            // The switch was saved, but rotate.json was not deleted: finish it and never register again.
            if let Some(info) = current_certificate(store, &config)? {
                store.clear_rotation()?;
                return Ok(Rotation { previous: config.clone(), config, certificate: info, resumed: true });
            }
        } else if !same_relay(&found.relay, &config.relay) || found.name == config.name {
            store.clear_rotation()?; // Left from another relay, or not this registration: start again.
            pending = None;
        }
    }
    let resumed = pending.is_some();
    let pending = match pending {
        Some(pending) => pending,
        None => {
            let mut pending = call_with_retry(patience, || register(&endpoint))?;
            if pending.name == config.name {
                return Err(RelayError::new("the relay sent the current name again").into());
            }
            pending.enabled = config.enabled;
            store.save_rotation(&pending)?;
            pending
        }
    };
    let certificate = usable_certificate(store, &endpoint, &pending, patience)?;
    let switched = RelayConfig { enabled: config.enabled, ..pending };
    store.save(&switched)?;
    store.clear_rotation()?;
    Ok(Rotation { previous: config, config: switched, certificate, resumed })
}

#[cfg(test)]
mod tests;
