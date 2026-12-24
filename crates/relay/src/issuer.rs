//! Certificates from an ACME server (Let's Encrypt) with the DNS-01 challenge.
//!
//! The relay never sees a broker's private key: it passes on the broker's signing request, publishes the TXT
//! record through the DNS service, and removes the record when the order ends.

use crate::acme::{self, AccountKey, Failure, Order, Session};
use crate::cloudflare::Cloudflare;
use crate::config::Config;
use crate::https::Client;
use crate::log::{info, warning};
use crate::store::{Store, TxtMarker, wall_clock};
use parking_lot::Mutex;
use std::collections::HashSet;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OnceCell;
use tokio::time::{Instant, sleep, timeout_at};
use x509_parser::prelude::{FromDer, X509Certificate};

/// On every TXT record that the relay creates, so that a start can find its own.
pub const RECORD_COMMENT: &str = "akdbx-relay ACME challenge";
/// A record of the relay that is older than this many certificate deadlines cannot belong to a running order.
const STALE_AGE_FACTOR: f64 = 2.0;
/// The shortest time that an order needs after the wait for DNS.
const MIN_VALIDATION: Duration = Duration::from_millis(if cfg!(test) { 500 } else { 5000 });
const RATE_LIMIT_WAIT: i64 = 3600;
/// An order that has its certificate stops waiting for the removal of its record this long before the deadline.
const REMOVAL_MARGIN: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueError {
    /// The certificate authority wants a pause of this many seconds.
    RateLimited(i64),
    /// A text for the log.
    Failed(String),
}

fn failed<T>(text: &str) -> Result<T, IssueError> {
    Err(IssueError::Failed(text.to_owned()))
}

impl From<Failure> for IssueError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Refused(code) if code == "rateLimited" => IssueError::RateLimited(RATE_LIMIT_WAIT),
            Failure::Refused(code) => IssueError::Failed(format!("ACME error {code}")),
            Failure::Other(text) => IssueError::Failed(text),
        }
    }
}

impl From<rusqlite::Error> for IssueError {
    fn from(error: rusqlite::Error) -> Self {
        IssueError::Failed(format!("ACME failure: {error}"))
    }
}

pub type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Something that gives certificates.
pub trait Issue: Send + Sync {
    /// A PEM chain, leaf first, for the name and a DER signing request. The caller drops the order at the deadline.
    fn issue<'a>(
        &'a self,
        name: &'a str,
        csr: &'a [u8],
        deadline: Instant,
    ) -> Pending<'a, Result<String, IssueError>>;

    /// Remove what earlier runs left behind. Gives the wait before `recheck` must run.
    fn cleanup(&self) -> Pending<'_, Option<Duration>>;

    fn recheck(&self) -> Pending<'_, ()>;
}

/// The end of validity of the first certificate, in seconds since 1970.
pub fn not_after(chain: &str) -> Option<i64> {
    let blocks = pem::parse_many(chain).ok()?;
    let leaf = blocks.iter().find(|block| block.tag() == "CERTIFICATE")?;
    let (_, leaf) = X509Certificate::from_der(leaf.contents()).ok()?;
    Some(leaf.validity().not_after.timestamp())
}

/// Run something that waits for the disk or the processor on a thread for such work.
pub async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(work).await {
        Ok(value) => value,
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        // The program is ending, and drops this task too.
        Err(_) => std::future::pending().await,
    }
}

struct Records {
    store: Arc<Store>,
    dns: Cloudflare,
}

impl Records {
    /// Delete the record of a marker, then the marker. `false` keeps the marker: no record was found for a marker
    /// without an identifier, and `keep_if_absent` is set.
    async fn remove(&self, marker: &TxtMarker, keep_if_absent: bool) -> Result<bool, String> {
        if let Some(record) = marker.record_id.as_deref().filter(|id| !id.is_empty()) {
            self.dns.delete(record).await?;
        } else if !marker.name.is_empty() {
            // The call that creates the record may or may not have reached the service.
            let mut found = false;
            for record in self.dns.list(Some(&marker.name)).await? {
                if record.content.trim_matches('"') == marker.content && record.comment == RECORD_COMMENT {
                    self.dns.delete(&record.id).await?;
                    found = true;
                }
            }
            if !found && keep_if_absent {
                return Ok(false);
            }
        }
        let (store, id) = (self.store.clone(), marker.id);
        blocking(move || store.remove_txt_marker(id)).await.map_err(|error| error.to_string())?;
        Ok(true)
    }
}

/// The TXT records of one order. When the order is dropped at its deadline, they are removed in the background.
struct Placed {
    records: Arc<Records>,
    markers: Vec<TxtMarker>,
}

impl Placed {
    fn start_removal(&mut self) -> Vec<tokio::task::JoinHandle<()>> {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return Vec::new() };
        let remove = |marker: TxtMarker| {
            let records = self.records.clone();
            runtime.spawn(async move {
                // A marker that stays in the store is handled at the next start.
                if let Err(error) = records.remove(&marker, false).await {
                    warning!("akdbx_relay.issuer", "could not remove an ACME TXT record: {error}");
                }
            })
        };
        self.markers.drain(..).map(remove).collect()
    }
}

impl Drop for Placed {
    fn drop(&mut self) {
        self.start_removal();
    }
}

pub struct AcmeIssuer {
    config: Arc<Config>,
    records: Arc<Records>,
    http: Result<Client, String>,
    key: OnceCell<Arc<AccountKey>>,
    account: tokio::sync::Mutex<()>,
    /// Markers from before this start that `recheck` looks at once more.
    unsure: Mutex<HashSet<i64>>,
}

impl AcmeIssuer {
    pub fn new(config: Arc<Config>, store: Arc<Store>) -> Self {
        let http = Client::new(config.acme_ca_bundle.as_deref());
        // The certificates in the setting are for the ACME server only.
        let dns_http = if config.acme_ca_bundle.is_some() { Client::new(None) } else { http.clone() };
        let (api, token) = (&config.cloudflare_api, &config.cloudflare_token);
        let dns = Cloudflare::new(dns_http, api, token, &config.cloudflare_zone_id);
        AcmeIssuer {
            records: Arc::new(Records { store, dns }),
            config,
            http,
            key: OnceCell::new(),
            account: tokio::sync::Mutex::new(()),
            unsure: Mutex::new(HashSet::new()),
        }
    }

    fn store(&self) -> &Arc<Store> {
        &self.records.store
    }

    fn account_name(&self) -> String {
        format!("acme_account_uri:{}", self.config.acme_directory)
    }

    async fn key(&self) -> Result<Arc<AccountKey>, Failure> {
        let load = || async {
            let path = self.config.acme_account_key_file.clone();
            blocking(move || AccountKey::load_or_create(&path)).await.map(Arc::new)
        };
        self.key.get_or_try_init(load).await.cloned()
    }

    async fn set_account(&self, account: String) -> rusqlite::Result<()> {
        let (store, name) = (self.store().clone(), self.account_name());
        blocking(move || store.set_meta(&name, &account)).await
    }

    /// The address of the relay's account at the certificate authority.
    async fn account(
        &self,
        http: &Client,
        key: &AccountKey,
        deadline: Instant,
    ) -> Result<String, IssueError> {
        let _one_at_a_time = self.account.lock().await;
        if let Some(account) = self.store().meta(&self.account_name())?.filter(|account| !account.is_empty())
        {
            return Ok(account);
        }
        let mut session = Session::start(http, key, &self.config.acme_directory, None, deadline).await?;
        let account = session.register(&self.config.acme_email).await?;
        self.set_account(account.clone()).await?;
        info!("akdbx_relay.issuer", "registered the ACME account");
        Ok(account)
    }

    async fn order(&self, name: &str, csr: &[u8], deadline: Instant) -> Result<String, IssueError> {
        let propagation = crate::text::seconds(self.config.dns_propagation_seconds);
        if deadline.saturating_duration_since(Instant::now()) < propagation + MIN_VALIDATION {
            return failed("not enough time left for an ACME order");
        }
        let http =
            self.http.as_ref().map_err(|error| IssueError::Failed(format!("ACME failure: {error}")))?;
        let key = self.key().await?;
        let account = self.account(http, &key, deadline).await?;
        let directory = &self.config.acme_directory;
        let mut session = Session::start(http, &key, directory, Some(account), deadline).await?;
        let order = session.new_order(name).await?;
        let mut placed = Placed { records: self.records.clone(), markers: Vec::new() };
        let result = self.prove(&mut session, &order, name, csr, deadline, &mut placed).await;
        let removals = placed.start_removal();
        let removed = async {
            for removal in removals {
                let _ = removal.await;
            }
        };
        // A slow removal goes on without the order, so that it does not cost the certificate.
        let _ = timeout_at(deadline - REMOVAL_MARGIN, removed).await;
        result
    }

    /// Place the records, let the server check them, and get the certificate.
    async fn prove(
        &self,
        session: &mut Session<'_>,
        order: &Order,
        name: &str,
        csr: &[u8],
        deadline: Instant,
        placed: &mut Placed,
    ) -> Result<String, IssueError> {
        let challenges = session.challenges(order, name).await?;
        for challenge in &challenges {
            // The marker is stored first: when the order is dropped while the service creates the record, the next
            // start still finds and removes it.
            let (record, value) = (challenge.record_name.clone(), challenge.record_value.clone());
            let store = self.store().clone();
            let mut marker = blocking(move || store.add_txt_marker(&record, &value)).await?;
            let created = self.records.dns.create(&marker.name, &marker.content, RECORD_COMMENT).await;
            marker.record_id = created.as_ref().ok().cloned();
            let (id, record_id) = (marker.id, marker.record_id.clone());
            placed.markers.push(marker);
            created.map_err(|error| IssueError::Failed(format!("ACME failure: {error}")))?;
            let store = self.store().clone();
            blocking(move || store.set_txt_marker_record(id, record_id.as_deref().unwrap_or(""))).await?;
        }
        if !challenges.is_empty() {
            sleep(crate::text::seconds(self.config.dns_propagation_seconds)).await;
        }
        for challenge in &challenges {
            session.answer(challenge).await?;
        }
        let limit = Instant::now() + crate::text::seconds(self.config.acme_timeout);
        if Instant::now() >= deadline {
            return failed("the certificate request deadline passed");
        }
        Ok(session.finish(order, csr, limit.min(deadline)).await?)
    }

    fn stale_age(&self) -> f64 {
        STALE_AGE_FACTOR * self.config.certificate_deadline
    }

    /// Remove TXT records that a crash or a dropped order left behind.
    ///
    /// First every marker in the store: it was written before its record, so a record whose creation was cut off
    /// is still found by its name and value. Then every record in the zone that has the relay's comment and is
    /// older than any order can be.
    ///
    /// A young marker without an identifier, whose record is not there, may belong to a call that still arrives.
    /// It stays, and the answer is the wait after which `recheck` must look at it again.
    async fn clean(&self) -> Option<Duration> {
        let now = wall_clock();
        let mut recheck_at: Option<f64> = None;
        let markers = self.store().txt_markers().unwrap_or_else(|error| {
            warning!("akdbx_relay.issuer", "could not read the ACME TXT markers: {error}");
            Vec::new()
        });
        for marker in markers {
            let keep_until = marker.created_at + self.stale_age();
            match self.records.remove(&marker, keep_until > now).await {
                Ok(true) => {}
                Ok(false) => {
                    self.unsure.lock().insert(marker.id);
                    recheck_at = Some(recheck_at.map_or(keep_until, |time| time.max(keep_until)));
                }
                Err(error) => {
                    warning!("akdbx_relay.issuer", "could not remove a stale ACME TXT record: {error}")
                }
            }
        }
        let records = self.records.dns.list(None).await.unwrap_or_else(|error| {
            warning!("akdbx_relay.issuer", "could not list ACME TXT records: {error}");
            Vec::new()
        });
        let below = format!(".{}", self.config.domain);
        for record in records {
            let name = record.name.to_lowercase();
            let of_domain =
                name.trim_end_matches('.').ends_with(&below) && name.starts_with("_acme-challenge.");
            // A young record may belong to an order of another relay process that still runs.
            let young = record.created.is_some_and(|created| created > wall_clock() - self.stale_age());
            if record.comment != RECORD_COMMENT || !of_domain || young {
                continue;
            }
            match self.records.dns.delete(&record.id).await {
                Ok(()) => info!("akdbx_relay.issuer", "removed a stale relay-owned ACME TXT record"),
                Err(error) => {
                    warning!("akdbx_relay.issuer", "could not remove a stale ACME TXT record: {error}")
                }
            }
        }
        recheck_at.map(|time| crate::text::seconds((time - wall_clock()).max(0.0) + 1.0))
    }

    async fn check_again(&self) {
        let unsure = std::mem::take(&mut *self.unsure.lock());
        for marker in self.store().txt_markers().unwrap_or_default() {
            // Other markers belong to orders of this process.
            if unsure.contains(&marker.id)
                && let Err(error) = self.records.remove(&marker, false).await
            {
                warning!("akdbx_relay.issuer", "could not remove a stale ACME TXT record: {error}");
            }
        }
    }
}

impl Issue for AcmeIssuer {
    fn issue<'a>(
        &'a self,
        name: &'a str,
        csr: &'a [u8],
        deadline: Instant,
    ) -> Pending<'a, Result<String, IssueError>> {
        Box::pin(async move {
            let result = self.order(name, csr, deadline).await;
            if result == Err(acme::Failure::Refused("accountDoesNotExist".into()).into()) {
                // The next order registers the key again.
                self.set_account(String::new()).await?;
            }
            result
        })
    }

    fn cleanup(&self) -> Pending<'_, Option<Duration>> {
        Box::pin(self.clean())
    }

    fn recheck(&self) -> Pending<'_, ()> {
        Box::pin(self.check_again())
    }
}
