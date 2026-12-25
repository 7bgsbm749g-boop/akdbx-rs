//! Certificates from an ACME server, for brokers and for the relay.

use super::support::{Acme, Cloudflare};
use super::*;
use crate::csr;
use crate::issuer::{AcmeIssuer, RECORD_COMMENT};
use crate::store::tests::TestClock;

const NAME: &str = "abcdefghijkl.akdbx.link";
const DAY: u64 = 86400;

/// The checks of the relay's own certificate, without the usual waits.
const OFTEN: Checks = Checks { retry_min: 0.05, retry_max: 0.05, longest: 0.05 };

struct Services {
    acme: Acme,
    dns: Cloudflare,
}

impl Services {
    fn start() -> Self {
        let dns = Cloudflare::start();
        Services { acme: Acme::start(&dns), dns }
    }

    fn config(&self, folder: &Path, managed: bool, settings: &[(&str, &str)]) -> Config {
        let directory = self.acme.url("directory");
        let dns = self.dns.settings();
        let mut all = vec![("ACME_DIRECTORY", directory.as_str())];
        all.extend(dns.iter().map(|(name, value)| (*name, value.as_str())));
        all.extend_from_slice(settings);
        configure(folder, managed, &all)
    }

    async fn relay(&self, managed: bool, tune: impl FnOnce(&mut Config)) -> Bench {
        let folder = Arc::new(tempfile::tempdir().unwrap());
        let mut config = self.config(folder.path(), managed, &[]);
        tune(&mut config);
        let issuer = |config, store| Some(Arc::new(AcmeIssuer::new(config, store)) as Arc<dyn Issue>);
        Bench::run(folder, config, Box::new(wall_clock), CHECKS, issuer).await.unwrap()
    }

    fn issuer(&self, settings: &[(&str, &str)]) -> Orders {
        let folder = tempfile::tempdir().unwrap();
        let config = Arc::new(self.config(folder.path(), false, settings));
        let store = Arc::new(Store::open(&config.state_path, Box::new(wall_clock)).unwrap());
        Orders { issuer: Arc::new(AcmeIssuer::new(config, store.clone())), store, folder }
    }
}

struct Orders {
    issuer: Arc<AcmeIssuer>,
    store: Arc<Store>,
    #[cfg_attr(not(unix), expect(dead_code, reason = "it only keeps the files"))]
    folder: tempfile::TempDir,
}

impl Orders {
    async fn issue(&self) -> Result<String, IssueError> {
        self.issue_within(LONG).await
    }

    async fn issue_within(&self, limit: Duration) -> Result<String, IssueError> {
        let csr = csr::validate(&request(NAME), NAME).unwrap();
        self.issuer.issue(NAME, &csr, Instant::now() + limit).await
    }

    fn markers(&self) -> usize {
        self.store.txt_markers().unwrap().len()
    }
}

#[tokio::test]
async fn an_order_gives_a_chain_and_leaves_no_record() {
    let services = Services::start();
    let orders = services.issuer(&[("ACME_EMAIL", "admin@example.com")]);
    let chain = orders.issue().await.unwrap();
    assert_eq!(chain.matches("BEGIN CERTIFICATE").count(), 2);
    assert_eq!((services.dns.counts(), orders.markers()), ([0, 1, 1], 0));
    // The account is registered once.
    orders.issue().await.unwrap();
    assert_eq!(services.acme.directory().registrations, 1);
    let contact = json!({"termsOfServiceAgreed": true, "contact": ["mailto:admin@example.com"]});
    assert_eq!(services.acme.directory().payloads[0], contact);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = orders.folder.path().join("acme-account.pem").metadata().unwrap();
        assert_eq!(file.permissions().mode() & 0o777, 0o600);
    }
    // Without the stored address, the same key finds the same account.
    let name = format!("acme_account_uri:{}", services.acme.url("directory"));
    orders.store.set_meta(&name, "").unwrap();
    orders.issue().await.unwrap();
    assert_eq!(services.acme.directory().accounts.len(), 1);
}

#[tokio::test]
async fn a_used_nonce_and_a_busy_server_do_not_fail_an_order() {
    let services = Services::start();
    services.acme.directory().refuse_nonce = true;
    services.acme.directory().busy = 2;
    services.issuer(&[]).issue().await.unwrap();
}

#[tokio::test]
async fn a_lost_account_is_registered_again() {
    let services = Services::start();
    let orders = services.issuer(&[]);
    orders.issue().await.unwrap();
    services.acme.directory().accounts.clear();
    assert!(orders.issue().await.is_err());
    orders.issue().await.unwrap();
    assert_eq!(services.acme.directory().registrations, 2);
}

#[tokio::test]
async fn a_failed_validation_removes_the_record() {
    let services = Services::start();
    services.acme.directory().fail_validation = true;
    let orders = services.issuer(&[]);
    assert!(matches!(orders.issue().await, Err(IssueError::Failed(_))));
    assert_eq!((services.dns.counts(), orders.markers()), ([0, 1, 1], 0));
}

#[tokio::test]
async fn a_rate_limit_is_told_apart() {
    let services = Services::start();
    services.acme.directory().rate_limited = true;
    assert_eq!(services.issuer(&[]).issue().await, Err(IssueError::RateLimited(3600)));
}

#[tokio::test]
async fn a_refused_dns_token_is_not_in_the_error() {
    let services = Services::start();
    let token = "wrong-token-value-123";
    let Err(IssueError::Failed(error)) = services.issuer(&[("CLOUDFLARE_API_TOKEN", token)]).issue().await
    else {
        panic!("the order did not fail");
    };
    assert!(!error.contains(token), "{error}");
}

#[tokio::test]
async fn an_order_without_enough_time_does_not_start() {
    let services = Services::start();
    assert!(services.issuer(&[]).issue_within(millis(300)).await.is_err());
    assert_eq!(services.dns.counts(), [0; 3]);
}

#[tokio::test]
async fn a_record_that_could_not_be_removed_goes_at_the_next_start() {
    let services = Services::start();
    services.dns.zone().fail_delete = true;
    let orders = services.issuer(&[]);
    orders.issue().await.unwrap();
    assert_eq!((services.dns.counts()[0], orders.markers()), (1, 1));
    services.dns.zone().fail_delete = false;
    orders.issuer.cleanup().await;
    assert_eq!((services.dns.counts()[0], orders.markers()), (0, 0));
}

#[tokio::test]
async fn a_record_of_a_dropped_order_is_found_by_its_name() {
    let services = Services::start();
    services.dns.zone().create_delay = LONG;
    let orders = services.issuer(&[]);
    // The order ends while the service still creates the record.
    tokio::select! {
        _ = orders.issue() => panic!("the order did not wait for its record"),
        () = wait_until("the record", || services.dns.counts()[0] == 1) => {}
    }
    let markers = orders.store.txt_markers().unwrap();
    assert_eq!((markers.len(), &markers[0].record_id), (1, &None));
    orders.issuer.cleanup().await;
    assert_eq!((services.dns.counts()[0], orders.markers()), (0, 0));
}

#[tokio::test]
async fn a_start_removes_only_old_records_of_the_relay() {
    let services = Services::start();
    let add = |name: &str, comment: &str, age: u64| {
        services.dns.add_record(name, "value", comment, Duration::from_secs(age))
    };
    let old = add("_acme-challenge.zzzzzzzzzzzz.akdbx.link", RECORD_COMMENT, 3600);
    let kept = [
        add("_acme-challenge.yyyyyyyyyyyy.akdbx.link", RECORD_COMMENT, 0),
        add("_acme-challenge.xxxxxxxxxxxx.akdbx.link", "someone else", 3600),
        add("_acme-challenge.example.com", RECORD_COMMENT, 3600),
    ];
    services.issuer(&[]).issuer.cleanup().await;
    let records = &services.dns.zone().records;
    assert!(!records.contains_key(&old) && kept.iter().all(|id| records.contains_key(id)));
}

#[tokio::test]
async fn a_late_record_is_found_by_the_second_look() {
    let services = Services::start();
    let orders = services.issuer(&[("CERTIFICATE_DEADLINE", "240")]);
    let record = format!("_acme-challenge.{NAME}");
    let young = orders.store.add_txt_marker(&record, "late-value").unwrap();
    let wait = orders.issuer.cleanup().await.unwrap().as_secs_f64();
    assert!((470.0..=481.5).contains(&wait), "{wait}");
    assert_eq!(orders.markers(), 1);
    // The creation from before the start arrives now.
    services.dns.add_record(&record, "late-value", RECORD_COMMENT, Duration::ZERO);
    let running = orders.store.add_txt_marker(&record, "running-order").unwrap();
    orders.issuer.recheck().await;
    assert!(services.dns.zone().records.is_empty() && young.id != running.id);
    let left: Vec<i64> = orders.store.txt_markers().unwrap().iter().map(|marker| marker.id).collect();
    assert_eq!(left, [running.id]);
}

#[tokio::test]
async fn the_relay_looks_a_second_time() {
    let issuer = Arc::new(FakeIssuer { recheck_after: Some(millis(50)), ..FakeIssuer::new() });
    let _bench = Bench::with(Some(issuer.clone()), &[]).await;
    wait_until("the second look", || *issuer.rechecks.lock() == 1).await;
}

#[tokio::test]
async fn a_broker_gets_a_certificate_through_the_api() {
    let services = Services::start();
    let bench = services.relay(false, |_| {}).await;
    let reply = bench.certificate(&bench.register().await).await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    let end = crate::issuer::not_after(reply.body["certificate"].as_str().unwrap()).unwrap();
    let end = chrono::DateTime::from_timestamp(end, 0).unwrap().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    assert_eq!(reply.body["not_after"], end);
    assert!(services.dns.zone().records.is_empty());
}

#[tokio::test]
async fn the_deadline_does_not_wait_for_the_removal_of_the_record() {
    let services = Services::start();
    services.dns.zone().create_delay = millis(500);
    services.acme.directory().challenge_delay = millis(6000);
    services.dns.zone().delete_delay = millis(1500);
    let bench = services.relay(false, |config| config.certificate_deadline = 4.0).await;
    let broker = bench.register().await;
    let started = Instant::now();
    let reply = bench.certificate(&broker).await;
    assert_eq!(reply.error(), (502, "acme_failed"));
    assert!(started.elapsed() < millis(4000 + 1400), "{:?}", started.elapsed());
    let markers = || bench.relay().store.txt_markers().unwrap().len();
    assert_eq!((services.dns.counts()[0], markers()), (1, 1));
    wait_until("the removal", || services.dns.zone().records.is_empty() && markers() == 0).await;
}

#[tokio::test]
async fn the_relay_orders_its_own_certificate() {
    let services = Services::start();
    let bench = services.relay(true, |_| {}).await;
    wait_until("the certificate", || bench.relay().control_tls.configs().is_some()).await;
    assert_eq!(services.dns.counts(), [0, 1, 1]);
    let stream = bench.tls(&services.acme.authority, HOST).await.unwrap();
    assert_eq!(exchange(stream, "GET", "/api/v1/health", &[], "").await.status, 200);
}

#[tokio::test]
async fn the_own_certificate_is_kept_and_renewed_with_the_same_key() {
    let (issuer, clock) = (Arc::new(FakeIssuer::new()), TestClock::new(wall_clock()));
    let folder = Arc::new(tempfile::tempdir().unwrap());
    let start = async || {
        let config = configure(folder.path(), true, &[]);
        let issuer = issuer.clone() as Arc<dyn Issue>;
        Bench::run(folder.clone(), config, clock.clock(), OFTEN, |_, _| Some(issuer)).await.unwrap()
    };
    let bench = start().await;
    let new_names = || bench.relay().store.first_time_certificates().unwrap().len();
    wait_until("the certificate", || bench.relay().control_tls.configs().is_some()).await;
    assert_eq!(issuer.names(), [HOST]);
    let (chain, key) = bench.relay().config.control_tls_files();
    assert_eq!(chain.parent(), Some(folder.path()));
    #[cfg(unix)]
    for file in [&chain, &key] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    let stream = bench.tls(&issuer.authority, HOST).await.unwrap();
    assert_eq!(exchange(stream, "GET", "/api/v1/health", &[], "").await.status, 200);
    let first_key = std::fs::read(&key).unwrap();
    // The first one counts as a certificate for a new name.
    assert_eq!(new_names(), 1);
    sleep(millis(200)).await;
    assert_eq!(issuer.names().len(), 1);
    // After two thirds of the lifetime the relay renews. A renewal is not a new name.
    clock.advance((61 * DAY) as f64);
    wait_until("the renewal", || issuer.names().len() >= 2).await;
    clock.advance(-((61 * DAY) as f64));
    wait_until("the installation", || !bench.relay().control_tls.needs_certificate(wall_clock() as i64))
        .await;
    sleep(millis(200)).await;
    let orders = issuer.names().len();
    assert_eq!(std::fs::read(&key).unwrap(), first_key);
    assert_eq!(new_names(), 1);
    bench.stop().await;
    // A restart uses the stored certificate.
    let bench = start().await;
    assert!(bench.relay().control_tls.configs().is_some());
    sleep(millis(200)).await;
    assert_eq!(issuer.names().len(), orders);
}
