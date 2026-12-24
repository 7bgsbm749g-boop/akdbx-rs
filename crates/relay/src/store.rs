//! The state in SQLite: brokers, the hashes of their secrets, and the log of issued certificates.
//!
//! Nothing here identifies a person: no client address, no signing request and no certificate. The log of
//! certificates holds only times, for the relay's own certificate budget.

use parking_lot::{Mutex, MutexGuard};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, TransactionBehavior, params};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DAY: f64 = 24.0 * 3600.0;
const WEEK: f64 = 7.0 * DAY;
/// A registration without a certificate holds a place in the budget for this long, so that a burst of
/// registrations cannot go over the weekly budget.
const PENDING_RESERVATION: f64 = DAY;
/// The longest wait for another program that has the file locked.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS brokers (
    id TEXT PRIMARY KEY,
    secret_hash TEXT NOT NULL UNIQUE,
    created_at REAL NOT NULL,
    client TEXT NOT NULL DEFAULT '',
    has_certificate INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    broker_id TEXT NOT NULL,
    issued_at REAL NOT NULL,
    not_after REAL NOT NULL,
    first_time INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS certificates_issued ON certificates (issued_at);
CREATE INDEX IF NOT EXISTS certificates_broker ON certificates (broker_id, issued_at);
CREATE TABLE IF NOT EXISTS acme_txt_markers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    content TEXT NOT NULL,
    record_id TEXT,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
";

pub type Result<T> = rusqlite::Result<T>;

/// Seconds since 1970.
pub type Clock = Box<dyn Fn() -> f64 + Send + Sync>;

pub fn wall_clock() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |time| time.as_secs_f64())
}

/// A DNS-01 TXT record that the relay is creating or has created.
#[derive(Clone, Debug, PartialEq)]
pub struct TxtMarker {
    pub id: i64,
    pub name: String,
    pub content: String,
    pub record_id: Option<String>,
    pub created_at: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Broker {
    pub id: String,
    pub has_certificate: bool,
}

/// Each call may wait for the disk, except `broker_by_secret_hash`.
pub struct Store {
    clock: Clock,
    writer: Mutex<Connection>,
    /// A second connection, so that a request with a known secret does not wait for a write to the disk. A state
    /// in memory has only one connection.
    reader: Option<Mutex<Connection>>,
}

impl Store {
    pub fn open(path: &Path, clock: Clock) -> Result<Self> {
        let in_memory = path == Path::new(":memory:");
        if !in_memory {
            crate::files::create_private(path)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let open = |write| -> Result<Connection> {
            let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | if write { OpenFlags::SQLITE_OPEN_CREATE } else { OpenFlags::empty() };
            let connection = Connection::open_with_flags(path, flags)?;
            connection.busy_timeout(BUSY_TIMEOUT)?;
            Ok(connection)
        };
        let mut writer = open(true)?;
        writer.pragma_update_and_check(None, "journal_mode", "WAL", |_| Ok(()))?;
        writer.pragma_update(None, "synchronous", "NORMAL")?;
        writer.execute_batch(SCHEMA)?;
        migrate(&mut writer)?;
        let reader = if in_memory {
            None
        } else {
            let reader = open(false)?;
            reader.pragma_update(None, "query_only", true)?;
            Some(Mutex::new(reader))
        };
        Ok(Store { clock, writer: Mutex::new(writer), reader })
    }

    fn reader(&self) -> MutexGuard<'_, Connection> {
        self.reader.as_ref().unwrap_or(&self.writer).lock()
    }

    pub fn now(&self) -> f64 {
        (self.clock)()
    }

    /// Add a broker. `false` when the name is taken.
    pub fn add_broker(&self, id: &str, secret_hash: &str, client: &str) -> Result<bool> {
        let added = self.writer.lock().execute(
            "INSERT INTO brokers (id, secret_hash, created_at, client) VALUES (?, ?, ?, ?)",
            params![id, secret_hash, self.now(), client],
        );
        match added {
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Ok(false)
            }
            other => other.map(|_| true),
        }
    }

    /// One search in an index, without a wait for a write to the disk.
    pub fn broker_by_secret_hash(&self, secret_hash: &str) -> Result<Option<Broker>> {
        self.reader()
            .prepare_cached("SELECT id, has_certificate FROM brokers WHERE secret_hash = ?")?
            .query_row([secret_hash], |row| Ok(Broker { id: row.get(0)?, has_certificate: row.get(1)? }))
            .optional()
    }

    pub fn broker_count(&self) -> Result<i64> {
        self.reader().query_row("SELECT COUNT(*) FROM brokers", [], |row| row.get(0))
    }

    /// Write an issued certificate into the log. `true` when it was the broker's first.
    ///
    /// For an id without a broker (the relay's own control certificate) it is the first one when the log has no
    /// earlier one for that id.
    pub fn record_certificate(&self, broker_id: &str, not_after: f64) -> Result<bool> {
        let now = self.now();
        let mut writer = self.writer.lock();
        let change = writer.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let has_certificate: Option<bool> = change
            .query_row("SELECT has_certificate FROM brokers WHERE id = ?", [broker_id], |row| row.get(0))
            .optional()?;
        let first = match has_certificate {
            Some(has_certificate) => !has_certificate,
            None => !change
                .prepare("SELECT 1 FROM certificates WHERE broker_id = ? LIMIT 1")?
                .exists([broker_id])?,
        };
        change.execute(
            "INSERT INTO certificates (broker_id, issued_at, not_after, first_time) VALUES (?, ?, ?, ?)",
            params![broker_id, now, not_after, first],
        )?;
        change.execute("UPDATE brokers SET has_certificate = 1 WHERE id = ?", [broker_id])?;
        change.commit()?;
        Ok(first)
    }

    fn times(&self, query: &str, parameters: impl rusqlite::Params) -> Result<Vec<f64>> {
        self.reader().prepare_cached(query)?.query_map(parameters, |row| row.get(0))?.collect()
    }

    /// The issue times of first certificates in the last seven days.
    pub fn first_time_certificates(&self) -> Result<Vec<f64>> {
        self.times(
            "SELECT issued_at FROM certificates WHERE first_time = 1 AND issued_at > ? ORDER BY issued_at",
            [self.now() - WEEK],
        )
    }

    /// The creation times of new brokers that have no certificate yet.
    fn pending_registrations(&self) -> Result<Vec<f64>> {
        self.times(
            "SELECT created_at FROM brokers WHERE has_certificate = 0 AND created_at > ? ORDER BY created_at",
            [self.now() - PENDING_RESERVATION],
        )
    }

    fn broker_certificates_this_week(&self, broker_id: &str) -> Result<Vec<f64>> {
        self.times(
            "SELECT issued_at FROM certificates WHERE broker_id = ? AND issued_at > ? ORDER BY issued_at",
            params![broker_id, self.now() - WEEK],
        )
    }

    // Markers for ACME TXT records. A marker is written before the record is created and removed after the
    // record is deleted.

    pub fn add_txt_marker(&self, name: &str, content: &str) -> Result<TxtMarker> {
        let created_at = self.now();
        let writer = self.writer.lock();
        writer.execute(
            "INSERT INTO acme_txt_markers (name, content, record_id, created_at) VALUES (?, ?, NULL, ?)",
            params![name, content, created_at],
        )?;
        let id = writer.last_insert_rowid();
        Ok(TxtMarker { id, name: name.into(), content: content.into(), record_id: None, created_at })
    }

    pub fn set_txt_marker_record(&self, marker: i64, record_id: &str) -> Result<()> {
        let query = "UPDATE acme_txt_markers SET record_id = ? WHERE id = ?";
        self.writer.lock().execute(query, params![record_id, marker]).map(drop)
    }

    pub fn remove_txt_marker(&self, marker: i64) -> Result<()> {
        self.writer.lock().execute("DELETE FROM acme_txt_markers WHERE id = ?", [marker]).map(drop)
    }

    pub fn txt_markers(&self) -> Result<Vec<TxtMarker>> {
        let marker = |row: &Row| {
            Ok(TxtMarker {
                id: row.get(0)?,
                name: row.get(1)?,
                content: row.get(2)?,
                record_id: row.get(3)?,
                created_at: row.get(4)?,
            })
        };
        self.reader()
            .prepare("SELECT id, name, content, record_id, created_at FROM acme_txt_markers ORDER BY id")?
            .query_map([], marker)?
            .collect()
    }

    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        self.reader().query_row("SELECT value FROM meta WHERE key = ?", [key], |row| row.get(0)).optional()
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        let query = "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)";
        self.writer.lock().execute(query, [key, value]).map(drop)
    }
}

/// An older table held only record ids; they become markers without a name.
fn migrate(writer: &mut Connection) -> Result<()> {
    let old = "SELECT 1 FROM sqlite_master WHERE type='table' AND name='acme_txt'";
    if !writer.prepare(old)?.exists([])? {
        return Ok(());
    }
    let change = writer.transaction_with_behavior(TransactionBehavior::Immediate)?;
    change.execute_batch(
        "INSERT INTO acme_txt_markers (name, content, record_id, created_at)
         SELECT '', '', record_id, created_at FROM acme_txt;
         DROP TABLE acme_txt;",
    )?;
    change.commit()
}

/// The relay's share of the certificate authority's limit for new certificates.
#[derive(Clone, Copy)]
pub struct Budget {
    pub budget: usize,
    pub hard_limit: usize,
    pub per_broker_week: usize,
}

/// The whole seconds until the earliest of these times, at least a minute.
fn wait_for(times: impl IntoIterator<Item = f64>, now: f64) -> i64 {
    let first = times.into_iter().fold(f64::INFINITY, f64::min);
    if first.is_finite() { ((first - now) as i64).saturating_add(1).max(60) } else { 60 }
}

impl Budget {
    /// `None` when a new broker may register, else the seconds to wait.
    pub fn registration_wait(&self, store: &Store) -> Result<Option<i64>> {
        let issued = store.first_time_certificates()?;
        let pending = store.pending_registrations()?;
        if issued.len() + pending.len() < self.budget {
            return Ok(None);
        }
        let ends = issued
            .iter()
            .map(|time| time + WEEK)
            .chain(pending.iter().map(|time| time + PENDING_RESERVATION));
        Ok(Some(wait_for(ends, store.now())))
    }

    /// `None` when a first certificate may be ordered now, with this many orders running.
    pub fn first_certificate_wait(&self, store: &Store, running: usize) -> Result<Option<i64>> {
        let issued = store.first_time_certificates()?;
        if issued.len() + running < self.hard_limit {
            return Ok(None);
        }
        Ok(Some(wait_for(issued.iter().map(|time| time + WEEK), store.now())))
    }

    pub fn broker_wait(&self, store: &Store, broker_id: &str) -> Result<Option<i64>> {
        let times = store.broker_certificates_this_week(broker_id)?;
        let blocking = times.len().checked_sub(self.per_broker_week).map(|index| times[index]);
        Ok(blocking.map(|time| wait_for([time + WEEK], store.now())))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::Arc;

    /// A clock that a test moves.
    #[derive(Clone)]
    pub struct TestClock(Arc<Mutex<f64>>);

    impl TestClock {
        pub fn new(now: f64) -> Self {
            TestClock(Arc::new(Mutex::new(now)))
        }

        pub fn advance(&self, seconds: f64) {
            *self.0.lock() += seconds;
        }

        pub fn clock(&self) -> Clock {
            let time = self.0.clone();
            Box::new(move || *time.lock())
        }
    }

    fn store(now: f64) -> (Store, TestClock) {
        let clock = TestClock::new(now);
        (Store::open(Path::new(":memory:"), clock.clock()).unwrap(), clock)
    }

    #[test]
    fn brokers_are_kept_on_disk_in_a_private_file() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("state/relay.sqlite3");
        let store = Store::open(&path, Box::new(wall_clock)).unwrap();
        assert!(store.add_broker("abcdefghijkl", "hash", "akdbx test").unwrap());
        assert!(!store.add_broker("abcdefghijkl", "other", "").unwrap());
        assert!(!store.add_broker("bbbbbbbbbbbb", "hash", "").unwrap());
        drop(store);
        let store = Store::open(&path, Box::new(wall_clock)).unwrap();
        let broker = Broker { id: "abcdefghijkl".into(), has_certificate: false };
        assert_eq!(store.broker_by_secret_hash("hash").unwrap(), Some(broker));
        assert_eq!(store.broker_by_secret_hash("none").unwrap(), None);
        assert_eq!(store.broker_count().unwrap(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&path), mode(path.parent().unwrap())), (0o600, 0o700));
        }
    }

    #[test]
    fn a_certificate_is_the_first_only_once() {
        let (store, _) = store(1000.0);
        store.add_broker("abcdefghijkl", "hash", "").unwrap();
        assert!(store.record_certificate("abcdefghijkl", 5.0).unwrap());
        assert!(!store.record_certificate("abcdefghijkl", 5.0).unwrap());
        assert!(store.broker_by_secret_hash("hash").unwrap().unwrap().has_certificate);
        assert!(store.record_certificate("-control", 5.0).unwrap());
        assert!(!store.record_certificate("-control", 5.0).unwrap());
        assert_eq!(store.first_time_certificates().unwrap(), [1000.0, 1000.0]);
    }

    #[test]
    fn markers_and_meta() {
        let (store, _) = store(7.0);
        let marker = store.add_txt_marker("_acme-challenge.x", "value").unwrap();
        assert_eq!((marker.record_id.as_deref(), marker.created_at), (None, 7.0));
        store.set_txt_marker_record(marker.id, "rec").unwrap();
        assert_eq!(store.txt_markers().unwrap()[0].record_id.as_deref(), Some("rec"));
        store.remove_txt_marker(marker.id).unwrap();
        assert_eq!(store.txt_markers().unwrap(), []);
        assert_eq!(store.meta("a").unwrap(), None);
        store.set_meta("a", "b").unwrap();
        store.set_meta("a", "c").unwrap();
        assert_eq!(store.meta("a").unwrap().as_deref(), Some("c"));
    }

    #[test]
    fn an_older_table_of_records_becomes_markers() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("relay.sqlite3");
        let old = Connection::open(&path).unwrap();
        old.execute_batch(
            "CREATE TABLE acme_txt (record_id TEXT PRIMARY KEY, created_at REAL NOT NULL);
             INSERT INTO acme_txt VALUES ('rec-1', 5.5);",
        )
        .unwrap();
        drop(old);
        for _ in 0..2 {
            let markers = Store::open(&path, Box::new(wall_clock)).unwrap().txt_markers().unwrap();
            assert_eq!(markers.len(), 1);
            assert_eq!((markers[0].name.as_str(), markers[0].record_id.as_deref()), ("", Some("rec-1")));
            assert_eq!(markers[0].created_at, 5.5);
        }
    }

    #[test]
    fn registrations_hold_places_in_the_budget_for_a_day() {
        let (store, clock) = store(1_000_000.0);
        let budget = Budget { budget: 2, hard_limit: 3, per_broker_week: 5 };
        store.add_broker("a", "1", "").unwrap();
        assert_eq!(budget.registration_wait(&store).unwrap(), None);
        clock.advance(100.0);
        store.add_broker("b", "2", "").unwrap();
        assert_eq!(budget.registration_wait(&store).unwrap(), Some(86400 - 100 + 1));
        clock.advance(DAY);
        assert_eq!(budget.registration_wait(&store).unwrap(), None);
        store.record_certificate("a", 0.0).unwrap();
        store.record_certificate("b", 0.0).unwrap();
        assert_eq!(budget.registration_wait(&store).unwrap(), Some(7 * 86400 + 1));
        assert_eq!(budget.first_certificate_wait(&store, 0).unwrap(), None);
        assert_eq!(budget.first_certificate_wait(&store, 1).unwrap(), Some(7 * 86400 + 1));
        clock.advance(WEEK - 5.0);
        assert_eq!(budget.registration_wait(&store).unwrap(), Some(60));
        clock.advance(6.0);
        assert_eq!(budget.registration_wait(&store).unwrap(), None);
    }

    #[test]
    fn a_first_certificate_waits_a_minute_when_only_running_orders_fill_the_limit() {
        let (store, _) = store(1000.0);
        let budget = Budget { budget: 1, hard_limit: 2, per_broker_week: 5 };
        assert_eq!(budget.first_certificate_wait(&store, 2).unwrap(), Some(60));
    }

    #[test]
    fn each_broker_has_a_weekly_limit() {
        let (store, clock) = store(1_000_000.0);
        let budget = Budget { budget: 9, hard_limit: 9, per_broker_week: 2 };
        store.add_broker("a", "1", "").unwrap();
        for _ in 0..2 {
            assert_eq!(budget.broker_wait(&store, "a").unwrap(), None);
            store.record_certificate("a", 0.0).unwrap();
            clock.advance(1000.0);
        }
        assert_eq!(budget.broker_wait(&store, "a").unwrap(), Some(7 * 86400 - 2000 + 1));
        clock.advance(WEEK - 1500.0);
        assert_eq!(budget.broker_wait(&store, "a").unwrap(), None);
    }
}
