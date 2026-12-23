//! The SQLite file. One connection, serialized by a lock (the load is small).

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::path::Path;

use hmac::{Hmac, KeyInit, Mac};
use indexmap::IndexMap;
use parking_lot::Mutex;
use rusqlite::{Connection, ErrorCode, Transaction, TransactionBehavior, params};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::summary::Kind;
use super::{Fault, INTERNAL, refused};
use crate::json::{Value, json};
use crate::site_access::{canonical_json, setup_key};
use crate::versions::{hex, sha256_hex};
use crate::{clock::Clock, random};

/// How many days a withdrawn record stays, only to answer the same install's retry.
pub const WITHDRAWN_DAYS: u32 = 7;

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY,
    site TEXT NOT NULL,
    action TEXT NOT NULL,
    day TEXT NOT NULL,
    setup_key TEXT NOT NULL,
    result TEXT NOT NULL,
    record TEXT NOT NULL,
    digest TEXT NOT NULL,
    contributor TEXT NOT NULL,
    UNIQUE (contributor, digest)
);
CREATE INDEX IF NOT EXISTS attempts_site ON attempts (site, action);
CREATE TABLE IF NOT EXISTS nonces (contributor TEXT NOT NULL, nonce TEXT NOT NULL, day TEXT NOT NULL,
                                   PRIMARY KEY (contributor, nonce));
CREATE TABLE IF NOT EXISTS contributors (contributor TEXT PRIMARY KEY, first_day TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS withdrawn (contributor TEXT NOT NULL, record_id TEXT NOT NULL, record TEXT NOT NULL,
                                      day TEXT NOT NULL, PRIMARY KEY (contributor, record_id));
";

/// The stored text of a record, and the install that sent it.
#[derive(Debug, Clone)]
pub struct Row {
    pub record: Value,
    pub contributor: String,
}

pub struct Store {
    db: Mutex<Connection>,
    contributor_key: Zeroizing<Vec<u8>>,
}

/// The day of a time in seconds, as `YYYY-MM-DD` in UTC.
pub(super) fn day(seconds: f64) -> String {
    let time = chrono::DateTime::from_timestamp(seconds.floor() as i64, 0).unwrap_or_default();
    time.format("%Y-%m-%d").to_string()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u32> = text.chars().map(|c| c.to_digit(16)).collect::<Option<_>>()?;
    let (pairs, rest) = digits.as_chunks();
    rest.is_empty().then(|| pairs.iter().map(|[high, low]| (high * 16 + low) as u8).collect())
}

fn parsed(text: &str) -> Result<Value, Fault> {
    serde_json::from_str(text).map_err(|_| INTERNAL)
}

/// Keep the nonce of a signed request, so that the same request counts once.
fn use_nonce(change: &Transaction, contributor: &str, nonce: &str, today: &str) -> Result<(), Fault> {
    match change.execute("INSERT INTO nonces VALUES (?, ?, ?)", params![contributor, nonce, today]) {
        Err(error) if error.sqlite_error_code() == Some(ErrorCode::ConstraintViolation) => {
            refused(409, "this signed submission was already received")
        }
        result => Ok(result.map(drop)?),
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, Fault> {
        let db = Connection::open(path)?;
        db.pragma_update_and_check(None, "journal_mode", "WAL", |_| Ok(()))?;
        db.pragma_update_and_check(None, "busy_timeout", 5000, |_| Ok(()))?;
        db.execute_batch(SCHEMA_SQL)?;
        let key = || -> rusqlite::Result<Zeroizing<String>> {
            let query = "SELECT value FROM meta WHERE key='contributor_key'";
            db.query_row(query, [], |row| row.get(0)).map(Zeroizing::new)
        };
        let text = match key() {
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                let new = Zeroizing::new(random::hex(32));
                db.execute("INSERT INTO meta VALUES ('contributor_key', ?)", [new.as_str()])?;
                key()?
            }
            text => text?,
        };
        let contributor_key = Zeroizing::new(from_hex(&text).ok_or(INTERNAL)?);
        let store = Store { db: Mutex::new(db), contributor_key };
        store.expire(&day(Clock::wall().now()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(store)
    }

    /// The name of an install in this database: a keyed hash of its public key.
    pub fn contributor(&self, public_key: &[u8]) -> Result<String, Fault> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.contributor_key).map_err(|_| INTERNAL)?;
        mac.update(public_key);
        let mut name = hex(&mac.finalize().into_bytes());
        name.truncate(32);
        Ok(name)
    }

    pub fn is_known(&self, contributor: &str) -> Result<bool, Fault> {
        let db = self.db.lock();
        let mut query = db.prepare_cached("SELECT 1 FROM contributors WHERE contributor=?")?;
        Ok(query.exists([contributor])?)
    }

    /// Add a record. Returns whether it is new, and its id.
    pub fn add(
        &self,
        record: &Value,
        contributor: &str,
        nonce: &str,
        today: &str,
    ) -> Result<(bool, String), Fault> {
        let text = canonical_json(record);
        let digest = sha256_hex(text.as_bytes());
        let mut db = self.db.lock();
        let change = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        use_nonce(&change, contributor, nonce, today)?;
        change.execute("INSERT OR IGNORE INTO contributors VALUES (?, ?)", [contributor, today])?;
        let added = change.execute(
            "INSERT OR IGNORE INTO attempts (site, action, day, setup_key, result, record, digest, contributor) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                record["site"].as_str(),
                record["action"].as_str(),
                record["date"].as_str(),
                setup_key(&record["setup"]),
                record["outcome"]["result"].as_str(),
                text,
                digest,
                contributor,
            ],
        )?;
        // Nonces only need to outlive the freshness window.
        change.execute("DELETE FROM nonces WHERE day < date(?, '-2 day')", [today])?;
        change.commit()?;
        Ok((added == 1, digest.chars().take(16).collect()))
    }

    /// Delete this contributor's records with these ids, all or none. Returns the deleted records.
    ///
    /// A copy stays in `withdrawn` for [`WITHDRAWN_DAYS`], never in a lookup: when the answer was lost, the same
    /// install asks again and gets the records it already withdrew.
    pub fn withdraw(
        &self,
        contributor: &str,
        ids: &[&str],
        nonce: &str,
        today: &str,
    ) -> Result<Vec<Value>, Fault> {
        let mut db = self.db.lock();
        let change = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        use_nonce(&change, contributor, nonce, today)?;
        let mut texts: Vec<String> = Vec::new();
        for id in ids {
            let rows = change
                .prepare("SELECT id, record FROM attempts WHERE contributor=? AND substr(digest, 1, 16)=?")?
                .query_map([contributor, id], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<Vec<(i64, String)>>>()?;
            for (row, text) in &rows {
                change.execute(
                    "INSERT OR REPLACE INTO withdrawn VALUES (?, ?, ?, ?)",
                    params![contributor, id, text, today],
                )?;
                change.execute("DELETE FROM attempts WHERE id=?", [row])?;
            }
            let mut found: Vec<String> = rows.into_iter().map(|(_, text)| text).collect();
            if found.is_empty() {
                // Already withdrawn: the same install asks again.
                found = change
                    .prepare("SELECT record FROM withdrawn WHERE contributor=? AND record_id=?")?
                    .query_map([contributor, id], |row| row.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
            }
            if found.is_empty() {
                return refused(404, format!("no record {id} from this install: nothing was withdrawn"));
            }
            texts.append(&mut found);
        }
        change.commit()?;
        texts.iter().map(|text| parsed(text)).collect()
    }

    /// Delete withdrawn copies from [`WITHDRAWN_DAYS`] days ago or earlier: at startup and before every lookup
    /// and write is answered, each time on its own, so a refused write never undoes it and no answer holds one.
    pub fn expire(&self, today: &str) -> Result<(), Fault> {
        let age = format!("-{WITHDRAWN_DAYS} day");
        self.db.lock().execute("DELETE FROM withdrawn WHERE day <= date(?, ?)", [today, &age])?;
        Ok(())
    }

    /// The records of a site and action, newest first.
    pub fn rows(&self, site: &str, action: &str) -> Result<Vec<Row>, Fault> {
        let texts = {
            let db = self.db.lock();
            let mut query = db.prepare_cached(
                "SELECT record, contributor FROM attempts WHERE site=? AND action=? ORDER BY day DESC, id DESC",
            )?;
            let rows = query.query_map([site, action], |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect::<rusqlite::Result<Vec<(String, String)>>>()?
        };
        let row = |(text, contributor): (String, _)| Ok(Row { record: parsed(&text)?, contributor });
        texts.into_iter().map(row).collect()
    }

    pub fn stats(&self) -> Result<Value, Fault> {
        let db = self.db.lock();
        let count = |query: &str| db.query_row(query, [], |row| row.get::<_, i64>(0));
        Ok(json!({
            "records": count("SELECT count(*) FROM attempts")?,
            "sites": count("SELECT count(DISTINCT site) FROM attempts")?,
            "contributors": count("SELECT count(*) FROM contributors")?,
        }))
    }

    /// The sites with the most records first, each with its counts.
    pub fn sites(&self, vendor: Option<&str>, limit: usize) -> Result<Vec<Value>, Fault> {
        #[derive(Default)]
        struct Site {
            actions: BTreeSet<String>,
            vendors: BTreeSet<String>,
            records: u64,
            passed: u64,
            refused: u64,
            last_day: String,
        }
        let rows = {
            let db = self.db.lock();
            let mut query = db.prepare_cached("SELECT site, action, record FROM attempts")?;
            let rows = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
            rows.collect::<rusqlite::Result<Vec<(String, String, String)>>>()?
        };
        let mut sites: IndexMap<String, Site> = IndexMap::new();
        for (site, action, text) in rows {
            let record = parsed(&text)?;
            let vendors =
                record["check"]["vendors"].as_array().into_iter().flatten().filter_map(Value::as_str);
            let vendors: BTreeSet<String> = vendors.map(str::to_owned).collect();
            if vendor.is_some_and(|vendor| !vendors.contains(vendor)) {
                continue;
            }
            let item = sites.entry(site).or_default();
            item.actions.insert(action);
            item.vendors.extend(vendors);
            item.records += 1;
            match Kind::of(&record) {
                Kind::Passed => item.passed += 1,
                Kind::Refused => item.refused += 1,
                Kind::Untried => {}
            }
            let date = record["date"].as_str().unwrap_or_default();
            if date > item.last_day.as_str() {
                item.last_day = date.to_owned();
            }
        }
        sites.sort_by(|a, one, b, other| (Reverse(one.records), a).cmp(&(Reverse(other.records), b)));
        let row = |(site, item): (String, Site)| {
            json!({
                "site": site,
                "actions": item.actions,
                "vendors": item.vendors,
                "records": item.records,
                "passed": item.passed,
                "refused": item.refused,
                "last_day": item.last_day,
            })
        };
        Ok(sites.into_iter().take(limit).map(row).collect())
    }
}
