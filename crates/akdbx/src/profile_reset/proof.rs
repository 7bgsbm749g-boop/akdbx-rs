//! The proof of a reset: every file raw, every LevelDB store record by record (live and deleted).
//!
//! A match that a reset leaves on purpose (another origin's data, the user's own data and settings, kept tables)
//! is reported as `kept`; any other match is `left`.

use super::reset::{
    JSON_STORES, Reset, head, is_site_sqlite, is_sqlite, prune_site_data, read_json, store_hits,
};
use super::walk::{Folder, is_origin_keyed, kept_reason, walk_all};
use super::{At, Browser, Report, ResetError, name_of, os_error_name, sqlite, store_error_name};
use crate::json::{Value, json};
use std::ffi::OsStr;
use std::io;
use std::path::Path;

const MENTION: &str = "another origin's data that mentions the site or a vendor";
const BROWSER_STORE: &str = "a browser store no site can read";

type Result<T> = std::result::Result<T, ResetError>;

#[derive(Default)]
struct Findings {
    left: Vec<Value>,
    kept: Vec<Value>,
}

impl Reset<'_> {
    /// True for an ordinary file with a match. One that cannot be read ends the scan.
    fn file_matches(&self, path: &Path) -> Result<bool> {
        Ok(path.symlink_metadata().at(path)?.is_file() && self.matcher.file(path).at(path)?)
    }

    fn scan(&self, found: &mut Findings) -> Result<()> {
        let scope = &self.scope;
        let stores = scope.stores(true)?;
        for store in &stores {
            let path = scope.shown(store);
            let (count, keys) = match store_hits(store, &self.matcher) {
                Ok(counts) => counts,
                Err(error) => {
                    found.left.push(json!({"path": path, "leveldb_error": store_error_name(error)?}));
                    continue;
                }
            };
            let traces = match () {
                () if scope.is_owned(store) => 0,
                () if is_origin_keyed(store) => keys,
                () => count,
            };
            if traces > 0 {
                found.left.push(json!({"path": path, "leveldb_records": traces}));
            }
            if count > traces {
                found.kept.push(json!({"path": path, "leveldb_records": count - traces, "reason": MENTION}));
            }
        }
        let mut extras = Vec::new();
        for folder in &self.extras {
            match folder.metadata() {
                Ok(data) if data.is_dir() => extras.push(folder),
                Ok(_) => {}
                // A reset may have removed an extra folder.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).at(folder),
            }
        }
        let mut visit = |folder: &mut Folder| {
            let has_match = |name: &OsStr| self.matcher.text(&name.to_string_lossy());
            let by_name = |name: &OsStr| json!({"path": scope.shown(&folder.path.join(name)), "name": true});
            found.left.extend(folder.folders.iter().filter(|name| has_match(name)).map(|name| by_name(name)));
            // The records of a store are counted above.
            let is_store = stores.binary_search(&folder.path).is_ok();
            for name in &folder.files {
                let path = folder.path.join(name);
                if has_match(name) {
                    found.left.push(by_name(name));
                } else if !is_store && self.file_matches(&path)? {
                    self.classify(&path, found)?;
                }
            }
            Ok(())
        };
        scope.walk(true, &mut visit)?;
        for folder in extras {
            walk_all(folder, true, &mut visit)?;
        }
        walk_all(scope.root(), true, &mut |folder| {
            let below = scope.relative(&folder.path);
            for name in &folder.files {
                let path = folder.path.join(name);
                if let Some(reason) = kept_reason(&below.join(name), scope.browser)
                    && self.file_matches(&path)?
                {
                    found.kept.push(json!({"path": scope.shown(&path), "reason": reason}));
                }
            }
            Ok(())
        })
    }

    /// Whether a file with a match is a trace, or is kept.
    fn classify(&self, file: &Path, found: &mut Findings) -> Result<()> {
        let path = self.scope.shown(file);
        let browser = self.scope.browser;
        let name = name_of(file);
        if self.scope.is_owned(file) {
            found.kept.push(json!({"path": path, "reason": MENTION}));
        } else if is_sqlite(&head(file).at(file)?) {
            if !is_site_sqlite(file, browser) {
                found.kept.push(json!({"path": path, "reason": BROWSER_STORE}));
                return Ok(());
            }
            let is_dom_store = sqlite::DOM_STORES.contains(&name.as_str());
            let count = if is_dom_store { sqlite::dom_matches } else { sqlite::matches };
            match count(file, &self.matcher) {
                Some((0, kept)) if kept > 0 => {
                    let reason = if is_dom_store { MENTION } else { "the user's own records" };
                    found.kept.push(json!({"path": path, "rows": kept, "reason": reason}));
                }
                Some((traces, _)) if traces > 0 => found.left.push(json!({"path": path, "rows": traces})),
                _ => found.left.push(json!({"path": path, "raw": true})),
            }
        } else if browser == Browser::Chromium
            && name == "Preferences"
            && read_json(file).is_some_and(|mut data| prune_site_data(file, &mut data, &self.matcher) == 0)
        {
            found.kept.push(json!({"path": path, "reason": "the user's settings"}));
        } else if match browser {
            Browser::Chromium => JSON_STORES.contains(&name.as_str()),
            Browser::Firefox => name == "serviceworker.txt",
        } {
            found.left.push(json!({"path": path, "raw": true}));
        } else {
            // Web pages read only through web interfaces, whose stores the reset knows; a match in any other file is
            // in the browser's own records (HSTS and alternative service state, Edge Collections, ...).
            found.kept.push(json!({"path": path, "reason": BROWSER_STORE}));
        }
        Ok(())
    }

    /// Scan, report the findings and return the result.
    pub fn finish(mut self, dry_run: bool) -> Result<Report> {
        let mut found = Findings::default();
        match self.scan(&mut found) {
            Err(ResetError::Io { path, error }) => {
                let path = self.scope.shown(&path);
                found.left.push(json!({"path": path, "read_error": os_error_name(&error)}));
            }
            result => result?,
        }
        // Only the changes count as steps, not the findings below.
        let steps = self.steps;
        let (left, kept) = (found.left.len(), found.kept.len());
        for (step, records) in [("left", found.left), ("kept", found.kept)] {
            for record in records {
                let mut line = json!({"step": step});
                if let (Some(line), Value::Object(record)) = (line.as_object_mut(), record) {
                    line.extend(record);
                }
                self.say(line);
            }
        }
        let ok = left == 0;
        let clean = ok && !dry_run;
        self.say(json!({"ok": ok, "clean": clean, "left": left, "kept": kept}));
        Ok(Report {
            ok,
            clean,
            left,
            kept,
            patterns: self.matcher.patterns().to_vec(),
            browser: self.scope.browser,
            steps,
            error: None,
        })
    }
}
