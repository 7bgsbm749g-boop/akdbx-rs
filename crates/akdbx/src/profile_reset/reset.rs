//! The steps of a reset: each removes one kind of trace and reports it.

use super::document::{self, Node, Text};
use super::walk::{FRESH, Folder, OLD, Scope, TEMPORARY, is_origin_keyed, walk_all};
use super::{At, Browser, Emit, Matcher, ResetError, name_of, os_error_name, sqlite, store_error_name};
use crate::json::{Object, Value, json};
use crate::leveldb_raw::{self, LevelDbError};
use regex::Regex;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, LazyLock};

const CHROMIUM_CACHES: [&str; 6] =
    ["Cache", "Code Cache", "GPUCache", "DawnGraphiteCache", "DawnWebGPUCache", "Shared Dictionary/cache"];
const FIREFOX_CACHES: [&str; 3] = ["cache2", "startupCache", "thumbnails"];
/// JSON stores of site data that a reset may change.
pub const JSON_STORES: [&str; 3] = ["Network Persistent State", "TransportSecurity", "Preferences"];
/// The only part of `Preferences` with data of sites.
const PREFERENCES_SITE_DATA: [&str; 3] = ["profile", "content_settings", "exceptions"];
/// SQLite stores of what a site can read through web interfaces, or what the browser sends to it, cleaned row by
/// row. Every other SQLite store (the browser's own records: Edge Collections, autofill, ...) is kept.
const CHROMIUM_SQLITE: [&str; 15] = [
    "Cookies",
    "Safe Browsing Cookies",
    "History",
    "Reporting and NEL",
    "DIPS",
    "Trust Tokens",
    "SharedStorage",
    "InterestGroups",
    "BrowsingTopicsSiteData",
    "Conversions",
    "PrivateAggregation",
    "Network Action Predictor",
    "QuotaManager",
    "Media History",
    "heavy_ad_intervention_opt_out.db",
];
const FIREFOX_SQLITE: [&str; 5] =
    ["cookies.sqlite", "permissions.sqlite", "content-prefs.sqlite", "webappsstore.sqlite", "storage.sqlite"];

type Result<T> = std::result::Result<T, ResetError>;

/// Why a store could not be rebuilt.
enum Problem {
    /// Ends the whole run.
    Damaged,
    /// Goes into the report by its name.
    Named(&'static str),
}

impl From<LevelDbError> for Problem {
    fn from(error: LevelDbError) -> Self {
        store_error_name(error).map_or(Problem::Damaged, Problem::Named)
    }
}

impl From<io::Error> for Problem {
    fn from(error: io::Error) -> Self {
        Problem::Named(os_error_name(&error))
    }
}

pub struct Reset<'a> {
    pub scope: Scope,
    pub matcher: Arc<Matcher>,
    pub dry_run: bool,
    pub extras: Vec<PathBuf>,
    pub steps: usize,
    pub rename: fn(&Path, &Path) -> io::Result<()>,
    emit: Emit<'a>,
}

fn lossy(name: &OsString) -> String {
    name.to_string_lossy().into_owned()
}

fn remove(path: &Path) -> io::Result<()> {
    match path.symlink_metadata() {
        Ok(data) if data.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(_) => Ok(()),
    }
}

fn with_ending(path: &Path, ending: &str) -> PathBuf {
    let mut path = path.as_os_str().to_owned();
    path.push(ending);
    PathBuf::from(path)
}

/// Copy a file with its mode and times; a symbolic link stays a link.
fn copy_file(from: &Path, to: &Path) -> std::result::Result<(), Problem> {
    let data = from.symlink_metadata()?;
    if data.is_symlink() {
        let target = fs::read_link(from)?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, to)?;
        #[cfg(windows)]
        if from.is_dir() {
            std::os::windows::fs::symlink_dir(target, to)?;
        } else {
            std::os::windows::fs::symlink_file(target, to)?;
        }
        return Ok(());
    }
    if !data.is_file() {
        return Err(Problem::Named("SpecialFileError"));
    }
    fs::copy(from, to)?;
    copy_times(&data, to)?;
    Ok(())
}

fn copy_times(data: &fs::Metadata, to: &Path) -> io::Result<()> {
    // Windows needs an extra flag to open a folder, and keeps the times of a copied file itself.
    if cfg!(unix) {
        let times = fs::FileTimes::new().set_accessed(data.accessed()?).set_modified(data.modified()?);
        fs::File::open(to)?.set_times(times)?;
    }
    Ok(())
}

/// Copy a folder with everything in it. The copy goes on after a failure, which is reported at the end.
fn copy_folder(from: &Path, to: &Path) -> std::result::Result<(), Problem> {
    let items: Vec<_> = fs::read_dir(from)?.collect::<io::Result<_>>()?;
    fs::create_dir_all(to.parent().unwrap_or(to))?;
    fs::create_dir(to)?;
    let mut complete = true;
    for item in items {
        let is_folder = item.file_type().is_ok_and(|kind| kind.is_dir());
        let copy = if is_folder { copy_folder } else { copy_file };
        complete &= copy(&item.path(), &to.join(item.file_name())).is_ok();
    }
    let data = fs::metadata(from)?;
    complete &= copy_times(&data, to).and_then(|()| fs::set_permissions(to, data.permissions())).is_ok();
    if complete { Ok(()) } else { Err(Problem::Named("Error")) }
}

/// True when a name or a file in the folder matches.
fn tree_matches(top: &Path, matcher: &Matcher) -> bool {
    let mut found = false;
    let _ = walk_all(top, false, &mut |folder| {
        found = found
            || folder.folders.iter().chain(&folder.files).any(|name| matcher.text(&name.to_string_lossy()))
            || folder.files.iter().any(|name| matcher.readable_file(&folder.path.join(name)));
        if found {
            folder.folders.clear();
        }
        Ok(())
    });
    found
}

/// Records (live and deleted) with a match, and those with a match in the key.
pub fn store_hits(store: &Path, matcher: &Matcher) -> std::result::Result<(usize, usize), LevelDbError> {
    let (mut all, mut keys) = (0, 0);
    leveldb_raw::visit_records(store, &mut |record| {
        let key = matcher.raw(&record.user_key);
        keys += usize::from(key);
        all += usize::from(key || matcher.raw(&record.value));
    })?;
    Ok((all, keys))
}

/// A file that LevelDB itself owns in a store folder.
fn is_store_file(name: &str) -> bool {
    let is_temporary = |name: &str| {
        name.strip_suffix(".dbtmp")
            .is_some_and(|number| !number.is_empty() && number.chars().all(|c| c.is_ascii_digit()))
    };
    leveldb_raw::is_data_file(name)
        || name.starts_with("MANIFEST-")
        || matches!(name, "CURRENT" | "LOCK" | "LOG" | "LOG.old")
        || is_temporary(name)
}

/// The first bytes of a file.
pub fn head(path: &Path) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    fs::File::open(path)?.take(16).read_to_end(&mut data)?;
    Ok(data)
}

pub fn is_sqlite(head: &[u8]) -> bool {
    head.starts_with(b"SQLite format 3")
}

/// A SQLite store of site data that the reset cleans. All others are kept.
pub fn is_site_sqlite(path: &Path, browser: Browser) -> bool {
    let name = name_of(path);
    let name = name.as_str();
    let cleaned: &[&str] = if browser == Browser::Chromium { &CHROMIUM_SQLITE } else { &FIREFOX_SQLITE };
    sqlite::DOM_STORES.contains(&name)
        || cleaned.contains(&name)
        || name == "db" && path.parent().is_some_and(|folder| name_of(folder) == "Shared Dictionary")
}

/// Read a JSON file. `None` for one that cannot be read.
pub fn read_json(path: &Path) -> Option<Node> {
    document::parse(&fs::read_to_string(path).ok()?)
}

fn text_matches(node: &Node, matcher: &Matcher) -> bool {
    matches!(node, Node::Text(text) if matcher.text(&text.lossy()))
}

/// A list element that is a record about a matching origin (server entry, isolation key) goes whole.
fn names_match(node: &Node, matcher: &Matcher) -> bool {
    match node {
        Node::List(items) => items.iter().any(|item| text_matches(item, matcher)),
        Node::Object(members) => {
            members.iter().any(|(_, item)| text_matches(item, matcher))
                || members.iter().any(|(_, item)| matches!(item, Node::List(_)) && names_match(item, matcher))
        }
        _ => false,
    }
}

/// Drop the members and list items that match. Return their number.
fn prune(node: &mut Node, matcher: &Matcher) -> usize {
    let mut removed = 0;
    match node {
        Node::Object(members) => members.retain_mut(|(key, item)| {
            let matched = matcher.text(&key.lossy()) || text_matches(item, matcher);
            removed += if matched { 1 } else { prune(item, matcher) };
            !matched
        }),
        Node::List(items) => items.retain_mut(|item| {
            let matched = text_matches(item, matcher) || names_match(item, matcher);
            removed += if matched { 1 } else { prune(item, matcher) };
            !matched
        }),
        _ => {}
    }
    removed
}

/// Drop the matches from a JSON store of site data; from `Preferences` only in the part with data of sites. Return
/// their number.
pub fn prune_site_data(path: &Path, data: &mut Node, matcher: &Matcher) -> usize {
    if name_of(path) != "Preferences" {
        return prune(data, matcher);
    }
    let part = PREFERENCES_SITE_DATA.into_iter().try_fold(data, |node, name| node.get_mut(name));
    let Some(Node::Object(kinds)) = part else { return 0 };
    let mut removed = 0;
    for (_, exceptions) in kinds {
        if let Node::Object(exceptions) = exceptions {
            let before = exceptions.len();
            exceptions.retain(|(pattern, _): &(Text, Node)| !matcher.text(&pattern.lossy()));
            removed += before - exceptions.len();
        }
    }
    removed
}

/// The lines of a text with their ends (`\n`, `\r` or both).
fn lines_with_ends(data: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let end = match rest.iter().position(|byte| matches!(byte, b'\n' | b'\r')) {
            Some(at) if rest[at..].starts_with(b"\r\n") => at + 2,
            Some(at) => at + 1,
            None => rest.len(),
        };
        let (line, after) = rest.split_at(end);
        lines.push(line);
        rest = after;
    }
    lines
}

/// Remove the records with a match from Firefox's `serviceworker.txt`: a version line, then one record of many
/// lines per registration, each with a `#` line at its end. A record goes whole, because a partial one would
/// make Firefox drop every registration.
fn prune_workers(data: &[u8], matcher: &Matcher) -> (Vec<u8>, usize) {
    let lines = lines_with_ends(data);
    let Some((version, lines)) = lines.split_first() else { return (Vec::new(), 0) };
    let is_end = |line: &&[u8]| {
        let line = line.trim_ascii();
        line == b"#" || line.strip_suffix(b"\x0b").is_some_and(|line| line.trim_ascii() == b"#")
    };
    let (mut output, mut removed) = (version.to_vec(), 0);
    for record in lines.split_inclusive(is_end) {
        // An unfinished record is left as it was.
        if record.last().is_some_and(is_end) && record.iter().any(|line| matcher.raw(line)) {
            removed += 1;
        } else {
            output.extend(record.concat());
        }
    }
    (output, removed)
}

impl<'a> Reset<'a> {
    pub fn new(
        scope: Scope,
        matcher: Arc<Matcher>,
        dry_run: bool,
        extras: Vec<PathBuf>,
        emit: Emit<'a>,
    ) -> Self {
        Reset { scope, matcher, dry_run, extras, steps: 0, rename: |from, to| fs::rename(from, to), emit }
    }

    pub fn say(&mut self, record: Value) {
        self.steps += usize::from(record.get("step").is_some());
        (self.emit)(&record);
    }

    fn drop(&mut self, step: &str, path: &Path) -> Result<()> {
        self.say(json!({"step": step, "removed": self.scope.shown(path)}));
        if self.dry_run { Ok(()) } else { remove(path).at(path) }
    }

    fn replace_file(&self, path: &Path, data: &[u8]) -> Result<()> {
        let temporary = with_ending(path, TEMPORARY);
        fs::write(&temporary, data).at(&temporary)?;
        (self.rename)(&temporary, path).at(path)
    }

    /// Visit what may hold traces. The visitor needs this value itself, so the scope is taken out meanwhile.
    fn walk(&mut self, visit: fn(&mut Self, &Scope, &mut Folder) -> Result<()>) -> Result<()> {
        let scope = self.scope.clone();
        scope.walk(false, &mut |folder| visit(self, &scope, folder))
    }

    pub fn remove_traces(&mut self) -> Result<()> {
        self.walk(Self::recover)?;
        self.caches()?;
        self.walk(Self::service_workers)?;
        self.walk(Self::by_name)?;
        if self.scope.browser == Browser::Chromium {
            self.walk(Self::buckets)?;
            self.file_systems()?;
            self.leveldbs()?;
        }
        self.walk(Self::site_stores)
    }

    /// A run that was cut short between the two renames of a rebuild leaves the old store without the new one: put
    /// it back (it is still complete). A new copy next to its store is unused: it goes by its name.
    fn recover(&mut self, scope: &Scope, folder: &mut Folder) -> Result<()> {
        for name in &folder.folders {
            let old = folder.path.join(name);
            let Some(base) = name.to_str().and_then(|name| name.strip_suffix(OLD)) else { continue };
            let base = folder.path.join(base);
            if !base.exists() {
                self.say(json!({"step": "recovered", "path": scope.shown(&base)}));
                if !self.dry_run {
                    (self.rename)(&old, &base).at(&old)?;
                }
            }
        }
        Ok(())
    }

    /// Caches go whole: Chromium's always, Firefox's and the extra folders when they hold a match.
    fn caches(&mut self) -> Result<()> {
        let profile = self.scope.profile.clone();
        if self.scope.browser == Browser::Chromium {
            for base in [Some(profile), self.scope.chosen.clone()].into_iter().flatten() {
                for path in CHROMIUM_CACHES.map(|name| base.join(name)) {
                    if path.exists() {
                        self.drop("cache", &path)?;
                    }
                }
            }
        } else {
            for path in FIREFOX_CACHES.map(|name| profile.join(name)) {
                if path.is_dir() && tree_matches(&path, &self.matcher) {
                    self.drop("cache", &path)?;
                }
            }
        }
        for path in self.extras.clone() {
            if path.is_dir() && tree_matches(&path, &self.matcher) {
                self.drop("cache", &path)?;
            }
        }
        Ok(())
    }

    /// Cache Storage is a cache: an origin folder that holds a match goes whole (cached scripts of others can merely
    /// mention an address of the site). Service worker registrations go by key with the LevelDB stores.
    fn service_workers(&mut self, _scope: &Scope, folder: &mut Folder) -> Result<()> {
        if name_of(&folder.path) != "CacheStorage" {
            return Ok(());
        }
        for name in folder.folders.clone() {
            let path = folder.path.join(&name);
            if self.matcher.text(&lossy(&name)) || tree_matches(&path, &self.matcher) {
                self.drop("cache-storage", &path)?;
                folder.folders.retain(|other| *other != name);
            }
        }
        Ok(())
    }

    /// Folders and files with a match in the name (IndexedDB `https_SITE_0.*`, Firefox
    /// `storage/default/https+++SITE`, storage partitioned under the site, ...), and Chrome's stray temporary
    /// copies of stores (`.com.google.Chrome.*`), which can hold old data.
    fn by_name(&mut self, _scope: &Scope, folder: &mut Folder) -> Result<()> {
        let names: Vec<OsString> = folder.folders.iter().chain(&folder.files).cloned().collect();
        for name in names {
            let text = lossy(&name);
            if self.matcher.text(&text)
                || text.starts_with(".com.google.Chrome.")
                || [TEMPORARY, FRESH, OLD].iter().any(|ending| text.ends_with(ending))
            {
                self.drop("by-name", &folder.path.join(&name))?;
                folder.folders.retain(|other| *other != name);
            }
        }
        Ok(())
    }

    /// The data folders of storage buckets, which `QuotaManager` names. Its rows go with the SQLite stores.
    fn buckets(&mut self, _scope: &Scope, folder: &mut Folder) -> Result<()> {
        if !folder.files.iter().any(|name| name == "QuotaManager") {
            return Ok(());
        }
        let index = folder.path.join("QuotaManager");
        for id in sqlite::matching_buckets(&index, &self.matcher).unwrap_or_default() {
            // The profile's data is not trusted: an id that is not one plain name could lead out of this folder.
            let parts: Vec<Component> = Path::new(&id).components().collect();
            let is_name = matches!(parts[..], [Component::Normal(name)] if name == id.as_str());
            let path = folder.path.join(&id);
            if is_name && path.exists() {
                self.drop("bucket", &path)?;
            }
        }
        Ok(())
    }

    /// The data folders of sandboxed file systems, which `File System/Origins` names. Its keys go with the LevelDB
    /// stores.
    fn file_systems(&mut self) -> Result<()> {
        // Letters, digits (also the raised ones and the fractions), `_`, `.` and `-`.
        static NAME: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\A[\w.\-²³¹¼½¾]+\z").expect("a valid pattern"));
        for store in self.scope.stores(false)? {
            let Some(parent) = store.parent().filter(|parent| name_of(parent) == "File System") else {
                continue;
            };
            if name_of(&store) != "Origins" {
                continue;
            }
            let items = match leveldb_raw::live_items(&store) {
                Ok(items) => items,
                Err(error) => {
                    let (path, error) = (self.scope.shown(&store), store_error_name(error)?);
                    self.say(json!({"step": "file-system", "path": path, "error": error}));
                    continue;
                }
            };
            for (key, value) in items {
                let name: String = value.iter().copied().map(char::from).collect();
                if key.starts_with(b"ORIGIN:")
                    && self.matcher.raw(&key)
                    && NAME.is_match(&name)
                    && name != "."
                    && name != ".."
                    && parent.join(&name).exists()
                {
                    self.drop("file-system", &parent.join(&name))?;
                }
            }
        }
        Ok(())
    }

    fn leveldbs(&mut self) -> Result<()> {
        for store in self.scope.stores(false)? {
            // Information logs are plain text that can name removed keys.
            for path in ["LOG", "LOG.old"].map(|name| store.join(name)) {
                if path.is_file() && self.matcher.readable_file(&path) {
                    self.drop("leveldb-log", &path)?;
                }
            }
            if self.scope.is_owned(&store) {
                // Another origin's database (its name did not match): never changed.
                continue;
            }
            match self.rebuild(&store) {
                Ok(()) => {}
                Err(Problem::Damaged) => return Err(ResetError::Damaged),
                Err(Problem::Named(error)) => {
                    let path = self.scope.shown(&store);
                    self.say(json!({"step": "leveldb", "path": path, "error": error}));
                }
            }
        }
        Ok(())
    }

    /// Delete the matching keys, and the Session Storage maps of a matching namespace, by a new copy of the store.
    ///
    /// In stores with the origin in each key (Local Storage, Session Storage) only a key that names the site or a
    /// vendor goes: a value that only mentions one belongs to another origin and stays.
    fn rebuild(&mut self, store: &Path) -> std::result::Result<(), Problem> {
        let matcher = self.matcher.clone();
        let keys_only = is_origin_keyed(store);
        let (all, keys) = store_hits(store, &matcher)?;
        let records = if keys_only { keys } else { all };
        let entries: Vec<PathBuf> =
            fs::read_dir(store)?.map(|item| Ok(item?.path())).collect::<io::Result<_>>()?;
        let manifest_hit = || {
            entries.iter().any(|path| name_of(path).starts_with("MANIFEST-") && matcher.readable_file(path))
        };
        if records == 0 && !manifest_hit() {
            return Ok(());
        }
        let manifest = leveldb_raw::read_manifest(store)?;
        let items = leveldb_raw::live_items(store)?;
        let is_match = |key: &[u8], value: &[u8]| matcher.raw(key) || !keys_only && matcher.raw(value);
        let is_number = |value: &[u8]| !value.is_empty() && value.iter().all(u8::is_ascii_digit);
        let maps: Vec<Vec<u8>> = items
            .iter()
            .filter(|(key, value)| key.starts_with(b"namespace-") && is_number(value) && is_match(key, value))
            .map(|(_, value)| [b"map-", value.as_slice(), b"-"].concat())
            .collect();
        let mut keep = items.clone();
        keep.retain(|key, value| !is_match(key, value) && !maps.iter().any(|map| key.starts_with(map)));
        self.say(json!({
            "step": "leveldb", "path": self.scope.shown(store), "deleted": items.len() - keep.len(),
            "kept": keep.len(), "records": records,
        }));
        if self.dry_run {
            return Ok(());
        }
        let (fresh, old) = (with_ending(store, FRESH), with_ending(store, OLD));
        remove(&fresh)?;
        remove(&old)?;
        let comparator = manifest.comparator.filter(|name| !name.is_empty());
        let comparator = comparator.as_deref().unwrap_or(leveldb_raw::BYTEWISE);
        let pairs = keep.iter().map(|(key, value)| (key.as_slice(), value.as_slice()));
        leveldb_raw::write_fresh(&fresh, pairs, comparator, leveldb_raw::BATCH_BYTES)?;
        if leveldb_raw::live_items(&fresh)? != keep {
            remove(&fresh)?;
            return Err(Problem::Named("LevelDBError"));
        }
        // Copy what is not this store's own (Chromium nests stores: shared_proto_db/metadata). A copy, not a move:
        // the old store stays complete until the new one is in place, so a run that is cut short loses nothing.
        for item in fs::read_dir(store)? {
            let item = item?;
            if !is_store_file(&lossy(&item.file_name())) {
                let copy = if item.file_type()?.is_dir() { copy_folder } else { copy_file };
                copy(&item.path(), &fresh.join(item.file_name()))?;
            }
        }
        (self.rename)(store, &old)?;
        (self.rename)(&fresh, store)?;
        fs::remove_dir_all(&old)?;
        Ok(())
    }

    /// SQLite rows, the JSON stores of site data and Firefox's text file with service workers.
    fn site_stores(&mut self, scope: &Scope, folder: &mut Folder) -> Result<()> {
        for name in &folder.files {
            let path = folder.path.join(name);
            let name = lossy(name);
            let is_helper =
                ["-journal", "-wal", "-shm", TEMPORARY].iter().any(|ending| name.ends_with(ending));
            if path.is_symlink() || !path.is_file() || is_helper || scope.is_owned(&path) {
                continue;
            }
            let Ok(head) = head(&path) else { continue };
            if is_sqlite(&head) {
                if is_site_sqlite(&path, scope.browser) {
                    self.sqlite_file(scope, &path, sqlite::DOM_STORES.contains(&name.as_str()));
                }
            } else if scope.browser == Browser::Chromium {
                if JSON_STORES.contains(&name.as_str()) {
                    self.json_file(scope, &path)?;
                }
            } else if folder.path == scope.profile && name == "serviceworker.txt" {
                self.firefox_workers(scope, &path)?;
            }
        }
        Ok(())
    }

    fn sqlite_file(&mut self, scope: &Scope, path: &Path, is_dom_store: bool) {
        let clean = if is_dom_store { sqlite::clean_dom } else { sqlite::clean };
        let (removed, errors) = clean(path, &self.matcher, self.dry_run);
        if removed.is_empty() && errors.is_empty() {
            return;
        }
        let rows: Object = removed.into_iter().map(|(table, count)| (table, json!(count))).collect();
        let mut record = json!({"step": "sqlite", "path": scope.shown(path), "rows": rows});
        if !errors.is_empty() {
            record["errors"] = json!(errors);
        }
        self.say(record);
    }

    fn json_file(&mut self, scope: &Scope, path: &Path) -> Result<()> {
        let Some(mut data) = read_json(path) else { return Ok(()) };
        let removed = prune_site_data(path, &mut data, &self.matcher);
        if removed == 0 {
            return Ok(());
        }
        self.say(json!({"step": "json", "path": scope.shown(path), "entries": removed}));
        if self.dry_run { Ok(()) } else { self.replace_file(path, document::write(&data).as_bytes()) }
    }

    fn firefox_workers(&mut self, scope: &Scope, path: &Path) -> Result<()> {
        let (output, removed) = prune_workers(&fs::read(path).at(path)?, &self.matcher);
        if removed == 0 {
            return Ok(());
        }
        self.say(json!({"step": "service-worker-records", "path": scope.shown(path), "records": removed}));
        if self.dry_run { Ok(()) } else { self.replace_file(path, &output) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_of_service_workers_go_whole() {
        let matcher = Matcher::new(["x.com".to_owned()]);
        let prune = |text: &str| {
            let (output, removed) = prune_workers(text.as_bytes(), &matcher);
            (String::from_utf8(output).unwrap(), removed)
        };
        assert_eq!(prune(""), (String::new(), 0));
        assert_eq!(prune("9\na\n#\nx.com\n#\nb\r\n #\x0b\r\n"), ("9\na\n#\nb\r\n #\x0b\r\n".into(), 1));
        // The version line and an unfinished record stay.
        assert_eq!(prune("x.com\nx.com\r#\rwww.x.com\n"), ("x.com\nwww.x.com\n".into(), 1));
    }

    #[test]
    fn json_members_and_items_with_a_match_go() {
        let matcher = Matcher::new(["x.com".to_owned()]);
        for (name, data, left, count) in [
            (
                "TransportSecurity",
                r#"{"a":"www.x.com","b":["x.com",1,{"c":["x.com"]},{"d":{"e":["x.com"]}}],"x.com":1}"#,
                r#"{"b":[1,{"d":{"e":[]}}]}"#,
                5,
            ),
            (
                "TransportSecurity",
                r#"[["x.com"],[["x.com"]],"y",{"k":[["x.com"]]}]"#,
                r#"[[],"y",{"k":[]}]"#,
                3,
            ),
            (
                "Preferences",
                r#"{"x.com":1,"profile":{"content_settings":{"exceptions":{"a":{"x.com,*":1,"y":"x.com"},"b":"x.com"}}}}"#,
                r#"{"x.com":1,"profile":{"content_settings":{"exceptions":{"a":{"y":"x.com"},"b":"x.com"}}}}"#,
                1,
            ),
            ("Preferences", r#"{"profile":["x.com"]}"#, r#"{"profile":["x.com"]}"#, 0),
        ] {
            let mut node = document::parse(data).unwrap();
            assert_eq!(prune_site_data(Path::new(name), &mut node, &matcher), count, "{data}");
            assert_eq!(document::write(&node), left);
        }
    }
}
