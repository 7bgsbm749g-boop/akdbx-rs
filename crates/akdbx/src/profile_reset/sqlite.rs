//! The SQLite stores of a profile, cleaned row by row.

use super::matcher::Matcher;
use rusqlite::functions::FunctionFlags;
use rusqlite::types::{Value, ValueRef};
use rusqlite::{Connection, ErrorCode, OpenFlags, params_from_iter};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// SQLite stores that hold the DOM storage of all origins (newer Chromium, Chrome for Testing):
/// `maps(row_id, storage_key, ...)` and `map_entries(map_id, value_compression_type, key, value)`. They are
/// handled like the LevelDB stores of older versions.
pub const DOM_STORES: [&str; 2] = ["LocalStorage", "SessionStorage"];
/// Tables of a cleaned store that hold the user's own records: never changed.
const KEPT_TABLES: [(&str, &[&str]); 1] =
    [("History", &["downloads", "downloads_url_chains", "downloads_slices", "meta"])];

/// Rows per table.
pub type Counts = Vec<(String, i64)>;

fn file_name(path: &Path) -> String {
    path.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

fn kept_tables(path: &Path) -> &'static [&'static str] {
    let name = file_name(path);
    KEPT_TABLES.iter().find(|(store, _)| *store == name).map_or(&[], |(_, tables)| tables)
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The kind of a database error as a short name for the report.
pub fn error_name(error: &rusqlite::Error) -> &'static str {
    match error.sqlite_error_code() {
        // A value that is not text in the form of its column has no code of its own.
        None => "OperationalError",
        Some(ErrorCode::InternalMalfunction | ErrorCode::NotFound) => "InternalError",
        Some(ErrorCode::OutOfMemory) => "MemoryError",
        Some(ErrorCode::TooBig) => "DataError",
        Some(ErrorCode::ConstraintViolation | ErrorCode::TypeMismatch) => "IntegrityError",
        Some(ErrorCode::ApiMisuse | ErrorCode::ParameterOutOfRange) => "InterfaceError",
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase | ErrorCode::NoLargeFileSupport) => {
            "DatabaseError"
        }
        Some(_) => "OperationalError",
    }
}

/// Open an existing store. `write` allows changes.
pub fn open(path: &Path, write: bool) -> rusqlite::Result<Connection> {
    let mode = if write { "rw" } else { "ro" };
    let path = path.to_string_lossy();
    let path = if cfg!(windows) { path.replace('\\', "/") } else { path.into_owned() };
    let flags =
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_URI;
    let store = Connection::open_with_flags(format!("file:{path}?mode={mode}"), flags)?;
    store.busy_timeout(Duration::from_secs(5))?;
    Ok(store)
}

/// A value as text in the form that a person writes it.
fn number_text(value: ValueRef<'_>) -> String {
    match value {
        ValueRef::Integer(value) => value.to_string(),
        ValueRef::Real(value) if value.is_finite() => crate::json::compact(&value.into()),
        ValueRef::Real(value) => value.to_string(),
        _ => String::new(),
    }
}

fn add_match_function(store: &Connection, matcher: &Arc<Matcher>) -> rusqlite::Result<()> {
    let matcher = matcher.clone();
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
    store.create_scalar_function("akdbx_match", 1, flags, move |context| {
        Ok(match context.get_raw(0) {
            ValueRef::Null => false,
            ValueRef::Blob(data) => matcher.raw(data),
            ValueRef::Text(text) => matcher.text(std::str::from_utf8(text)?),
            number => matcher.text(&number_text(number)),
        })
    })
}

struct Table {
    name: String,
    columns: Vec<String>,
}

impl Table {
    fn has(&self, column: &str) -> bool {
        self.columns.iter().any(|name| name == column)
    }

    /// The condition for a row with a match in any column.
    fn any_match(&self) -> String {
        let tests: Vec<_> =
            self.columns.iter().map(|column| format!("akdbx_match({})", quoted(column))).collect();
        tests.join(" OR ")
    }
}

/// The ordinary tables: not SQLite's own, and not the virtual ones with their helper tables.
fn tables(store: &Connection) -> rusqlite::Result<Vec<Table>> {
    let mut statement = store.prepare("SELECT name, sql FROM sqlite_master WHERE type='table'")?;
    let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    let all: Vec<(String, Option<String>)> = rows.collect::<rusqlite::Result<_>>()?;
    let is_virtual = |sql: &Option<String>| {
        sql.as_ref().is_some_and(|sql| sql.to_uppercase().starts_with("CREATE VIRTUAL"))
    };
    let virtual_names: Vec<&String> =
        all.iter().filter(|(_, sql)| is_virtual(sql)).map(|(name, _)| name).collect();
    let helper = |name: &String| {
        virtual_names.iter().any(|owner| {
            name == *owner || name.strip_prefix(owner.as_str()).is_some_and(|rest| rest.starts_with('_'))
        })
    };
    let mut found = Vec::new();
    for (name, _) in all.iter().filter(|(name, _)| !name.starts_with("sqlite_") && !helper(name)) {
        let mut statement = store.prepare(&format!("PRAGMA table_info({})", quoted(name)))?;
        let columns = statement.query_map([], |row| row.get(1))?.collect::<rusqlite::Result<Vec<_>>>()?;
        if !columns.is_empty() {
            found.push(Table { name: name.clone(), columns });
        }
    }
    Ok(found)
}

fn count(store: &Connection, table: &str, condition: &str, ids: &[Value]) -> rusqlite::Result<i64> {
    let query = format!("SELECT count(*) FROM {} WHERE {condition}", quoted(table));
    store.query_row(&query, params_from_iter(ids), |row| row.get(0))
}

/// Delete rows. The first change opens the transaction, so that all of them count together.
fn delete(store: &Connection, table: &str, condition: &str, ids: &[Value]) -> rusqlite::Result<()> {
    if store.is_autocommit() {
        store.execute_batch("BEGIN")?;
    }
    let query = format!("DELETE FROM {} WHERE {condition}", quoted(table));
    store.execute(&query, params_from_iter(ids)).map(|_| ())
}

fn commit(store: &Connection) -> rusqlite::Result<()> {
    if store.is_autocommit() { Ok(()) } else { store.execute_batch("COMMIT") }
}

/// The matching rows in tables that the reset cleans, and those in kept tables. `None` for a store that cannot be
/// read.
pub fn matches(path: &Path, matcher: &Arc<Matcher>) -> Option<(i64, i64)> {
    let count_all = || -> rusqlite::Result<(i64, i64)> {
        let store = open(path, false)?;
        add_match_function(&store, matcher)?;
        let (mut traces, mut kept) = (0, 0);
        for table in tables(&store)? {
            let count = count(&store, &table.name, &table.any_match(), &[])?;
            *(if kept_tables(path).contains(&table.name.as_str()) { &mut kept } else { &mut traces }) +=
                count;
        }
        Ok((traces, kept))
    };
    count_all().ok()
}

/// Delete matching rows in every ordinary table (not the kept ones), then vacuum so that free pages keep no copy.
/// Return the rows per table and the errors.
pub fn clean(path: &Path, matcher: &Arc<Matcher>, dry_run: bool) -> (Counts, Vec<String>) {
    let (mut removed, mut errors) = (Counts::new(), Vec::new());
    let mut clean_all = || -> rusqlite::Result<()> {
        let store = open(path, !dry_run)?;
        add_match_function(&store, matcher)?;
        for table in tables(&store)? {
            if kept_tables(path).contains(&table.name.as_str()) {
                continue;
            }
            let condition = table.any_match();
            let mut clean_table = || -> rusqlite::Result<()> {
                let count = count(&store, &table.name, &condition, &[])?;
                if count > 0 {
                    removed.push((table.name.clone(), count));
                    if !dry_run {
                        delete(&store, &table.name, &condition, &[])?;
                    }
                }
                Ok(())
            };
            if let Err(error) = clean_table() {
                errors.push(format!("{}: {}", table.name, error_name(&error)));
            }
        }
        if !dry_run {
            commit(&store)?;
            let mut log = path.as_os_str().to_owned();
            log.push("-wal");
            if !removed.is_empty() || matcher.readable_file(path) || matcher.readable_file(Path::new(&log)) {
                store.execute_batch("VACUUM")?;
            }
        }
        Ok(())
    };
    if let Err(error) = clean_all() {
        errors.push(error_name(&error).to_owned());
    }
    (removed, errors)
}

/// Rows to delete from one table.
struct Doomed {
    table: String,
    condition: String,
    ids: Vec<Value>,
    count: i64,
}

/// The rows to delete: the site's own maps and their entries, and entries whose key names a match. Another
/// origin's value that only mentions one stays. Also return the tables with entries.
fn dom_plan(store: &Connection, matcher: &Arc<Matcher>) -> rusqlite::Result<(Vec<Doomed>, Vec<Table>)> {
    add_match_function(store, matcher)?;
    let tables = tables(store)?;
    let mut ids = Vec::new();
    let mut plan = Vec::new();
    let mut add = |table: &Table, condition: String, ids: &[Value]| -> rusqlite::Result<()> {
        let count = count(store, &table.name, &condition, ids)?;
        if count > 0 {
            plan.push(Doomed { table: table.name.clone(), condition, ids: ids.to_vec(), count });
        }
        Ok(())
    };
    for table in tables.iter().filter(|table| table.has("storage_key")) {
        let condition = "akdbx_match(\"storage_key\")".to_owned();
        // The id of the map: map_id in session_metadata, row_id in maps.
        if let Some(column) = ["map_id", "row_id"].into_iter().find(|column| table.has(column)) {
            let query = format!("SELECT {} FROM {} WHERE {condition}", quoted(column), quoted(&table.name));
            let mut statement = store.prepare(&query)?;
            let found =
                statement.query_map([], |row| row.get(0))?.collect::<rusqlite::Result<Vec<Value>>>()?;
            found.into_iter().for_each(|id| {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            });
        }
        add(table, condition, &[])?;
    }
    let entries: Vec<Table> =
        tables.into_iter().filter(|table| table.has("map_id") && table.has("key")).collect();
    for table in &entries {
        let marks = vec!["?"; ids.len()].join(",");
        let own = if ids.is_empty() { String::new() } else { format!(" OR map_id IN ({marks})") };
        add(table, format!("akdbx_match(\"key\"){own}"), &ids)?;
    }
    Ok((plan, entries))
}

/// The rows that the reset deletes, and other origins' values that only mention a match. `None` for a store that
/// cannot be read.
pub fn dom_matches(path: &Path, matcher: &Arc<Matcher>) -> Option<(i64, i64)> {
    let count_all = || -> rusqlite::Result<(i64, i64)> {
        let store = open(path, false)?;
        let (plan, entries) = dom_plan(&store, matcher)?;
        let mut kept = 0;
        for table in entries.iter().filter(|table| table.has("value")) {
            let doomed = plan.iter().rfind(|doomed| doomed.table == table.name);
            let (condition, ids) = doomed.map_or(("0", &[][..]), |doomed| (&doomed.condition, &doomed.ids));
            let condition = format!("akdbx_match(\"value\") AND NOT ({condition})");
            kept += count(&store, &table.name, &condition, ids)?;
        }
        Ok((plan.iter().map(|doomed| doomed.count).sum(), kept))
    };
    count_all().ok()
}

/// Delete the site's own maps with their entries, and entries whose key matches.
pub fn clean_dom(path: &Path, matcher: &Arc<Matcher>, dry_run: bool) -> (Counts, Vec<String>) {
    let clean_all = || -> rusqlite::Result<Counts> {
        let store = open(path, !dry_run)?;
        let (plan, _) = dom_plan(&store, matcher)?;
        if !dry_run && !plan.is_empty() {
            for doomed in &plan {
                delete(&store, &doomed.table, &doomed.condition, &doomed.ids)?;
            }
            commit(&store)?;
            store.execute_batch("VACUUM")?;
        }
        Ok(plan.into_iter().map(|doomed| (doomed.table, doomed.count)).collect())
    };
    clean_all()
        .map_or_else(|error| (Counts::new(), vec![error_name(&error).to_owned()]), |rows| (rows, Vec::new()))
}

/// The ids of the storage buckets with a match, as the names of their folders.
pub fn matching_buckets(path: &Path, matcher: &Matcher) -> rusqlite::Result<Vec<String>> {
    let store = open(path, false)?;
    let mut statement = store.prepare("SELECT * FROM buckets")?;
    let id = statement.column_names().position(|name| name == "id").unwrap_or(0);
    let columns = statement.column_count();
    let mut found = Vec::new();
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let mut matched = false;
        for column in 0..columns {
            if let ValueRef::Text(text) = row.get_ref(column)? {
                matched |= matcher.text(std::str::from_utf8(text)?);
            }
        }
        if matched {
            found.push(match row.get_ref(id)? {
                ValueRef::Text(text) => String::from_utf8_lossy(text).into_owned(),
                ValueRef::Null => "None".to_owned(),
                other => number_text(other),
            });
        }
    }
    Ok(found)
}
