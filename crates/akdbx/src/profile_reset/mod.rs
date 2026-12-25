//! Remove every trace of a site, and of bot-check vendors, from a browser profile folder.
//!
//! A bot check (DataDome, a Cloudflare challenge, ...) remembers a browser that it once flagged through cookies,
//! storage and cached scripts, also under other sites that embed the vendor. A reset removes every such trace and
//! then proves it with a raw scan of every file (LevelDB stores record by record, live and deleted). The result
//! is clean only when that scan finds nothing.
//!
//! Two kinds of profile are handled:
//!   * The Chromium family (Chrome, Chromium, Helium, Edge, Brave): the user-data folder that holds `Default` and
//!     `Profile N` (or one such profile folder). Only the profile folders and the root files are walked: the
//!     other root folders hold shipped component lists that name vendor domains as rules.
//!   * Firefox: a profile folder (it holds `prefs.js` or `times.json`). Firefox keeps its disk cache outside the
//!     profile; that folder is an extra folder.
//!
//! The browser must be stopped. Matching ignores case, in Latin-1 and UTF-16LE. A site matches only at a domain
//! boundary (a reset of x.com never touches netflix.com); a vendor marker without a dot (`datadome`) matches
//! anywhere. Reports carry names, relative paths and counts only, never values.
//!
//! A reset removes what a site or its check vendor can read or that the browser sends to them: cookies, storage
//! of the site's own origins (also partitioned under other sites), caches, service workers, site content
//! settings, network state and history, and keys named for the site or vendor in the Local and Session Storage
//! of other origins. It keeps the user's own data and settings that no site can read (saved passwords, bookmarks,
//! downloads, autofill, session restore, browser settings, extensions) and every other origin's own databases.
//! Matches there are reported as `kept`, not as `left`, and a result can still be clean.

mod document;
mod in_use;
mod lz4;
mod matcher;
mod proof;
mod reset;
mod sqlite;
#[cfg(all(test, unix))]
mod tests;
mod walk;

pub use in_use::{InUse, profile_in_use};
pub use lz4::{mozlz4_compress, mozlz4_decompress};
pub use matcher::Matcher;

use crate::json::{self, Object, Value, json};
use crate::leveldb_raw::LevelDbError;
use crate::text;
use regex::Regex;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

/// The names that a check vendor leaves in a browser.
pub const VENDOR_PATTERNS: [(&str, &[&str]); 14] = [
    ("datadome", &["captcha-delivery.com", "datadome.co", "datado.me", "datadome"]),
    ("cloudflare", &["challenges.cloudflare.com"]),
    ("turnstile", &["challenges.cloudflare.com"]),
    ("human", &["perimeterx", "px-cdn.net", "px-cloud.net", "px-captcha", "_pxhd", "_pxvid"]),
    ("akamai", &["_abck", "bm_sz", "ak_bmsc"]),
    ("kasada", &["kpsdk"]),
    ("arkose", &["arkoselabs.com", "funcaptcha.com", "arkoselabs"]),
    ("recaptcha", &["recaptcha.net", "recaptcha"]),
    ("hcaptcha", &["hcaptcha.com"]),
    ("imperva", &["incap_ses", "visid_incap", "reese84"]),
    ("aws_waf", &["aws-waf-token"]),
    // Fastly's image challenge and a site's own check leave nothing outside the site's own data, which the site
    // pattern already removes.
    ("fastly", &[]),
    ("site_own", &[]),
    ("other", &[]),
];
pub const DEFAULT_VENDORS: [&str; 2] = ["datadome", "cloudflare"];

#[derive(Debug)]
pub enum ResetError {
    /// An option that cannot be used. The text is for the user.
    Invalid(String),
    /// A folder or file could not be read or changed. Nothing is proven.
    Io { path: PathBuf, error: io::Error },
    /// A store is too damaged to read. Nothing is proven.
    Damaged,
}

impl fmt::Display for ResetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResetError::Invalid(message) => f.write_str(message),
            ResetError::Io { path, error } => {
                write!(f, "{}: {error}: {}", os_error_name(error), path.display())
            }
            ResetError::Damaged => f.write_str("a browser store is damaged"),
        }
    }
}

impl std::error::Error for ResetError {}

/// Add the path to a system error.
trait At<T> {
    fn at(self, path: &Path) -> Result<T, ResetError>;
}

impl<T> At<T> for io::Result<T> {
    fn at(self, path: &Path) -> Result<T, ResetError> {
        self.map_err(|error| ResetError::Io { path: path.to_owned(), error })
    }
}

/// The kind of a system error as a short name for the report.
pub fn os_error_name(error: &io::Error) -> &'static str {
    use io::ErrorKind;
    match error.kind() {
        ErrorKind::PermissionDenied => "PermissionError",
        ErrorKind::NotFound => "FileNotFoundError",
        ErrorKind::AlreadyExists => "FileExistsError",
        ErrorKind::NotADirectory => "NotADirectoryError",
        ErrorKind::IsADirectory => "IsADirectoryError",
        ErrorKind::WouldBlock => "BlockingIOError",
        ErrorKind::BrokenPipe => "BrokenPipeError",
        ErrorKind::Interrupted => "InterruptedError",
        ErrorKind::TimedOut => "TimeoutError",
        _ => "OSError",
    }
}

/// The name of a store error for the report. A damaged table ends the whole run.
fn store_error_name(error: LevelDbError) -> Result<&'static str, ResetError> {
    match error {
        LevelDbError::Refused(_) => Ok("LevelDBError"),
        LevelDbError::Io(error) => Ok(os_error_name(&error)),
        LevelDbError::CutShort => Err(ResetError::Damaged),
    }
}

/// A text between quotes, with escapes for what a terminal would not show.
fn quoted(value: &str) -> String {
    let quote = if value.contains('\'') && !value.contains('"') { '"' } else { '\'' };
    let mut output = String::from(quote);
    for c in value.chars() {
        let hidden =
            text::is_other(c) || c != ' ' && text::is_space(c) || matches!(c, '\u{2028}' | '\u{2029}');
        match c {
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            c if c == quote => output.extend(['\\', c]),
            c if hidden => output.push_str(&match u32::from(c) {
                code @ ..0x100 => format!("\\x{code:02x}"),
                code @ ..0x10000 => format!("\\u{code:04x}"),
                code => format!("\\U{code:08x}"),
            }),
            c => output.push(c),
        }
    }
    output.push(quote);
    output
}

fn quoted_list<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    format!("[{}]", values.into_iter().map(quoted).collect::<Vec<_>>().join(", "))
}

/// Lower-case patterns for the sites (registrable domains) and the vendors' markers. Without vendors, the
/// default ones count.
pub fn site_patterns(sites: &[String], vendors: Option<&[String]>) -> Result<Vec<String>, ResetError> {
    let invalid = |message| Err(ResetError::Invalid(message));
    let default = DEFAULT_VENDORS.map(str::to_owned);
    let vendors = vendors.unwrap_or(&default);
    let markers = |vendor: &String| VENDOR_PATTERNS.iter().find(|(name, _)| name == vendor);
    if let Some(unknown) = vendors.iter().find(|vendor| markers(vendor).is_none()) {
        let known = quoted_list(VENDOR_PATTERNS.map(|(name, _)| name));
        return invalid(format!("unknown vendor {}; use one of {known}", quoted(unknown)));
    }
    let mut patterns = Vec::new();
    for site in sites {
        let site = text::strip(site).to_lowercase();
        let site = site.trim_matches('.');
        let plain =
            |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-';
        if !site.contains('.') || site.len() < 4 || !site.bytes().all(plain) {
            return invalid(format!(
                "site must be a registrable domain such as example.com, not {}",
                quoted(site)
            ));
        }
        patterns.push(site.to_owned());
    }
    for (_, markers) in vendors.iter().filter_map(markers) {
        patterns.extend(markers.iter().map(|&marker| marker.to_owned()));
    }
    if patterns.is_empty() {
        return invalid("nothing to remove: give a site or a vendor".into());
    }
    patterns.sort();
    patterns.dedup();
    Ok(patterns)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Browser {
    Chromium,
    Firefox,
}

impl Browser {
    pub fn name(self) -> &'static str {
        match self {
            Browser::Chromium => "chromium",
            Browser::Firefox => "firefox",
        }
    }
}

fn name_of(path: &Path) -> String {
    path.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

fn is_profile_name(name: &str) -> bool {
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A(?:Default|Profile \d+|Guest Profile|System Profile)\n?\z").expect("a valid pattern")
    });
    NAME.is_match(name)
}

/// The profile folders (Default, Profile N, ...) of a Chromium user-data folder.
fn chromium_profiles(profile: &Path) -> Result<Vec<PathBuf>, ResetError> {
    let mut found = Vec::new();
    for item in fs::read_dir(profile).at(profile)? {
        let path = item.at(profile)?.path();
        if is_profile_name(&name_of(&path)) && path.is_dir() {
            found.push(path);
        }
    }
    found.sort();
    Ok(found)
}

fn detect_browser(profile: &Path) -> Result<Browser, ResetError> {
    let has = |name: &str| profile.join(name).is_file();
    if has("prefs.js") || has("times.json") {
        Ok(Browser::Firefox)
    } else if has("Local State") || has("Preferences") || !chromium_profiles(profile)?.is_empty() {
        Ok(Browser::Chromium)
    } else {
        Err(ResetError::Invalid(format!(
            "{} is not a Chromium user-data folder or a Firefox profile folder",
            profile.display()
        )))
    }
}

/// The Chromium profile folders to reset: exactly one, never another one by surprise. `None` stands for the
/// whole folder.
fn choose_folders(
    profile: &Path,
    browser: Browser,
    wanted: Option<&str>,
) -> Result<Option<PathBuf>, ResetError> {
    let invalid = |message| Err(ResetError::Invalid(message));
    let wanted = wanted.filter(|name| !name.is_empty());
    if browser == Browser::Firefox {
        return if wanted.is_some() {
            invalid("--profile-directory is only for a Chromium user-data folder".into())
        } else {
            Ok(None)
        };
    }
    let mut profiles = chromium_profiles(profile)?;
    let names: Vec<String> = profiles.iter().map(|path| name_of(path)).collect();
    let names = quoted_list(names.iter().map(String::as_str));
    match wanted {
        // One profile folder itself (it holds Preferences).
        None if profiles.is_empty() => Ok(None),
        None if profiles.len() > 1 => invalid(format!(
            "this user-data folder holds several profiles {names}: name the one the attempt used with \
             --profile-directory, so the others are not changed"
        )),
        None => Ok(profiles.pop()),
        Some(_) if profiles.is_empty() => invalid(format!("{} holds no profile folders", profile.display())),
        Some(name) => {
            let chosen = profile.join(name);
            if profiles.contains(&chosen) {
                Ok(Some(chosen))
            } else {
                invalid(format!("no profile folder {}; this user-data folder holds {names}", quoted(name)))
            }
        }
    }
}

/// The real absolute path, also when its last parts do not exist. `~` stands for the home folder.
fn real_path(path: &Path) -> Result<PathBuf, ResetError> {
    fn resolve(path: &Path) -> PathBuf {
        match (path.canonicalize(), path.parent(), path.file_name()) {
            (Ok(real), ..) => real,
            (Err(_), Some(parent), Some(name)) => resolve(parent).join(name),
            _ => path.to_owned(),
        }
    }
    let home = std::env::home_dir();
    let path = match (path.strip_prefix("~"), home) {
        (Ok(rest), Some(home)) => home.join(rest),
        _ => path.to_owned(),
    };
    let path = if path.as_os_str().is_empty() { PathBuf::from(".") } else { path };
    Ok(resolve(&std::path::absolute(&path).at(&path)?))
}

/// Where the lines of a report go.
pub type Emit<'a> = &'a mut dyn FnMut(&Value);

/// Print one line of a report at once.
pub fn print_json_line(record: &Value) {
    // The work goes on when nobody reads the report.
    let mut output = io::stdout().lock();
    let _ = writeln!(output, "{}", json::spaced(record)).and_then(|()| output.flush());
}

/// What to remove, and from where.
#[derive(Debug, Clone, Default)]
pub struct ResetOptions {
    pub sites: Vec<String>,
    /// `None` stands for the default vendors; an empty list for the sites only.
    pub vendors: Option<Vec<String>>,
    /// More cache folders, such as Firefox's outside the profile.
    pub extra_folders: Vec<PathBuf>,
    /// The profile folder of a Chromium user-data folder with several of them.
    pub profile_directory: Option<String>,
    pub dry_run: bool,
    /// Go on when it cannot be checked whether a browser has the profile open.
    pub force_unlocked: bool,
}

/// The result of a reset or a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub ok: bool,
    /// True only when the scan found nothing outside kept data, and this was not a dry run.
    pub clean: bool,
    pub left: usize,
    pub kept: usize,
    pub patterns: Vec<String>,
    pub browser: Browser,
    /// The number of changes.
    pub steps: usize,
    /// Why nothing was done.
    pub error: Option<String>,
}

impl Report {
    pub fn json(&self) -> Object {
        let mut object = Object::new();
        for (key, value) in [
            ("ok", json!(self.ok)),
            ("clean", json!(self.clean)),
            ("left", json!(self.left)),
            ("kept", json!(self.kept)),
            ("patterns", json!(self.patterns)),
            ("browser", json!(self.browser.name())),
            ("steps", json!(self.steps)),
        ] {
            object.insert(key.into(), value);
        }
        if let Some(error) = &self.error {
            object.insert("error".into(), json!(error));
        }
        object
    }
}

fn prepare<'a>(
    profile: &Path,
    options: &ResetOptions,
    dry_run: bool,
    emit: Emit<'a>,
) -> Result<reset::Reset<'a>, ResetError> {
    let profile = real_path(profile)?;
    if !profile.is_dir() {
        return Err(ResetError::Invalid(format!("{} is not a folder", profile.display())));
    }
    let matcher = Arc::new(Matcher::new(site_patterns(&options.sites, options.vendors.as_deref())?));
    let browser = detect_browser(&profile)?;
    let extras: Vec<PathBuf> =
        options.extra_folders.iter().map(|folder| real_path(folder)).collect::<Result<_, _>>()?;
    if extras.iter().any(|folder| profile.starts_with(folder)) {
        return Err(ResetError::Invalid("an extra folder must not hold the profile".into()));
    }
    let chosen = choose_folders(&profile, browser, options.profile_directory.as_deref())?;
    Ok(reset::Reset::new(walk::Scope { profile, browser, chosen }, matcher, dry_run, extras, emit))
}

/// Only the proof: report what still matches and change nothing. The result is clean when nothing does.
pub fn scan_profile(profile: &Path, options: &ResetOptions, emit: Emit<'_>) -> Result<Report, ResetError> {
    let mut run = prepare(profile, options, true, emit)?;
    run.say(json!({
        "profile": run.scope.profile.to_string_lossy(), "browser": run.scope.browser.name(),
        "patterns": run.matcher.patterns(), "scan_only": true,
    }));
    run.finish(false)
}

/// The folder whose lock and process show a running browser: for a Chromium profile folder, the user-data folder
/// above it.
pub fn profile_lock_owner(profile: &Path) -> &Path {
    match profile.parent() {
        Some(parent)
            if profile.join("Preferences").is_file()
                && !profile.join("Local State").is_file()
                && parent.join("Local State").is_file() =>
        {
            parent
        }
        _ => profile,
    }
}

/// Remove every trace of the sites and vendors from the profile of a stopped browser, then prove it.
///
/// A profile that a running browser holds is refused; one whose lock cannot be checked is refused unless
/// `force_unlocked` is set.
pub fn reset_profile(profile: &Path, options: &ResetOptions, emit: Emit<'_>) -> Result<Report, ResetError> {
    reset_with(profile, options, emit, |from, to| fs::rename(from, to))
}

fn reset_with(
    profile: &Path,
    options: &ResetOptions,
    emit: Emit<'_>,
    rename: fn(&Path, &Path) -> io::Result<()>,
) -> Result<Report, ResetError> {
    let mut run = prepare(profile, options, options.dry_run, emit)?;
    run.rename = rename;
    let owner = profile_lock_owner(&run.scope.profile);
    let in_use = profile_in_use(owner)
        .or_else(|| if owner == run.scope.profile { None } else { profile_in_use(&run.scope.profile) })
        .filter(|found| found.certain || !options.force_unlocked);
    if let Some(InUse { certain, reason }) = in_use {
        let advice = if certain {
            "; stop the browser first"
        } else {
            "; stop the browser, or force if it is stopped"
        };
        let error = reason + advice;
        run.say(json!({"ok": false, "error": error}));
        return Ok(Report {
            ok: false,
            clean: false,
            left: 0,
            kept: 0,
            patterns: run.matcher.patterns().to_vec(),
            browser: run.scope.browser,
            steps: 0,
            error: Some(error),
        });
    }
    let mut start = json!({
        "profile": run.scope.profile.to_string_lossy(), "browser": run.scope.browser.name(),
        "patterns": run.matcher.patterns(), "dry_run": options.dry_run,
    });
    if let Some(chosen) = &run.scope.chosen {
        start["profile_directory"] = json!(name_of(chosen));
    }
    run.say(start);
    run.remove_traces()?;
    run.finish(options.dry_run)
}
