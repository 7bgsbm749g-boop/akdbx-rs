//! The built-in card processor list file and its signed records.
//!
//! The broker reads the list and writes a submission, and the check of a submission pull request applies the
//! same rules. `card_processors.json` holds the listed origins and the removals. A record that came from a
//! signed submission keeps its time and OpenSSH signature, so anyone can check it again later with
//! `ssh-keygen -Y verify`. The signed text names only the action, the origin and the time.

use crate::json::{self, Object, Value, has_only, json};
use crate::public_suffix::registrable_domain;
use crate::site_url::{UrlParts, canonical_origin};
use chrono::{DateTime, NaiveDateTime, TimeDelta, Utc};
use regex::Regex;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

pub const PATH: &str = "crates/akdbx/assets/card_processors.json";
pub const SUBMITTERS_PATH: &str = "crates/akdbx/assets/card_processor_submitters";
pub const NAMESPACE: &str = "akdbx-card-processor";
pub const MESSAGE_HEADER: &str = "akdbx card processor list v1";
pub const MAX_RECORDS: usize = 256;
/// A submission must reach the repository soon after the user approved it.
pub const MAX_AGE: TimeDelta = TimeDelta::days(30);
pub const CLOCK_SKEW: TimeDelta = TimeDelta::minutes(10);

const BUILT_IN: &str = include_str!("../assets/card_processors.json");

/// Why a list or a submission is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordError(pub &'static str);

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for RecordError {}

const MALFORMED: RecordError = RecordError("malformed card processor list");
const INVALID: RecordError = RecordError("invalid submission");

type Checked<T> = Result<T, RecordError>;

// ----- origins -----

/// The text when it is an exact HTTPS origin on a registrable domain: a lower-case DNS host that is no IP
/// address and no public suffix, without a path, a user name or the default port. Every processor list uses
/// this rule.
pub fn processor_origin(value: &str) -> Option<&str> {
    static HOST: LazyLock<Regex> = LazyLock::new(|| {
        let label = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
        Regex::new(&format!(r"\A{label}(\.{label})+\z")).expect("a fixed pattern")
    });
    let origin = canonical_origin(value).ok()?;
    (HOST.is_match(&origin.host) && registrable_domain(&origin.host).is_some()).then_some(value)
}

/// The exact HTTPS origin of a URL without a user name, else `None`. The host is in lower case.
pub fn https_origin(url: &str, limit: usize) -> Option<String> {
    if url.len() > limit || !url.bytes().all(|c| (33..127).contains(&c) && c != b'\\') {
        return None;
    }
    let parts = UrlParts::parse(url).ok()?;
    let (host, port) = (parts.hostname()?, parts.port().ok()?);
    if parts.scheme != "https" || parts.has_userinfo() || port == Some(0) {
        return None;
    }
    let host = if host.contains(':') { format!("[{host}]") } else { host };
    Some(match port {
        None | Some(443) => format!("https://{host}"),
        Some(port) => format!("https://{host}:{port}"),
    })
}

/// The registrable domain of an exact origin.
pub fn site_of(origin: &str) -> Option<String> {
    registrable_domain(&UrlParts::parse(origin).ok()?.hostname()?)
}

/// Whether the user's approved list covers an exact HTTPS origin.
///
/// One approval is for the processor's whole site: an approved origin covers every HTTPS origin of its
/// registrable domain on the default port. An approved origin with a port covers only itself.
pub fn approved_covers(origin: &str, approved: &[String]) -> bool {
    if approved.iter().any(|line| line == origin) {
        return true;
    }
    let default_site = |origin: &str| match UrlParts::parse(origin).ok()?.port() {
        Ok(None) => site_of(origin),
        _ => None,
    };
    let site = default_site(origin);
    site.is_some() && approved.iter().any(|line| default_site(line) == site)
}

/// The origins of the built-in list. It stays exact: an entry covers no other origin of its site.
pub static PROCESSOR_ORIGINS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let list = parse(BUILT_IN).expect("the embedded list is valid");
    list.origins.iter().map(|record| text(record, "origin").to_owned()).collect()
});

pub fn is_built_in(origin: &str) -> bool {
    PROCESSOR_ORIGINS.iter().any(|listed| listed == origin)
}

// ----- records -----

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Add,
    Remove,
}

impl Action {
    pub fn parse(name: &str) -> Option<Action> {
        [Action::Add, Action::Remove].into_iter().find(|action| action.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            Action::Add => "add",
            Action::Remove => "remove",
        }
    }

    /// The key of the time in a record.
    pub fn stamp(self) -> &'static str {
        match self {
            Action::Add => "added",
            Action::Remove => "removed",
        }
    }
}

/// The records of a list document, with their keys in the order of the document.
#[derive(Debug, Clone, PartialEq)]
pub struct List {
    pub origins: Vec<Object>,
    pub removed: Vec<Object>,
}

/// A text of a record; an absent one is empty.
fn text<'a>(record: &'a Object, key: &str) -> &'a str {
    record.get(key).and_then(Value::as_str).unwrap_or("")
}

fn find<'a>(records: &'a [Object], origin: &str) -> Option<&'a Object> {
    records.iter().find(|record| text(record, "origin") == origin)
}

fn is_time(value: &str) -> bool {
    static TIME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z").expect("a fixed pattern")
    });
    TIME.is_match(value)
}

fn is_signed(record: &Object, stamp: &str) -> bool {
    let signature = || {
        let body = text(record, "signature").strip_prefix("-----BEGIN SSH SIGNATURE-----\n")?;
        body.strip_suffix("\n-----END SSH SIGNATURE-----")
    };
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'\n');
    is_time(text(record, stamp))
        && signature().is_some_and(|body| (40..=4000).contains(&body.len()) && body.bytes().all(allowed))
}

/// The exact signed text: the action, the origin and the time, nothing else.
pub fn message(action: Action, origin: &str, when: &str) -> Checked<Vec<u8>> {
    if processor_origin(origin).is_none() || !is_time(when) {
        return Err(INVALID);
    }
    Ok(format!("{MESSAGE_HEADER}\n{}\n{origin}\n{when}\n", action.name()).into_bytes())
}

/// Read a list document. Anything malformed refuses the whole list.
pub fn parse(document: &str) -> Checked<List> {
    let read = || {
        let document: Value = serde_json::from_str(document).ok()?;
        let document = document.as_object()?;
        let version = document.get("version")?;
        // A reader that compares numbers by value also takes `true` for 1.
        if !has_only(document, &["version", "origins", "removed"])
            || version.as_f64() != Some(1.0) && version != &Value::Bool(true)
        {
            return None;
        }
        let records = |key: &str| {
            let records = document.get(key)?.as_array().filter(|records| records.len() <= MAX_RECORDS)?;
            records
                .iter()
                .map(|record| {
                    record.as_object().filter(|record| processor_origin(text(record, "origin")).is_some())
                })
                .collect::<Option<Vec<&Object>>>()
        };
        let mut list = List { origins: Vec::new(), removed: Vec::new() };
        for record in records("origins")? {
            let signed = has_only(record, &["origin", "added", "signature"]) && is_signed(record, "added");
            if record.len() != 1 && !signed || find(&list.origins, text(record, "origin")).is_some() {
                return None;
            }
            list.origins.push(record.clone());
        }
        for record in records("removed")? {
            let origin = text(record, "origin");
            let signed =
                has_only(record, &["origin", "removed", "signature"]) && is_signed(record, "removed");
            // A listed origin must be added after its removal.
            let late = find(&list.origins, origin)
                .is_some_and(|added| text(record, "removed") >= text(added, "added"));
            if !signed || late || find(&list.removed, origin).is_some() {
                return None;
            }
            list.removed.push(record.clone());
        }
        Some(list)
    };
    read().ok_or(MALFORMED)
}

impl List {
    /// The one canonical text of a list: sorted by origin, one record per line.
    pub fn dump(&self) -> String {
        let block = |name: &str, records: &[Object]| {
            let mut records: Vec<&Object> = records.iter().collect();
            records.sort_by_key(|record| text(record, "origin"));
            let lines: Vec<String> =
                records.into_iter().map(|record| format!("    {}", json::spaced(&json!(record)))).collect();
            if lines.is_empty() {
                format!("  \"{name}\": []")
            } else {
                format!("  \"{name}\": [\n{}\n  ]", lines.join(",\n"))
            }
        };
        let (origins, removed) = (block("origins", &self.origins), block("removed", &self.removed));
        format!("{{\n  \"version\": 1,\n{origins},\n{removed}\n}}\n")
    }
}

/// A list record in its fixed key order.
pub fn record(action: Action, origin: &str, when: &str, signature: &str) -> Object {
    Object::from_iter([
        ("origin".to_owned(), json!(origin)),
        (action.stamp().to_owned(), json!(when)),
        ("signature".to_owned(), json!(signature)),
    ])
}

/// The list after one signed submission. A submission that cannot apply is refused.
pub fn apply(document: &str, submission: &Object) -> Checked<String> {
    let List { mut origins, mut removed } = parse(document)?;
    let action = Action::parse(text(submission, "action")).ok_or(INVALID)?;
    let origin = text(submission, "origin");
    let (when, signature) = (text(submission, action.stamp()), text(submission, "signature"));
    message(action, origin, when)?;
    if submission.len() != 4 || !is_signed(submission, action.stamp()) {
        return Err(INVALID);
    }
    let listed = find(&origins, origin);
    match action {
        Action::Add => {
            if listed.is_some() {
                return Err(RecordError("this processor is already on the built-in list"));
            }
            if find(&removed, origin).is_some_and(|gone| when <= text(gone, "removed")) {
                return Err(RecordError("the submission is older than the removal of this processor"));
            }
            origins.push(record(action, origin, when, signature));
        }
        Action::Remove => {
            let listed = listed.ok_or(RecordError("this processor is not on the built-in list"))?;
            if when <= text(listed, "added") {
                return Err(RecordError("the removal is older than the addition of this processor"));
            }
            origins.retain(|record| text(record, "origin") != origin);
            removed.retain(|record| text(record, "origin") != origin);
            removed.push(record(action, origin, when, signature));
        }
    }
    let result = List { origins, removed }.dump();
    parse(&result)?;
    Ok(result)
}

/// The one signed submission that turns the base list into the head list.
pub fn change(base: &str, head: &str) -> Checked<Object> {
    let (before, after) = (parse(base)?, parse(head)?);
    let names = |list: &List| -> BTreeSet<String> {
        list.origins.iter().map(|record| text(record, "origin").to_owned()).collect()
    };
    let (old, new) = (names(&before), names(&after));
    let changed: Vec<&String> = old.symmetric_difference(&new).collect();
    let [origin] = changed[..] else {
        return Err(RecordError("a submission adds or removes exactly one processor"));
    };
    let (action, records, missing) = if new.contains(origin) {
        (Action::Add, &after.origins, "an added processor needs its signed record")
    } else {
        (Action::Remove, &after.removed, "a removed processor needs its signed removal record")
    };
    let found = find(records, origin).filter(|found| found.len() == 3).ok_or(RecordError(missing))?;
    let mut submission = Object::from_iter([("action".to_owned(), json!(action.name()))]);
    submission.extend(record(action, origin, text(found, action.stamp()), text(found, "signature")));
    if apply(base, &submission)? != head {
        return Err(RecordError(
            "the list file must change only by the one signed record, in the canonical format",
        ));
    }
    Ok(submission)
}

/// Check the signature of a text: allowed signers, text and signature in, the trusted signer out.
pub type Verify<'a> = &'a dyn Fn(&str, &[u8], &str) -> Checked<String>;

/// Every rule that a submission pull request must pass. The result is the submission and its signer.
pub fn check(
    base: &str,
    head: &str,
    submitters: &str,
    now: DateTime<Utc>,
    verify: Verify<'_>,
) -> Checked<(Object, String)> {
    let submission = change(base, head)?;
    let action = Action::parse(text(&submission, "action")).ok_or(INVALID)?;
    let stamp = text(&submission, action.stamp());
    let when = NaiveDateTime::parse_from_str(stamp, "%Y-%m-%dT%H:%M:%SZ").map_err(|_| INVALID)?.and_utc();
    if when > now + CLOCK_SKEW {
        return Err(RecordError("the submission time is in the future"));
    }
    if when < now - MAX_AGE {
        return Err(RecordError("the submission is older than 30 days; send it again"));
    }
    let data = message(action, text(&submission, "origin"), stamp)?;
    let signer = verify(submitters, &data, text(&submission, "signature"))?;
    Ok((submission, signer))
}

#[cfg(unix)]
pub use verification::ssh_verify;

#[cfg(unix)]
mod verification {
    use super::*;
    use crate::random;
    use std::fs::{self, DirBuilder};
    use std::io::{Read, Write};
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    const TIMEOUT: Duration = Duration::from_secs(30);
    const MAX_PRINCIPALS: usize = 8;

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> std::io::Result<Folder> {
            let path = std::env::temp_dir().join(format!("akdbx-processor-{}", random::hex(8)));
            DirBuilder::new().mode(0o700).create(&path)?;
            Ok(Folder(path))
        }

        fn file(&self, name: &str, content: &str) -> std::io::Result<PathBuf> {
            let path = self.0.join(name);
            fs::write(&path, content)?;
            Ok(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The output of a program that ends well within the time limit.
    fn run(command: &mut Command, input: &[u8]) -> std::io::Result<Option<String>> {
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
        // The input and the output are far smaller than a pipe holds, so nothing blocks here.
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(input);
        }
        let deadline = Instant::now() + TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                child.kill()?;
                child.wait()?;
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            thread::sleep(Duration::from_millis(5));
        };
        let mut output = Vec::new();
        if let Some(mut stdout) = child.stdout.take() {
            stdout.read_to_end(&mut output)?;
        }
        Ok(status.success().then(|| String::from_utf8_lossy(&output).into_owned()))
    }

    /// The principal whose trusted key made `signature` over `data`, as `ssh-keygen` finds it.
    pub fn ssh_verify(submitters: &str, data: &[u8], signature: &str) -> Checked<String> {
        let find = || -> std::io::Result<Option<String>> {
            let folder = Folder::new()?;
            let allowed = folder.file("allowed_signers", submitters)?;
            let signed = folder.file("signature", &format!("{signature}\n"))?;
            let mut command = Command::new("ssh-keygen");
            command.args(["-Y", "find-principals", "-s"]).arg(&signed).arg("-f").arg(&allowed);
            let found = run(&mut command, b"")?.unwrap_or_default();
            for principal in found.split_whitespace().take(MAX_PRINCIPALS) {
                let mut command = Command::new("ssh-keygen");
                command
                    .args(["-Y", "verify", "-f"])
                    .arg(&allowed)
                    .args(["-I", principal, "-n", NAMESPACE, "-s"]);
                if run(command.arg(&signed), data)?.is_some() {
                    return Ok(Some(principal.to_owned()));
                }
            }
            Ok(None)
        };
        match find() {
            Ok(Some(principal)) => Ok(principal),
            Ok(None) => Err(RecordError("the signature is not from a trusted submitter key")),
            Err(_) => Err(RecordError("the signature could not be checked with ssh-keygen")),
        }
    }
}

#[cfg(all(test, unix))]
mod tests;
