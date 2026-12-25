//! Write one stored secret into a sink that the operator defined ahead of time.
//!
//! A sink is a `KEY=VALUE` environment file with a fixed path, key, owner, group, mode and an optional fixed
//! restart command. Callers choose only a sink name; they never choose a path, key, owner or command. Writes keep
//! every other line and replace the file atomically (temporary file, fsync, rename, fsync of the folder).
//!
//! The same code runs in two places:
//!
//! * inside the broker, for a `"writer": "direct"` sink that the broker's own account owns;
//! * as a root-owned, socket-activated helper for a `"writer": "root-helper"` sink that belongs to another
//!   account. It runs from a systemd socket with `Accept=yes`, reads only the root-owned configuration at
//!   [`HELPER_CONFIG`] and accepts only the broker UIDs that this file lists.
//!
//! On Windows a helper of the desktop user writes every sink, and the broker sends it the value over a named pipe.
//!
//! No error, reply or log line contains the value.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{Host, load_config, main, serve_connection};
pub mod windows;

use crate::json::{self, Object, Value, json};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;
use zeroize::Zeroizing;

pub const PROTOCOL: u64 = 1;
/// The first word of the command line that runs the helper of the desktop user on Windows.
pub const COMMAND: &str = "windows-sink-helper";
pub const HELPER_CONFIG: &str = "/etc/akdbx/secret-sinks.json";
pub const MAX_CONFIG: usize = 64 * 1024;
pub const MAX_FILE: usize = 1024 * 1024;
const MAX_SINKS: usize = 32;
pub const MAX_VALUE: usize = 4096;

/// A refusal with a fixed text that never has the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkError(pub Cow<'static, str>);

impl fmt::Display for SinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SinkError {}

/// Every refusal of this module as a constant, and all of their texts. The broker repeats only these texts from
/// a helper's reply.
macro_rules! refusals {
    ($($name:ident = $text:literal;)*) => {
        // The helper of Windows needs only a part of them.
        #[cfg_attr(windows, allow(dead_code))]
        pub(crate) mod refusal {
            use super::{Cow, SinkError};
            $(pub const $name: SinkError = SinkError(Cow::Borrowed($text));)*
        }
        pub const ERRORS: &[&str] = &[$($text),*];
    };
}

refusals! {
    RESTART = "invalid sink restart";
    NAME = "invalid sink name";
    DEFINITION = "invalid sink definition";
    ACL = "sink path has an untrusted or unreadable ACL";
    CONFIG_PATH = "sink configuration path must be absolute and normalized";
    CONFIG_FOLDER = "sink configuration directory is not trusted";
    CONFIG_UNAVAILABLE = "sink configuration unavailable";
    CONFIG_UNTRUSTED = "sink configuration is not trusted";
    CONFIG_SIZE = "sink configuration is too large";
    CONFIG_JSON = "sink configuration is not valid JSON";
    CONFIG_FORM = "unsupported sink configuration";
    HELPER_PATH = "invalid helper socket path";
    BROKER_UIDS = "invalid broker UID list";
    HELPER_NEEDED = "root-helper sinks need helper_socket";
    VALUE = "value cannot be written to an environment file unquoted; nothing written";
    FILE_TEXT = "sink file is not UTF-8 text; not changed";
    FILE_QUOTES = "sink file has quotes, backslashes or unsupported characters; not changed";
    FILE_KEY_TWICE = "sink file sets the key more than once; not changed";
    FILE_LINES = "sink file has lines other than comments and single NAME=value assignments; not changed";
    FILE_EXPORT = "sink file exports the key; use a plain KEY= line; not changed";
    ACCOUNT_MISSING = "sink owner or group does not exist";
    FOLDER_OWNER = "sink directory path is not owned by the sink owner or root, or others can write it";
    FOLDER = "sink directory unavailable or not a plain directory path";
    DIRECT_OWNER = "direct sinks must belong to the broker account";
    BUSY = "sink busy with another delivery; nothing written";
    FILE_KIND = "sink file is not a regular file";
    FILE_OWNER = "sink file is not a single-link regular file of the sink owner";
    FILE_WRITABLE = "sink file is writable by group or others; not trusted";
    FILE_SIZE = "sink file would be too large; not changed";
    FILE_CHANGED = "sink file changed during the write; not changed";
    WRITE = "sink write failed; check the sink file";
    RESTART_USER = "restart user does not exist";
    RESTART_ROOT = "root-helper restart commands cannot run as root";
    RESTART_OTHER = "restart user must be the broker account for direct sinks";
    REQUEST_SIZE = "request too large";
    REQUEST_REST = "unexpected request data";
    CALLER = "caller is not an allowed broker";
    REQUEST = "invalid request";
    UNKNOWN = "unknown sink";
    FIELD = "field does not match the sink";
    DIGEST = "sink definition changed since the broker started; restart the broker";
}

type Result<T> = std::result::Result<T, SinkError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Writer {
    /// The broker writes the file itself.
    Direct,
    /// The helper of root writes the file.
    RootHelper,
    /// Windows: the helper of the desktop user writes the file.
    WindowsPipe,
}

impl Writer {
    fn name(self) -> &'static str {
        match self {
            Writer::Direct => "direct",
            Writer::RootHelper => "root-helper",
            Writer::WindowsPipe => "windows-pipe",
        }
    }
}

/// The fixed command that makes a service read its new value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restart {
    pub argv: Vec<String>,
    pub user: Option<String>,
    pub env: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sink {
    pub name: String,
    pub writer: Writer,
    pub field: String,
    pub entry_origin: String,
    pub path: String,
    pub key: String,
    pub owner: String,
    pub group: String,
    pub mode: u32,
    pub restart: Option<Restart>,
}

/// The operator's sink file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub sinks: Vec<Sink>,
    /// The socket of the helper; on Windows its pipe.
    pub helper_socket: Option<PathBuf>,
    pub broker_uids: BTreeSet<u32>,
}

impl Config {
    pub fn sink(&self, name: &str) -> Option<&Sink> {
        self.sinks.iter().find(|sink| sink.name == name)
    }
}

/// True when the text has 1 to `longest` bytes, begins with a byte of `first` and has only bytes of `rest`.
fn is_word(text: &str, longest: usize, first: fn(u8) -> bool, rest: fn(u8) -> bool) -> bool {
    text.len() <= longest && text.bytes().next().is_some_and(first) && text.bytes().skip(1).all(rest)
}

pub fn valid_sink_name(name: &str) -> bool {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    is_word(name, 64, plain, |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && name.bytes().last().is_some_and(plain)
}

/// A custom field name that a capture may write: not a standard, OTP, KP2A or akdbx field.
pub fn valid_field(name: &str) -> bool {
    let folded = name.to_ascii_lowercase();
    is_word(name, 64, |byte| byte.is_ascii_alphabetic(), |byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !["title", "username", "password", "url", "notes", "otp"].contains(&folded.as_str())
        && !["akdbx", "kp2a_url", "totp"].iter().any(|prefix| folded.starts_with(prefix))
}

fn valid_env_key(key: &str) -> bool {
    let first = |byte: u8| byte.is_ascii_alphabetic() || byte == b'_';
    is_word(key, 128, first, |byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn valid_account(name: &str) -> bool {
    let first = |byte: u8| byte.is_ascii_lowercase() || byte == b'_';
    is_word(name, 32, first, |byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
    })
}

fn valid_origin(origin: &str) -> bool {
    let Some(address) = origin.strip_prefix("https://") else { return false };
    let (host, port) = address.split_once(':').map_or((address, None), |(host, port)| (host, Some(port)));
    (1..=253).contains(&host.len())
        && host
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-')
        && port.is_none_or(|port| {
            is_word(port, 5, |byte| (b'1'..=b'9').contains(&byte), |byte| byte.is_ascii_digit())
        })
}

/// Values are written unquoted. Allow only characters that systemd `EnvironmentFile`, POSIX shells and common
/// dotenv parsers all read literally. No `~`, because shells expand it.
pub fn valid_value(value: &str) -> bool {
    (1..=MAX_VALUE).contains(&value.len())
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._+/=:@%,^-".contains(&byte))
}

pub fn check_value(value: &str) -> Result<()> {
    if valid_value(value) { Ok(()) } else { Err(refusal::VALUE) }
}

/// True for an absolute path that is its own normal form and names something below the root folder.
fn is_absolute(path: &str) -> bool {
    path.chars().count() <= 4096
        && !path.contains('\0')
        && path
            .strip_prefix('/')
            .is_some_and(|rest| rest.split('/').all(|part| !part.is_empty() && part != "." && part != ".."))
}

fn text<'a>(object: &'a Object, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}

/// A text of 1 to 1024 characters without NUL.
fn argument(value: &Value) -> Option<String> {
    let value = value.as_str()?;
    (1..=1024).contains(&value.chars().count()).then_some(())?;
    (!value.contains('\0')).then(|| value.to_owned())
}

fn read_restart(value: &Object) -> Option<Restart> {
    if value.keys().any(|key| !matches!(key.as_str(), "user" | "argv" | "env")) {
        return None;
    }
    let argv = value.get("argv")?.as_array().filter(|argv| (1..=32).contains(&argv.len()))?;
    let argv: Vec<String> = argv.iter().map(argument).collect::<Option<_>>()?;
    // No `=` in the executable: /usr/bin/env would read it as an assignment.
    if !is_absolute(&argv[0]) || argv[0].contains('=') {
        return None;
    }
    let user = match value.get("user") {
        None | Some(Value::Null) => None,
        Some(user) => Some(user.as_str().filter(|user| valid_account(user))?.to_owned()),
    };
    let variable = |(key, value): (&String, &Value)| {
        let value = value.as_str().filter(|value| value.chars().count() <= 1024)?;
        let plain = !value.contains(['\0', '\n']) && valid_env_key(key) && key != "PATH";
        plain.then(|| (key.clone(), value.to_owned()))
    };
    let env = match value.get("env") {
        None => Vec::new(),
        Some(env) => {
            env.as_object().filter(|env| env.len() <= 16)?.iter().map(variable).collect::<Option<_>>()?
        }
    };
    Some(Restart { argv, user, env })
}

/// The permissions of the sink file: the owner can read and write, and nobody else can write.
fn read_mode(value: &Value) -> Option<u32> {
    let digits = value.as_str()?.strip_prefix('0').filter(|digits| digits.len() == 3)?;
    let octal = digits.bytes().all(|byte| (b'0'..=b'7').contains(&byte));
    let mode = octal.then(|| u32::from_str_radix(digits, 8).ok())??;
    (mode & 0o022 == 0 && mode & 0o600 == 0o600).then_some(mode)
}

fn read_sink(name: &str, value: &Object) -> Option<(Sink, Value)> {
    const REQUIRED: [&str; 8] = ["writer", "field", "entry_origin", "path", "key", "owner", "group", "mode"];
    if value.keys().any(|key| key != "restart" && !REQUIRED.contains(&key.as_str())) {
        return None;
    }
    let get = |key, valid: fn(&str) -> bool| text(value, key).filter(|text| valid(text)).map(str::to_owned);
    let sink = Sink {
        name: name.to_owned(),
        writer: match text(value, "writer")? {
            "direct" => Writer::Direct,
            "root-helper" => Writer::RootHelper,
            _ => return None,
        },
        field: get("field", valid_field)?,
        entry_origin: get("entry_origin", valid_origin)?,
        path: get("path", is_absolute)?,
        key: get("key", valid_env_key)?,
        owner: get("owner", valid_account)?,
        group: get("group", valid_account)?,
        mode: read_mode(value.get("mode")?)?,
        restart: None,
    };
    Some((sink, value.get("restart").cloned().unwrap_or(Value::Null)))
}

/// Check one definition of the operator's sink file.
pub fn validate_sink(name: &str, value: &Value) -> Result<Sink> {
    if !valid_sink_name(name) {
        return Err(refusal::NAME);
    }
    let (mut sink, restart) =
        value.as_object().and_then(|value| read_sink(name, value)).ok_or(refusal::DEFINITION)?;
    if !restart.is_null() {
        let restart = restart.as_object().and_then(read_restart).ok_or(refusal::RESTART)?;
        sink.restart = Some(restart);
    }
    Ok(sink)
}

/// Bind a helper request to the exact definition that the broker authorized.
pub fn sink_digest(sink: &Sink) -> String {
    let digest = |definition: &Value| crate::versions::hex(&Sha256::digest(json::spaced_sorted(definition)));
    if sink.writer == Writer::WindowsPipe {
        // Such a sink has no owner, mode or restart.
        return digest(&json!({
            "name": sink.name, "writer": sink.writer.name(), "field": sink.field, "entry_origin": sink.entry_origin,
            "path": sink.path, "key": sink.key,
        }));
    }
    let restart = sink.restart.as_ref().map(|restart| {
        let env: Object = restart.env.iter().map(|(key, value)| (key.clone(), json!(value))).collect();
        json!({"argv": restart.argv, "user": restart.user, "env": env})
    });
    let definition = json!({
        "name": sink.name, "writer": sink.writer.name(), "field": sink.field, "entry_origin": sink.entry_origin,
        "path": sink.path, "key": sink.key, "owner": sink.owner, "group": sink.group, "mode": sink.mode,
        "restart": restart,
    });
    digest(&definition)
}

/// Read the operator's sink file: `{"version": 1, "sinks": {NAME: {...}}, ...}`.
pub fn parse_config(data: &[u8]) -> Result<Config> {
    let raw: Value = serde_json::from_slice(data).map_err(|_| refusal::CONFIG_JSON)?;
    let known = ["version", "sinks", "helper_socket", "broker_uids"];
    let raw = raw
        .as_object()
        .filter(|raw| raw.keys().all(|key| known.contains(&key.as_str())))
        .filter(|raw| {
            // Any spelling of the number one.
            raw.get("version").is_some_and(|version| {
                version.as_f64().map_or(version == &Value::Bool(true), |version| version == 1.0)
            })
        })
        .ok_or(refusal::CONFIG_FORM)?;
    let definitions = raw
        .get("sinks")
        .and_then(Value::as_object)
        .filter(|sinks| sinks.len() <= MAX_SINKS)
        .ok_or(refusal::CONFIG_FORM)?;
    let helper_socket = match raw.get("helper_socket") {
        None | Some(Value::Null) => None,
        Some(path) => {
            let path = path.as_str().filter(|path| is_absolute(path)).ok_or(refusal::HELPER_PATH)?;
            Some(PathBuf::from(path))
        }
    };
    let uid = |uid: &Value| uid.as_u64().filter(|uid| (1..1 << 31).contains(uid)).map(|uid| uid as u32);
    let broker_uids = match raw.get("broker_uids") {
        None => BTreeSet::new(),
        Some(uids) => uids
            .as_array()
            .and_then(|uids| uids.iter().map(uid).collect::<Option<_>>())
            .ok_or(refusal::BROKER_UIDS)?,
    };
    let sinks: Vec<Sink> =
        definitions.iter().map(|(name, value)| validate_sink(name, value)).collect::<Result<_>>()?;
    if helper_socket.is_none() && sinks.iter().any(|sink| sink.writer == Writer::RootHelper) {
        return Err(refusal::HELPER_NEEDED);
    }
    Ok(Config { sinks, helper_socket, broker_uids })
}

/// Set exactly one `KEY=VALUE` line and keep every other line byte for byte.
pub fn render(existing: &[u8], key: &str, value: &str) -> Result<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(existing).map_err(|_| refusal::FILE_TEXT)?;
    // Line-wise editing is only safe when every assignment is one physical line. Quotes and backslashes (also in
    // comments) can join lines for some parsers, so a file that has any of them is refused, not parsed.
    if text.contains(['\0', '\r', '"', '\'', '\\']) {
        return Err(refusal::FILE_QUOTES);
    }
    // Split at LF only: other Unicode separators are part of a line for the programs that read these files.
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let pattern = |pattern: &str| Regex::new(pattern).expect("a valid pattern");
    let sets_key = pattern(&format!(r"\A[ \t]*(?:export[ \t]+)?{}[ \t]*=", regex::escape(key)));
    let mut found = lines.iter().enumerate().filter(|(_, line)| sets_key.is_match(line)).map(|(at, _)| at);
    let (at, other) = (found.next(), found.next());
    if other.is_some() {
        return Err(refusal::FILE_KEY_TWICE);
    }
    // Only blank lines, comments and single `NAME=word` assignments: anything else (commands, here-documents,
    // `KEY=a OTHER=b`) could make a line that looks like the key mean something else.
    let plain = pattern(r"\A[ \t]*(?:#.*|(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*=[^ \t\n]*[ \t]*)?\n?\z");
    if !lines.iter().all(|line| plain.is_match(line)) {
        return Err(refusal::FILE_LINES);
    }
    let after_blanks = |line: &'_ str| line.len() - line.trim_start_matches([' ', '\t']).len();
    if at.is_some_and(|at| {
        let word = &lines[at][after_blanks(lines[at])..];
        word.strip_prefix("export").is_some_and(|rest| rest.starts_with([' ', '\t']))
    }) {
        // systemd does not read `export KEY=`, while shells need it kept. The program that reads the file is
        // unknown, so refuse instead of reporting a false success.
        return Err(refusal::FILE_EXPORT);
    }
    // Room for everything, so that no smaller copy with the value stays behind.
    let mut output = Zeroizing::new(Vec::with_capacity(existing.len() + key.len() + value.len() + 3));
    let assignment = [key, "=", value, "\n"];
    for (index, line) in lines.iter().enumerate() {
        if at == Some(index) {
            output.extend_from_slice(&line.as_bytes()[..after_blanks(line)]);
            assignment.iter().for_each(|part| output.extend_from_slice(part.as_bytes()));
        } else {
            output.extend_from_slice(line.as_bytes());
        }
    }
    if at.is_none() {
        if output.last().is_some_and(|last| *last != b'\n') {
            output.push(b'\n');
        }
        assignment.iter().for_each(|part| output.extend_from_slice(part.as_bytes()));
    }
    Ok(output)
}

#[cfg(all(test, unix))]
mod tests;
