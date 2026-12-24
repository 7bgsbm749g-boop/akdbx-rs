//! The browser's native messaging host for private authenticator imports. Secret content never enters the agent's
//! requests.
//!
//! Only on the broker's computer. The commands to build and to install are explicit; nothing here touches a
//! browser, its profile or the running broker without a call.
//!
//! On Linux and macOS the host sends one request to the Unix socket of the private pages, and checks the account of
//! the broker at the other end. On Windows it writes one message to the capture pipe of the broker, whose server must
//! run as this user in this desktop session.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::{
    InstallOptions, Places, capture, config_path, install_host, load_config, registration_matches,
};
#[cfg(windows)]
pub use windows::{
    CHROMIUM_BROWSERS, InstallOptions, Places, capture, config_path, install_host, load_config,
    uninstall_host,
};

use crate::json::{self, Object, Value, json};
use crate::site_url::UrlParts;
use crate::totp::query::query_pairs;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const MAX_NATIVE_MESSAGE: usize = 48 * 1024;
pub const HOST_NAME: &str = "org.akdbx.private_import";
pub const FIREFOX_ID: &str = "private-import@akdbx.org";
const NOT_CONFIRMED: &str = "private capture not confirmed; check status and the private import page";
/// The files of the browser extension.
const EXTENSION_FILES: [(&str, &[u8]); 7] = [
    ("manifest.json", include_bytes!("../../assets/browser_extension/manifest.json")),
    ("popup.css", include_bytes!("../../assets/browser_extension/popup.css")),
    ("popup.html", include_bytes!("../../assets/browser_extension/popup.html")),
    ("popup.js", include_bytes!("../../assets/browser_extension/popup.js")),
    ("jsQR.js", include_bytes!("../../assets/import_assets/jsQR.js")),
    ("jsQR.LICENSE", include_bytes!("../../assets/import_assets/jsQR.LICENSE")),
    ("VENDOR.txt", include_bytes!("../../assets/import_assets/VENDOR.txt")),
];

/// The answer when the private page has the import and waits for the user.
fn receipt() -> Value {
    json!({"ok": true, "state": "awaiting-private-confirmation"})
}

#[derive(Debug)]
pub enum ImportError {
    /// A registration option that conflicts or is missing. Its text is safe to show.
    Install(String),
    Refused(String),
    Io(io::Error),
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImportError::Install(message) | ImportError::Refused(message) => f.write_str(message),
            ImportError::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ImportError {}

impl From<io::Error> for ImportError {
    fn from(error: io::Error) -> Self {
        ImportError::Io(error)
    }
}

type Result<T> = std::result::Result<T, ImportError>;

fn refuse<T>(message: impl Into<String>) -> Result<T> {
    Err(ImportError::Refused(message.into()))
}

/// A refusal that nobody reads.
fn invalid() -> ImportError {
    ImportError::Refused("invalid capture".into())
}

/// The formats of the extension. Every Chromium browser uses the same one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Browser {
    Chromium,
    Firefox,
}

/// What an administrator's trust file fixes for an isolated setup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trusted {
    /// The account of the broker.
    #[cfg(not(windows))]
    pub broker_uid: u32,
    #[cfg(windows)]
    pub broker_sid: String,
    pub origin: Option<String>,
    pub capture_socket: Option<PathBuf>,
}

/// The saved registration of a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub extension_id: String,
    pub origin: String,
    pub socket: String,
}

impl Config {
    fn json(&self) -> Value {
        json!({"extension_id": self.extension_id, "origin": self.origin, "socket": self.socket})
    }

    fn parse(data: &[u8]) -> Result<Config> {
        let mut object: Object = serde_json::from_slice(data).map_err(|_| invalid())?;
        if object.len() != 3 {
            return Err(invalid());
        }
        let mut text = |key: &str| match object.shift_remove(key) {
            Some(Value::String(text)) => Ok(text),
            _ => Err(invalid()),
        };
        let config =
            Config { extension_id: text("extension_id")?, origin: text("origin")?, socket: text("socket")? };
        if config.extension_id != FIREFOX_ID && !is_chromium_id(&config.extension_id) {
            return Err(invalid());
        }
        Ok(config)
    }

    /// The origin and the capture socket to use. In an isolated setup the administrator's socket counts (and the
    /// origin, if there is one); a registration's own socket does not.
    fn endpoint(&self, trusted: Option<&Trusted>) -> (String, PathBuf) {
        match trusted.and_then(|trusted| Some((trusted, trusted.capture_socket.clone()?))) {
            None => (self.origin.clone(), PathBuf::from(&self.socket)),
            Some((trusted, socket)) => {
                let origin = trusted.origin.clone().filter(|origin| !origin.is_empty());
                (origin.unwrap_or_else(|| self.origin.clone()), socket)
            }
        }
    }

    /// True when this saved registration already serves another one: the same, or in an isolated setup one for the
    /// same extension that reaches the same broker and origin.
    fn serves(&self, other: &Config, trusted: Option<&Trusted>) -> bool {
        let is_isolated =
            trusted.is_some_and(|trusted| trusted.origin.is_some() || trusted.capture_socket.is_some());
        self == other
            || self.extension_id == other.extension_id
                && is_isolated
                && self.endpoint(trusted) == other.endpoint(trusted)
    }
}

fn is_chromium_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte))
}

/// Host and port of an HTTPS origin without a path, query or user name.
fn origin_identity(origin: &str) -> Option<(String, u16)> {
    let parts = UrlParts::parse(origin).ok()?;
    let port = parts.port().ok()?.unwrap_or(443);
    let is_origin = parts.scheme == "https"
        && !parts.has_userinfo()
        && matches!(parts.path.as_str(), "" | "/")
        && parts.query.is_empty()
        && parts.fragment.is_empty();
    parts.hostname().filter(|_| is_origin).map(|host| (host.to_lowercase(), port))
}

fn is_same_origin(first: &str, second: &str) -> bool {
    let first = origin_identity(first);
    first.is_some() && first == origin_identity(second)
}

/// Check that a link of the broker is on the expected origin, with one token and nothing else. Return its parts.
fn check_private_url(url: &str, expected_origin: &str) -> Result<UrlParts> {
    let Some(expected) = origin_identity(expected_origin) else {
        return refuse(
            "configured unlock origin must be an HTTPS origin without path, query, or credentials",
        );
    };
    let unreadable = |_| ImportError::Refused("invalid unlock URL".into());
    let parts = UrlParts::parse(url).map_err(unreadable)?;
    let port = parts.port().map_err(unreadable)?.unwrap_or(443);
    let Some(pairs) = query_pairs(&parts.query, true) else { return refuse("invalid unlock URL") };
    let has_token = matches!(&pairs[..], [(name, value)] if name == "token" && !value.is_empty());
    let is_expected = parts.hostname().is_some_and(|host| (host.to_lowercase(), port) == expected);
    if parts.scheme != "https"
        || parts.has_userinfo()
        || !is_expected
        || !parts.fragment.is_empty()
        || !has_token
    {
        return refuse("broker returned an untrusted unlock URL");
    }
    Ok(parts)
}

/// Erase every text in a message.
pub(crate) fn erase(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(erase),
        Value::Object(members) => members.values_mut().for_each(erase),
        _ => {}
    }
}

fn read_frame(incoming: &mut dyn Read) -> Option<Value> {
    let mut size = [0; 4];
    incoming.read_exact(&mut size).ok()?;
    let size = u32::from_le_bytes(size) as usize;
    if size == 0 || size > MAX_NATIVE_MESSAGE {
        return None;
    }
    let mut data = Zeroizing::new(vec![0; size]);
    incoming.read_exact(&mut data).ok()?;
    serde_json::from_slice(&data).ok()
}

/// Sends one message of the extension to the broker.
pub type Capture<'a> = &'a dyn Fn(&Value, &Config) -> Result<()>;

/// Answer one message of the browser. The answer never says why a capture failed.
///
/// `caller` is what the browser names as the extension that asks. Without a configuration nothing is captured.
pub fn native_session(
    incoming: &mut dyn Read,
    outgoing: &mut dyn Write,
    config: Option<&Config>,
    caller: &str,
    capture: Capture<'_>,
) -> io::Result<()> {
    let session = || {
        let config = config?;
        let expected = if config.extension_id == FIREFOX_ID {
            FIREFOX_ID.to_owned()
        } else {
            format!("chrome-extension://{}/", config.extension_id)
        };
        if caller != expected {
            return None;
        }
        let mut message = read_frame(incoming)?;
        let result = capture(&message, config);
        erase(&mut message);
        result.ok()
    };
    let mut session = session;
    let answer = if session().is_some() { receipt() } else { json!({"ok": false, "error": NOT_CONFIRMED}) };
    let answer = json::compact(&answer);
    outgoing.write_all(&(answer.len() as u32).to_le_bytes())?;
    outgoing.write_all(answer.as_bytes())?;
    outgoing.flush()
}

/// The caller, when a browser started this program as its native host. Every other start is a command.
pub fn native_caller(arguments: &[String]) -> Option<(Browser, String)> {
    match arguments {
        [] => Some((Browser::Chromium, String::new())),
        // Firefox gives the path of the manifest, then the ID of the add-on.
        [manifest, caller, ..] if Path::new(manifest).is_absolute() => {
            Some((Browser::Firefox, caller.clone()))
        }
        [caller, ..] if caller.starts_with("chrome-extension://") => {
            Some((Browser::Chromium, caller.clone()))
        }
        _ => None,
    }
}

/// Serve one native messaging session on standard input and output.
pub fn host_main(browser: Browser, caller: &str, trusted: Option<&Trusted>) -> io::Result<()> {
    let config = load_config(&config_path(browser)).ok();
    let send = |message: &Value, config: &Config| capture(message, config, trusted);
    native_session(&mut io::stdin().lock(), &mut io::stdout().lock(), config.as_ref(), caller, &send)
}

/// Answer a browser when no broker can be trusted: nothing is read, and the capture is not confirmed.
pub fn refuse_main() -> io::Result<()> {
    let nothing = |_: &Value, _: &Config| Err(invalid());
    native_session(&mut io::empty(), &mut io::stdout().lock(), None, "", &nothing)
}

/// The exit status and the line for the user after a command to build or to install.
pub fn command_result(result: &Result<()>) -> (i32, String) {
    match result {
        Ok(()) => (0, "Completed. No vault or running browser was accessed.".into()),
        Err(ImportError::Install(message)) => {
            (2, format!("Installation not completed: {message}. No file was written."))
        }
        Err(_) => (
            1,
            "Installation not completed; check paths, permissions, and existing files. Existing files are never \
             overwritten."
                .into(),
        ),
    }
}

/// Write the browser extension to a new folder. A folder that exists is never replaced.
pub fn build_extension(destination: &Path, browser: Browser) -> Result<()> {
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(destination)?;
    #[cfg(windows)]
    fs::create_dir(destination)?;
    for (name, data) in EXTENSION_FILES {
        fs::write(destination.join(name), data)?;
    }
    if browser == Browser::Firefox {
        let mut manifest: Value = serde_json::from_slice(EXTENSION_FILES[0].1).map_err(|_| invalid())?;
        manifest["browser_specific_settings"] = json!({"gecko": {
            "id": FIREFOX_ID, "strict_min_version": "153.0",
            "data_collection_permissions": {"required": ["none"]},
        }});
        fs::write(destination.join("manifest.json"), json::indented(&manifest, 2))?;
    }
    Ok(())
}

/// The ID of the extension, and what the manifest allows.
fn host_identity(browser: Browser, extension_id: Option<&str>) -> Result<(String, &'static str, String)> {
    match (browser, extension_id) {
        (Browser::Firefox, None | Some(FIREFOX_ID)) => {
            Ok((FIREFOX_ID.into(), "allowed_extensions", FIREFOX_ID.into()))
        }
        (Browser::Firefox, Some(_)) => refuse("incorrect Firefox add-on ID"),
        (Browser::Chromium, Some(id)) if is_chromium_id(id) => {
            Ok((id.into(), "allowed_origins", format!("chrome-extension://{id}/")))
        }
        (Browser::Chromium, _) => refuse("invalid Chromium extension ID"),
    }
}

fn host_manifest(path: &Path, (key, allowed): (&str, &str)) -> Value {
    let mut manifest = json!({
        "name": HOST_NAME, "description": "Private akdbx authenticator import", "path": path.to_string_lossy(),
        "type": "stdio",
    });
    manifest[key] = json!([allowed]);
    manifest
}

#[cfg(all(test, unix))]
mod tests;
