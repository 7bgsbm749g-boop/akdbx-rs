//! How the command line of a desktop user finds a broker that runs in its own account.
//!
//! In the isolated setup the broker runs as a separate system user, so programs of the desktop user cannot read
//! its memory, change its files or replace it. The administrator writes `/etc/akdbx/client-UID.json` for the
//! desktop user with that UID:
//!
//! ```json
//! {"version": 1, "broker_uid": 990, "socket": "/run/akdbx-alice/akdbx.sock",
//!  "unlock_origin": "https://box.example.ts.net"}
//! ```
//!
//! `capture_socket` (optional) names the socket of the authenticator capture host. By default it is the unlock
//! socket beside `socket`.
//!
//! The file and every folder above it must belong to root and be writable by root only, so no program of the
//! desktop user can point the command line at another broker. When the file is there, it decides the broker UID,
//! the socket and the unlock origin, and only an explicit option changes them. The command line still checks on
//! each connection that the peer of the socket is the broker UID.
//!
//! On Windows an administrator writes `%ProgramFiles%\akdbx\trust\client-SID.json` for the desktop user with that
//! SID:
//!
//! ```json
//! {"version": 1, "broker_sid": "S-1-5-21-1-2-3-1005", "pipe": "\\\\.\\pipe\\akdbx-alice",
//!  "unlock_origin": "https://box.example.ts.net"}
//! ```
//!
//! The file and every folder above it must belong to the system or administrators, and no other account may change
//! them. The capture pipe has the name of the pipe with `-capture` at its end. The command line checks on each
//! connection that the broker account owns the pipe.

use crate::json::{Object, Value};
use crate::relay::is_bare_origin;
use crate::site_url::UrlParts;
use std::fmt;
use std::path::PathBuf;

#[path = "client_trust/windows.rs"]
pub mod windows;

const VERSION: u64 = 1;
const MAX_SIZE: u64 = 4096;

/// The trust file exists but is not safe or not valid. The command line refuses to guess.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustError(String);

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TrustError {}

/// The broker that the administrator set for a user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trusted {
    #[cfg(not(windows))]
    pub broker_uid: u32,
    #[cfg(windows)]
    pub broker_sid: String,
    pub socket: PathBuf,
    pub unlock_origin: Option<String>,
    pub capture_socket: PathBuf,
}

/// The rule for the origin of each unlock link: the origin with a path and a token added must be a link on
/// that origin.
fn is_unlock_origin(origin: &str) -> bool {
    let link = format!("{}/totp?token=configuration-check", origin.trim_end_matches('/'));
    let (Ok(origin), Ok(link)) = (UrlParts::parse(origin), UrlParts::parse(&link)) else { return false };
    let (Ok(port), Ok(link_port)) = (origin.port(), link.port()) else { return false };
    let host = origin.hostname().unwrap_or_default();
    origin.scheme == "https"
        && !host.is_empty()
        && is_bare_origin(&origin)
        && link.scheme == "https"
        && !link.has_userinfo()
        && link.hostname().unwrap_or_default() == host
        && link_port.unwrap_or(443) == port.unwrap_or(443)
        && link.query == "token=configuration-check"
        && link.fragment.is_empty()
}

/// The unlock origin of the trust file, when it has one.
fn unlock_origin(path: &std::path::Display<'_>, value: &Object) -> Result<Option<String>, TrustError> {
    match value.get("unlock_origin") {
        None | Some(Value::Null) => Ok(None),
        Some(origin) => match origin.as_str().filter(|origin| is_unlock_origin(origin)) {
            Some(origin) => Ok(Some(origin.to_owned())),
            None => Err(TrustError(format!(
                "{path}: unlock_origin must be an https origin without path, query or credentials"
            ))),
        },
    }
}

#[cfg(windows)]
pub use windows::{broker_sid, load};

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use unix::{load, native_host_broker_uid, parse, path_for};

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix {
    use super::{MAX_SIZE, TrustError, Trusted, VERSION, unlock_origin};
    use crate::json::Value;
    use crate::relay::{equals, strerror};
    use crate::runtime::own_uid;
    use rustix::fs::{CWD, FileType, Mode, OFlags};
    use std::fs::File;
    use std::io::{self, Read};
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::{Path, PathBuf};

    /// On macOS `/etc` is a symbolic link, and the check follows none.
    pub(super) const TRUST_DIR: &str =
        if cfg!(target_os = "macos") { "/private/etc/akdbx" } else { "/etc/akdbx" };
    const ROOT: u32 = 0;

    pub fn path_for(uid: u32) -> PathBuf {
        Path::new(TRUST_DIR).join(format!("client-{uid}.json"))
    }

    /// `None` when the file or a folder above it does not exist.
    ///
    /// No symbolic link is followed. The file and its folders must be root's and not writable by others.
    pub(super) fn open_root_owned(path: &Path) -> Result<Option<OwnedFd>, TrustError> {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let failed = |error: rustix::io::Errno| {
            TrustError(format!(
                "cannot read {} safely: {}",
                path.display(),
                strerror(&io::Error::from(error))
            ))
        };
        let safe = |info: &rustix::fs::Stat| info.st_uid == ROOT && info.st_mode & 0o022 == 0;
        // An ACL entry could let another user change what the mode protects. A refused folder counts only when the
        // file is there: without the file, the command line uses the user's own broker.
        let grant = |fd: &OwnedFd, shown: &Path| {
            crate::macos_acl::require_private_acl(fd.as_fd())
                .err()
                .map(|_| TrustError(format!("{} must have no ACL entry that allows access", shown.display())))
        };
        let mut refusal = None;
        let mut current = PathBuf::from("/");
        let mut fd =
            rustix::fs::openat(CWD, "/", flags | OFlags::DIRECTORY, Mode::empty()).map_err(failed)?;
        let mut parts = path.iter().skip(1).peekable();
        while let Some(part) = parts.next() {
            if !safe(&rustix::fs::fstat(&fd).map_err(failed)?) {
                let folder = current.display();
                return Err(TrustError(format!("{folder} must belong to root and be writable by root only")));
            }
            refusal = refusal.or_else(|| grant(&fd, &current));
            let kind = if parts.peek().is_some() { OFlags::DIRECTORY } else { OFlags::empty() };
            fd = match rustix::fs::openat(&fd, part, flags | kind, Mode::empty()) {
                Err(rustix::io::Errno::NOENT) => return Ok(None),
                result => result.map_err(failed)?,
            };
            current.push(part);
        }
        let info = rustix::fs::fstat(&fd).map_err(failed)?;
        let shown = path.display();
        if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile || !safe(&info) {
            return Err(TrustError(format!("{shown} must be a regular file of root, writable by root only")));
        }
        if info.st_size as u64 > MAX_SIZE {
            return Err(TrustError(format!("{shown} is too large")));
        }
        match refusal.or_else(|| grant(&fd, path)) {
            Some(refusal) => Err(refusal),
            None => Ok(Some(fd)),
        }
    }

    /// The unlock socket, or with local HTTPS the capture socket, beside a broker socket.
    fn page_socket(socket: &Path) -> PathBuf {
        if cfg!(target_os = "macos") {
            return crate::macos::page_socket(socket);
        }
        let old = socket.file_name().is_some_and(|name| name == "agentic-kdbx.sock");
        socket.with_file_name(if old { "agentic-kdbx-unlock.sock" } else { "akdbx-unlock.sock" })
    }

    /// Check the content of the trust file of the user with this UID. `path` is only for the messages.
    pub fn parse(path: &Path, uid: u32, data: &[u8]) -> Result<Trusted, TrustError> {
        let path = path.display();
        let value: Value =
            serde_json::from_slice(data).map_err(|_| TrustError(format!("{path} is not valid JSON")))?;
        let known = ["version", "broker_uid", "socket", "capture_socket", "unlock_origin"];
        let value = value
            .as_object()
            .filter(|value| value.keys().all(|key| known.contains(&key.as_str())))
            .filter(|value| equals(value.get("version"), VERSION))
            .ok_or_else(|| {
                TrustError(format!(
                    "{path} needs version {VERSION} and only broker_uid, socket, capture_socket and unlock_origin"
                ))
            })?;
        let broker_uid =
            value.get("broker_uid").and_then(Value::as_u64).and_then(|uid| u32::try_from(uid).ok());
        let broker_uid = broker_uid.filter(|broker| *broker != ROOT && *broker != uid).ok_or_else(|| {
            TrustError(format!("{path}: broker_uid must be the UID of another, non-root account"))
        })?;
        let socket = |name: &str| {
            let text = value.get(name).and_then(Value::as_str).filter(|text| {
                text.starts_with('/')
                    && !text.contains('\0')
                    && !matches!(text.rsplit('/').next(), None | Some("" | "." | ".."))
            });
            // The parts drop repeated separators.
            text.map(|text| Path::new(text).components().collect::<PathBuf>()).ok_or_else(|| {
                TrustError(format!("{path}: {name} must be an absolute path of a socket file"))
            })
        };
        let broker_socket = socket("socket")?;
        let capture_socket = match value.get("capture_socket") {
            None | Some(Value::Null) => page_socket(&broker_socket),
            Some(_) => socket("capture_socket")?,
        };
        let unlock_origin = unlock_origin(&path, value)?;
        Ok(Trusted { broker_uid, socket: broker_socket, unlock_origin, capture_socket })
    }

    /// The broker that the administrator set for the user with this UID, or `None` when there is no trust file.
    pub fn load(uid: u32) -> Result<Option<Trusted>, TrustError> {
        let path = path_for(uid);
        let Some(file) = open_root_owned(&path)? else { return Ok(None) };
        let mut data = Vec::new();
        File::from(file).take(MAX_SIZE + 1).read_to_end(&mut data).map_err(|error| {
            TrustError(format!("cannot read {} safely: {}", path.display(), strerror(&error)))
        })?;
        // The command line opens the folder of the broker's socket for search only, which macOS 13 added.
        #[cfg(target_os = "macos")]
        if crate::macos::major_version().is_none_or(|version| version < 13) {
            let path = path.display();
            return Err(TrustError(format!(
                "{path}: a broker in its own account on macOS needs macOS 13 or newer"
            )));
        }
        parse(&path, uid, &data).map(Some)
    }

    /// The broker UID for the browser native hosts: the trust file's, else this user's.
    ///
    /// The hosts never read `AKDBX_BROKER_UID`, because a browser can inherit a setting of the command line.
    pub fn native_host_broker_uid() -> Result<u32, TrustError> {
        let own = own_uid();
        Ok(load(own)?.map_or(own, |trusted| trusted.broker_uid))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::unix::open_root_owned;
    use super::*;
    use crate::json::{Value, json};
    use crate::testing::private_folder;
    use std::path::Path;

    const FILE: &str = "/etc/akdbx/client-1000.json";

    fn read(value: &Value) -> Result<Trusted, String> {
        parse(Path::new(FILE), 1000, value.to_string().as_bytes()).map_err(|error| error.to_string())
    }

    fn good() -> Value {
        json!({"version": 1, "broker_uid": 990, "socket": "/run/akdbx-alice/akdbx.sock"})
    }

    #[test]
    fn a_trust_file_names_the_broker() {
        assert_eq!(path_for(1000), Path::new(FILE));
        let trusted = read(&good()).unwrap();
        assert_eq!((trusted.broker_uid, &trusted.unlock_origin), (990, &None));
        assert_eq!(trusted.socket, Path::new("/run/akdbx-alice/akdbx.sock"));
        assert_eq!(trusted.capture_socket, Path::new("/run/akdbx-alice/akdbx-unlock.sock"));
        let mut value = good();
        value["socket"] = "/run//x/agentic-kdbx.sock".into();
        assert_eq!(read(&value).unwrap().capture_socket.to_str(), Some("/run/x/agentic-kdbx-unlock.sock"));
        value["capture_socket"] = "/run/x/capture".into();
        value["unlock_origin"] = "https://Box.example.ts.net:443/".into();
        let trusted = read(&value).unwrap();
        assert_eq!(trusted.capture_socket, Path::new("/run/x/capture"));
        assert_eq!(trusted.unlock_origin.as_deref(), Some("https://Box.example.ts.net:443/"));
    }

    #[test]
    fn a_bad_trust_file_is_refused() {
        let form =
            format!("{FILE} needs version 1 and only broker_uid, socket, capture_socket and unlock_origin");
        let uid = format!("{FILE}: broker_uid must be the UID of another, non-root account");
        let path = |name: &str| format!("{FILE}: {name} must be an absolute path of a socket file");
        let origin =
            format!("{FILE}: unlock_origin must be an https origin without path, query or credentials");
        let mut cases = vec![("version", json!(2), form.clone()), ("extra", json!(1), form)];
        for value in [json!(0), json!(-1), json!(1000), json!("990"), json!(true), json!(990.0), Value::Null]
        {
            cases.push(("broker_uid", value, uid.clone()));
        }
        for value in [json!("run/x"), json!("/run/"), json!("/run/.."), json!("/a\0b"), json!(7), json!("")] {
            cases.push(("socket", value.clone(), path("socket")));
            cases.push(("capture_socket", value, path("capture_socket")));
        }
        cases.push(("socket", Value::Null, path("socket")));
        for value in [
            "",
            "http://box.example",
            "https://",
            "https://box.example/x",
            "https://box.example//",
            "https://box.example?",
            "https://box.example/?x=1",
            "https://box.example#",
            "https://user@box.example",
            "https://box.example:x",
        ] {
            cases.push(("unlock_origin", json!(value), origin.clone()));
        }
        cases.push(("unlock_origin", json!(7), origin));
        for (key, value, wanted) in cases {
            let mut bad = good();
            bad[key] = value.clone();
            assert_eq!(read(&bad).unwrap_err(), wanted, "{key} {value}");
        }
        let error = parse(Path::new(FILE), 1000, b"{").unwrap_err().to_string();
        assert_eq!(error, format!("{FILE} is not valid JSON"));
    }

    #[test]
    fn only_a_file_that_root_alone_can_change_is_opened() {
        assert!(open_root_owned(Path::new("/etc/akdbx-test-absent/client.json")).unwrap().is_none());
        let refusal = |path: &Path| open_root_owned(path).unwrap_err().to_string();
        assert_eq!(refusal(Path::new("/etc")), "/etc must be a regular file of root, writable by root only");
        // The temporary folder is writable by everyone, or belongs to this user.
        let (_folder, path) = private_folder();
        std::fs::write(path.join("client.json"), "{}").unwrap();
        let error = refusal(&path.join("client.json"));
        assert!(error.ends_with(" must belong to root and be writable by root only"), "{error}");
        // A link in the path is refused even when it belongs to root.
        assert_eq!(
            refusal(Path::new("/proc/self/status")),
            "cannot read /proc/self/status safely: Not a directory"
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::unix::open_root_owned;
    use super::*;
    use crate::testing::private_folder;
    use std::path::Path;

    #[test]
    fn a_trust_file_is_below_the_real_folder_and_names_the_capture_socket() {
        let path = path_for(501);
        assert_eq!(path, Path::new("/private/etc/akdbx/client-501.json"));
        for (socket, capture) in [("/r/s", "/r/u"), ("/r/U", "/r/s")] {
            let data = format!(r#"{{"version": 1, "broker_uid": 450, "socket": "{socket}"}}"#);
            assert_eq!(parse(&path, 501, data.as_bytes()).unwrap().capture_socket, Path::new(capture));
        }
    }

    #[test]
    fn only_a_file_that_root_alone_can_change_is_opened() {
        assert!(open_root_owned(Path::new("/private/etc/akdbx-test-absent/client.json")).unwrap().is_none());
        assert!(open_root_owned(Path::new("/private/etc/shells")).unwrap().is_some());
        let refusal = |path: &Path| open_root_owned(path).unwrap_err().to_string();
        // `/etc` is a symbolic link.
        assert!(refusal(Path::new("/etc/shells")).starts_with("cannot read /etc/shells safely: "));
        let (_folder, path) = private_folder();
        std::fs::write(path.join("client.json"), "{}").unwrap();
        let error = refusal(&path.join("client.json"));
        assert!(error.ends_with(" must belong to root and be writable by root only"), "{error}");
    }
}
