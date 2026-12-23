//! Exact page URLs from a private file, for a URL that holds a token.
//!
//! The broker compares the full observed URL, query and fragment included. A URL with a one-time token must not
//! go in argv, where other processes, logs and transcripts can see it, so each URL flag has a `-file` twin. The
//! file is read here. A long checkout frame URL travels as an origin and a SHA-256 digest. No error names a URL.

use crate::card_processor;
use crate::json::{Object, json};
use std::fmt;
use std::path::{Path, PathBuf};

pub const LIMIT: usize = 4096;
pub const FRAME_LIMIT: usize = 256 * 1024;

/// A fixed refusal; it never has the URL or the file's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlFileError(String);

impl fmt::Display for UrlFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UrlFileError {}

fn refused<T>(message: impl Into<String>) -> Result<T, UrlFileError> {
    Err(UrlFileError(message.into()))
}

const NOT_OPENED: &str = "could not open it (missing, unreadable or a symlink)";

/// Read at most three bytes more than the limit, so that a line break and a file that is too long both show.
#[cfg(unix)]
fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>, UrlFileError> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open};
    use std::io::Read;

    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let Ok(fd) = open(path, flags, Mode::empty()) else { return refused(NOT_OPENED) };
    let Ok(info) = fstat(&fd) else { return refused("could not read it") };
    if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile
        || info.st_uid != crate::runtime::own_uid()
    {
        return refused("it must be a regular file owned by this user");
    }
    if info.st_mode & 0o077 != 0 {
        return refused("other users can access it; use mode 0600");
    }
    let mut data = Vec::new();
    match std::fs::File::from(fd).take(limit as u64 + 3).read_to_end(&mut data) {
        Ok(_) => Ok(data),
        Err(_) => refused("could not read it"),
    }
}

#[cfg(windows)]
fn read_file(_path: &Path, _limit: usize) -> Result<Vec<u8>, UrlFileError> {
    refused("could not read it as a private Windows file")
}

/// A leading `~` or `~user` as that user's home folder.
fn expand_home(path: &Path) -> Option<PathBuf> {
    let mut parts = path.components();
    let Some(user) = parts.next().and_then(|part| part.as_os_str().to_str()?.strip_prefix('~')) else {
        return Some(path.to_owned());
    };
    let home = if user.is_empty() { std::env::home_dir()? } else { home_of(user)? };
    Some(home.join(parts.as_path()))
}

#[cfg(unix)]
fn home_of(user: &str) -> Option<PathBuf> {
    use std::ffi::{CStr, CString, OsStr};
    use std::os::unix::ffi::OsStrExt;

    let user = CString::new(user).ok()?;
    let mut buffer = vec![0; 16 * 1024];
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut found = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the call, and the buffer has the given size.
    let status = unsafe {
        libc::getpwnam_r(user.as_ptr(), entry.as_mut_ptr(), buffer.as_mut_ptr(), buffer.len(), &mut found)
    };
    if status != 0 || found.is_null() {
        return None;
    }
    // SAFETY: the call succeeded, so `found` points to `entry`, and its folder is a string in `buffer`.
    let folder = unsafe { CStr::from_ptr((*found).pw_dir) };
    Some(PathBuf::from(OsStr::from_bytes(folder.to_bytes())))
}

#[cfg(not(unix))]
fn home_of(_user: &str) -> Option<PathBuf> {
    None
}

/// The one URL line of a private file, without its final line break.
pub fn read(path: &Path, limit: usize) -> Result<String, UrlFileError> {
    let Some(path) = expand_home(path) else { return refused(NOT_OPENED) };
    let data = read_file(&path, limit)?;
    if data.starts_with(b"\xef\xbb\xbf") {
        return refused("it must be UTF-8 without a byte order mark");
    }
    let line = data.strip_suffix(b"\r\n").or_else(|| data.strip_suffix(b"\n")).unwrap_or(&data);
    if line.is_empty() || line.len() > limit {
        return refused(format!("it must hold one URL of 1 to {limit} bytes"));
    }
    let Ok(text) = std::str::from_utf8(line) else { return refused("it is not UTF-8 text") };
    if text.chars().any(|c| c.is_whitespace() || c < ' ' || c == '\u{7f}') {
        return refused("it must hold one URL on one line, with no spaces");
    }
    Ok(text.to_owned())
}

/// The URL options of one command. `resolve` moves each file's URL to its plain option.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UrlOptions {
    pub top_url: Option<String>,
    pub frame_url: Option<String>,
    pub target_url: Option<String>,
    pub top_url_file: Option<PathBuf>,
    pub frame_url_file: Option<PathBuf>,
    pub target_url_file: Option<PathBuf>,
    pub frame_url_sha256: Option<String>,
}

/// The help text of `--FLAG-file` for a command.
pub fn file_help(command: &str, flag: &str) -> String {
    let checkout = ["pin-card-target", "pin-identity-target", "capture-page-shape"].contains(&command);
    let limit = if flag == "frame-url" && checkout { FRAME_LIMIT } else { LIMIT };
    format!(
        "owned private file (mode 0600, at most {limit} bytes) that holds the --{flag} value; use it when the URL \
         contains a token. The URL is never printed"
    )
}

impl UrlOptions {
    /// Read every URL file. The error is a fixed line that names only the flag. `kind` is the option of
    /// `capture-page-shape`.
    pub fn resolve(&mut self, command: &str, kind: Option<&str>) -> Result<(), String> {
        let checkout = ["pin-card-target", "pin-identity-target"].contains(&command)
            || command == "capture-page-shape" && matches!(kind, Some("card" | "identity"));
        let digest = &mut self.frame_url_sha256;
        for (flag, file, value, checkout) in [
            ("top-url", &mut self.top_url_file, &mut self.top_url, false),
            ("frame-url", &mut self.frame_url_file, &mut self.frame_url, checkout),
            ("target-url", &mut self.target_url_file, &mut self.target_url, false),
        ] {
            let Some(path) = file.as_deref() else { continue };
            let (url, sha256) =
                load(path, checkout).map_err(|error| format!("--{flag}-file: {error}; request not sent"))?;
            if sha256.is_some() {
                *digest = sha256;
            }
            *value = Some(url);
            *file = None;
        }
        Ok(())
    }

    /// Add the checkout fields of a card or identity pin to its request.
    pub fn checkout_options(&self, address_processor: bool, payload: &mut Object) {
        if address_processor {
            payload.insert("address_processor".into(), json!(true));
        }
        if let Some(digest) = self.frame_url_sha256.as_deref().filter(|digest| !digest.is_empty()) {
            payload.insert("frame_url_sha256".into(), json!(digest));
        }
    }
}

/// A long checkout frame URL becomes its origin and its digest.
fn load(path: &Path, checkout: bool) -> Result<(String, Option<String>), UrlFileError> {
    let url = read(path, if checkout { FRAME_LIMIT } else { LIMIT })?;
    if !checkout || url.len() <= LIMIT {
        return Ok((url, None));
    }
    match card_processor::https_origin(&url, FRAME_LIMIT) {
        Some(origin) if origin.len() <= LIMIT => Ok((origin, Some(sha256(&url)))),
        _ => refused("expected a complete HTTPS frame URL"),
    }
}

pub(crate) fn sha256(text: &str) -> String {
    use sha2::Digest;
    crate::versions::hex(&sha2::Sha256::digest(text))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const URL: &str = "https://forge.example.test/user/activate?code=SYNTHETIC-TOKEN#step-2";

    fn file(folder: &Path, name: &str, data: impl AsRef<[u8]>, mode: u32) -> PathBuf {
        let path = folder.join(name);
        std::fs::write(&path, data).unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn a_private_file_gives_its_one_line() {
        let (_keep, folder) = crate::testing::private_folder();
        for end in ["", "\n", "\r\n"] {
            assert_eq!(read(&file(&folder, "url", format!("{URL}{end}"), 0o600), LIMIT).unwrap(), URL);
        }
        let full = "x".repeat(LIMIT);
        assert_eq!(read(&file(&folder, "full", format!("{full}\r\n"), 0o600), LIMIT).unwrap(), full);
    }

    #[test]
    fn a_bad_file_refuses_and_never_shows_its_content() {
        let (_keep, folder) = crate::testing::private_folder();
        symlink(file(&folder, "real", URL, 0o600), folder.join("link")).unwrap();
        std::fs::create_dir(folder.join("directory")).unwrap();
        let mut cases = vec![
            (folder.join("missing"), "could not open"),
            (folder.join("link"), "could not open"),
            (folder.join("directory"), "regular file"),
            (PathBuf::from("~no-such-user-here/url"), "could not open"),
            (file(&folder, "group", URL, 0o640), "other users"),
            (file(&folder, "world", URL, 0o644), "other users"),
            (file(&folder, "lines", format!("{URL}\n{URL}\n"), 0o600), "one line"),
            (file(&folder, "spaced", format!(" {URL}"), 0o600), "one line"),
            (file(&folder, "empty", "", 0o600), "1 to 4096 bytes"),
            (file(&folder, "large", format!("{URL}{}", "x".repeat(5000)), 0o600), "1 to 4096 bytes"),
            (file(&folder, "binary", b"https://a.test/\xff", 0o600), "not UTF-8"),
            (file(&folder, "bom", format!("\u{feff}{URL}"), 0o600), "byte order mark"),
        ];
        if crate::runtime::own_uid() != 0 {
            cases.push((file(&folder, "unreadable", URL, 0), "could not open"));
        }
        for (path, reason) in cases {
            let mut options = UrlOptions { top_url_file: Some(path), ..Default::default() };
            let error = options.resolve("pin-card-target", None).unwrap_err();
            assert!(error.starts_with("--top-url-file: ") && error.contains(reason), "{error}");
            assert!(error.ends_with("; request not sent") && !error.contains("SYNTHETIC"), "{error}");
        }
    }

    #[test]
    fn a_long_checkout_frame_travels_as_origin_and_digest() {
        let (_keep, folder) = crate::testing::private_folder();
        let long = format!("https://pay.example.test/frame?{}", "x".repeat(5000));
        let options = || UrlOptions {
            frame_url_file: Some(file(&folder, "frame", &long, 0o600)),
            ..Default::default()
        };
        let mut found = options();
        found.resolve("capture-page-shape", Some("card")).unwrap();
        assert_eq!(found.frame_url.as_deref(), Some("https://pay.example.test"));
        assert_eq!(found.frame_url_file, None);
        let mut payload = Object::new();
        found.checkout_options(true, &mut payload);
        assert_eq!(payload["frame_url_sha256"], sha256(&long));
        assert_eq!(payload["address_processor"], true);
        assert!(options().resolve("capture-page-shape", Some("password")).is_err());
        assert!(options().resolve("pin-password-target", None).is_err());
        let mut insecure = UrlOptions {
            frame_url_file: Some(file(&folder, "bad", long.replace("https", "http"), 0o600)),
            ..Default::default()
        };
        let error = insecure.resolve("pin-card-target", None).unwrap_err();
        assert_eq!(error, "--frame-url-file: expected a complete HTTPS frame URL; request not sent");
    }
}
