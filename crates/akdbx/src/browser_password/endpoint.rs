//! Where a browser listens: a private profile folder with Chrome's port file, or a browser that is reached
//! another way.

use super::cdp::{Cdp, Connection, Limits, Result, connect};
use crate::target_error::TargetError;
use regex::Regex;
use std::fmt;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

const PORT_FILE: &str = "DevToolsActivePort";
const MAX_PORT_FILE: usize = 256;

/// A DevTools WebSocket on 127.0.0.1. It displays as its address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub port: u16,
    pub path: String,
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ws://127.0.0.1:{}{}", self.port, self.path)
    }
}

/// A browser without a readable profile folder: one on a phone, or one whose connection another process made.
pub trait LiveBrowser: Send + Sync {
    fn endpoint(&self) -> Result<Endpoint>;

    /// The connection to use, already checked; `None` to connect to the endpoint's port.
    fn open_socket(&self) -> Result<Option<TcpStream>> {
        Ok(None)
    }

    /// The connection is open or failed: a forward that only this connection needs can stop.
    fn release(&self) {}
}

/// The browser that a pin uses.
#[derive(Clone)]
pub enum Profile {
    Folder(PathBuf),
    Live(Arc<dyn LiveBrowser>),
}

impl Profile {
    /// The path of a profile folder. A passed connection has none.
    pub fn folder(&self) -> Option<&Path> {
        match self {
            Profile::Folder(path) => Some(path),
            Profile::Live(_) => None,
        }
    }
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Profile::Folder(path) => f.debug_tuple("Folder").field(path).finish(),
            Profile::Live(_) => f.write_str("Live"),
        }
    }
}

/// Makes the connection for a pin; a test can give another one.
pub type Connector = Box<dyn Fn(&Profile) -> Result<Box<dyn Cdp>> + Send + Sync>;

/// Connect to a browser. `read_endpoint` checks a profile folder and reads its port file.
pub fn open(
    profile: &Profile,
    read_endpoint: fn(&Path, &[u32]) -> Result<Endpoint>,
    limits: Limits,
) -> Result<Box<dyn Cdp>> {
    let connection = match profile {
        Profile::Folder(path) => {
            let endpoint = read_endpoint(path, &[])?;
            Connection::open(connect(endpoint.port)?, &endpoint.to_string(), limits)?
        }
        Profile::Live(browser) => {
            struct Release<'a>(&'a dyn LiveBrowser);
            impl Drop for Release<'_> {
                fn drop(&mut self) {
                    self.0.release();
                }
            }
            let endpoint = browser.endpoint()?;
            let _release = Release(&**browser);
            let socket = match browser.open_socket()? {
                Some(socket) => socket,
                None => connect(endpoint.port)?,
            };
            Connection::open(socket, &endpoint.to_string(), limits)?
        }
    };
    Ok(Box::new(connection))
}

/// The two lines that Chrome writes: its port and its WebSocket path.
pub fn parse_port_file(data: &str) -> Option<Endpoint> {
    static LINES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A([1-9][0-9]{0,4})\n(/devtools/browser/[a-zA-Z0-9-]{1,80})\n?\z")
            .expect("a fixed pattern")
    });
    let found = LINES.captures(data)?;
    Some(Endpoint { port: found[1].parse().ok()?, path: found[2].to_owned() })
}

/// The endpoint of a private profile folder.
///
/// `writers` (Linux): the users that an ACL entry may let write a folder above the profile, such as a broker in
/// its own account that serves a vault there.
#[cfg(target_os = "linux")]
pub fn endpoint(profile: &Path, writers: &[u32]) -> Result<Endpoint> {
    use crate::runtime::{absolute, own_uid, writable_only_by};
    use rustix::fs::{FileType, Mode, OFlags, fstat, open, openat};
    use std::os::fd::AsFd;
    use std::path::Component;

    let path = absolute(profile).map_err(|_| TargetError::Unavailable)?;
    let names: Vec<_> = path
        .components()
        .filter_map(|part| if let Component::Normal(name) = part { Some(name) } else { None })
        .collect();
    // Open each folder below the one before it, so a substituted profile or ancestor link is never followed.
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut folder = open("/", flags, Mode::empty()).map_err(|_| TargetError::Unavailable)?;
    for step in 0..=names.len() {
        if let Some(name) = step.checked_sub(1).map(|index| names[index]) {
            folder = openat(&folder, name, flags, Mode::empty()).map_err(|_| TargetError::Unavailable)?;
        }
        let info = fstat(&folder).map_err(|_| TargetError::Unavailable)?;
        let leaf = step == names.len();
        let sticky = info.st_uid == 0 && info.st_mode & 0o1000 != 0;
        let private = leaf && info.st_uid == own_uid() && info.st_mode & 0o077 == 0;
        let safe = info.st_mode & 0o022 == 0 || sticky || writable_only_by(folder.as_fd(), writers);
        if FileType::from_raw_mode(info.st_mode) != FileType::Directory || !private && (leaf || !safe) {
            return Err(TargetError::Unavailable);
        }
    }
    read_port_file(folder.as_fd(), false)
        .and_then(|data| parse_port_file(&data).ok_or(TargetError::Unavailable))
}

#[cfg(target_os = "macos")]
pub fn endpoint(profile: &Path, writers: &[u32]) -> Result<Endpoint> {
    use crate::runtime::{RuntimeFolder, open_runtime_folder};
    use std::os::fd::AsFd;

    let how = RuntimeFolder { writers, ..Default::default() };
    let (_, folder) = open_runtime_folder(profile, how).map_err(|_| TargetError::Unavailable)?;
    read_port_file(folder.as_fd(), true)
        .and_then(|data| parse_port_file(&data).ok_or(TargetError::Unavailable))
}

/// The endpoint of a private profile folder.
///
/// No other user may be able to replace a folder above the profile, or to open the profile or its port file.
#[cfg(windows)]
pub fn endpoint(profile: &Path, _writers: &[u32]) -> Result<Endpoint> {
    use crate::windows::files::{Checked, checked, parent, read_private, trusted_folder};
    let read = || {
        let path = std::path::absolute(profile)?;
        let _above = trusted_folder(parent(&path))?;
        let _profile = checked(&path, Checked { folder: true, ..Checked::default() })?;
        read_private(&path.join(PORT_FILE), MAX_PORT_FILE as u64)
    };
    let (data, _) = read().map_err(|_| TargetError::Unavailable)?;
    let text = std::str::from_utf8(&data).map_err(|_| TargetError::Unavailable)?;
    parse_port_file(text).ok_or(TargetError::Unavailable)
}

/// The port file of an open profile folder: a small regular file of this user that no other user can write.
/// `one_link` refuses a file that has a second name.
#[cfg(unix)]
pub fn read_port_file(folder: std::os::fd::BorrowedFd<'_>, one_link: bool) -> Result<String> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
    use std::io::Read;

    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = openat(folder, PORT_FILE, flags, Mode::empty()).map_err(|_| TargetError::Unavailable)?;
    let info = fstat(&file).map_err(|_| TargetError::Unavailable)?;
    if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile
        || info.st_uid != crate::runtime::own_uid()
        || info.st_mode & 0o022 != 0
        || info.st_size > MAX_PORT_FILE as i64
        || one_link && info.st_nlink != 1
    {
        return Err(TargetError::Unavailable);
    }
    crate::macos_acl::require_private_acl(std::os::fd::AsFd::as_fd(&file))
        .map_err(|_| TargetError::Unavailable)?;
    let mut data = String::new();
    let read = std::fs::File::from(file).take(MAX_PORT_FILE as u64 + 1).read_to_string(&mut data);
    if read.is_ok() && data.is_ascii() { Ok(data) } else { Err(TargetError::Unavailable) }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::testing::{create_private_folder, private_folder, share, share_with_writers, write_private};

    #[test]
    fn only_a_private_profile_with_a_strict_port_file_has_an_endpoint() {
        const TEXT: &[u8] = b"1234\n/devtools/browser/synthetic-id";
        let (_keep, folder) = private_folder();
        let make = |name: &str, text: &[u8]| {
            let profile = folder.join(name);
            create_private_folder(&profile);
            write_private(&profile.join(PORT_FILE), text);
            profile
        };
        let found = endpoint(&make("good", TEXT), &[]).unwrap();
        assert_eq!(found.to_string(), "ws://127.0.0.1:1234/devtools/browser/synthetic-id");

        let shared_file = make("shared file", TEXT);
        share(&shared_file.join(PORT_FILE));
        let shared = make("shared profile", TEXT);
        share(&shared);
        let above = folder.join("open");
        create_private_folder(&above);
        let below = make("open/profile", TEXT);
        assert!(endpoint(&below, &[]).is_ok());
        share_with_writers(&above);
        let long = format!("12\n/devtools/browser/{}", "a".repeat(300));
        let refused = [
            shared_file,
            shared,
            below,
            folder.join("missing"),
            make("page", b"12\n/devtools/page/id"),
            make("extra", b"12\n/devtools/browser/id\nextra"),
            make("long", long.as_bytes()),
        ];
        for profile in refused {
            assert!(endpoint(&profile, &[]).is_err(), "{}", profile.display());
        }
    }
}
