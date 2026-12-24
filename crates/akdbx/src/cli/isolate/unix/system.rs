//! What the isolate command uses of the computer. Tests give a scripted one.

use super::wheel::{Fetch, Platform};
use crate::cli::process::Runner;
use crate::json::Value;
use crate::macos_acl::Entry;
use crate::plist;
use crate::users::User;
use rustix::fs::{AtFlags, Gid, Uid};
use std::ffi::OsStr;
use std::io;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Tag, permissions and user or group number of a POSIX ACL entry.
pub type PosixEntry = (u16, u16, u32);

fn unavailable<T>(what: &str) -> io::Result<T> {
    let message = format!("this system has no {what}");
    Err(io::Error::new(io::ErrorKind::Unsupported, message))
}

/// Changes of owners and access lists, which only root can make, and the parts of macOS.
pub trait Rights {
    /// Give an open file to an account and a group; `None` keeps the one that it has.
    fn give(&self, fd: BorrowedFd<'_>, uid: Option<u32>, gid: Option<u32>) -> io::Result<()> {
        Ok(rustix::fs::fchown(fd, uid.map(Uid::from_raw), gid.map(Gid::from_raw))?)
    }

    /// Give a name in an open folder to an account, never through a link.
    fn give_name(&self, folder: BorrowedFd<'_>, name: &OsStr, uid: u32, gid: u32) -> io::Result<()> {
        let (uid, gid) = (Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)));
        Ok(rustix::fs::chownat(folder, name, uid, gid, AtFlags::SYMLINK_NOFOLLOW)?)
    }

    fn sync(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        Ok(rustix::fs::fsync(fd)?)
    }

    fn posix_grant(&self, fd: BorrowedFd<'_>, uid: u32, perms: u16, default: bool) -> io::Result<bool> {
        posix::grant(fd, uid, perms, default)
    }

    /// Whether the ACL exists, and the permissions of the entry for an account.
    fn posix_entry(&self, fd: BorrowedFd<'_>, uid: u32, default: bool) -> io::Result<(bool, Option<u16>)> {
        posix::entry(fd, uid, default)
    }

    fn posix_mask(&self, fd: BorrowedFd<'_>, default: bool) -> io::Result<Option<u16>> {
        posix::mask(fd, default)
    }

    /// Put the entry for an account back as [`Rights::posix_entry`] saw it.
    fn posix_restore(
        &self,
        fd: BorrowedFd<'_>,
        uid: u32,
        (existed, perms): (bool, Option<u16>),
        mask: Option<u16>,
        default: bool,
    ) -> io::Result<bool> {
        posix::restore(fd, uid, perms, existed, mask, default)
    }

    /// The access ACL of an open file.
    fn posix_acl(&self, fd: BorrowedFd<'_>) -> io::Result<Option<Vec<PosixEntry>>> {
        posix::read(fd, false)
    }

    /// Set the access ACL of an open file, or remove it.
    fn put_posix_acl(&self, fd: BorrowedFd<'_>, entries: Option<&[PosixEntry]>) -> io::Result<()> {
        posix::put(fd, entries)
    }

    /// The entries of the extended ACL of macOS.
    fn acl_entries(&self, fd: BorrowedFd<'_>) -> io::Result<Vec<Entry>> {
        extended::entries(fd)
    }

    /// Add an explicit entry that allows an account the permissions. Return true when the ACL changed.
    fn acl_add(&self, fd: BorrowedFd<'_>, uid: u32, permissions: u32, flags: u32) -> io::Result<bool> {
        extended::add(fd, uid, permissions, flags)
    }

    fn acl_remove(&self, fd: BorrowedFd<'_>, uid: u32, permissions: u32, flags: u32) -> io::Result<bool> {
        extended::remove(fd, uid, permissions, flags)
    }

    /// The whole extended ACL as text, `None` for a file without one.
    fn acl_state(&self, fd: BorrowedFd<'_>) -> io::Result<Option<String>> {
        extended::state(fd)
    }

    fn put_acl_state(&self, fd: BorrowedFd<'_>, state: Option<&str>) -> io::Result<()> {
        extended::put_state(fd, state)
    }

    /// The first number of the version of macOS.
    fn macos_version(&self) -> Option<u32> {
        extended::major_version()
    }

    /// A property list in Apple's XML form. The error says why a value has no form there.
    fn write_plist(&self, value: &Value) -> Result<String, String> {
        let data = plist::dump(value).map_err(str::to_owned)?;
        String::from_utf8(data).map_err(|error| error.to_string())
    }

    fn read_plist(&self, data: &[u8]) -> Option<Value> {
        plist::parse(data)
    }
}

/// The access lists and owners of this computer.
pub struct ThisComputer;

impl Rights for ThisComputer {}

#[cfg(target_os = "macos")]
mod extended {
    pub use crate::macos::major_version;
    pub use crate::macos_acl::{add, entries, put_state, remove, state};
}

#[cfg(not(target_os = "macos"))]
mod extended {
    use super::unavailable;
    pub use crate::macos_acl::entries;
    use std::io;
    use std::os::fd::BorrowedFd;

    pub fn add(_: BorrowedFd<'_>, _: u32, _: u32, _: u32) -> io::Result<bool> {
        unavailable("macOS ACLs")
    }

    pub fn remove(_: BorrowedFd<'_>, _: u32, _: u32, _: u32) -> io::Result<bool> {
        unavailable("macOS ACLs")
    }

    pub fn state(_: BorrowedFd<'_>) -> io::Result<Option<String>> {
        unavailable("macOS ACLs")
    }

    pub fn put_state(_: BorrowedFd<'_>, _: Option<&str>) -> io::Result<()> {
        unavailable("macOS ACLs")
    }

    pub fn major_version() -> Option<u32> {
        None
    }
}

#[cfg(target_os = "linux")]
mod posix {
    use super::PosixEntry;
    use crate::posix_acl;
    pub use crate::posix_acl::{entry, grant, mask, read, restore};
    use rustix::io::Errno;
    use std::io;
    use std::os::fd::BorrowedFd;

    pub fn put(fd: BorrowedFd<'_>, entries: Option<&[PosixEntry]>) -> io::Result<()> {
        match entries {
            Some(entries) => posix_acl::write(fd, false, entries),
            None => match rustix::fs::fremovexattr(fd, posix_acl::ACCESS) {
                Ok(()) | Err(Errno::NODATA | Errno::NOTSUP) => Ok(()),
                Err(error) => Err(error.into()),
            },
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod posix {
    use super::{PosixEntry, unavailable};
    use std::io;
    use std::os::fd::BorrowedFd;

    pub fn grant(_: BorrowedFd<'_>, _: u32, _: u16, _: bool) -> io::Result<bool> {
        unavailable("POSIX ACLs")
    }

    pub fn entry(_: BorrowedFd<'_>, _: u32, _: bool) -> io::Result<(bool, Option<u16>)> {
        unavailable("POSIX ACLs")
    }

    pub fn mask(_: BorrowedFd<'_>, _: bool) -> io::Result<Option<u16>> {
        unavailable("POSIX ACLs")
    }

    pub fn restore(
        _: BorrowedFd<'_>,
        _: u32,
        _: Option<u16>,
        _: bool,
        _: Option<u16>,
        _: bool,
    ) -> io::Result<bool> {
        unavailable("POSIX ACLs")
    }

    pub fn read(_: BorrowedFd<'_>, _: bool) -> io::Result<Option<Vec<PosixEntry>>> {
        unavailable("POSIX ACLs")
    }

    pub fn put(_: BorrowedFd<'_>, _: Option<&[PosixEntry]>) -> io::Result<()> {
        unavailable("POSIX ACLs")
    }
}

/// System locations. A test points them into a temporary folder.
#[derive(Debug, Clone)]
pub struct Paths {
    /// Every folder from here on must belong to root.
    pub root: PathBuf,
    pub etc: PathBuf,
    pub units: PathBuf,
    pub homes: PathBuf,
    pub install: PathBuf,
    pub run: PathBuf,
    pub proc: PathBuf,
}

impl Paths {
    pub fn new(root: &Path, macos: bool) -> Paths {
        let [etc, units, homes] = if macos {
            ["private/etc/akdbx", "Library/LaunchDaemons", "private/var/akdbx"]
        } else {
            ["etc/akdbx", "etc/systemd/system", "var/lib/akdbx"]
        };
        Paths {
            etc: root.join(etc),
            units: root.join(units),
            homes: root.join(homes),
            install: root.join("opt/akdbx"),
            run: root.join("run"),
            proc: root.join("proc"),
            root: root.to_owned(),
        }
    }

    pub fn trust(&self, uid: u32) -> PathBuf {
        self.etc.join(format!("client-{uid}.json"))
    }

    pub fn record(&self, uid: u32) -> PathBuf {
        self.etc.join(format!("isolated-{uid}.json"))
    }
}

#[derive(Clone)]
pub struct System<'a> {
    pub run: &'a Runner<'a>,
    /// Find a system tool in the folders that only root can change.
    pub which: &'a dyn Fn(&str) -> Option<PathBuf>,
    pub sleep: &'a dyn Fn(Duration),
    /// Download at most the given number of bytes.
    pub fetch: &'a Fetch<'a>,
    pub user: &'a dyn Fn(&str) -> Option<User>,
    /// The number of a group.
    pub group: &'a dyn Fn(&str) -> Option<u32>,
    pub rights: &'a dyn Rights,
    /// The version of the running systemd, or 0.
    pub systemd: &'a dyn Fn() -> u32,
    /// Print a line for the user.
    pub say: &'a dyn Fn(&str),
    pub macos: bool,
    pub paths: Paths,
    /// Whose the files of root are.
    pub root_uid: u32,
    /// The user who ran sudo.
    pub sudo_user: Option<String>,
    /// The path of this program.
    pub program: PathBuf,
    /// Whether this process is root.
    pub is_root: bool,
}

impl System<'_> {
    pub fn platform(&self) -> Platform {
        if self.macos { Platform::Macos } else { Platform::Linux }
    }
}
