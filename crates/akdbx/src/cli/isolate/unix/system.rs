//! What the isolate command uses of the computer. Tests give a scripted one.

use super::wheel::{Fetch, Platform};
use crate::cli::process::Runner;
use crate::json::Value;
use crate::users::User;
use rustix::fs::{AtFlags, Gid, Uid};
use std::ffi::OsStr;
use std::io;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Tag, permissions and user or group number of a POSIX ACL entry.
pub type PosixEntry = (u16, u16, u32);

/// An entry of an extended ACL of macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// [`acl::ALLOW`], [`acl::DENY`] or an unknown kind.
    pub kind: i32,
    /// The account that the entry names. `None` for a group or an unknown one.
    pub uid: Option<u32>,
    pub permissions: u32,
    pub flags: u32,
}

/// The numbers of the extended ACLs of macOS (`sys/acl.h`). A folder's list, add_file, search and add_subdirectory
/// share the bits of a file's read, write, execute and append.
pub mod acl {
    pub const ALLOW: i32 = 1;
    pub const DENY: i32 = 2;
    pub const READ: u32 = 1 << 1;
    pub const WRITE: u32 = 1 << 2;
    pub const SEARCH: u32 = 1 << 3;
    pub const APPEND: u32 = 1 << 5;
    pub const DELETE_CHILD: u32 = 1 << 6;
    pub const INHERITED: u32 = 1 << 4;
    pub const FILE_INHERIT: u32 = 1 << 5;
    pub const ONLY_INHERIT: u32 = 1 << 8;
    /// Attributes, extended attributes and the ACL itself.
    pub const LOOK: u32 = 1 << 7 | 1 << 9 | 1 << 11;
    /// The broker account in the folders above the vault: list and search them.
    pub const PASS: u32 = READ | SEARCH | LOOK;
    /// The broker account in the vault's folder: list, make, rename and remove files.
    pub const FOLDER: u32 = READ | SEARCH | WRITE | APPEND | DELETE_CHILD | LOOK;
    /// The broker account on the vault: read and write it.
    pub const FILE: u32 = READ | WRITE | APPEND | LOOK;
}

fn unavailable<T>(what: &str) -> io::Result<T> {
    let message = format!("{what} are not available in this build");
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

    fn acl_entries(&self, _fd: BorrowedFd<'_>) -> io::Result<Vec<Entry>> {
        unavailable("macOS ACLs")
    }

    /// Add an explicit entry that allows an account the permissions. Return true when the ACL changed.
    fn acl_add(&self, _fd: BorrowedFd<'_>, _uid: u32, _permissions: u32, _flags: u32) -> io::Result<bool> {
        unavailable("macOS ACLs")
    }

    fn acl_remove(&self, _fd: BorrowedFd<'_>, _uid: u32, _permissions: u32, _flags: u32) -> io::Result<bool> {
        unavailable("macOS ACLs")
    }

    /// The whole extended ACL as text, `None` for a file without one.
    fn acl_state(&self, _fd: BorrowedFd<'_>) -> io::Result<Option<String>> {
        unavailable("macOS ACLs")
    }

    fn put_acl_state(&self, _fd: BorrowedFd<'_>, _state: Option<&str>) -> io::Result<()> {
        unavailable("macOS ACLs")
    }

    /// The first number of the version of macOS.
    fn macos_version(&self) -> Option<u32> {
        None
    }

    /// A property list in Apple's XML form. The error says why a value has no form there.
    fn write_plist(&self, _value: &Value) -> Result<String, String> {
        Err("property lists are not available in this build".to_owned())
    }

    fn read_plist(&self, _data: &[u8]) -> Option<Value> {
        None
    }
}

/// The access lists and owners of this computer.
pub struct ThisComputer;

impl Rights for ThisComputer {}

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
