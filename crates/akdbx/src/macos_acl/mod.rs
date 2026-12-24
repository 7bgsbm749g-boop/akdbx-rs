//! Extended access lists (ACLs) of open files and folders on macOS, as `chmod +a` and `chmod -a` change them.
//!
//! A private file or folder may have only entries that deny. A broker in its own account that keeps the vault in
//! the desktop user's folder accepts entries for these two accounts, and a folder above a private one may let an
//! account list and search it.
//!
//! Every function works on a descriptor that the caller opened without following symbolic links. Entries name an
//! account by its UUID, which macOS maps to and from the UID (membership.h). Other systems have no such lists: there
//! a file never has an entry, so that each check passes and the caller's checks of the mode decide.

use std::io;
use std::os::fd::BorrowedFd;

#[cfg(target_os = "macos")]
mod system;
#[cfg(target_os = "macos")]
pub use system::{add, put_state, remove, state};

#[cfg(not(target_os = "macos"))]
mod system {
    use super::*;

    pub fn entries(_fd: BorrowedFd<'_>) -> io::Result<Vec<Entry>> {
        Ok(Vec::new())
    }

    pub fn kinds(_fd: BorrowedFd<'_>) -> io::Result<Vec<i32>> {
        Ok(Vec::new())
    }
}

/// The kinds of an entry. Another number is an entry that this module does not know.
pub const ALLOW: i32 = 1;
pub const DENY: i32 = 2;

// Permissions (sys/acl.h). A folder's list, add_file, search and add_subdirectory share the bits of a file's read,
// write, execute and append.
pub const READ: u32 = 1 << 1;
pub const LIST: u32 = READ;
pub const WRITE: u32 = 1 << 2;
pub const ADD_FILE: u32 = WRITE;
pub const SEARCH: u32 = 1 << 3;
pub const DELETE: u32 = 1 << 4;
pub const APPEND: u32 = 1 << 5;
pub const ADD_SUBDIRECTORY: u32 = APPEND;
pub const DELETE_CHILD: u32 = 1 << 6;
pub const READ_ATTRIBUTES: u32 = 1 << 7;
pub const WRITE_ATTRIBUTES: u32 = 1 << 8;
pub const READ_EXTATTRIBUTES: u32 = 1 << 9;
pub const WRITE_EXTATTRIBUTES: u32 = 1 << 10;
pub const READ_SECURITY: u32 = 1 << 11;
pub const WRITE_SECURITY: u32 = 1 << 12;
pub const CHANGE_OWNER: u32 = 1 << 13;
pub const SYNCHRONIZE: u32 = 1 << 20;
pub const PERMISSIONS: [u32; 14] = [
    READ,
    WRITE,
    SEARCH,
    DELETE,
    APPEND,
    DELETE_CHILD,
    READ_ATTRIBUTES,
    WRITE_ATTRIBUTES,
    READ_EXTATTRIBUTES,
    WRITE_EXTATTRIBUTES,
    READ_SECURITY,
    WRITE_SECURITY,
    CHANGE_OWNER,
    SYNCHRONIZE,
];

// Entry flags (sys/acl.h).
pub const INHERITED: u32 = 1 << 4;
pub const FILE_INHERIT: u32 = 1 << 5;
pub const DIRECTORY_INHERIT: u32 = 1 << 6;
pub const LIMIT_INHERIT: u32 = 1 << 7;
pub const ONLY_INHERIT: u32 = 1 << 8;
pub const FLAGS: [u32; 5] = [INHERITED, FILE_INHERIT, DIRECTORY_INHERIT, LIMIT_INHERIT, ONLY_INHERIT];

/// What a reader needs of a file or a folder: its attributes, extended attributes and ACL.
pub const LOOK: u32 = READ_ATTRIBUTES | READ_EXTATTRIBUTES | READ_SECURITY;
/// The broker account in the desktop user's folders above the vault: list and search them.
pub const PASS: u32 = LIST | SEARCH | LOOK;
/// The broker account in the vault's folder: list, make, rename and remove files.
pub const FOLDER: u32 = LIST | SEARCH | ADD_FILE | ADD_SUBDIRECTORY | DELETE_CHILD | LOOK;
/// The broker account on the vault: read and write it.
pub const FILE: u32 = READ | WRITE | APPEND | LOOK;
/// The desktop user on a vault that the broker account saved: read and write, as on the user's own files.
pub const USER_FILE: u32 = FILE | WRITE_ATTRIBUTES | WRITE_EXTATTRIBUTES;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    /// [`ALLOW`], [`DENY`] or an unknown kind.
    pub kind: i32,
    /// The account that the entry names. `None` for a group or an unknown UUID.
    pub uid: Option<u32>,
    pub permissions: u32,
    pub flags: u32,
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// The entries of an open file, in order.
pub fn entries(fd: BorrowedFd<'_>) -> io::Result<Vec<Entry>> {
    system::entries(fd)
}

/// Refuse every entry that allows something, also an inherited one.
///
/// Entries that only deny are accepted, such as the usual protection of a home folder against its removal. This
/// rule is narrower than the system's own evaluation of groups and entries, so that it stays easy to check.
pub fn require_private_acl(fd: BorrowedFd<'_>) -> io::Result<()> {
    if system::kinds(fd)?.iter().all(|kind| *kind == DENY) {
        return Ok(());
    }
    Err(denied("extended allow ACLs are not supported on private macOS paths"))
}

/// The first entry that allows anything to an account outside `owners` or to a group. Deny entries are accepted.
pub fn outsider<'a>(listed: &'a [Entry], owners: &[u32]) -> Option<&'a Entry> {
    listed.iter().find(|entry| {
        entry.kind != DENY && (entry.kind != ALLOW || entry.uid.is_none_or(|uid| !owners.contains(&uid)))
    })
}

fn readable_entries(fd: BorrowedFd<'_>) -> io::Result<Vec<Entry>> {
    entries(fd).map_err(|_| denied("cannot verify macOS ACL"))
}

/// Refuse an ACL that allows anything to an account outside `owners`, or to a group.
pub fn require_owners(fd: BorrowedFd<'_>, owners: &[u32]) -> io::Result<()> {
    match outsider(&readable_entries(fd)?, owners) {
        None => Ok(()),
        Some(_) => Err(denied("an extended allow ACL names another account or a group")),
    }
}

/// True when the entries let no group in, let no account change a folder, and pass no allow entry on.
pub fn is_read_only(listed: &[Entry]) -> bool {
    listed.iter().all(|entry| {
        entry.kind == DENY
            || entry.kind == ALLOW
                && entry.uid.is_some()
                && entry.permissions & !PASS == 0
                && entry.flags & (FILE_INHERIT | DIRECTORY_INHERIT | ONLY_INHERIT) == 0
    })
}

/// Accept only entries that let one account list and search a folder above a private path.
pub fn require_read_only(fd: BorrowedFd<'_>) -> io::Result<()> {
    if is_read_only(&readable_entries(fd)?) {
        return Ok(());
    }
    Err(denied("an extended allow ACL gives a group access or lets another account change a folder"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn entry(kind: i32, uid: Option<u32>, permissions: u32, flags: u32) -> Entry {
        Entry { kind, uid, permissions, flags }
    }

    #[test]
    fn only_the_owners_may_have_allow_entries() {
        let own = entry(ALLOW, Some(501), USER_FILE, 0);
        let broker = entry(ALLOW, Some(450), FOLDER, INHERITED);
        let deny = entry(DENY, None, DELETE, 0);
        assert_eq!(outsider(&[own, broker, deny], &[501, 450]), None);
        for bad in [entry(ALLOW, None, READ, 0), entry(ALLOW, Some(502), READ, 0), entry(3, Some(501), 0, 0)]
        {
            assert_eq!(outsider(&[deny, own, bad], &[501, 450]), Some(&bad));
        }
    }

    #[test]
    fn a_folder_above_may_only_be_listed_and_searched() {
        let deny = entry(DENY, None, DELETE, FILE_INHERIT);
        assert!(is_read_only(&[]) && is_read_only(&[deny, entry(ALLOW, Some(450), PASS, INHERITED)]));
        for bad in [
            entry(ALLOW, None, LIST, 0),
            entry(ALLOW, Some(450), PASS | ADD_FILE, 0),
            entry(ALLOW, Some(450), DELETE_CHILD, 0),
            entry(ALLOW, Some(450), WRITE_SECURITY, 0),
            entry(ALLOW, Some(450), LIST, FILE_INHERIT),
            entry(ALLOW, Some(450), LIST, DIRECTORY_INHERIT),
            entry(ALLOW, Some(450), LIST, ONLY_INHERIT),
            entry(0, Some(450), LIST, 0),
        ] {
            assert!(!is_read_only(&[deny, bad]), "{bad:?}");
        }
    }
}
