//! Linux POSIX ACLs on open files, as `setfacl -m` changes them.
//!
//! `akdbx isolate` gives the broker account access to the desktop user's vault and its folders. It works on
//! descriptors that it opened without following symbolic links, so it never changes a file that a link names.

use rustix::fs::{XattrFlags, fgetxattr, fremovexattr, fsetxattr, fstat};
use rustix::io::Errno;
use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd, AsRawFd};

pub const ACCESS: &str = "system.posix_acl_access";
pub const DEFAULT: &str = "system.posix_acl_default";
const VERSION: u32 = 2;
pub const USER_OBJ: u16 = 0x01;
pub const USER: u16 = 0x02;
pub const GROUP_OBJ: u16 = 0x04;
pub const GROUP: u16 = 0x08;
pub const MASK: u16 = 0x10;
pub const OTHER: u16 = 0x20;
pub const NO_ID: u32 = u32::MAX;
pub const READ: u16 = 4;
pub const WRITE: u16 = 2;
pub const EXECUTE: u16 = 1;

/// Tag, permissions and user or group number.
pub type AclEntry = (u16, u16, u32);

fn unknown(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn unsupported(error: Errno) -> io::Error {
    if error == Errno::NOTSUP || error == Errno::OPNOTSUPP {
        io::Error::new(io::ErrorKind::Unsupported, "this file system keeps no POSIX ACL")
    } else {
        error.into()
    }
}

pub fn parse(raw: &[u8]) -> io::Result<Vec<AclEntry>> {
    let entries = raw.strip_prefix(&VERSION.to_le_bytes()).filter(|rest| rest.len().is_multiple_of(8));
    let entries = entries.ok_or_else(|| unknown("an ACL with an unknown form"))?;
    Ok(entries
        .as_chunks::<8>()
        .0
        .iter()
        .map(|e| {
            (
                u16::from_le_bytes([e[0], e[1]]),
                u16::from_le_bytes([e[2], e[3]]),
                u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
            )
        })
        .collect())
}

/// The extended attribute of these entries, in the order that the kernel requires.
pub fn pack(entries: &[AclEntry]) -> Vec<u8> {
    let mut ordered = entries.to_vec();
    ordered.sort_by_key(|(tag, _, id)| (*tag, if matches!(*tag, USER | GROUP) { *id } else { 0 }));
    let mut raw = VERSION.to_le_bytes().to_vec();
    for (tag, perm, id) in ordered {
        raw.extend(tag.to_le_bytes());
        raw.extend(perm.to_le_bytes());
        raw.extend(id.to_le_bytes());
    }
    raw
}

fn name(default: bool) -> &'static str {
    if default { DEFAULT } else { ACCESS }
}

/// The entries of an ACL of an open file, or `None` when it has none.
pub fn read(fd: impl AsFd, default: bool) -> io::Result<Option<Vec<AclEntry>>> {
    read_attribute(|buffer| fgetxattr(&fd, name(default), buffer))
}

/// The access ACL of a descriptor that may be open only as a path (`O_PATH`).
pub fn read_path_fd(fd: impl AsFd) -> io::Result<Option<Vec<AclEntry>>> {
    let path = format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd());
    read_attribute(|buffer| rustix::fs::getxattr(&path, ACCESS, buffer))
}

fn read_attribute(
    mut get: impl FnMut(&mut [u8]) -> rustix::io::Result<usize>,
) -> io::Result<Option<Vec<AclEntry>>> {
    // The kernel limits an attribute to 64 KiB.
    let mut raw = vec![0; 64 * 1024];
    match get(&mut raw) {
        Ok(size) => parse(&raw[..size]).map(Some),
        Err(Errno::NODATA) => Ok(None),
        Err(error) => Err(unsupported(error)),
    }
}

pub fn write(fd: impl AsFd, default: bool, entries: &[AclEntry]) -> io::Result<()> {
    fsetxattr(fd, name(default), &pack(entries), XattrFlags::empty()).map_err(unsupported)
}

/// The three base entries that the mode bits stand for.
pub fn from_mode(mode: u32) -> Vec<AclEntry> {
    let bits = |shift: u32| ((mode >> shift) & 7) as u16;
    vec![(USER_OBJ, bits(6), NO_ID), (GROUP_OBJ, bits(3), NO_ID), (OTHER, bits(0), NO_ID)]
}

fn base(tag: u16) -> bool {
    matches!(tag, USER_OBJ | GROUP_OBJ | OTHER)
}

fn union(entries: &[AclEntry]) -> u16 {
    entries.iter().filter(|e| matches!(e.0, GROUP_OBJ | USER | GROUP)).fold(0, |mask, e| mask | e.1)
}

/// `entries` with permissions added for a user, and the mask computed again, as `setfacl -m u:UID:PERMS`:
/// an entry for that user keeps its other permissions.
pub fn with_user(entries: &[AclEntry], uid: u32, perms: u16) -> io::Result<Vec<AclEntry>> {
    let mut named: BTreeMap<(u16, u32), u16> =
        entries.iter().filter(|e| matches!(e.0, USER | GROUP)).map(|e| ((e.0, e.2), e.1)).collect();
    *named.entry((USER, uid)).or_default() |= perms;
    let mut result: Vec<AclEntry> = entries.iter().copied().filter(|e| base(e.0)).collect();
    let mut tags: Vec<u16> = result.iter().map(|e| e.0).collect();
    tags.sort_unstable();
    if tags != [USER_OBJ, GROUP_OBJ, OTHER] {
        return Err(unknown("an ACL without its three base entries"));
    }
    result.extend(named.into_iter().map(|((tag, id), perm)| (tag, perm, id)));
    let mask = union(&result);
    result.push((MASK, mask, NO_ID));
    Ok(result)
}

fn same(left: &[AclEntry], right: &[AclEntry]) -> bool {
    let sorted = |entries: &[AclEntry]| {
        let mut entries = entries.to_vec();
        entries.sort_unstable();
        entries
    };
    sorted(left) == sorted(right)
}

/// Give a user permissions on an open file, or with `default` on new files in an open folder. A folder
/// without a default ACL starts one from its base entries, as setfacl does. Return true when it changed.
pub fn grant(fd: impl AsFd, uid: u32, perms: u16, default: bool) -> io::Result<bool> {
    let mode = fstat(&fd)?.st_mode;
    if default && rustix::fs::FileType::from_raw_mode(mode) != rustix::fs::FileType::Directory {
        return Err(io::Error::new(io::ErrorKind::NotADirectory, "a default ACL needs a folder"));
    }
    let current = read(&fd, default)?;
    let start = match &current {
        Some(entries) => entries.clone(),
        // The mode's group bits do not show the owning group's entry once a mask exists.
        None => match if default { read(&fd, false)? } else { None } {
            Some(access) => access.into_iter().filter(|e| base(e.0)).collect(),
            None => from_mode(mode),
        },
    };
    let entries = with_user(&start, uid, perms)?;
    if current.is_some_and(|current| same(&entries, &current)) {
        return Ok(false);
    }
    write(&fd, default, &entries)?;
    Ok(true)
}

/// Whether the ACL exists, and the permissions of the named entry for a user.
pub fn entry(fd: impl AsFd, uid: u32, default: bool) -> io::Result<(bool, Option<u16>)> {
    Ok(match read(fd, default)? {
        None => (false, None),
        Some(entries) => (true, entries.iter().find(|e| e.0 == USER && e.2 == uid).map(|e| e.1)),
    })
}

pub fn mask(fd: impl AsFd, default: bool) -> io::Result<Option<u16>> {
    Ok(read(fd, default)?.unwrap_or_default().iter().find(|e| e.0 == MASK).map(|e| e.1))
}

/// Put the named entry for a user back as [`entry`] saw it; `perms` `None` removes it. The mask becomes the
/// earlier one, or else the union of the group class. A default ACL that did not exist before is removed when
/// no named entry is left. Undo several grants in reverse order. Return true when the ACL changed.
pub fn restore(
    fd: impl AsFd,
    uid: u32,
    perms: Option<u16>,
    existed: bool,
    mask: Option<u16>,
    default: bool,
) -> io::Result<bool> {
    let Some(current) = read(&fd, default)? else { return Ok(false) };
    let mut rest = without(&current, uid);
    rest.extend(perms.map(|perms| (USER, perms, uid)));
    if let Some(mask) = mask {
        rest.push((MASK, mask, NO_ID));
    } else if rest.iter().any(|e| matches!(e.0, USER | GROUP)) {
        rest.push((MASK, union(&rest), NO_ID));
    } else if default && !existed {
        fremovexattr(&fd, DEFAULT)?;
        return Ok(true);
    }
    if same(&rest, &current) {
        return Ok(false);
    }
    write(&fd, default, &rest)?;
    Ok(true)
}

fn without(entries: &[AclEntry], uid: u32) -> Vec<AclEntry> {
    entries.iter().copied().filter(|e| !(e.0 == USER && e.2 == uid) && e.0 != MASK).collect()
}

/// The effective permissions of the named entry for a user; 0 when it has none.
pub fn user_perms(fd: impl AsFd, uid: u32) -> io::Result<u16> {
    let entries = read(fd, false)?.unwrap_or_default();
    let mask = entries.iter().find(|e| e.0 == MASK).map_or(7, |e| e.1);
    Ok(entries.iter().find(|e| e.0 == USER && e.2 == uid).map_or(0, |e| e.1 & mask))
}

/// Remove the named entry for a user. A default ACL with only base entries left is removed; an access ACL
/// then gives the mode bits their meaning back. Return true when it changed.
pub fn revoke(fd: impl AsFd, uid: u32, default: bool) -> io::Result<bool> {
    let Some(current) = read(&fd, default)? else { return Ok(false) };
    if !current.iter().any(|e| e.0 == USER && e.2 == uid) {
        return Ok(false);
    }
    let mut rest = without(&current, uid);
    if rest.iter().any(|e| matches!(e.0, USER | GROUP)) {
        rest.push((MASK, union(&rest), NO_ID));
    } else if default {
        fremovexattr(&fd, DEFAULT)?;
        return Ok(true);
    }
    write(&fd, default, &rest)?;
    Ok(true)
}

/// True when only the owners named here can write: no group and no other user, after the mask.
pub fn writable_only_by(entries: &[AclEntry], owners: &[u32]) -> bool {
    let mask = entries.iter().find(|e| e.0 == MASK).map_or(7, |e| e.1);
    !entries.iter().any(|(tag, perm, id)| match *tag {
        OTHER => perm & WRITE != 0,
        GROUP_OBJ | GROUP => perm & mask & WRITE != 0,
        USER => perm & mask & WRITE != 0 && !owners.contains(id),
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_grant_and_its_undo_leave_the_folder_as_it_was() {
        let folder = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        let fd = File::open(folder.path()).unwrap();
        for default in [false, true] {
            if let Err(error) = grant(&fd, 12345, READ | WRITE, default) {
                assert_eq!(error.kind(), io::ErrorKind::Unsupported);
                return;
            }
            assert!(!grant(&fd, 12345, READ, default).unwrap());
            assert_eq!(entry(&fd, 12345, default).unwrap(), (true, Some(READ | WRITE)));
        }
        assert_eq!(user_perms(&fd, 12345).unwrap(), READ | WRITE);
        let entries = read_path_fd(&fd).unwrap().unwrap();
        assert!(writable_only_by(&entries, &[12345]) && !writable_only_by(&entries, &[]));
        assert!(revoke(&fd, 12345, true).unwrap() && revoke(&fd, 12345, false).unwrap());
        assert_eq!(read(&fd, true).unwrap(), None);
        assert_eq!(fstat(&fd).unwrap().st_mode & 0o777, 0o750);
    }

    #[test]
    fn unknown_forms_are_refused() {
        assert!(parse(b"").is_err() && parse(&[1, 0, 0, 0]).is_err() && parse(&[2, 0, 0, 0, 1]).is_err());
        assert_eq!(
            parse(&pack(&from_mode(0o640))).unwrap(),
            [(USER_OBJ, 6, NO_ID), (GROUP_OBJ, 4, NO_ID), (OTHER, 0, NO_ID)]
        );
    }
}
