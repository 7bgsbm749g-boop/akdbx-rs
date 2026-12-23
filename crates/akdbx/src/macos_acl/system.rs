//! The ACL functions of libSystem (sys/acl.h, membership.h).

use super::{ALLOW, Entry, FLAGS, INHERITED, PERMISSIONS, denied};
use std::ffi::{c_int, c_void};
use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::ptr::{NonNull, null_mut};

/// `ACL_TYPE_EXTENDED`
const EXTENDED: c_int = 0x100;
/// `ACL_FIRST_ENTRY` and `ACL_NEXT_ENTRY`
const FIRST: c_int = 0;
const NEXT: c_int = -1;
/// The most entries of one ACL (`ACL_MAX_ENTRIES`), and the most that fit in the page of the kernel's format.
const MAX_ENTRIES: usize = 128;
const PAGE_ENTRIES: usize = 169;
/// `ID_TYPE_UID`
const ID_IS_UID: c_int = 0;
/// More than the 44 bytes of the external form's header and the 24 bytes of each of [`MAX_ENTRIES`] entries.
const MAX_STATE: usize = 4096;

type Pointer = *mut c_void;
type Uuid = [u8; 16];

unsafe extern "C" {
    fn acl_get_fd_np(fd: c_int, kind: c_int) -> Pointer;
    fn acl_set_fd_np(fd: c_int, acl: Pointer, kind: c_int) -> c_int;
    fn acl_init(count: c_int) -> Pointer;
    fn acl_free(object: Pointer) -> c_int;
    fn acl_get_entry(acl: Pointer, which: c_int, entry: *mut Pointer) -> c_int;
    fn acl_create_entry_np(acl: *mut Pointer, entry: *mut Pointer, index: c_int) -> c_int;
    fn acl_delete_entry(acl: Pointer, entry: Pointer) -> c_int;
    fn acl_get_tag_type(entry: Pointer, kind: *mut c_int) -> c_int;
    fn acl_set_tag_type(entry: Pointer, kind: c_int) -> c_int;
    fn acl_get_qualifier(entry: Pointer) -> Pointer;
    fn acl_set_qualifier(entry: Pointer, qualifier: *const c_void) -> c_int;
    fn acl_get_permset(entry: Pointer, set: *mut Pointer) -> c_int;
    fn acl_set_permset(entry: Pointer, set: Pointer) -> c_int;
    fn acl_clear_perms(set: Pointer) -> c_int;
    fn acl_add_perm(set: Pointer, permission: c_int) -> c_int;
    fn acl_get_perm_np(set: Pointer, permission: c_int) -> c_int;
    fn acl_get_flagset_np(object: Pointer, set: *mut Pointer) -> c_int;
    fn acl_set_flagset_np(object: Pointer, set: Pointer) -> c_int;
    fn acl_clear_flags_np(set: Pointer) -> c_int;
    fn acl_add_flag_np(set: Pointer, flag: c_int) -> c_int;
    fn acl_get_flag_np(set: Pointer, flag: c_int) -> c_int;
    fn acl_size(acl: Pointer) -> isize;
    fn acl_copy_ext_native(buffer: Pointer, acl: Pointer, size: isize) -> isize;
    fn acl_copy_int_native(buffer: *const c_void) -> Pointer;
    fn mbr_uid_to_uuid(uid: u32, uuid: *mut u8) -> c_int;
    fn mbr_uuid_to_id(uuid: *const u8, id: *mut u32, kind: *mut c_int) -> c_int;
}

/// A failed call: what could not be done and the system's error.
#[derive(Debug)]
struct Failure {
    what: String,
    code: i32,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[Errno {}] {}", self.code, self.what)
    }
}

impl std::error::Error for Failure {}

fn error(code: i32, what: String) -> io::Error {
    io::Error::new(io::Error::from_raw_os_error(code).kind(), Failure { what, code })
}

fn errno_name(code: i32) -> String {
    let name = match code {
        libc::EPERM => "EPERM",
        libc::ENOENT => "ENOENT",
        libc::EIO => "EIO",
        libc::EBADF => "EBADF",
        libc::ENOMEM => "ENOMEM",
        libc::EACCES => "EACCES",
        libc::EINVAL => "EINVAL",
        libc::ENOSPC => "ENOSPC",
        libc::EROFS => "EROFS",
        libc::ERANGE => "ERANGE",
        libc::ENOTSUP => "ENOTSUP",
        libc::EOPNOTSUPP => "EOPNOTSUPP",
        _ => return code.to_string(),
    };
    name.to_owned()
}

/// An old error number must not be taken for the result of the next call.
fn clear_errno() {
    // SAFETY: the function gives the address of this thread's own error number.
    unsafe { *libc::__error() = 0 };
}

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn failed(what: &str) -> io::Error {
    let code = match errno() {
        0 => libc::EINVAL,
        code => code,
    };
    error(code, format!("{what}: {}", errno_name(code)))
}

/// Turn the status of a call into a result.
fn done(status: c_int, what: &str) -> io::Result<()> {
    if status == 0 { Ok(()) } else { Err(failed(what)) }
}

/// An ACL in memory.
struct Acl(NonNull<c_void>);

impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: this value owns the ACL, and it is released once.
        unsafe { acl_free(self.0.as_ptr()) };
    }
}

/// An entry of an ACL. It is good until the ACL changes or ends, so no function of this module returns one.
#[derive(Clone, Copy)]
struct Handle(Pointer);

impl Acl {
    /// The ACL of an open file. `None` when it has none.
    fn of(fd: BorrowedFd<'_>) -> io::Result<Option<Acl>> {
        clear_errno();
        // SAFETY: a plain call with an open descriptor.
        match NonNull::new(unsafe { acl_get_fd_np(fd.as_raw_fd(), EXTENDED) }) {
            Some(acl) => Ok(Some(Acl(acl))),
            None if errno() == libc::ENOENT => Ok(None),
            None => Err(failed("cannot read the ACL")),
        }
    }

    fn empty() -> io::Result<Acl> {
        clear_errno();
        // SAFETY: a plain call. The caller owns the result.
        NonNull::new(unsafe { acl_init(1) }).map(Acl).ok_or_else(|| failed("cannot make an ACL"))
    }

    fn pointer(&self) -> Pointer {
        self.0.as_ptr()
    }

    /// Every entry in order, at most `limit`.
    fn handles(&self, limit: usize) -> io::Result<Vec<Handle>> {
        let mut found = Vec::new();
        let mut entry = null_mut();
        while found.len() <= limit {
            clear_errno();
            let which = if found.is_empty() { FIRST } else { NEXT };
            // SAFETY: the ACL is alive, and `entry` has room for one pointer.
            if unsafe { acl_get_entry(self.pointer(), which, &mut entry) } != 0 {
                // This number says that there is no further entry.
                return match errno() {
                    libc::EINVAL => Ok(found),
                    _ => Err(failed("cannot read an ACL entry")),
                };
            }
            found.push(Handle(entry));
        }
        Err(error(libc::E2BIG, "the ACL has more entries than macOS keeps".to_owned()))
    }

    fn entries(&self) -> io::Result<Vec<(Handle, Entry)>> {
        self.handles(MAX_ENTRIES)?.into_iter().map(|handle| Ok((handle, handle.entry()?))).collect()
    }

    fn put(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        clear_errno();
        // SAFETY: the ACL is alive and the descriptor is open.
        let status = unsafe { acl_set_fd_np(fd.as_raw_fd(), self.pointer(), EXTENDED) };
        done(status, "cannot change the ACL")
    }

    /// Make a new entry at a place.
    fn create(&mut self, place: usize) -> io::Result<Handle> {
        let index = c_int::try_from(place).map_err(|_| io::ErrorKind::InvalidInput)?;
        let (mut acl, mut entry) = (self.pointer(), null_mut());
        clear_errno();
        // SAFETY: both pointers have room for one pointer. The call can move the ACL, and then gives its new
        // address and releases the old one.
        let status = unsafe { acl_create_entry_np(&mut acl, &mut entry, index) };
        let result = done(status, "cannot add an ACL entry");
        self.0 = NonNull::new(acl).unwrap_or(self.0);
        result.map(|()| Handle(entry))
    }
}

impl Handle {
    // SAFETY of the calls below: the entry belongs to a live ACL that did not change, and each output has room for
    // the value of its type. The sets are parts of the entry.

    fn kind(self) -> io::Result<c_int> {
        let mut kind = 0;
        clear_errno();
        // SAFETY: see above.
        done(unsafe { acl_get_tag_type(self.0, &mut kind) }, "cannot read an ACL entry type")?;
        Ok(kind)
    }

    /// The account that the entry names. `None` for a group or an unknown UUID.
    fn uid(self) -> io::Result<Option<u32>> {
        clear_errno();
        // SAFETY: the result is null or the 16 bytes of a UUID that the caller releases.
        unsafe {
            let uuid = acl_get_qualifier(self.0);
            if uuid.is_null() {
                return Err(failed("cannot read whom an ACL entry names"));
            }
            let (mut id, mut kind) = (0, 0);
            let status = mbr_uuid_to_id(uuid.cast(), &mut id, &mut kind);
            acl_free(uuid);
            Ok((status == 0 && kind == ID_IS_UID).then_some(id))
        }
    }

    /// The set of permissions and the set of flags of the entry.
    fn sets(self, what: &str) -> io::Result<(Pointer, Pointer)> {
        let (mut permissions, mut flags) = (null_mut(), null_mut());
        clear_errno();
        // SAFETY: see above.
        unsafe {
            done(acl_get_permset(self.0, &mut permissions), what)?;
            done(acl_get_flagset_np(self.0, &mut flags), what)?;
        }
        Ok((permissions, flags))
    }

    fn entry(self) -> io::Result<Entry> {
        let (kind, uid) = (self.kind()?, self.uid()?);
        let (permissions, flags) = self.sets("cannot read the permissions of an ACL entry")?;
        let sum = |bits: &[u32], has: &dyn Fn(c_int) -> c_int| {
            bits.iter().filter(|bit| has(**bit as c_int) == 1).sum::<u32>()
        };
        Ok(Entry {
            kind,
            uid,
            // SAFETY: see above.
            permissions: sum(&PERMISSIONS, &|bit| unsafe { acl_get_perm_np(permissions, bit) }),
            // SAFETY: see above.
            flags: sum(&FLAGS, &|bit| unsafe { acl_get_flag_np(flags, bit) }),
        })
    }

    fn allow(self, uuid: &Uuid, permissions: u32, flags: u32) -> io::Result<()> {
        const WHAT: &str = "cannot fill an ACL entry";
        let bits = |all: &'static [u32], wanted: u32| {
            all.iter().filter(move |bit| **bit & wanted != 0).map(|bit| *bit as c_int)
        };
        clear_errno();
        // SAFETY: see above. The library copies the UUID.
        unsafe {
            done(acl_set_tag_type(self.0, ALLOW), WHAT)?;
            done(acl_set_qualifier(self.0, uuid.as_ptr().cast()), WHAT)?;
            let (permission_set, flag_set) = self.sets(WHAT)?;
            done(acl_clear_perms(permission_set), WHAT)?;
            done(acl_clear_flags_np(flag_set), WHAT)?;
            for bit in bits(&PERMISSIONS, permissions) {
                done(acl_add_perm(permission_set, bit), WHAT)?;
            }
            for bit in bits(&FLAGS, flags) {
                done(acl_add_flag_np(flag_set, bit), WHAT)?;
            }
            done(acl_set_permset(self.0, permission_set), WHAT)?;
            done(acl_set_flagset_np(self.0, flag_set), WHAT)
        }
    }
}

pub fn entries(fd: BorrowedFd<'_>) -> io::Result<Vec<Entry>> {
    let Some(acl) = Acl::of(fd)? else { return Ok(Vec::new()) };
    Ok(acl.entries()?.into_iter().map(|(_, entry)| entry).collect())
}

/// Only the kind of each entry, so that a check of a private file does not depend on the account database.
pub fn kinds(fd: BorrowedFd<'_>) -> io::Result<Vec<i32>> {
    let Some(acl) = Acl::of(fd).map_err(|_| denied("cannot verify macOS ACL"))? else {
        return Ok(Vec::new());
    };
    let handles = acl.handles(PAGE_ENTRIES).map_err(|error| match error.kind() {
        io::ErrorKind::ArgumentListTooLong => denied("macOS ACL exceeds the supported limit"),
        _ => denied("cannot inspect macOS ACL"),
    })?;
    // An entry whose kind cannot be read counts as an unknown kind, which no check accepts.
    Ok(handles.into_iter().map(|handle| handle.kind().unwrap_or(0)).collect())
}

fn uuid_of(uid: u32) -> io::Result<Uuid> {
    let mut uuid = Uuid::default();
    // SAFETY: the output has the 16 bytes of a UUID.
    match unsafe { mbr_uid_to_uuid(uid, uuid.as_mut_ptr()) } {
        0 => Ok(uuid),
        _ => Err(error(libc::ENOENT, format!("macOS has no account UUID for UID {uid}"))),
    }
}

fn allowed(uid: u32, permissions: u32, flags: u32) -> Entry {
    Entry { kind: ALLOW, uid: Some(uid), permissions, flags }
}

/// Allow `uid` the `permissions` with an explicit entry, unless the same entry is there already.
///
/// The entry goes after the explicit entries and before the inherited ones, where `chmod +a` puts an allow entry.
/// True when the ACL changed.
pub fn add(fd: BorrowedFd<'_>, uid: u32, permissions: u32, flags: u32) -> io::Result<bool> {
    let old = Acl::of(fd)?;
    let listed = match &old {
        Some(acl) => acl.entries()?,
        None => Vec::new(),
    };
    if listed.iter().any(|(_, entry)| *entry == allowed(uid, permissions, flags)) {
        return Ok(false);
    }
    let place = listed.iter().position(|(_, entry)| entry.flags & INHERITED != 0).unwrap_or(listed.len());
    let mut acl = old.map_or_else(Acl::empty, Ok)?;
    let entry = acl.create(place)?;
    entry.allow(&uuid_of(uid)?, permissions, flags)?;
    acl.put(fd)?;
    Ok(true)
}

/// Remove the entries that allow `uid` exactly these `permissions` with exactly these `flags`.
///
/// Other entries, also other entries of `uid`, stay. True when the ACL changed.
pub fn remove(fd: BorrowedFd<'_>, uid: u32, permissions: u32, flags: u32) -> io::Result<bool> {
    let Some(acl) = Acl::of(fd)? else { return Ok(false) };
    let mut changed = false;
    loop {
        // A removal can move the other entries, so each step lists them again.
        let found = acl.entries()?.into_iter().find(|(_, entry)| *entry == allowed(uid, permissions, flags));
        let Some((handle, _)) = found else { break };
        clear_errno();
        // SAFETY: the entry belongs to this live ACL, which did not change since it was listed.
        done(unsafe { acl_delete_entry(acl.pointer(), handle.0) }, "cannot remove an ACL entry")?;
        changed = true;
    }
    if changed {
        acl.put(fd)?;
    }
    Ok(changed)
}

/// Room for the external form of any ACL, with the alignment of its numbers.
#[repr(C, align(8))]
struct Space([u8; MAX_STATE]);

/// The ACL of an open file as hexadecimal text, for [`put_state`]. `None` when it has none.
pub fn state(fd: BorrowedFd<'_>) -> io::Result<Option<String>> {
    let Some(acl) = Acl::of(fd)? else { return Ok(None) };
    let mut space = Space([0; MAX_STATE]);
    clear_errno();
    // SAFETY: the ACL is alive.
    let size = unsafe { acl_size(acl.pointer()) };
    let bytes = usize::try_from(size).ok().filter(|size| (1..=MAX_STATE).contains(size));
    let bytes = bytes.ok_or_else(|| failed("cannot measure the ACL"))?;
    // SAFETY: the buffer has room for `size` bytes.
    if unsafe { acl_copy_ext_native(space.0.as_mut_ptr().cast(), acl.pointer(), size) } != size {
        return Err(failed("cannot copy the ACL"));
    }
    Ok(Some(crate::versions::hex(&space.0[..bytes])))
}

fn bytes_of(text: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> =
        text.chars().map(|c| c.to_digit(16).and_then(|digit| u8::try_from(digit).ok())).collect();
    let (pairs, rest) = digits.as_deref()?.as_chunks::<2>();
    rest.is_empty().then(|| pairs.iter().map(|[high, low]| high << 4 | low).collect())
}

/// Give an open file the ACL that [`state`] returned: none for `None`.
pub fn put_state(fd: BorrowedFd<'_>, value: Option<&str>) -> io::Result<()> {
    let Some(value) = value else { return Acl::empty()?.put(fd) };
    let bytes = bytes_of(value).filter(|bytes| bytes.len() <= MAX_STATE);
    let bytes = bytes.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid ACL state"))?;
    let mut space = Space([0; MAX_STATE]);
    space.0[..bytes.len()].copy_from_slice(&bytes);
    clear_errno();
    // SAFETY: the library refuses a count above the limit of one ACL, and the buffer has room for that many entries,
    // so that it reads only this buffer.
    let acl = NonNull::new(unsafe { acl_copy_int_native(space.0.as_ptr().cast()) });
    acl.map(Acl).ok_or_else(|| failed("cannot make an ACL"))?.put(fd)
}

#[cfg(test)]
mod tests {
    use super::super::{FILE, READ, USER_FILE, require_owners, require_private_acl};
    use super::*;
    use crate::runtime::{RuntimeFolder, open_runtime_folder, own_uid};
    use crate::testing::private_folder;
    use std::fs::File;
    use std::os::fd::AsFd;
    use std::path::Path;
    use std::process::Command;

    /// An account of every macOS computer that is not the one of the test.
    const DAEMON: u32 = 1;

    fn chmod(arguments: &[&str], path: &Path) {
        assert!(Command::new("/bin/chmod").args(arguments).arg(path).status().unwrap().success());
    }

    fn file() -> (tempfile::TempDir, std::path::PathBuf, File) {
        let (folder, path) = private_folder();
        let path = path.join("synthetic");
        std::fs::write(&path, "synthetic").unwrap();
        let file = File::open(&path).unwrap();
        (folder, path, file)
    }

    #[test]
    fn entries_are_added_once_and_removed_exactly() {
        let (_folder, path, file) = file();
        let fd = file.as_fd();
        assert_eq!((entries(fd).unwrap(), state(fd).unwrap()), (vec![], None));
        require_private_acl(fd).unwrap();
        assert!(!remove(fd, DAEMON, FILE, 0).unwrap());
        assert!(add(fd, DAEMON, FILE, 0).unwrap() && !add(fd, DAEMON, FILE, 0).unwrap());
        assert!(add(fd, own_uid(), USER_FILE, 0).unwrap());
        let both = [allowed(DAEMON, FILE, 0), allowed(own_uid(), USER_FILE, 0)];
        assert_eq!(entries(fd).unwrap(), both);
        require_owners(fd, &[DAEMON, own_uid()]).unwrap();
        assert_eq!(
            require_owners(fd, &[own_uid()]).unwrap_err().to_string(),
            "an extended allow ACL names another account or a group"
        );
        let saved = state(fd).unwrap();
        assert!(!remove(fd, DAEMON, READ, 0).unwrap() && remove(fd, DAEMON, FILE, 0).unwrap());
        assert_eq!(entries(fd).unwrap(), both[1..]);
        put_state(fd, saved.as_deref()).unwrap();
        assert_eq!((entries(fd).unwrap(), state(fd).unwrap()), (both.to_vec(), saved));
        put_state(fd, None).unwrap();
        assert_eq!(entries(fd).unwrap(), []);
        assert!(put_state(fd, Some("0")).is_err() && put_state(fd, Some("zz")).is_err());
        // The system's own tool wrote the same bits.
        chmod(&["+a", "daemon allow read,write,append,readattr,readextattr,readsecurity"], &path);
        assert_eq!(entries(fd).unwrap(), both[..1]);
        chmod(&["+a", "staff allow read"], &path);
        assert!(entries(fd).unwrap().contains(&Entry { uid: None, ..allowed(0, READ, 0) }));
    }

    #[test]
    fn a_new_entry_goes_before_the_inherited_ones() {
        let (_folder, base) = private_folder();
        chmod(&["+a", "daemon allow list,search,file_inherit"], &base);
        std::fs::write(base.join("child"), "").unwrap();
        let file = File::open(base.join("child")).unwrap();
        let inherited = entries(file.as_fd()).unwrap();
        assert!(inherited.len() == 1 && inherited[0].flags & INHERITED != 0);
        assert!(add(file.as_fd(), own_uid(), READ, 0).unwrap());
        assert_eq!(entries(file.as_fd()).unwrap(), [allowed(own_uid(), READ, 0), inherited[0]]);
    }

    #[test]
    fn a_private_file_may_only_have_deny_entries() {
        let (_folder, path, file) = file();
        chmod(&["+a", "everyone deny delete"], &path);
        require_private_acl(file.as_fd()).unwrap();
        chmod(&["+a", "everyone allow read"], &path);
        assert_eq!(
            require_private_acl(file.as_fd()).unwrap_err().to_string(),
            "extended allow ACLs are not supported on private macOS paths"
        );
    }

    #[test]
    fn a_folder_above_a_private_one_may_let_others_list_and_search_it_only() {
        let (_folder, base) = private_folder();
        let how = RuntimeFolder { create: true, ..RuntimeFolder::default() };
        let folder = base.join("runtime");
        open_runtime_folder(&folder, how).unwrap();
        chmod(&["+a", "daemon allow list,search,readattr,readextattr,readsecurity"], &base);
        open_runtime_folder(&folder, RuntimeFolder::default()).unwrap();
        for entry in [
            "daemon allow add_file",
            "daemon allow delete_child",
            "daemon allow writesecurity",
            "daemon allow list,search,file_inherit",
            "daemon allow list,directory_inherit",
            "everyone allow list,search",
            "staff allow list",
        ] {
            chmod(&["-N"], &base);
            chmod(&["+a", entry], &base);
            let error = open_runtime_folder(&folder, RuntimeFolder::default()).unwrap_err();
            assert!(error.to_string().contains("ACL"), "{entry}: {error}");
        }
        chmod(&["-N"], &base);
        chmod(&["+a", "daemon allow list,search"], &folder);
        let error = open_runtime_folder(&folder, RuntimeFolder::default()).unwrap_err();
        assert!(error.to_string().contains("ACL"), "{error}");
    }
}
