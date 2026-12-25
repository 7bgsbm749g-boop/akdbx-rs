//! Accounts of this computer, from its user database.

use std::ffi::{CStr, CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

#[derive(Clone, Copy)]
pub enum Key<'a> {
    Uid(u32),
    Name(&'a str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub shell: PathBuf,
}

/// Find an account. `None` when it does not exist or the database cannot be read.
pub fn by(key: Key) -> Option<User> {
    let name = match key {
        Key::Name(name) => CString::new(name).ok()?,
        Key::Uid(_) => CString::default(),
    };
    let mut buffer: Vec<libc::c_char> = vec![0; 1024];
    loop {
        // SAFETY: a zeroed `passwd` is valid: it holds null pointers and numbers.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found = std::ptr::null_mut();
        let (space, size) = (buffer.as_mut_ptr(), buffer.len());
        // SAFETY: every pointer is valid for the call, and the size is that of the buffer.
        let error = unsafe {
            match key {
                Key::Uid(uid) => libc::getpwuid_r(uid, &mut entry, space, size, &mut found),
                Key::Name(_) => libc::getpwnam_r(name.as_ptr(), &mut entry, space, size, &mut found),
            }
        };
        if error == libc::ERANGE && size < 1 << 20 {
            buffer.resize(size * 4, 0);
            continue;
        }
        if error != 0 || found.is_null() {
            return None;
        }
        let text = |pointer: *const libc::c_char| {
            // SAFETY: a found entry points to texts with a null at the end inside the buffer.
            if pointer.is_null() { &[][..] } else { unsafe { CStr::from_ptr(pointer) }.to_bytes() }
        };
        return Some(User {
            name: String::from_utf8_lossy(text(entry.pw_name)).into_owned(),
            uid: entry.pw_uid,
            gid: entry.pw_gid,
            home: PathBuf::from(OsStr::from_bytes(text(entry.pw_dir))),
            shell: PathBuf::from(OsStr::from_bytes(text(entry.pw_shell))),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_is_found_by_its_name_and_its_number() {
        let root = by(Key::Uid(0)).unwrap();
        assert_eq!((root.name.as_str(), root.uid, root.gid), ("root", 0, 0));
        // macOS names another shell of root when the search is by name.
        let named = by(Key::Name("root")).unwrap();
        assert_eq!((named.name, named.uid, named.gid, named.home), (root.name, 0, 0, root.home));
        assert_eq!(by(Key::Name("no-such-account")), None);
        assert_eq!(by(Key::Name("a\0b")), None);
    }
}
