//! A file or folder of any account, opened by an administrator through no link.

use super::files::{FileInfo, LOOK, Open, create_file};
use super::handle::{is_missing, raw};
use super::names::fold_name;
use super::privileges::{BACKUP, Privileges, RESTORE, TAKE_OWNERSHIP};
use super::rules::Access;
use super::security::{self, file_access};
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::GENERIC_READ;
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetFinalPathNameByHandleW, OPEN_EXISTING, WRITE_DAC, WRITE_OWNER,
};

/// Longer than every path.
const MAX_PATH: usize = 32768;

/// What the caller does with the open file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// Its owner, access list and kind.
    Look,
    /// Its data too.
    Read,
    /// Change the owner and the access list too.
    Change,
}

/// An open file or folder. The privileges that opened it stay enabled while it is open.
#[derive(Debug)]
pub struct ExactFile {
    pub file: File,
    _privileges: Privileges,
}

/// The real path of an open file.
fn final_path(file: &File) -> io::Result<PathBuf> {
    let mut path = vec![0; MAX_PATH];
    // SAFETY: the call gets the size of the buffer with it.
    let size = unsafe { GetFinalPathNameByHandleW(raw(file), &mut path, FILE_NAME_NORMALIZED) } as usize;
    match path.get(..size) {
        Some(path) if size > 0 => Ok(OsString::from_wide(path).into()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Whether the real path of a file is the path that was asked for, in any capitals.
fn is_same(real: &str, path: &str) -> bool {
    let real = real.strip_prefix(r"\\?\").filter(|rest| !rest.starts_with(r"UNC\")).unwrap_or(real);
    fold_name(real) == fold_name(path)
}

impl ExactFile {
    /// Open a path. `None` when it does not exist, is a link, or leads to another place.
    pub fn open(path: &Path, how: Use) -> io::Result<Option<ExactFile>> {
        let access = LOOK
            | match how {
                Use::Look => 0,
                Use::Read => GENERIC_READ.0,
                Use::Change => WRITE_DAC.0 | WRITE_OWNER.0,
            };
        let names: &[&str] = if how == Use::Change { &[BACKUP, RESTORE, TAKE_OWNERSHIP] } else { &[BACKUP] };
        let privileges = Privileges::enable(names)?;
        let how = Open {
            access,
            share: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            creation: OPEN_EXISTING,
            flags: FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0,
            descriptor: None,
        };
        let file = match create_file(path, &how) {
            Err(error) if is_missing(&error) => return Ok(None),
            file => File::from(file?),
        };
        let is_link = FileInfo::of(&file)?.is_link();
        let (real, asked) = (final_path(&file)?, std::path::absolute(path)?);
        // A path that is no valid Unicode is no path that a caller can name.
        let is_same = real.to_str().zip(asked.to_str()).is_some_and(|(real, asked)| is_same(real, asked));
        Ok((!is_link && is_same).then_some(ExactFile { file, _privileges: privileges }))
    }

    pub fn info(&self) -> io::Result<FileInfo> {
        FileInfo::of(&self.file)
    }

    pub fn access(&self) -> io::Result<Access> {
        file_access(&self.file)
    }

    /// The owner and the access list as a text.
    pub fn security(&self) -> io::Result<String> {
        security::file_security(&self.file)
    }

    pub fn set_security(&self, sddl: &str) -> io::Result<()> {
        security::set_file_security(&self.file, sddl)
    }

    /// Add rights to the entries of an account. `below`: also for the files and folders in this folder. Return false
    /// for a file without an access list, which everybody can use.
    pub fn grant(&self, sid: &str, rights: u32, below: bool) -> io::Result<bool> {
        security::change_entries(&self.file, sid, Some((rights, below)))
    }

    /// Take away every explicit entry of an account. Return false when it has none.
    pub fn revoke(&self, sid: &str) -> io::Result<bool> {
        security::change_entries(&self.file, sid, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{is_wine, private_folder};
    use crate::windows::process::own_identity;
    use std::fs;
    use std::io::Read;

    /// Another account than this one. Wine keeps the rights of everybody and of the owner only.
    fn other() -> &'static str {
        if is_wine() { "S-1-1-0" } else { "S-1-5-21-1-2-3-1002" }
    }

    #[test]
    fn a_real_path_is_compared_in_any_capitals() {
        assert!(is_same("\\\\?\\C:\\Users\\Alic\u{e9}", "c:\\users\\ALIC\u{c9}"));
        assert!(!is_same(r"\\?\UNC\server\share", r"UNC\server\share"));
        assert!(!is_same(r"\\?\C:\Users\alice", r"C:\Users\alice2"));
    }

    #[test]
    fn a_file_is_opened_by_its_own_path_only() {
        let (_folder, folder) = private_folder();
        let path = folder.join("Vault.kdbx");
        fs::write(&path, b"synthetic").unwrap();
        let item = ExactFile::open(&path, Use::Read).unwrap().expect("the file");
        let mut data = String::new();
        (&item.file).read_to_string(&mut data).unwrap();
        assert_eq!(data, "synthetic");
        assert!(!item.info().unwrap().is_folder());
        assert!(ExactFile::open(&folder.join("vault.KDBX"), Use::Look).unwrap().is_some());
        assert!(ExactFile::open(&folder, Use::Look).unwrap().unwrap().info().unwrap().is_folder());
        assert!(ExactFile::open(&folder.join("missing"), Use::Look).unwrap().is_none());
        assert!(ExactFile::open(&folder.join(r"missing\file"), Use::Look).unwrap().is_none());
        // An ordinary account can make a link only in developer mode.
        let link = folder.join("link");
        if std::os::windows::fs::symlink_file(&path, &link).is_ok() {
            assert!(ExactFile::open(&link, Use::Look).unwrap().is_none());
        }
        let link = folder.join("linked");
        if std::os::windows::fs::symlink_dir(&folder, &link).is_ok() {
            assert!(ExactFile::open(&link.join("Vault.kdbx"), Use::Look).unwrap().is_none());
        }
    }

    #[test]
    fn entries_of_an_account_are_added_and_taken_away() {
        let (_folder, folder) = private_folder();
        let (own, other) = (&own_identity().unwrap().sid, other());
        let path = folder.join("file");
        fs::write(&path, b"x").unwrap();
        let item = ExactFile::open(&path, Use::Change).unwrap().unwrap();
        item.set_security(&format!("O:{own}D:P(A;;FA;;;{own})(A;;FA;;;SY)")).unwrap();
        assert_eq!(item.access().unwrap().owner, *own);
        assert!(!item.revoke(other).unwrap());
        assert!(item.grant(other, 0x0012_0089, false).unwrap());
        assert!(item.access().unwrap().gives(other, 0x0012_0089, false));
        assert!(!item.access().unwrap().gives(other, 0x0013_01BF, false));
        assert!(item.revoke(other).unwrap());
        assert!(!item.access().unwrap().gives(other, 0x1, false));
        assert!(item.access().unwrap().gives(own, 0x001F_01FF, false));
        // Wine does not keep the protection of a list.
        let text = item.security().unwrap();
        assert!(is_wine() || text.contains("D:P"), "{text}");
        assert_eq!(item.access().unwrap().owner, *own);
    }
}
