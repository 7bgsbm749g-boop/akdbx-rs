//! Private files and folders: opened through checked handles.

use super::handle::{denied, is_code, is_missing, os_error, own, pcwstr, raw, wide};
use super::privileges::{BACKUP, Privileges};
use super::process::ticks;
use super::security::{Descriptor, check_access, file_access, private_descriptor};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_LOCK_VIOLATION, GENERIC_READ, GENERIC_WRITE,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_CREATION_DISPOSITION,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_MODE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    LockFileEx, MOVE_FILE_FLAGS, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_ALWAYS,
    OPEN_EXISTING, UnlockFileEx,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::IO::{DeviceIoControl, OVERLAPPED};
use windows::Win32::UI::Shell::{
    FOLDERID_LocalAppData, FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::core::GUID;

/// The largest vault, and the largest file that [`read_private`] should ever get as its limit.
pub const MAX_FILE: u64 = 128 * 1024 * 1024;
const CHUNK: usize = 1024 * 1024;

pub const READ_CONTROL: u32 = 0x0002_0000;
pub const READ: u32 = GENERIC_READ.0 | READ_CONTROL;
pub const WRITE: u32 = GENERIC_WRITE.0 | READ_CONTROL;
pub const READ_WRITE: u32 = GENERIC_READ.0 | GENERIC_WRITE.0 | READ_CONTROL;
/// Look at a folder, without a read of its names.
pub const LOOK: u32 = 0x80 | READ_CONTROL;
/// `FILE_ADD_FILE` and `FILE_TRAVERSE`: what a save needs of a folder.
pub const ADD_FILES: u32 = 0x2 | 0x20 | READ_CONTROL;

/// `FSCTL_SET_REPARSE_POINT`.
const SET_REPARSE_POINT: u32 = 0x0009_00A4;

const REMOTE: &str = "use a local Windows volume without alternate data streams";
const IRREGULAR: &str = "Windows paths must be regular, unlinked files or directories";

/// What the system knows about an open file. The time of the last access can change during a read, so it is not
/// part of this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub attributes: u32,
    pub created: u64,
    pub written: u64,
    pub volume: u32,
    pub size: u64,
    pub links: u32,
    pub index: u64,
}

impl FileInfo {
    pub fn of(handle: &impl AsRawHandle) -> io::Result<FileInfo> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `info` is a valid place.
        unsafe { GetFileInformationByHandle(raw(handle), &mut info) }.map_err(os_error)?;
        let pair = |high: u32, low: u32| u64::from(high) << 32 | u64::from(low);
        Ok(FileInfo {
            attributes: info.dwFileAttributes,
            created: ticks(info.ftCreationTime),
            written: ticks(info.ftLastWriteTime),
            volume: info.dwVolumeSerialNumber,
            size: pair(info.nFileSizeHigh, info.nFileSizeLow),
            links: info.nNumberOfLinks,
            index: pair(info.nFileIndexHigh, info.nFileIndexLow),
        })
    }

    pub fn read_only(&self) -> bool {
        self.attributes & FILE_ATTRIBUTE_READONLY.0 != 0
    }

    pub fn is_folder(&self) -> bool {
        self.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0
    }

    pub fn is_link(&self) -> bool {
        self.attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    }

    /// The volume and the number of the file: the same for every name of it.
    pub fn place(&self) -> (u32, u64) {
        (self.volume, self.index)
    }

    /// A file with one name, or a folder, that is no link to another place.
    fn check_kind(&self, folder: bool) -> io::Result<()> {
        if self.is_link() || self.is_folder() != folder || !folder && self.links != 1 {
            return Err(denied(IRREGULAR));
        }
        Ok(())
    }
}

/// The absolute form of a path on a local drive, by name only: no link is followed.
fn local(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let text = path.as_os_str().as_encoded_bytes();
    if text.starts_with(br"\\") || text.get(1) != Some(&b':') || text[2..].contains(&b':') {
        return Err(denied(REMOTE));
    }
    Ok(path)
}

pub(super) struct Open<'a> {
    pub access: u32,
    pub share: FILE_SHARE_MODE,
    pub creation: FILE_CREATION_DISPOSITION,
    pub flags: u32,
    pub descriptor: Option<&'a Descriptor>,
}

pub(super) fn create_file(path: impl AsRef<std::ffi::OsStr>, how: &Open<'_>) -> io::Result<OwnedHandle> {
    let name = wide(path)?;
    let attributes = how.descriptor.map(Descriptor::attributes);
    // SAFETY: the name has its end mark, and the attributes and their descriptor live during the call. A
    // successful call gives a new handle.
    unsafe {
        CreateFileW(
            pcwstr(&name),
            how.access,
            how.share,
            attributes.as_ref().map(std::ptr::from_ref),
            how.creation,
            windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(how.flags),
            None,
        )
        .map(|handle| own(handle))
        .map_err(os_error)
    }
}

/// Open a file or folder to look at its owner, access list and kind. A link is opened itself.
pub fn look(path: &Path) -> io::Result<OwnedHandle> {
    let how = Open {
        access: LOOK,
        share: FILE_SHARE_READ | FILE_SHARE_WRITE,
        creation: OPEN_EXISTING,
        flags: FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0,
        descriptor: None,
    };
    create_file(path, &how)
}

/// Open a file for reading that may be private to another account, as an administrator can.
pub fn open_any(path: &Path) -> io::Result<File> {
    let _privileges = Privileges::enable(&[BACKUP])?;
    let how = Open {
        access: GENERIC_READ.0,
        share: FILE_SHARE_READ,
        creation: OPEN_EXISTING,
        flags: FILE_FLAG_BACKUP_SEMANTICS.0,
        descriptor: None,
    };
    create_file(path, &how).map(File::from)
}

/// The names in a folder that may be private to another account, as an administrator can read them.
pub fn names_of_any(folder: &Path) -> io::Result<std::fs::ReadDir> {
    let _privileges = Privileges::enable(&[BACKUP])?;
    std::fs::read_dir(folder)
}

/// How to open a file or folder with [`checked`]. The default is a private file, for reading.
#[derive(Clone, Copy)]
pub struct Checked {
    pub folder: bool,
    /// A folder above a private one may be readable for others.
    pub private: bool,
    pub access: u32,
    pub creation: FILE_CREATION_DISPOSITION,
    /// A new file is also for the desktop user that this broker serves.
    pub shared: bool,
}

impl Default for Checked {
    fn default() -> Self {
        Checked::PRIVATE
    }
}

impl Checked {
    pub const PRIVATE: Checked =
        Checked { folder: false, private: true, access: READ, creation: OPEN_EXISTING, shared: false };
    /// A lock file of this user, which is made when it is missing.
    pub const LOCK: Checked =
        Checked { folder: false, private: true, access: READ_WRITE, creation: OPEN_ALWAYS, shared: false };
}

/// Open a file or folder and check its kind, owner and access list. While a handle with read or write access lives,
/// nobody can delete or rename it. One with [`LOOK`] alone does not stop that.
pub fn checked(path: &Path, how: Checked) -> io::Result<OwnedHandle> {
    let path = local(path)?;
    let descriptor =
        if how.creation == OPEN_EXISTING { None } else { Some(private_descriptor(false, how.shared)?) };
    let folder_flag = if how.folder { FILE_FLAG_BACKUP_SEMANTICS.0 } else { 0 };
    let handle = create_file(
        &path,
        &Open {
            access: how.access,
            share: FILE_SHARE_READ | FILE_SHARE_WRITE,
            creation: how.creation,
            flags: FILE_FLAG_OPEN_REPARSE_POINT.0 | folder_flag,
            descriptor: descriptor.as_ref(),
        },
    )?;
    let check = || -> io::Result<()> {
        FileInfo::of(&handle)?.check_kind(how.folder)?;
        check_access(&handle, how.private)
    };
    if let Err(error) = check() {
        drop(handle);
        if how.creation == CREATE_NEW {
            // This call made the file, so it also removes it.
            let _ = std::fs::remove_file(&path);
        }
        return Err(error);
    }
    Ok(handle)
}

/// A folder whose every part was checked and stays open. The checks refuse a part that another user can rename or
/// replace.
#[derive(Debug)]
pub struct TrustedFolder {
    _held: Vec<OwnedHandle>,
}

/// Open each folder from the drive to `path`. A link, a remote drive, and a folder that another user can change are
/// refused.
pub fn trusted_folder(path: &Path) -> io::Result<TrustedFolder> {
    let path = local(path)?;
    let mut parts: Vec<&Path> = path.ancestors().filter(|part| !part.as_os_str().is_empty()).collect();
    parts.reverse();
    let look = Checked { folder: true, private: false, access: LOOK, ..Checked::default() };
    let held = parts.into_iter().map(|part| checked(part, look)).collect::<io::Result<_>>()?;
    Ok(TrustedFolder { _held: held })
}

/// The folder of a path; that of a drive is the drive itself.
pub fn parent(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

/// Read a private file of at most `limit` bytes, and check that it does not change meanwhile.
pub fn read_private(path: &Path, limit: u64) -> io::Result<(Vec<u8>, FileInfo)> {
    let path = local(path)?;
    let _folder = trusted_folder(parent(&path))?;
    let mut file = File::from(checked(&path, Checked::default())?);
    let before = FileInfo::of(&file)?;
    if before.size > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows private file exceeds the input budget",
        ));
    }
    let mut data = vec![0; before.size as usize];
    for chunk in data.chunks_mut(CHUNK) {
        file.read_exact(chunk)?;
    }
    if FileInfo::of(&file)? != before {
        return Err(io::Error::other("private file changed during read"));
    }
    Ok((data, before))
}

/// Like [`read_private`], or `None` when the file does not exist.
pub fn read_private_optional(path: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    match read_private(path, limit) {
        Ok((data, _)) => Ok(Some(data)),
        Err(error) if is_missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Create a private file and write it through to the disk. A failed attempt leaves no file. With `shared` the
/// desktop user that this broker serves gets access too.
pub fn write_new(path: &Path, data: &[u8], shared: bool) -> io::Result<()> {
    let path = local(path)?;
    let _folder = trusted_folder(parent(&path))?;
    let how = Checked { access: WRITE, creation: CREATE_NEW, shared, ..Checked::default() };
    let mut file = File::from(checked(&path, how)?);
    let written =
        data.chunks(CHUNK).try_for_each(|chunk| file.write_all(chunk)).and_then(|()| file.sync_all());
    drop(file);
    written.inspect_err(|_| {
        let _ = std::fs::remove_file(&path);
    })
}

/// Make a folder for this user and the system only.
pub fn create_private_folder(path: &Path) -> io::Result<()> {
    let descriptor = private_descriptor(true, false)?;
    let name = wide(path)?;
    // SAFETY: the name has its end mark, and the attributes and their descriptor live during the call.
    unsafe { CreateDirectoryW(pcwstr(&name), Some(&descriptor.attributes())) }.map_err(os_error)
}

/// Make a folder at `link` that leads to the folder `source`. This needs no elevation, as a symbolic link does.
pub fn create_junction(source: &Path, link: &Path) -> io::Result<()> {
    std::fs::metadata(source)?.is_dir().then_some(()).ok_or(io::ErrorKind::NotADirectory)?;
    let shown: Vec<u16> = local(source)?.as_os_str().encode_wide().collect();
    let data = mount_point(&shown)?;
    std::fs::create_dir(link)?;
    let how = Open {
        access: GENERIC_WRITE.0,
        share: FILE_SHARE_MODE(0),
        creation: OPEN_EXISTING,
        flags: FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0,
        descriptor: None,
    };
    let set = create_file(link, &how).and_then(|folder| {
        let mut size = 0;
        let place = Some(data.as_ptr().cast());
        // SAFETY: the handle is open, the input has this size, and `size` is a valid place.
        unsafe {
            let length = data.len() as u32;
            DeviceIoControl(raw(&folder), SET_REPARSE_POINT, place, length, None, 0, Some(&mut size), None)
        }
        .map_err(os_error)
    });
    set.inspect_err(|_| {
        let _ = std::fs::remove_dir(link);
    })
}

/// The reparse data (`REPARSE_DATA_BUFFER`) of a mount point that leads to a folder.
fn mount_point(shown: &[u16]) -> io::Result<Vec<u8>> {
    const TAG: u32 = 0xA000_0003;
    /// The four numbers before the names.
    const NUMBERS: usize = 8;
    let target: Vec<u16> = r"\??\".encode_utf16().chain(shown.iter().copied()).collect();
    // Each name has an end mark, which its length does not count.
    let sizes = [target.len() * 2, shown.len() * 2];
    let too_long = |_| io::Error::from(io::ErrorKind::InvalidFilename);
    let number = |size: usize| u16::try_from(size).map_err(too_long);
    let length = number(NUMBERS + sizes[0] + 2 + sizes[1] + 2)?;
    let mut data = TAG.to_le_bytes().to_vec();
    for value in [length, 0, 0, number(sizes[0])?, number(sizes[0] + 2)?, number(sizes[1])?] {
        data.extend(value.to_le_bytes());
    }
    for name in [&target[..], shown] {
        data.extend(name.iter().chain(&[0]).flat_map(|unit| unit.to_le_bytes()));
    }
    Ok(data)
}

pub fn already_exists(error: &io::Error) -> bool {
    is_code(error, ERROR_ALREADY_EXISTS)
}

/// Make the folder when it is missing, below trusted folders, and check it. The access list of an existing folder
/// never changes: one that another user can open is refused.
pub fn ensure_private_folder(path: &Path) -> io::Result<()> {
    let path = local(path)?;
    let _folder = trusted_folder(parent(&path))?;
    match create_private_folder(&path) {
        Err(error) if !already_exists(&error) => return Err(error),
        _ => {}
    }
    checked(&path, Checked { folder: true, ..Checked::default() }).map(drop)
}

fn move_file(source: &Path, destination: &Path, flags: MOVE_FILE_FLAGS) -> io::Result<()> {
    let (source, destination) = (wide(source)?, wide(destination)?);
    // SAFETY: both names have their end marks.
    unsafe { MoveFileExW(pcwstr(&source), pcwstr(&destination), flags) }.map_err(os_error)
}

/// Give a file the name of another one, which it replaces. The change is on the disk when this returns.
pub fn replace(source: &Path, destination: &Path) -> io::Result<()> {
    move_file(source, destination, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
}

/// Replace a private file as a whole: a reader sees the old bytes or the new ones.
pub fn replace_private(path: &Path, data: &[u8], replace_existing: bool) -> io::Result<()> {
    let path = std::path::absolute(path)?;
    let mut name = OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(".{}", crate::random::hex(8)));
    let temporary = path.with_file_name(name);
    let flags = if replace_existing { MOVEFILE_REPLACE_EXISTING } else { MOVE_FILE_FLAGS(0) };
    let saved = write_new(&temporary, data, false).and_then(|()| {
        move_file(&temporary, &path, flags | MOVEFILE_WRITE_THROUGH).inspect_err(|_| {
            let _ = std::fs::remove_file(&temporary);
        })
    });
    saved.map_err(|error| match error.raw_os_error() {
        Some(_) => io::Error::other("private Windows file could not be replaced"),
        None => error,
    })
}

/// A lock on the first byte of a file. It ends when this value is dropped.
#[derive(Debug)]
pub struct FileLock(OwnedHandle);

/// Lock a file without a wait; `None` when another process holds the lock.
pub fn lock(file: OwnedHandle) -> io::Result<Option<FileLock>> {
    let mut place = OVERLAPPED::default();
    // SAFETY: the handle is open, was opened for calls that end before they return, and `place` is valid.
    match unsafe {
        LockFileEx(raw(&file), LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, None, 1, 0, &mut place)
    }
    .map_err(os_error)
    {
        Ok(()) => Ok(Some(FileLock(file))),
        Err(error) if is_code(&error, ERROR_LOCK_VIOLATION) => Ok(None),
        Err(error) => Err(error),
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let mut place = OVERLAPPED::default();
        // SAFETY: as for the lock.
        let _ = unsafe { UnlockFileEx(raw(&self.0), None, 1, 0, &mut place) };
    }
}

/// Open a lock file that no other process can open meanwhile, in any logon session. The error of a file that another
/// process holds is `ERROR_SHARING_VIOLATION`.
pub fn exclusive(path: &Path) -> io::Result<OwnedHandle> {
    let descriptor = private_descriptor(false, false)?;
    let how = Open {
        access: READ_WRITE,
        share: FILE_SHARE_MODE(0),
        creation: OPEN_ALWAYS,
        flags: FILE_FLAG_OPEN_REPARSE_POINT.0,
        descriptor: Some(&descriptor),
    };
    let handle = create_file(path, &how)?;
    FileInfo::of(&handle)?.check_kind(false)?;
    check_access(&handle, true)?;
    Ok(handle)
}

fn known_folder(folder: &GUID) -> io::Result<PathBuf> {
    // SAFETY: a successful call gives a text with its end mark, which is copied and then freed once.
    unsafe {
        let text = SHGetKnownFolderPath(folder, KF_FLAG_DEFAULT, None).map_err(os_error)?;
        let path = OsString::from_wide(text.as_wide());
        CoTaskMemFree(Some(text.0.cast()));
        Ok(path.into())
    }
}

/// The Program Files folder, from the system: a program can set the variable of that name.
pub fn program_files() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_ProgramFiles)
}

/// `%LOCALAPPDATA%` of this account, which is set here when the service control manager did not.
pub fn local_app_data() -> io::Result<PathBuf> {
    if let Some(folder) = std::env::var_os("LOCALAPPDATA").filter(|folder| !folder.is_empty()) {
        return Ok(folder.into());
    }
    let folder = known_folder(&FOLDERID_LocalAppData)?;
    // SAFETY: the functions of Windows that read and set the environment lock it.
    unsafe { std::env::set_var("LOCALAPPDATA", &folder) };
    Ok(folder)
}

/// Why a file of the administrator was not read.
#[derive(Debug)]
pub enum MachineFileError {
    /// The file or a folder above it does not exist.
    Missing,
    /// The path is not safe. The text says why.
    Unsafe(String),
    TooLarge,
    Io(io::Error),
}

impl From<io::Error> for MachineFileError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::PermissionDenied if error.raw_os_error().is_none() => {
                MachineFileError::Unsafe(error.to_string())
            }
            _ => MachineFileError::Io(error),
        }
    }
}

/// Read a small file that only the system and administrators can change.
///
/// Every folder from the drive on must be the system's too, and no other account may change it; others may add
/// folders, as on `C:\`. Each stays open without delete sharing during the read, so none can be replaced.
pub fn read_machine_file(path: &Path, limit: u64) -> Result<Vec<u8>, MachineFileError> {
    let path = local(path)?;
    let mut parts: Vec<&Path> = path.ancestors().filter(|part| !part.as_os_str().is_empty()).collect();
    parts.reverse();
    let mut held = Vec::new();
    for part in &parts {
        let last = part.as_os_str() == path.as_os_str();
        let how = Open {
            access: if last { READ } else { LOOK },
            share: FILE_SHARE_READ,
            creation: OPEN_EXISTING,
            flags: FILE_FLAG_OPEN_REPARSE_POINT.0 | if last { 0 } else { FILE_FLAG_BACKUP_SEMANTICS.0 },
            descriptor: None,
        };
        let handle = match create_file(part, &how) {
            Err(error) if is_missing(&error) => return Err(MachineFileError::Missing),
            Err(error) if is_code(&error, ERROR_ACCESS_DENIED) => {
                // Also a folder in place of the file.
                let message = format!("{} cannot be opened for reading", part.display());
                return Err(MachineFileError::Unsafe(message));
            }
            result => result?,
        };
        FileInfo::of(&handle)?.check_kind(!last)?;
        file_access(&handle)?.check_machine(!last).map_err(denied)?;
        held.push(handle);
    }
    let Some(last) = held.pop() else { return Err(MachineFileError::Missing) };
    let mut file = File::from(last);
    let size = FileInfo::of(&file)?.size;
    if size > limit {
        return Err(MachineFileError::TooLarge);
    }
    let mut data = Vec::new();
    (&mut file).take(size + 1).read_to_end(&mut data)?;
    if data.len() as u64 != size {
        return Err(io::Error::other("the file changed during the read").into());
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{private_folder, share, share_with_writers};
    use std::fs;

    fn refused<T: std::fmt::Debug>(result: io::Result<T>) -> String {
        let error = result.unwrap_err();
        assert_eq!((error.kind(), error.raw_os_error()), (io::ErrorKind::PermissionDenied, None), "{error}");
        error.to_string()
    }

    #[test]
    fn a_mount_point_names_its_folder_twice() {
        let shown: Vec<u16> = r"C:\a".encode_utf16().collect();
        let data = mount_point(&shown).unwrap();
        let names = "\\??\\C:\\a\0C:\\a\0".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        // The tag, the length of the rest, and the place and length of each name without its end mark.
        let head = [3, 0, 0, 0xA0, 36, 0, 0, 0, 0, 0, 16, 0, 18, 0, 8, 0];
        assert_eq!(data, [&head[..], &names].concat());
        assert_eq!(usize::from(data[4]), data.len() - 8);
        assert!(mount_point(&vec![65; 20_000]).is_err());
    }

    #[test]
    fn a_private_file_is_read_until_another_user_can_open_it() {
        let (_folder, folder) = private_folder();
        let path = folder.join("synthetic-private");
        write_new(&path, b"synthetic bytes", false).unwrap();
        assert_eq!(read_private(&path, 100).unwrap().0, b"synthetic bytes");
        assert_eq!(read_private(&path, 3).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(read_private_optional(&folder.join("missing"), 100).unwrap(), None);
        share(&path);
        refused(read_private(&path, 100));
    }

    #[test]
    fn a_folder_that_others_can_change_is_refused() {
        let (_folder, folder) = private_folder();
        let open = folder.join("open");
        create_private_folder(&open).unwrap();
        write_new(&open.join("file"), b"x", false).unwrap();
        share_with_writers(&open);
        refused(read_private(&open.join("file"), 100));
        refused(write_new(&open.join("new"), b"x", false));
        refused(ensure_private_folder(&open));
        assert!(!open.join("new").exists());
    }

    #[test]
    fn a_new_file_never_replaces_another_one() {
        let (_folder, folder) = private_folder();
        let path = folder.join("existing");
        write_new(&path, b"synthetic original", false).unwrap();
        assert!(write_new(&path, b"synthetic replacement", false).unwrap_err().raw_os_error().is_some());
        assert_eq!(
            replace_private(&path, b"new", false).unwrap_err().to_string(),
            "private Windows file could not be replaced"
        );
        assert_eq!(read_private(&path, 100).unwrap().0, b"synthetic original");
        replace_private(&path, b"new", true).unwrap();
        assert_eq!(read_private(&path, 100).unwrap().0, b"new");
        // No temporary file is left.
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
    }

    #[test]
    fn hard_links_streams_and_remote_paths_are_refused() {
        let (_folder, folder) = private_folder();
        let path = folder.join("file");
        write_new(&path, b"x", false).unwrap();
        fs::hard_link(&path, folder.join("second")).unwrap();
        assert_eq!(refused(read_private(&path, 100)), IRREGULAR);
        for remote in [folder.join("file:stream"), r"\\server\share\file".into(), r"\\?\C:\file".into()] {
            assert_eq!(refused(read_private(&remote, 100)), REMOTE);
        }
        // A folder is no file.
        assert!(checked(&folder, Checked::default()).is_err());
    }

    #[test]
    fn one_holder_has_a_lock_file() {
        let (_folder, folder) = private_folder();
        let path = folder.join("lock");
        let held = lock(checked(&path, Checked::LOCK).unwrap()).unwrap().unwrap();
        assert!(lock(checked(&path, Checked::LOCK).unwrap()).unwrap().is_none());
        drop(held);
        assert!(lock(checked(&path, Checked::LOCK).unwrap()).unwrap().is_some());
        let alone = exclusive(&folder.join("alone")).unwrap();
        assert!(super::super::handle::is_busy(&exclusive(&folder.join("alone")).unwrap_err()));
        drop(alone);
        exclusive(&folder.join("alone")).unwrap();
    }

    #[test]
    fn an_open_file_keeps_its_name() {
        let (_folder, folder) = private_folder();
        let path = folder.join("held");
        write_new(&path, b"x", false).unwrap();
        let held = checked(&path, Checked::default()).unwrap();
        assert!(fs::rename(&path, folder.join("moved")).is_err());
        drop(held);
        fs::rename(&path, folder.join("moved")).unwrap();
        let inner = folder.join("inner");
        create_private_folder(&inner).unwrap();
        let held = checked(&inner, Checked { folder: true, ..Checked::PRIVATE }).unwrap();
        assert!(fs::rename(&inner, folder.join("other")).is_err());
        drop(held);
    }
}
