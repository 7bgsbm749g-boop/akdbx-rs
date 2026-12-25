//! A private folder of small files, with the same checks for every read and write.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const MAX_FILE: usize = 256 * 1024;
const LOCK_NAME: &str = super::LOCK_NAME;

/// Why a private folder or one of its files was not used.
#[derive(Debug)]
pub enum FolderError {
    /// The folder or file fails the private-file checks. The text is fixed, with a path.
    Refused(String),
    Io(io::Error),
}

impl fmt::Display for FolderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FolderError::Refused(message) => f.write_str(message),
            FolderError::Io(error) => f.write_str(&os_error_text(error)),
        }
    }
}

impl std::error::Error for FolderError {}

impl From<io::Error> for FolderError {
    fn from(error: io::Error) -> Self {
        FolderError::Io(error)
    }
}

#[cfg(unix)]
impl From<rustix::io::Errno> for FolderError {
    fn from(error: rustix::io::Errno) -> Self {
        FolderError::Io(error.into())
    }
}

/// The system's text for an error, without its number.
pub fn strerror(error: &io::Error) -> String {
    let text = error.to_string();
    match error.raw_os_error() {
        Some(code) => text.strip_suffix(&format!(" (os error {code})")).unwrap_or(&text).to_owned(),
        None => text,
    }
}

/// `[Errno N] text`: the form that messages with a system error use.
pub fn os_error_text(error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => format!("[Errno {code}] {}", strerror(error)),
        None => error.to_string(),
    }
}

/// The text of a system error with the path that it is about.
pub fn path_error(error: &io::Error, path: &Path) -> String {
    match error.raw_os_error() {
        Some(_) => format!("{}: {}", os_error_text(error), crate::args::repr(&path.to_string_lossy())),
        None => error.to_string(),
    }
}

/// The stable class name of a system error. Logs and status answers show this name and never the details.
pub fn os_error_name(error: &io::Error) -> &'static str {
    use io::ErrorKind::*;
    if error.get_ref().is_some_and(|error| error.is::<rustls::Error>()) {
        return "SSLError";
    }
    match error.kind() {
        NotFound => "FileNotFoundError",
        PermissionDenied => "PermissionError",
        AlreadyExists => "FileExistsError",
        IsADirectory => "IsADirectoryError",
        NotADirectory => "NotADirectoryError",
        ConnectionRefused => "ConnectionRefusedError",
        ConnectionReset => "ConnectionResetError",
        ConnectionAborted => "ConnectionAbortedError",
        BrokenPipe => "BrokenPipeError",
        TimedOut => "TimeoutError",
        WouldBlock => "BlockingIOError",
        Interrupted => "InterruptedError",
        _ => "OSError",
    }
}

/// `${XDG_STATE_HOME:-~/.local/state}/akdbx/NAME`, or `%LOCALAPPDATA%\akdbx\NAME` on Windows. `None` when the
/// environment does not name the folder.
pub fn state_directory(name: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    let root = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    #[cfg(not(windows))]
    let root = match std::env::var_os("XDG_STATE_HOME").map(PathBuf::from) {
        Some(base) if base.is_absolute() => base,
        _ => std::env::home_dir()?.join(".local/state"),
    };
    Some(root.join("akdbx").join(name))
}

/// Linux and macOS: a 0700 folder of this user below folders that no other user can replace, with files of
/// mode 0600 opened without following symbolic links. Windows: a folder and files that only this user, SYSTEM and
/// administrators can open. A file that fails the checks is refused, never repaired.
#[derive(Clone, Debug)]
pub struct PrivateFolder {
    pub directory: PathBuf,
}

/// The lock of the folder's one user. It ends with this value.
#[derive(Debug)]
pub struct Held {
    #[cfg(unix)]
    _lock: std::os::fd::OwnedFd,
    #[cfg(windows)]
    _lock: std::os::windows::io::OwnedHandle,
}

impl Held {
    pub fn release(self) {}
}

#[derive(Debug)]
pub enum LockError {
    /// Another process holds the lock. Not a trust failure.
    Busy,
    Folder(FolderError),
}

/// The state of a file, of its folder and of the folders above. The state of a file that does not exist counts too.
///
/// Only the system sets the time of the last change of a file. So while a file keeps its state, its content, its owner
/// and its permissions are the same.
#[derive(Clone, PartialEq, Debug)]
pub struct Mark {
    file: Option<State>,
    folders: Vec<State>,
}

/// Device, file number, permissions, owner, size, and the times of the last change and of the last write.
type State = [u64; 9];

impl PrivateFolder {
    pub fn exists(&self) -> io::Result<bool> {
        match self.directory.symlink_metadata() {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    fn refused<T>(&self, name: &str, reason: &str) -> Result<T, FolderError> {
        Err(FolderError::Refused(format!("{} {reason}", self.path(name).display())))
    }

    /// The content of a file, or `None` when the file or the folder does not exist.
    pub fn read(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, FolderError> {
        if !self.exists()? {
            return Ok(None);
        }
        self.read_checked(name)
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use crate::runtime::{self, RuntimeError, RuntimeFolder, own_uid};
    use rustix::fs::{AtFlags, Mode, OFlags, fstat, fsync, openat, renameat, unlinkat};
    use rustix::io::Errno;
    use std::fs::{DirBuilder, File};
    use std::io::{Read, Write};
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const PRIVATE_FILE: &str = "must be a regular file that you own with mode 0600";
    /// What [`runtime::acquire_lifecycle_lock`] says when another process holds the lock.
    const LOCK_HELD: &str = "socket is already managed by another process";

    /// Two changes in this time can get the same time stamp. A wide margin.
    const RECENT: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 2000 });

    fn facts(info: &std::fs::Metadata) -> State {
        let [mode, owner] = [info.mode(), info.uid()].map(u64::from);
        let [changed, changed_part] = [info.ctime(), info.ctime_nsec()].map(|part| part as u64);
        let [written, written_part] = [info.mtime(), info.mtime_nsec()].map(|part| part as u64);
        let (device, number, size) = (info.dev(), info.ino(), info.size());
        [device, number, mode, owner, size, changed, changed_part, written, written_part]
    }

    /// The outer `None`: the state cannot be read, or another change could leave it as it is.
    fn state(path: &Path) -> Option<Option<State>> {
        let info = match path.symlink_metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Some(None),
            info => info.ok()?,
        };
        let changed = Duration::new(info.ctime().try_into().ok()?, info.ctime_nsec().try_into().ok()?);
        let age = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.checked_sub(changed)?;
        (age > RECENT).then(|| Some(facts(&info)))
    }

    /// The state of a folder above the one with the file. Each change of its contents sets its times, and these do not
    /// count. On macOS they do, because a change of an access list shows in no other way.
    fn state_above(path: &Path) -> Option<State> {
        if cfg!(target_os = "macos") {
            return state(path)?;
        }
        let [device, number, mode, owner, ..] = facts(&path.symlink_metadata().ok()?);
        Some([device, number, mode, owner, 0, 0, 0, 0, 0])
    }

    impl PrivateFolder {
        pub fn new(directory: &Path) -> Self {
            PrivateFolder { directory: runtime::absolute(directory).unwrap_or_else(|_| directory.to_owned()) }
        }

        /// `None` when a change could still leave the state as it is, and without a folder.
        pub fn mark(&self, name: &str) -> Option<Mark> {
            let above = self.directory.ancestors().skip(1).map(state_above);
            let folders = std::iter::once(state(&self.directory)?).chain(above).collect::<Option<_>>()?;
            Some(Mark { file: state(&self.path(name))?, folders })
        }

        fn open(&self, create: bool) -> Result<OwnedFd, FolderError> {
            if create {
                let mut above: Vec<_> = self.directory.ancestors().skip(1).collect();
                above.reverse();
                for folder in above {
                    match DirBuilder::new().mode(0o700).create(folder) {
                        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                            return Err(error.into());
                        }
                        _ => {}
                    }
                }
            }
            match runtime::open_runtime_folder(
                &self.directory,
                RuntimeFolder { create, ..Default::default() },
            ) {
                Ok((_, fd)) => Ok(fd),
                Err(error) => {
                    let reason = match &error {
                        RuntimeError::Io(error) => os_error_text(error),
                        error => error.to_string(),
                    };
                    Err(FolderError::Refused(format!(
                        "{} must be a folder that you own with mode 0700, below folders owned by you or root \
                         that group and others cannot write ({reason})",
                        self.directory.display()
                    )))
                }
            }
        }

        pub(super) fn read_checked(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, FolderError> {
            let folder = self.open(false)?;
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let fd = match openat(&folder, name, flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(None),
                Err(_) => return self.refused(name, "must be a regular file"),
            };
            let info = fstat(&fd)?;
            #[allow(clippy::unnecessary_cast)] // The field types differ between Linux and macOS.
            let mode = info.st_mode as u32;
            if mode != 0o100600 || info.st_uid != own_uid() || info.st_size as u64 > MAX_FILE as u64 {
                return self.refused(name, PRIVATE_FILE);
            }
            // Room for the whole file from the start, so that no copy of a secret stays in a smaller buffer.
            let mut data = Zeroizing::new(Vec::with_capacity(MAX_FILE + 1));
            File::from(fd).take(MAX_FILE as u64 + 1).read_to_end(&mut data)?;
            if data.len() > MAX_FILE {
                return self.refused(name, "is too large");
            }
            Ok(Some(data))
        }

        /// Replace a file at once: a private temporary file, then a rename.
        pub fn write(&self, name: &str, data: &[u8]) -> Result<(), FolderError> {
            let folder = self.open(true)?;
            let temporary = format!(".{name}.{}", crate::random::hex(8));
            let write = || -> Result<(), FolderError> {
                let flags =
                    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                let mut file = File::from(openat(&folder, &temporary, flags, Mode::from_raw_mode(0o600))?);
                file.write_all(data)?;
                file.sync_all()?;
                renameat(&folder, &temporary, &folder, name)?;
                Ok(fsync(&folder)?)
            };
            write().inspect_err(|_| {
                let _ = unlinkat(&folder, &temporary, AtFlags::empty());
            })
        }

        /// Delete files by their fixed names, without reading them. A missing file is fine.
        pub fn remove(&self, names: &[&str]) -> Result<(), FolderError> {
            if !self.exists()? {
                return Ok(());
            }
            let folder = self.open(false)?;
            for name in names {
                match unlinkat(&folder, *name, AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        }

        /// Hold the folder's lock file with an exclusive `flock`.
        pub fn lock(&self) -> Result<Held, LockError> {
            let folder = self.open(true).map_err(LockError::Folder)?;
            let socket = LOCK_NAME.trim_start_matches('.').trim_end_matches(".lock");
            match runtime::acquire_lifecycle_lock(folder.as_fd(), socket) {
                Ok(lock) => Ok(Held { _lock: lock }),
                Err(RuntimeError::Refused(message)) if message == LOCK_HELD => Err(LockError::Busy),
                Err(_) => self.refused(LOCK_NAME, PRIVATE_FILE).map_err(LockError::Folder),
            }
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::windows::files::{
        ensure_private_folder, exclusive, parent, read_private_optional, replace_private,
    };
    use crate::windows::handle::is_busy;

    const PRIVATE_FILE: &str = "must be a file that only this user and SYSTEM can open";

    impl PrivateFolder {
        pub fn new(directory: &Path) -> Self {
            PrivateFolder {
                directory: std::path::absolute(directory).unwrap_or_else(|_| directory.to_owned()),
            }
        }

        /// The time of the last change of a file can be set here, so there is no such state.
        pub fn mark(&self, _name: &str) -> Option<Mark> {
            None
        }

        /// Check the folder. With `create`, make it and the one above it when they are missing.
        fn open(&self, create: bool) -> Result<(), FolderError> {
            let above = if create { ensure_private_folder(parent(&self.directory)) } else { Ok(()) };
            above.and_then(|()| ensure_private_folder(&self.directory)).map_err(|_| {
                FolderError::Refused(format!(
                    "{} must be a folder that only this user, SYSTEM and administrators can access",
                    self.directory.display()
                ))
            })
        }

        pub(super) fn read_checked(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, FolderError> {
            self.open(false)?;
            match read_private_optional(&self.path(name), MAX_FILE as u64) {
                Ok(data) => Ok(data.map(Zeroizing::new)),
                Err(_) => self.refused(name, PRIVATE_FILE),
            }
        }

        /// Replace a file at once: a private temporary file, then a rename.
        pub fn write(&self, name: &str, data: &[u8]) -> Result<(), FolderError> {
            self.open(true)?;
            replace_private(&self.path(name), data, true)
                .or_else(|_| self.refused(name, "could not be saved"))
        }

        /// Delete files by their fixed names, without reading them. A missing file is fine.
        pub fn remove(&self, names: &[&str]) -> Result<(), FolderError> {
            if !self.exists()? {
                return Ok(());
            }
            self.open(false)?;
            for name in names {
                match std::fs::remove_file(self.path(name)) {
                    Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
                    _ => {}
                }
            }
            Ok(())
        }

        /// Hold the folder's lock file open with no sharing, which every logon session sees.
        pub fn lock(&self) -> Result<Held, LockError> {
            self.open(true).map_err(LockError::Folder)?;
            match exclusive(&self.path(LOCK_NAME)) {
                Ok(lock) => Ok(Held { _lock: lock }),
                Err(error) if is_busy(&error) => Err(LockError::Busy),
                Err(_) => self.refused(LOCK_NAME, PRIVATE_FILE).map_err(LockError::Folder),
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn mode(path: &Path, mode: u32) {
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn files_are_private_and_replaced_at_once() {
        let (_keep, base) = crate::testing::private_folder();
        let folder = PrivateFolder::new(&base.join("state/akdbx/x"));
        assert!(folder.read("a").unwrap().is_none());
        folder.remove(&["a"]).unwrap();
        folder.write("a", b"one").unwrap();
        folder.write("a", b"two").unwrap();
        assert_eq!(folder.read("a").unwrap().unwrap().as_slice(), b"two");
        assert!(folder.read("b").unwrap().is_none());
        let bits = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!((bits(&folder.path("a")), bits(&folder.directory)), (0o600, 0o700));
        assert_eq!(fs::read_dir(&folder.directory).unwrap().count(), 1);
        folder.remove(&["a", "b"]).unwrap();
        assert!(folder.read("a").unwrap().is_none());
    }

    #[test]
    fn an_untrusted_file_or_folder_is_refused_and_not_repaired() {
        let (_keep, base) = crate::testing::private_folder();
        let folder = PrivateFolder::new(&base.join("x"));
        folder.write("a", b"data").unwrap();
        let refusal = |folder: &PrivateFolder| folder.read("a").unwrap_err().to_string();
        let path = folder.path("a");
        for bits in [0o644, 0o640, 0o400, 0o4600] {
            mode(&path, bits);
            assert_eq!(
                refusal(&folder),
                format!("{} must be a regular file that you own with mode 0600", path.display())
            );
        }
        mode(&path, 0o600);
        fs::write(&path, vec![0; MAX_FILE + 1]).unwrap();
        assert!(refusal(&folder).contains("must be a regular file that you own"));
        fs::rename(&path, base.join("elsewhere")).unwrap();
        symlink(base.join("elsewhere"), &path).unwrap();
        assert_eq!(refusal(&folder), format!("{} must be a regular file", path.display()));
        mode(&folder.directory, 0o750);
        assert_eq!(
            refusal(&folder),
            format!(
                "{} must be a folder that you own with mode 0700, below folders owned by you or root that \
                 group and others cannot write (runtime directory must have mode 0700)",
                folder.directory.display()
            )
        );
        assert!(matches!(folder.write("a", b""), Err(FolderError::Refused(_))));
        assert!(matches!(folder.remove(&["a"]), Err(FolderError::Refused(_))));
        assert_eq!(fs::metadata(&folder.directory).unwrap().permissions().mode() & 0o777, 0o750);
    }

    #[test]
    fn system_errors_have_stable_names_and_texts() {
        let error = io::Error::from_raw_os_error(28);
        assert_eq!(os_error_text(&error), "[Errno 28] No space left on device");
        assert_eq!(
            (os_error_name(&error), strerror(&error).as_str()),
            ("OSError", "No space left on device")
        );
        assert_eq!(os_error_name(&io::ErrorKind::ConnectionRefused.into()), "ConnectionRefusedError");
    }
}
