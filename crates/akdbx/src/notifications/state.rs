//! The private state files of the broker.

use crate::json::Value;
use std::fmt;
use std::io;
use std::path::Path;

/// The largest state file that a load accepts.
pub const MAX_STATE_FILE: usize = 512 * 1024;

/// Why saved state cannot be read or written. No text holds content of a file.
#[derive(Debug)]
pub enum StateError {
    /// A file that is not trusted or does not have the expected form.
    Invalid(&'static str),
    /// The file is not JSON.
    Malformed,
    /// A folder that fails the checks of a private folder.
    #[cfg(unix)]
    Folder(crate::runtime::RuntimeError),
    Io(io::Error),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::Invalid(message) => f.write_str(message),
            StateError::Malformed => f.write_str("invalid notification state"),
            #[cfg(unix)]
            StateError::Folder(error) => error.fmt(f),
            StateError::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for StateError {}

impl From<io::Error> for StateError {
    fn from(error: io::Error) -> Self {
        StateError::Io(error)
    }
}

/// True only when the file is known not to exist. Any other lookup error, such as a folder without search
/// permission, is false, so the checked load decides and refuses.
#[cfg(unix)]
pub(super) fn absent(path: &Path) -> bool {
    matches!(path.symlink_metadata(), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

#[cfg(not(unix))]
pub(super) fn absent(_path: &Path) -> bool {
    false
}

fn parse(data: &[u8]) -> Result<Value, StateError> {
    serde_json::from_slice(data).map_err(|_| StateError::Malformed)
}

#[cfg(unix)]
pub(super) use unix::{folder, load, write};

#[cfg(unix)]
mod unix {
    use super::*;
    use crate::json;
    use crate::notifications::new_id;
    use crate::runtime::{RuntimeError, RuntimeFolder, open_runtime_folder, own_uid};
    use rustix::fs::{AtFlags, Mode, OFlags, fstat, fsync, openat, renameat, statat, unlinkat};
    use rustix::io::Errno;
    use std::ffi::OsStr;
    use std::fs::{DirBuilder, File};
    use std::io::{Read, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::DirBuilderExt;

    impl From<RuntimeError> for StateError {
        fn from(error: RuntimeError) -> Self {
            match error {
                RuntimeError::Io(error) => StateError::Io(error),
                error => StateError::Folder(error),
            }
        }
    }

    impl From<Errno> for StateError {
        fn from(error: Errno) -> Self {
            StateError::Io(error.into())
        }
    }

    /// Open the private folder of a state file, and make it when it is missing. A persistent state folder
    /// may not exist yet: `parents` also makes each missing folder above it, private to this user.
    pub fn folder(path: &Path, parents: bool) -> Result<(OwnedFd, &OsStr), StateError> {
        let (Some(folder), Some(name), true) = (path.parent(), path.file_name(), path.is_absolute()) else {
            return Err(StateError::Invalid("invalid notification state path"));
        };
        if parents {
            let above: Vec<_> = folder.ancestors().skip(1).collect();
            for folder in above.into_iter().rev() {
                match DirBuilder::new().mode(0o700).create(folder) {
                    Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error.into()),
                    _ => {}
                }
            }
        }
        let how = RuntimeFolder { create: true, ..Default::default() };
        Ok((open_runtime_folder(folder, how)?.1, name))
    }

    /// The saved value, or `None` when the file does not exist.
    pub fn load(path: &Path, parents: bool) -> Result<Option<Value>, StateError> {
        let (folder, name) = folder(path, parents)?;
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = match openat(&folder, name, flags, Mode::empty()) {
            Err(Errno::NOENT) => return Ok(None),
            result => result?,
        };
        let info = fstat(&fd)?;
        let mode = info.st_mode as u32;
        if mode != 0o100600 || info.st_uid != own_uid() || info.st_size > MAX_STATE_FILE as i64 {
            return Err(StateError::Invalid("invalid notification state"));
        }
        let mut data = Vec::with_capacity(info.st_size as usize);
        File::from(fd).take(MAX_STATE_FILE as u64 + 1).read_to_end(&mut data)?;
        parse(&data).map(Some)
    }

    /// Replace one private state file. Without `create`, a missing file stays missing.
    pub fn write(path: &Path, value: &Value, create: bool, parents: bool) -> Result<(), StateError> {
        let (folder, name) = folder(path, parents)?;
        if !create {
            match statat(&folder, name, AtFlags::SYMLINK_NOFOLLOW) {
                Err(Errno::NOENT) => return Ok(()),
                result => result?,
            };
        }
        let temporary = format!(".unlock-notifications-{}", new_id());
        let replace = || -> Result<(), StateError> {
            let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let mut file = File::from(openat(&folder, &temporary, flags, Mode::from_raw_mode(0o600))?);
            file.write_all(json::spaced(value).as_bytes())?;
            file.sync_all()?;
            renameat(&folder, &temporary, &folder, name)?;
            Ok(fsync(&folder)?)
        };
        let result = replace();
        match unlinkat(&folder, &temporary, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => result,
            Err(error) => result.and(Err(error.into())),
        }
    }
}

#[cfg(windows)]
pub(super) use windows::{load, write};

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::json;
    use crate::windows::files::{ensure_private_folder, parent, read_private_optional, replace_private};

    const NOT_SAVED: &str = "notification state could not be saved";

    fn folder(path: &Path) -> Result<&Path, StateError> {
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(StateError::Invalid("invalid notification state path"));
        }
        Ok(parent(path))
    }

    /// The saved value, or `None` when the file does not exist. A broker that saved nothing leaves no folder.
    pub fn load(path: &Path, _parents: bool) -> Result<Option<Value>, StateError> {
        let folder = folder(path)?;
        if !folder.exists() {
            return Ok(None);
        }
        let read =
            ensure_private_folder(folder).and_then(|()| read_private_optional(path, MAX_STATE_FILE as u64));
        match read {
            Ok(data) => data.map(|data| parse(&data)).transpose(),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                Err(StateError::Invalid("Windows private file exceeds the input budget"))
            }
            Err(_) => Err(StateError::Invalid("invalid notification state")),
        }
    }

    /// Replace one private state file. Without `create`, a missing file stays missing. A failure keeps the previous
    /// complete file.
    pub fn write(path: &Path, value: &Value, create: bool, _parents: bool) -> Result<(), StateError> {
        if !create && !path.exists() {
            return Ok(());
        }
        let not_saved = || io::Error::other(NOT_SAVED);
        let folder = folder(path).map_err(|_| not_saved())?;
        ensure_private_folder(folder)
            .and_then(|()| replace_private(path, json::spaced(value).as_bytes(), true))
            .map_err(|error| if error.raw_os_error().is_some() { not_saved() } else { error })?;
        Ok(())
    }
}
