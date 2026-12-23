//! The private state file: which sources exist, with the hashes of their tokens.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::json::{Object, Value};

const STATE_LIMIT: usize = 64 * 1024;

/// Why the state file was not read or changed. The text is for the broker's own log.
#[derive(Debug)]
pub struct StateError(String);

impl StateError {
    pub(super) fn new(message: impl Into<String>) -> Self {
        StateError(message.into())
    }

    pub(super) fn invalid() -> Self {
        StateError::new("invalid SMS source state")
    }
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StateError {}

/// What became of a change.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Saved {
    /// There was nothing to change.
    Unchanged,
    Durable,
    /// Every reader sees the change, but a system crash may undo it.
    Visible,
}

/// The steps of a change, where a test can act or let the step fail.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    Lock,
    Write,
    SyncFile,
    Publish,
    SyncFolder,
}

#[cfg(test)]
pub(super) type Hook = Box<dyn Fn(Step) -> bool + Send + Sync>;

pub(super) struct StateFile {
    path: PathBuf,
    #[cfg(test)]
    pub(super) hook: parking_lot::RwLock<Option<Hook>>,
}

impl StateFile {
    pub(super) fn new(path: &Path) -> Self {
        StateFile {
            path: path.to_owned(),
            #[cfg(test)]
            hook: parking_lot::RwLock::new(None),
        }
    }
}

/// The saved registry. `version` may have any type that equals 1.
pub(super) fn parse(raw: &[u8]) -> Result<Object, StateError> {
    match serde_json::from_slice(raw) {
        Ok(Value::Object(state)) => Ok(state),
        _ => Err(StateError::invalid()),
    }
}

/// The rows of a registry of the known version.
pub(super) fn rows(state: &mut Object) -> Result<&mut Vec<Value>, StateError> {
    let known = match state.get("version") {
        Some(Value::Number(version)) => version.as_f64() == Some(1.0),
        version => version == Some(&Value::Bool(true)),
    };
    match state.get_mut("sources") {
        Some(Value::Array(rows)) if known => Ok(rows),
        _ => Err(StateError::invalid()),
    }
}

#[cfg(not(unix))]
impl StateFile {
    pub(super) fn read(&self) -> Result<Option<Vec<u8>>, StateError> {
        Ok(None)
    }

    pub(super) fn update(
        &self,
        _change: impl FnOnce(Option<&[u8]>) -> Result<Option<Value>, StateError>,
    ) -> Result<Saved, StateError> {
        let _ = &self.path;
        Err(StateError::new("SMS source state is not available on this system"))
    }
}

#[cfg(unix)]
mod unix {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::{AsFd, OwnedFd};

    use rustix::fs::{
        AtFlags, FileType, FlockOperation, Mode, OFlags, flock, fstat, fsync, openat, renameat, statat,
        unlinkat,
    };
    use rustix::io::Errno;

    use super::{STATE_LIMIT, Saved, StateError, StateFile};
    use crate::json::{Value, spaced_sorted};
    use crate::runtime::{RuntimeError, RuntimeFolder, open_runtime_folder, own_uid};

    impl From<std::io::Error> for StateError {
        fn from(error: std::io::Error) -> Self {
            StateError::new(error.to_string())
        }
    }

    impl From<Errno> for StateError {
        fn from(error: Errno) -> Self {
            StateError::new(error.to_string())
        }
    }

    impl From<RuntimeError> for StateError {
        fn from(error: RuntimeError) -> Self {
            StateError::new(error.to_string())
        }
    }

    impl StateFile {
        #[cfg(test)]
        fn step(&self, step: super::Step) -> Result<(), StateError> {
            match &*self.hook.read() {
                Some(hook) if !hook(step) => Err(StateError::new("synthetic fault")),
                _ => Ok(()),
            }
        }

        /// The name of the file in its checked private folder.
        fn folder(&self) -> Result<(OwnedFd, &OsStr), StateError> {
            let place = self.path.parent().zip(self.path.file_name()).filter(|_| self.path.is_absolute());
            let (folder, name) = place.ok_or_else(|| StateError::new("invalid SMS source state path"))?;
            let how = RuntimeFolder { create: true, create_ancestors: true, ..RuntimeFolder::default() };
            Ok((open_runtime_folder(folder, how)?.1, name))
        }

        /// The checked file and its content, or `None` before the first save. A writer holds the lock of the
        /// file as long as it stays open.
        fn open(
            &self,
            folder: &OwnedFd,
            name: &OsStr,
            write: bool,
        ) -> Result<Option<(Vec<u8>, File)>, StateError> {
            let access = if write { OFlags::RDWR } else { OFlags::RDONLY };
            let flags = access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let file = match openat(folder, name, flags, Mode::empty()) {
                Err(Errno::NOENT) => return Ok(None),
                file => File::from(file?),
            };
            let info = fstat(&file)?;
            let mode = Mode::from_raw_mode(info.st_mode);
            if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile
                || info.st_uid != own_uid()
                || mode != Mode::RUSR | Mode::WUSR
                || info.st_size > STATE_LIMIT as i64
            {
                return Err(StateError::invalid());
            }
            if write {
                #[cfg(test)]
                self.step(super::Step::Lock)?;
                flock(&file, FlockOperation::NonBlockingLockExclusive)?;
                // A writer may have replaced the file between open and lock. Check the locked file first: a
                // network file system can still have the old name cached.
                let locked = fstat(&file)?;
                let entry = statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)?;
                if locked.st_nlink == 0 || (locked.st_dev, locked.st_ino) != (entry.st_dev, entry.st_ino) {
                    return Err(StateError::new("SMS source state changed"));
                }
            }
            let mut raw = Vec::new();
            (&file).take(STATE_LIMIT as u64 + 1).read_to_end(&mut raw)?;
            Ok(Some((raw, file)))
        }

        pub(in crate::sms) fn read(&self) -> Result<Option<Vec<u8>>, StateError> {
            if self.path.symlink_metadata().is_err() {
                return Ok(None); // Nothing saved yet: create and check no folder until a save.
            }
            let (folder, name) = self.folder()?;
            Ok(self.open(&folder, name, false)?.map(|(raw, _)| raw))
        }

        /// Replace the file with what `change` makes of it. The folder that was checked and the locked file
        /// stay open until the change is visible.
        pub(in crate::sms) fn update(
            &self,
            change: impl FnOnce(Option<&[u8]>) -> Result<Option<Value>, StateError>,
        ) -> Result<Saved, StateError> {
            let (folder, name) = self.folder()?;
            let current = self.open(&folder, name, true)?;
            let Some(state) = change(current.as_ref().map(|(raw, _)| raw.as_slice()))? else {
                return Ok(Saved::Unchanged);
            };
            self.write(&folder, name, &state)?;
            // The replacement made the change visible. A failed sync cannot undo it.
            #[cfg(test)]
            if self.step(super::Step::SyncFolder).is_err() {
                return Ok(Saved::Visible);
            }
            Ok(if fsync(&folder).is_ok() { Saved::Durable } else { Saved::Visible })
        }

        fn write(&self, folder: &OwnedFd, name: &OsStr, state: &Value) -> Result<(), StateError> {
            #[cfg(test)]
            self.step(super::Step::Write)?;
            let data = spaced_sorted(state);
            if data.len() > STATE_LIMIT {
                return Err(StateError::invalid());
            }
            let temporary = format!(".sms-sources-{}", uuid::Uuid::new_v4().simple());
            let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let file = openat(folder, &temporary, flags, Mode::RUSR | Mode::WUSR)?;
            let publish = || -> Result<(), StateError> {
                let mut file = File::from(file);
                file.write_all(data.as_bytes())?;
                #[cfg(test)]
                self.step(super::Step::SyncFile)?;
                fsync(file.as_fd())?;
                drop(file);
                #[cfg(test)]
                self.step(super::Step::Publish)?;
                Ok(renameat(folder, &temporary, folder, name)?)
            };
            publish().inspect_err(|_| {
                let _ = unlinkat(folder, &temporary, AtFlags::empty());
            })
        }
    }
}
