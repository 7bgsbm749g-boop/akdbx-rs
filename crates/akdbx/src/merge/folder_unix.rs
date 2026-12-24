//! The folders of a merge on Linux and macOS: open descriptors, so a changed path never leads elsewhere.

use crate::json::Object;
use crate::persistence::{SaveError, Snapshot, VaultStore, read_merge_receipt, write_file};
use crate::runtime::FOLDER_FLAGS;
use crate::selection::{Refusal, Result};
use rustix::fs::{AtFlags, Mode, OFlags, fchmod, fstat, fsync, mkdirat, openat, renameat, unlinkat};
use rustix::io::Errno;
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

/// Whose files the checks trust. The checks of this system need no such setting.
pub struct Scope;

pub fn vault_files() -> Scope {
    Scope
}

pub fn broker_files() -> Scope {
    Scope
}

/// A rename on this system can keep a file that was checked before, so nothing is read again.
pub const REREAD_CANDIDATE: bool = false;
pub const HASH_AFTER_OPEN: bool = false;

/// The memory of the broker is the only limit.
#[allow(clippy::unnecessary_wraps)]
pub fn check_size(_encrypted: &[u8]) -> Result<()> {
    Ok(())
}

/// Held while an operation changes the vault.
pub type Lock = crate::persistence::WriteLock;

pub struct Folder(OwnedFd);

impl Folder {
    /// The folder of a vault, for changes.
    pub fn of(store: &VaultStore) -> Result<Folder> {
        Ok(Folder(store.directory(true)?))
    }

    /// The external folder for the encrypted copies of an admission; `self` is the vault's folder.
    pub fn snapshots(&self, store: &VaultStore, path: &str) -> Result<Folder> {
        store.snapshot_directory(self.fd(), Some(path))?.map(Folder).ok_or_else(Refusal::failed)
    }

    pub fn again(&self) -> Result<Folder> {
        Ok(Folder(rustix::io::fcntl_dupfd_cloexec(&self.0, 0)?))
    }

    fn fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }

    /// The present path of the folder.
    pub fn path(&self) -> Result<PathBuf> {
        Ok(path(self.fd())?)
    }

    pub fn is_same(&self, other: &Folder) -> Result<bool> {
        let (left, right) = (fstat(&self.0)?, fstat(&other.0)?);
        Ok((left.st_dev, left.st_ino) == (right.st_dev, right.st_ino))
    }

    /// Make a private folder in this one, or return `None` when the name exists.
    pub fn create(&self, name: &OsStr) -> Result<Option<Folder>> {
        match mkdirat(&self.0, name, Mode::from_raw_mode(0o700)) {
            Err(Errno::EXIST) => return Ok(None),
            result => result?,
        }
        Ok(Some(Folder(openat(&self.0, name, FOLDER_FLAGS, Mode::empty())?)))
    }

    pub fn read(&self, name: &str) -> Result<Vec<u8>> {
        // Only the last part of the path is used: the folder is open.
        Ok(VaultStore::exact(Path::new("/").join(name)).read(self.fd(), true)?.0)
    }

    pub fn write(&self, name: &OsStr, data: &[u8], shared: bool) -> Result<()> {
        Ok(write_file(self.fd(), &name.to_owned(), data, shared)?)
    }

    pub fn rename(&self, from: &OsStr, to: &OsStr) -> Result<()> {
        Ok(renameat(&self.0, from, &self.0, to)?)
    }

    pub fn remove(&self, name: &OsStr) {
        let _ = unlinkat(&self.0, name, AtFlags::empty());
    }

    /// Bring the names in this folder to the disk.
    pub fn sync(&self) -> Result<()> {
        Ok(fsync(&self.0)?)
    }

    /// Bring a file to the disk, and make sure that it is private.
    pub fn settle_private(&self, name: &str) -> Result<()> {
        let file = openat(&self.0, name, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?;
        fchmod(&file, Mode::from_raw_mode(0o600))?;
        Ok(fsync(&file)?)
    }

    pub fn settle_vault(&self, store: &VaultStore) -> Result<()> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let name = store.path.file_name().unwrap_or_default();
        Ok(fsync(openat(&self.0, name, flags, Mode::empty())?)?)
    }

    pub fn lock(&self, store: &VaultStore) -> Result<Lock> {
        Ok(store.advisory_lock(self.fd())?)
    }

    pub fn check_names(&self, store: &VaultStore, replacement: bool) -> Result<()> {
        Ok(store.check_merge_names(self.fd(), replacement)?)
    }

    pub fn check_recovery(&self, store: &VaultStore) -> Result<()> {
        Ok(store.check_merge_recovery(self.fd())?)
    }

    pub fn read_vault(&self, store: &VaultStore) -> Result<(Vec<u8>, Snapshot)> {
        Ok(store.read(self.fd(), true)?)
    }

    pub fn check_vault(&self, store: &VaultStore, snapshot: &Snapshot) -> Result<()> {
        Ok(store.check_current(self.fd(), snapshot)?)
    }

    /// A vault that is saved here must let the desktop user open it.
    pub fn is_shared(&self, _store: &VaultStore) -> Result<bool> {
        Ok(VaultStore::shared_folder(self.fd())?)
    }
}

fn path(folder: BorrowedFd<'_>) -> std::result::Result<PathBuf, SaveError> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(OsString::from_vec(rustix::fs::getpath(folder)?.into_bytes()).into())
    }
    #[cfg(not(target_os = "macos"))]
    {
        use std::os::fd::AsRawFd;
        Ok(std::fs::read_link(format!("/proc/self/fd/{}", folder.as_raw_fd()))?)
    }
}

/// The receipt of an operation and the folder that it is in: beside the vault, or in the external folder.
pub fn read_receipt(
    store: &VaultStore,
    operation: &str,
) -> std::result::Result<(Object, PathBuf), SaveError> {
    let folder = store.directory(true)?;
    let name = store.write_name("merge", operation);
    let open = |folder: BorrowedFd<'_>| openat(folder, &name, FOLDER_FLAGS, Mode::empty());
    let (bundle, root) = match open(folder.as_fd()) {
        Ok(bundle) => (bundle, store.path.parent().unwrap_or(Path::new("/")).to_owned()),
        Err(Errno::NOENT) => {
            let external = store.snapshot_directory(folder.as_fd(), None)?.ok_or(Errno::NOENT)?;
            (open(external.as_fd())?, path(external.as_fd())?)
        }
        Err(error) => return Err(error.into()),
    };
    Ok((read_merge_receipt(bundle.as_fd(), operation)?, root.join(name)))
}

/// The store of a vault that is not open: receipts have its real name, and they can outlive the vault itself.
pub fn locked_store(database: &Path) -> Result<VaultStore> {
    Ok(VaultStore::exact(resolve(database)?))
}

/// The real path of a file that need not exist: links are followed as far as they lead.
fn resolve(path: &Path) -> Result<PathBuf> {
    const MAX_LINKS: usize = 40;
    let path = match (path.strip_prefix("~"), std::env::var_os("HOME")) {
        (Ok(rest), Some(home)) => Path::new(&home).join(rest),
        _ => path.to_owned(),
    };
    let path = std::path::absolute(path)?;
    let parts = |path: &Path| -> Vec<OsString> {
        let parts =
            path.components().filter(|part| matches!(part, Component::Normal(_) | Component::ParentDir));
        parts.map(|part| part.as_os_str().to_owned()).collect()
    };
    let mut pending: VecDeque<OsString> = parts(&path).into();
    let mut result = PathBuf::from("/");
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            result.pop();
            continue;
        }
        let next = result.join(&part);
        match std::fs::read_link(&next) {
            Ok(target) if links < MAX_LINKS => {
                links += 1;
                if target.is_absolute() {
                    result = PathBuf::from("/");
                }
                for part in parts(&target).into_iter().rev() {
                    pending.push_front(part);
                }
            }
            _ => result = next,
        }
    }
    Ok(result)
}
