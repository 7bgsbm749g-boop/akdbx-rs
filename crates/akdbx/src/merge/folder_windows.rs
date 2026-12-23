//! The folders of a merge on Windows: every part of their paths was checked and stays open.

use super::refuse;
use crate::json::Object;
use crate::persistence::{SaveError, Snapshot, VaultStore};
use crate::selection::{Refusal, Result};
use crate::windows::files::{
    Checked, FileInfo, FileLock, MAX_FILE, TrustedFolder, already_exists, checked, create_private_folder,
    read_private, replace, trusted_folder, write_new,
};
pub use crate::windows::security::{broker_files, vault_files};
use std::ffi::OsStr;
use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};

/// Read the candidate once more before the receipt names it.
pub const REREAD_CANDIDATE: bool = true;
pub const HASH_AFTER_OPEN: bool = true;

pub fn check_size(encrypted: &[u8]) -> Result<()> {
    if encrypted.len() as u64 > MAX_FILE {
        return refuse("encrypted vault exceeds the Windows input budget; target not replaced");
    }
    Ok(())
}

/// Held while an operation changes the vault.
pub type Lock = FileLock;

const PRIVATE: Checked = Checked { folder: true, ..Checked::PRIVATE };

pub struct Folder {
    path: PathBuf,
    /// Every folder of the path, or only the last one when the others are held elsewhere.
    _held: (Option<TrustedFolder>, Option<OwnedHandle>),
}

impl Folder {
    /// The folder of a vault, for changes.
    pub fn of(store: &VaultStore) -> Result<Folder> {
        Folder::held(store.folder())
    }

    fn held(path: &Path) -> Result<Folder> {
        Ok(Folder { path: path.to_owned(), _held: (Some(trusted_folder(path)?), None) })
    }

    /// The external folder for the encrypted copies of an admission; `self` is the vault's folder.
    pub fn snapshots(&self, store: &VaultStore, path: &str) -> Result<Folder> {
        Folder::held(&store.snapshot_directory(Some(path))?.ok_or_else(Refusal::failed)?)
    }

    pub fn again(&self) -> Result<Folder> {
        Folder::held(&self.path)
    }

    pub fn path(&self) -> Result<PathBuf> {
        Ok(self.path.clone())
    }

    pub fn is_same(&self, other: &Folder) -> Result<bool> {
        let place =
            |folder: &Folder| Ok::<_, Refusal>(FileInfo::of(&checked(&folder.path, PRIVATE)?)?.place());
        Ok(place(self)? == place(other)?)
    }

    /// Make a private folder in this one, or return `None` when the name exists.
    pub fn create(&self, name: &OsStr) -> Result<Option<Folder>> {
        let path = self.path.join(name);
        match create_private_folder(&path) {
            Err(error) if already_exists(&error) => return Ok(None),
            result => result?,
        }
        let handle = checked(&path, PRIVATE)?;
        Ok(Some(Folder { path, _held: (None, Some(handle)) }))
    }

    pub fn read(&self, name: &str) -> Result<Vec<u8>> {
        Ok(read_private(&self.path.join(name), MAX_FILE)?.0)
    }

    pub fn write(&self, name: &OsStr, data: &[u8], shared: bool) -> Result<()> {
        Ok(write_new(&self.path.join(name), data, shared)?)
    }

    pub fn rename(&self, from: &OsStr, to: &OsStr) -> Result<()> {
        Ok(replace(&self.path.join(from), &self.path.join(to))?)
    }

    pub fn remove(&self, name: &OsStr) {
        let _ = std::fs::remove_file(self.path.join(name));
    }

    /// Every write and rename here is on the disk when it returns.
    #[allow(clippy::unnecessary_wraps)]
    pub fn sync(&self) -> Result<()> {
        Ok(())
    }

    #[allow(clippy::unnecessary_wraps)]
    pub fn settle_private(&self, _name: &str) -> Result<()> {
        Ok(())
    }

    #[allow(clippy::unnecessary_wraps)]
    pub fn settle_vault(&self, _store: &VaultStore) -> Result<()> {
        Ok(())
    }

    pub fn lock(&self, store: &VaultStore) -> Result<Lock> {
        store.advisory_lock().map_err(|error| match error {
            SaveError::Refused(_) => Refusal::new("vault write busy; merge not started"),
            error => error.into(),
        })
    }

    pub fn check_names(&self, store: &VaultStore, replacement: bool) -> Result<()> {
        if !store.merge_names_fit(&self.path, replacement) {
            return refuse("vault filename is too long for required merge artifacts");
        }
        Ok(())
    }

    pub fn check_recovery(&self, store: &VaultStore) -> Result<()> {
        Ok(store.check_recovery()?)
    }

    pub fn read_vault(&self, store: &VaultStore) -> Result<(Vec<u8>, Snapshot)> {
        Ok(store.read()?)
    }

    pub fn check_vault(&self, store: &VaultStore, snapshot: &Snapshot) -> Result<()> {
        Ok(store.check_current(snapshot)?)
    }

    /// A vault that is saved here must let the desktop user open it.
    pub fn is_shared(&self, store: &VaultStore) -> Result<bool> {
        Ok(store.shared_folder()?)
    }
}

pub fn read_receipt(
    store: &VaultStore,
    operation: &str,
) -> std::result::Result<(Object, PathBuf), SaveError> {
    store.merge_receipt(operation)
}

/// The store of a vault that is not open. The vault itself can be absent while its receipts are still there.
pub fn locked_store(database: &Path) -> Result<VaultStore> {
    Ok(VaultStore::new(database)?)
}
