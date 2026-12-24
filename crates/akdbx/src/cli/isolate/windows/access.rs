//! The vault in place: access entries of the broker account in the user's folders.

use super::host::{Access, rights};
use super::*;
use crate::windows::names::fold_name;

/// The kinds of the recorded entries.
pub mod kind {
    pub const READ_FOLDER: &str = "read-folder";
    pub const VAULT_FOLDER: &str = "vault-folder";
    pub const VAULT: &str = "vault";
    pub const KEY: &str = "key";
}

/// Whether a name is one of akdbx's own files of a vault: `.NAME.akdbx` and `suffix` start it, as NTFS compares names.
pub fn is_own_file(name: &str, vault_name: &str, suffix: &str) -> bool {
    fold_name(name).starts_with(&fold_name(&format!(".{vault_name}.akdbx{suffix}")))
}

impl Isolation<'_> {
    pub(super) fn keep_in_place(&mut self) -> Result<()> {
        (self.served_vault, self.served_key) = (Some(self.set.vault.clone()), self.set.keyfile.clone());
        let account = self.names.account.clone();
        if self.keep_vault()? {
            let vault = &self.set.vault;
            self.planned(format!(
                "give {account} access to {vault} in place (access entries) and its akdbx files"
            ));
        }
        let stale = self.stale_entries();
        if stale.is_empty() {
            return Ok(());
        }
        let paths = stale.iter().map(|(path, _)| path.as_str()).collect::<Vec<_>>().join(", ");
        let text = format!(
            "take the access entries of {account} that the vault and key file no longer need away ({paths})"
        );
        self.change(text, |this| this.drop_stale(&stale))
    }

    fn is_granted(&self, path: &WinPath, kind: &str) -> bool {
        let is_this =
            |(found, of): &(String, String)| of == kind && self.is_same_path(&WinPath::new(found), path);
        self.granted.iter().any(is_this)
    }

    /// Give the broker account rights on a path. The record names the entry before it changes. Return whether an entry
    /// was missing.
    fn grant(&mut self, path: &WinPath, mask: u32, below: bool, kind: &str) -> Result<bool> {
        if !self.is_granted(path, kind) {
            self.granted.push((path.to_string(), kind.to_owned()));
            self.save_record()?;
        }
        self.grant_unnamed(path, mask, below).map(|(changed, _)| changed)
    }

    /// The vault's akdbx files are not named one by one (there can be thousands of backups): `--undo` finds them all.
    /// Return whether the entry was missing, and whether the path is a folder.
    fn grant_unnamed(&self, path: &WinPath, mask: u32, below: bool) -> Result<(bool, bool)> {
        let access = if self.dry { Access::Look } else { Access::Change };
        let Some(item) = self.host.exact(path, access)? else {
            return refused(format!("{path} is a link or leads to another place; nothing was changed there"));
        };
        let is_folder = item.is_folder()?;
        // A dry run checks the entries too. Before its account exists, every entry is new.
        if let Some(sid) = &self.account_sid {
            if item.has_entry(sid, mask, below)? {
                return Ok((false, is_folder));
            }
            if !self.dry {
                item.grant(sid, mask, below)?;
            }
        }
        Ok((true, is_folder))
    }

    /// The folders above a path in `folder` that the broker account needs to read: from the user's folder down, or
    /// outside of it those that belong to the user.
    fn read_folders(&self, folder: &WinPath) -> Result<Vec<WinPath>> {
        let mut folders = folder.folders_above();
        let profile = &self.names.profile;
        if folder == profile || folder.is_below(profile) {
            folders.retain(|folder| folder == profile || folder.is_below(profile));
            return Ok(folders);
        }
        let mut own = Vec::new();
        for folder in folders {
            let item = self.host.exact(&folder, Access::Look)?;
            if let Some(item) = item
                && item.owner()? == self.names.user_sid
            {
                own.push(folder);
            }
        }
        Ok(own)
    }

    /// The akdbx files of a vault in a folder.
    pub(super) fn akdbx_items(&self, folder: &WinPath, vault_name: &str) -> Result<Vec<WinPath>> {
        let mut names = self.host.names(folder)?;
        names.retain(|name| is_own_file(name, vault_name, ""));
        Ok(names.iter().map(|name| folder.join(name)).collect())
    }

    fn grant_tree(&self, path: &WinPath) -> Result<bool> {
        let (mut changed, is_folder) = self.grant_unnamed(path, rights::FULL, false)?;
        if is_folder {
            for name in self.host.names(path)? {
                changed |= self.grant_tree(&path.join(&name))?;
            }
        }
        Ok(changed)
    }

    /// Return whether an access entry changed (in a dry run: would change).
    fn keep_vault(&mut self) -> Result<bool> {
        let (vault, folder) = (self.set.vault.clone(), self.set.vault.parent());
        {
            let Some(item) = self.host.exact(&vault, Access::Look)? else {
                return refused(format!("{vault} is a link or leads to another place"));
            };
            if self.vault_sddl.is_none() && Some(item.owner()?) != self.account_sid {
                // `--undo` puts it back: a save by the broker replaces the file and its access list.
                self.vault_sddl = Some(item.security()?);
                self.save_record()?;
            }
        }
        self.needed_folders.clear();
        let mut changed = false;
        for above in self.read_folders(&folder)? {
            self.needed_folders.push(above.to_string());
            changed |= self.grant(&above, rights::READ_EXECUTE, false, kind::READ_FOLDER)?;
        }
        changed |= self.grant(&folder, rights::MODIFY, true, kind::VAULT_FOLDER)?;
        if self.grant(&vault, rights::MODIFY, false, kind::VAULT)? {
            self.restart_pending = true;
            changed = true;
        }
        for item in self.akdbx_items(&folder, vault.name())? {
            changed |= self.grant_tree(&item)?;
        }
        let Some(keyfile) = self.set.keyfile.clone() else { return Ok(changed) };
        let mut folders = self.read_folders(&keyfile.parent())?;
        folders.push(keyfile.parent());
        for folder in folders {
            if !self.is_granted(&folder, kind::VAULT_FOLDER) {
                self.needed_folders.push(folder.to_string());
                changed |= self.grant(&folder, rights::READ_EXECUTE, false, kind::READ_FOLDER)?;
            }
        }
        if self.grant(&keyfile, rights::READ, false, kind::KEY)? {
            self.restart_pending = true;
            changed = true;
        }
        Ok(changed)
    }

    /// The recorded entries that this run no longer needs: an earlier key file and the folders above it only.
    ///
    /// Every run finds them from the record, so a run that stopped before it took them away leaves none behind.
    fn stale_entries(&self) -> Vec<(String, String)> {
        let vault =
            self.granted.iter().filter(|(_, of)| matches!(of.as_str(), kind::VAULT | kind::VAULT_FOLDER));
        let needed = vault.map(|(path, _)| path).chain(&self.needed_folders);
        let mut keep: Vec<WinPath> = needed.map(|path| WinPath::new(path)).collect();
        keep.extend(self.set.keyfile.clone());
        // The same file in other capitals is still needed.
        let is_needed = |path: &str| keep.iter().any(|needed| self.is_same_path(&WinPath::new(path), needed));
        let is_stale = |(path, of): &&(String, String)| {
            matches!(of.as_str(), kind::KEY | kind::READ_FOLDER) && !is_needed(path)
        };
        self.granted.iter().filter(is_stale).cloned().collect()
    }

    fn drop_stale(&mut self, stale: &[(String, String)]) -> Result<()> {
        for entry in stale {
            let path = WinPath::new(&entry.0);
            if !self.revoke(&path, self.account_sid.as_deref().unwrap_or_default())? {
                self.note(left_as_it_is(&path));
            }
            if let Some(place) = self.granted.iter().position(|granted| granted == entry) {
                self.granted.remove(place);
            }
            self.save_record()?;
        }
        Ok(())
    }

    /// Take the entries of an account away. Return false for a path that is gone, a link, or leads elsewhere.
    pub(super) fn revoke(&self, path: &WinPath, sid: &str) -> Result<bool> {
        let Some(item) = self.host.exact(path, Access::Change)? else { return Ok(false) };
        item.revoke(sid).map(|()| true)
    }
}

pub fn left_as_it_is(path: &WinPath) -> String {
    format!("{path} is left as it is (it is gone, a link, or leads to another place)")
}
