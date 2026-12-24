//! The vault of the desktop user: given to the broker account in place or as a copy, and back again.

use super::super::{aside_name, stamp};
use super::chain::*;
use super::*;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::fd::{AsFd, BorrowedFd};

/// Permissions of a POSIX ACL entry.
const READ: u16 = 4;
const WRITE: u16 = 2;
const EXECUTE: u16 = 1;

/// The number of the broker account and of its group.
type Ids = (u32, u32);

fn name_of(path: &Path) -> &OsStr {
    path.file_name().unwrap_or_default()
}

/// The fields of one saved change of a POSIX ACL: path, kind, earlier permissions, whether the ACL existed, and the
/// earlier mask.
type Granted<'a> = (&'a str, &'a str, Option<u16>, bool, Option<u16>);

fn granted(item: &Value) -> Option<Granted<'_>> {
    let perms = |value: &Value| value.as_u64().and_then(|perms| u16::try_from(perms).ok());
    match item.as_array()?.as_slice() {
        [path, kind, before, existed, rest @ ..] => Some((
            path.as_str()?,
            kind.as_str()?,
            perms(before),
            is_given(existed),
            rest.first().and_then(perms),
        )),
        _ => None,
    }
}

pub(super) fn damaged_record() -> Fault {
    Fault::other("ValueError", "the record has a damaged list of changes")
}

impl Isolation<'_> {
    fn account_uid(&self) -> Option<u32> {
        (self.system.user)(&self.names.account).map(|account| account.uid)
    }

    /// The accounts whose vault this command takes: the user, and the broker account after a save.
    pub(super) fn owners(&self) -> Vec<u32> {
        [Some(self.names.user.uid), self.account_uid()].into_iter().flatten().collect()
    }

    fn check_vault_file(&self, vault: &Opened) -> Result<()> {
        if is_file(&vault.info) && vault.info.st_nlink == 1 && self.owners().contains(&vault.info.st_uid) {
            return Ok(());
        }
        let user = &self.names.user.name;
        refused(format!("{} must be a regular file of {user} with one link", self.set.vault.display()))
    }

    /// The vault, key file and snapshot folder must be reachable without links before anything changes.
    pub(super) fn check_files(&mut self) -> Result<()> {
        let is_moved = self.previous.as_ref().is_some_and(|previous| is_yes(previous, "moved"));
        if self.set.place == PLACE_MOVE && !(self.transition || self.fresh) && is_moved {
            // The broker account has its copy; the user's old file is not needed.
            return Ok(());
        }
        let chain = Chain::file(&self.set.vault)?;
        self.check_vault_file(chain.leaf())?;
        if let Some(snapshot) = self.bound_snapshot(chain.parent()?.fd.as_fd())?
            && !self.snapshots.contains(&snapshot)
        {
            self.snapshots.push(snapshot);
        }
        if let Some(key) = &self.set.keyfile
            && !is_file(&Chain::file(key)?.leaf().info)
        {
            return refused(format!("{} is not a regular file", key.display()));
        }
        for snapshot in &self.snapshots {
            Chain::folder(snapshot.as_ref())?;
        }
        Ok(())
    }

    /// The external snapshot folder that `admit --snapshot-dir` bound to this vault.
    fn bound_snapshot(&self, folder: BorrowedFd<'_>) -> Result<Option<String>> {
        use std::io::Read;
        let name = admission_name(name_of(&self.set.vault));
        let file = match open(folder, &name, FILE) {
            Err(error) if error.is_missing() => return Ok(None),
            file => std::fs::File::from(file?),
        };
        let name = name.to_string_lossy();
        if !is_file(&rustix::fs::fstat(&file)?) {
            return refused(format!("{name} beside the vault is not a regular file"));
        }
        let mut data = Vec::new();
        file.take(4096).read_to_end(&mut data)?;
        let value: Option<Object> = serde_json::from_slice(&data).ok();
        let Some(snapshot) = value.and_then(|mut value| value.remove("snapshot_directory")) else {
            return refused(format!("{name} beside the vault is not a valid snapshot locator"));
        };
        match snapshot {
            Value::String(path)
                if path.starts_with('/')
                    && crate::paths::absolute(path.as_ref()).as_os_str() == path.as_str() =>
            {
                Ok(Some(path))
            }
            _ => refused(format!("{name} beside the vault names no absolute folder")),
        }
    }

    // ----- in place

    /// Give an account the permissions with a POSIX ACL entry; return true when the ACL changed.
    ///
    /// The kind is `access`, `default` or `default-user`. The record gets the earlier entry before the change, so that
    /// `--undo` can put it back even when this run stops right after the change.
    pub(super) fn posix_grant(&mut self, file: &Opened, uid: u32, perms: u16, kind: &str) -> Result<bool> {
        let rights = self.system.rights;
        let (path, fd, default) = (show(&file.path), file.fd.as_fd(), kind != "access");
        let is_same = |item: &Value| granted(item).is_some_and(|item| item.0 == path && item.1 == kind);
        let mut is_new = false;
        if !self.granted.iter().any(is_same) {
            let (existed, before) = rights.posix_entry(fd, uid, default)?;
            let mask = rights.posix_mask(fd, default)?;
            self.granted.push(json!([path, kind, before, existed, mask]));
            is_new = true;
            self.save_record()?;
        }
        if rights.posix_grant(fd, uid, perms, default)? {
            return Ok(true);
        }
        if is_new {
            self.granted.pop();
        }
        Ok(false)
    }

    /// Give the broker account the folders above a file: read and search. Only folders of the desktop user get an
    /// entry.
    fn grant_folders(&mut self, folders: &[Opened], uid: u32) -> Result<()> {
        let user = self.names.user.uid;
        for folder in folders.iter().filter(|folder| folder.info.st_uid == user) {
            if self.system.macos {
                self.macos_grant_pass(folder, uid)?;
            } else {
                self.posix_grant(folder, uid, READ | EXECUTE, "access")?;
            }
        }
        Ok(())
    }

    /// The broker account makes, renames and removes files in the vault folder; both users get its new files.
    fn grant_vault_folder(&mut self, folder: &Opened, uid: u32) -> Result<()> {
        if self.system.macos {
            return self.macos_grant_vault_folder(folder, uid);
        }
        self.posix_grant(folder, uid, READ | WRITE | EXECUTE, "access")?;
        self.posix_grant(folder, uid, READ | WRITE, "default")?;
        self.posix_grant(folder, self.names.user.uid, READ | WRITE, "default-user")?;
        Ok(())
    }

    /// Give the broker account read (and write) access to a file. A changed access list needs a restart.
    fn grant_file(&mut self, file: &Opened, uid: u32, write: bool) -> Result<()> {
        let changed = if self.system.macos {
            self.macos_grant_file(file, uid, write)?
        } else {
            self.posix_grant(file, uid, if write { READ | WRITE } else { READ }, "access")?
        };
        self.restart_pending |= changed;
        Ok(())
    }

    /// Give the broker account the vault in place, with the vault's akdbx files.
    pub(super) fn keep_vault(&mut self, (uid, gid): Ids) -> Result<()> {
        let vault = self.set.vault.clone();
        let chain = Chain::file(&vault)?;
        let file = chain.leaf();
        self.check_vault_file(file)?;
        if self.vault_before.is_null() && file.info.st_uid == self.names.user.uid {
            // `--undo` puts back the whole ACL: a save by the broker replaces the file and its ACL.
            let state = vault_state(self.system.rights, chain.fd(), &file.info, self.system.macos)?;
            self.vault_before = state.into();
            self.save_record()?;
        }
        let folder = chain.parent()?;
        self.grant_folders(chain.folders(1), uid)?;
        self.grant_vault_folder(folder, uid)?;
        // A vault that the broker saved belongs to the account already. An entry would only change the file's change
        // time, which the running broker reads as a change on disk.
        if file.info.st_uid != uid {
            self.grant_file(file, uid, true)?;
        }
        for name in names(&folder.fd)?.iter().filter(|name| is_own_file(name_of(&vault), name)) {
            chown_tree(self.system.rights, folder.fd.as_fd(), name, uid, gid)?;
        }
        if let Some(key) = self.set.keyfile.clone() {
            let chain = Chain::file(&key)?;
            self.grant_folders(chain.folders(0), uid)?;
            self.grant_file(chain.leaf(), uid, false)?;
        }
        Ok(())
    }

    pub(super) fn give_snapshots(&mut self, (uid, gid): Ids) -> Result<()> {
        for snapshot in self.snapshots.clone() {
            let path = Path::new(&snapshot);
            let chain = Chain::folder(path)?;
            self.grant_folders(chain.folders(0), uid)?;
            chown_tree(self.system.rights, chain.parent()?.fd.as_fd(), name_of(path), uid, gid)?;
        }
        Ok(())
    }

    // ----- as a copy

    /// Copy the vault, its key file and its merge records into the broker account's home.
    ///
    /// The user's files stay as they are. A copy from an earlier run is used only when the record says that this run's
    /// vault made it; any other copy there is kept under a new name.
    pub(super) fn move_vault(&mut self, (uid, gid): Ids) -> Result<()> {
        if self.moved {
            return Ok(());
        }
        let rights = self.system.rights;
        let home = Chain::folder(&self.names.home)?;
        let stamp = stamp();
        for name in ["vault", "key"] {
            if look(home.fd(), name.as_ref())?.is_some() {
                let aside = format!("{name}.previous-{stamp}");
                rustix::fs::renameat(home.fd(), name, home.fd(), &aside)
                    .map_err(|error| Fault::at(error.into(), name))?;
                let folder = &self.names.home;
                self.note(format!(
                    "the earlier copy in {} is kept as {}",
                    folder.join(name).display(),
                    folder.join(&aside).display()
                ));
            }
        }
        let make = |name: &str| {
            make_folder(home.fd(), name.as_ref(), 0o700)?;
            let folder = open(home.fd(), name.as_ref(), FOLDER)?;
            rights.give(folder.as_fd(), Some(uid), Some(gid))?;
            Ok::<_, Fault>(folder)
        };
        let folder = make("vault")?;
        let key_folder = self.set.keyfile.as_ref().map(|_| make("key")).transpose()?;
        let source = Chain::file(&self.set.vault)?;
        let source_folder = source.parent()?.fd.as_fd();
        let vault_name = name_of(&self.set.vault);
        for name in self.sorted_names(source_folder, |name| is_recovery_file(vault_name, name))? {
            copy_tree(rights, source_folder, &name, folder.as_fd(), (uid, gid), false)?;
        }
        let owner = Owner { uid, gid, mode: 0o600 };
        if let (Some(key), Some(key_folder)) = (&self.set.keyfile, &key_folder) {
            copy_file(rights, Chain::file(key)?.fd(), key_folder.as_fd(), name_of(key), owner, None)?;
        }
        // The vault comes last: its copy marks a complete move.
        copy_file(rights, source.fd(), folder.as_fd(), vault_name, owner, None)?;
        self.moved = true;
        Ok(())
    }

    fn sorted_names(&self, folder: BorrowedFd<'_>, wanted: impl Fn(&OsStr) -> bool) -> Result<Vec<OsString>> {
        let mut found = names(folder)?;
        found.retain(|name| wanted(name));
        found.sort();
        Ok(found)
    }

    // ----- back to the user

    /// Give back the vault placement of a record: files, access list entries and the snapshot folder.
    pub(super) fn release_vault(&mut self, record: &Object) -> Result<()> {
        if self.system.macos {
            // The entries that runs added go first: then the vault gets back the whole ACL that it had before the
            // first run, with an entry for the account that was there then.
            self.macos_restore_acls(record)?;
        }
        if text(record, "vault_place") == Some(PLACE_KEEP) {
            self.give_back(record)?;
        } else if is_yes(record, "moved") {
            self.copy_back(record)?;
        }
        if !self.system.macos {
            self.posix_restore_acls(record)?;
        }
        self.snapshots_back(record)
    }

    /// Put each ACL entry back as it was before the run, the last change first.
    fn posix_restore_acls(&mut self, record: &Object) -> Result<()> {
        let account = self.account_uid();
        for item in list(record, "granted").iter().rev() {
            let (path, kind, before, existed, mask) = granted(item).ok_or_else(damaged_record)?;
            let default = kind != "access";
            let is_folder = default || Path::new(path).is_dir();
            let chain = if is_folder { Chain::folder(path.as_ref()) } else { Chain::file(path.as_ref()) };
            let Some(chain) =
                self.or_note(chain, |why| format!("the ACL of {path} is left as it is ({why})"))?
            else {
                continue;
            };
            let who = if kind == "default-user" { Some(self.names.user.uid) } else { account };
            if let Some(who) = who {
                self.system.rights.posix_restore(chain.fd(), who, (existed, before), mask, default)?;
            }
        }
        Ok(())
    }

    /// Say why a missing or refused path is left as it is.
    pub(super) fn or_note(
        &mut self,
        chain: Result<Chain>,
        note: impl FnOnce(&str) -> String,
    ) -> Result<Option<Chain>> {
        match chain {
            Err(error) if error.is_missing() || error.is_refusal() => {
                self.note(note(&error.text()));
                Ok(None)
            }
            chain => chain.map(Some),
        }
    }

    /// Give the vault in place and its akdbx files back to the user, with the state of the vault from before.
    fn give_back(&mut self, record: &Object) -> Result<()> {
        let vault = PathBuf::from(text(record, "vault").unwrap_or_default());
        self.restored_vault = None;
        let folder_path = vault.parent().unwrap_or(&vault);
        let chain = match Chain::folder(folder_path) {
            Err(error) if error.is_missing() => {
                self.note(format!("{} does not exist; no vault file was given back", folder_path.display()));
                None
            }
            chain => Some(chain?),
        };
        if let Some(chain) = chain {
            self.give_back_files(chain.fd(), name_of(&vault), record)?;
        }
        if self.system.macos { self.macos_remove_inherited(record, &vault) } else { Ok(()) }
    }

    fn give_back_files(&mut self, folder: BorrowedFd<'_>, vault_name: &OsStr, record: &Object) -> Result<()> {
        let (rights, user) = (self.system.rights, &self.names.user);
        for name in names(folder)? {
            if name == vault_name || is_own_file(vault_name, &name) {
                chown_tree(rights, folder, &name, user.uid, user.gid)?;
            }
        }
        // A save by the broker account replaced the file, its mode and its ACL: put back what was there first.
        let Some(before) = record.get("vault_before").and_then(Value::as_object) else { return Ok(()) };
        let file = match open(folder, vault_name, FILE) {
            Err(error) if error.is_missing() => return Ok(()),
            file => file?,
        };
        if is_file(&rustix::fs::fstat(&file)?) {
            put_vault_state(rights, file.as_fd(), before, self.system.macos)?;
            self.restored_vault = Some(identity(&rustix::fs::fstat(&file)?));
        }
        Ok(())
    }

    /// Put the broker account's current vault, merge records and new backups back in the user's place. A user's file
    /// that differs from it is kept beside it under a new name first.
    fn copy_back(&mut self, record: &Object) -> Result<()> {
        let rights = self.system.rights;
        let ids = (self.names.user.uid, self.names.user.gid);
        let path = |key: &str| PathBuf::from(text(record, key).unwrap_or_default());
        let (served, vault) = (path("served_vault"), path("vault"));
        let account_folder = Chain::folder(served.parent().unwrap_or(&served))?;
        let user_folder = Chain::folder(vault.parent().unwrap_or(&vault))?;
        let (source_folder, folder) = (account_folder.fd(), user_folder.fd());
        let source = open(source_folder, name_of(&served), FILE)?;
        let current = match open(folder, name_of(&vault), FILE) {
            Err(error) if error.is_missing() => None,
            file => Some(file?),
        };
        let mut owner = Owner { uid: ids.0, gid: ids.1, mode: 0o600 };
        let (mut same, mut state) = (false, None);
        if let Some(current) = current {
            let info = rustix::fs::fstat(&current)?;
            if !is_file(&info) {
                return refused(format!(
                    "{} is not a regular file; nothing was copied back",
                    vault.display()
                ));
            }
            owner.mode = Some(permissions(&info) & 0o666).filter(|mode| *mode != 0).unwrap_or(0o600);
            // The returned vault keeps the group, mode and ACL of the user's file, as a save does.
            let mut before = vault_state(rights, current.as_fd(), &info, self.system.macos)?;
            before.insert("mode".into(), owner.mode.into());
            state = Some(before);
            same = digest(current.as_fd())? == digest(source.as_fd())?;
            if !same {
                let backup = aside_name(&name_of(&vault).to_string_lossy(), &stamp());
                copy_file(rights, current.as_fd(), folder, backup.as_ref(), owner, None)?;
                self.note(format!(
                    "your earlier {} differed from the broker's vault; it is kept as {}",
                    name_of(&vault).display(),
                    vault.with_file_name(&backup).display()
                ));
            }
        }
        // The merge records of the broker account are the current ones; its backups have unique names.
        for (wanted, replace) in
            [(is_recovery_file as fn(&OsStr, &OsStr) -> bool, true), (is_backup_file, false)]
        {
            for name in self.sorted_names(source_folder, |name| wanted(name_of(&served), name))? {
                copy_tree(rights, source_folder, &name, folder, ids, replace)?;
            }
        }
        if !same {
            let state = state.as_ref().map(|state| (state, self.system.macos));
            copy_file(rights, source.as_fd(), folder, name_of(&vault), owner, state)?;
        }
        Ok(())
    }

    fn snapshots_back(&mut self, record: &Object) -> Result<()> {
        let (uid, gid) = (self.names.user.uid, self.names.user.gid);
        for snapshot in list(record, "snapshots").iter().filter_map(Value::as_str) {
            let path = Path::new(snapshot);
            let chain = Chain::folder(path);
            let note = |why: &str| format!("the snapshot folder {snapshot} is left as it is ({why})");
            if let Some(chain) = self.or_note(chain, note)? {
                chown_tree(self.system.rights, chain.parent()?.fd.as_fd(), name_of(path), uid, gid)?;
            }
        }
        Ok(())
    }

    /// Give each file of a folder that a check could not finish, with the reason.
    pub(super) fn named_problems(folder: &Path, problems: &BTreeMap<OsString, String>) -> String {
        let shown = |(name, why): (&OsString, &String)| format!("{} ({why})", folder.join(name).display());
        problems.iter().map(shown).collect::<Vec<_>>().join(", ")
    }
}

/// The device and the number of a file.
#[allow(clippy::unnecessary_cast)] // The device is a signed 32-bit number on macOS.
pub(super) fn identity(info: &rustix::fs::Stat) -> (u64, u64) {
    (info.st_dev as u64, info.st_ino as u64)
}
