//! `--vault-place move`: the broker account's own copy of the vault, and the way back.

use super::access::is_own_file;
use super::host::{Access, rights};
use super::*;
use crate::cli::isolate::{aside_name, stamp, text};
use crate::windows::rules::ADMINISTRATORS;

/// The owner and the access list of copied files and folders.
struct Lists {
    file: String,
    folder: String,
}

impl Lists {
    /// The broker account owns its copy; the system and administrators (who run this command) keep full access, nobody
    /// else has any.
    fn moved(sid: &str) -> Lists {
        Lists {
            file: format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)"),
            folder: format!("O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
        }
    }

    /// Files that the desktop user gets back.
    pub fn private(sid: &str) -> Lists {
        Lists {
            file: format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;S-1-5-18)"),
            folder: format!("O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;S-1-5-18)"),
        }
    }

    /// As [`Lists::private`], with administrators (whom the user's broker trusts) in the folders: an administrator who
    /// is not the user has no other way to add the files of a merge record to them.
    fn returned(sid: &str) -> Lists {
        let Lists { file, folder } = Lists::private(sid);
        Lists { file, folder: folder + "(A;OICI;FA;;;BA)" }
    }
}

/// A private file and a private folder of the desktop user.
pub fn private_lists(sid: &str) -> (String, String) {
    let Lists { file, folder } = Lists::private(sid);
    (file, folder)
}

/// Whose files a copy replaces.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Copy {
    /// Into a new folder of the broker account.
    New,
    /// Over the merge records of the desktop user.
    Replacing,
    /// Beside the backups of the desktop user, which stay.
    Adding,
}

/// A merge record, save receipt or snapshot locator of the vault: it goes with each copy of the vault.
fn is_recovery(name: &str, vault_name: &str) -> bool {
    let starts = |suffix: &str| is_own_file(name, vault_name, suffix);
    let locator = "-admission.json";
    starts("-merge-")
        || starts("-commit-")
        || starts(locator) && name.chars().count() == format!(".{vault_name}.akdbx{locator}").chars().count()
}

fn is_backup(name: &str, vault_name: &str) -> bool {
    is_own_file(name, vault_name, "-backup-")
}

impl Isolation<'_> {
    /// The names in a folder in a fixed order.
    fn sorted_names(&self, folder: &WinPath) -> Result<Vec<String>> {
        let mut names = self.host.names(folder)?;
        names.sort();
        Ok(names)
    }

    /// Copy a file or a folder. Links are left out.
    fn copy_tree(&mut self, source: &WinPath, target: &WinPath, lists: &Lists, copy: Copy) -> Result<()> {
        let host = self.host;
        let is_folder = match host.exact(source, Access::Look)? {
            Some(item) => item.is_folder()?,
            None => {
                self.note(format!("{source} is left out (a link, or it leads to another place)"));
                return Ok(());
            }
        };
        if !is_folder {
            if copy != Copy::Adding || !host.exists(target) {
                host.copy_file(source, target, &lists.file)?;
            }
            return Ok(());
        }
        if !host.exists(target) {
            host.make_folder(target, &lists.folder)?;
        } else if copy != Copy::New && !self.open_to_administrators(target)? {
            if copy == Copy::Replacing {
                // A merge record must come back whole: `--undo` stops and keeps its record.
                return refused(format!(
                    "{target} is in the place of the merge record {source} (a file, a link, or it leads to another \
                     place): move it away, then run this again"
                ));
            }
            self.note(format!("{target} is left as it is (a file, a link, or it leads to another place)"));
            return Ok(());
        }
        for name in host.names(source)? {
            self.copy_tree(&source.join(&name), &target.join(&name), lists, copy)?;
        }
        Ok(())
    }

    /// Let administrators add and replace files in a folder that exists, such as a private merge folder of the user's
    /// own broker. Return false for something else than a folder.
    fn open_to_administrators(&self, folder: &WinPath) -> Result<bool> {
        let Some(item) = self.host.exact(folder, Access::Change)? else { return Ok(false) };
        if !item.is_folder()? {
            return Ok(false);
        }
        item.grant(ADMINISTRATORS, rights::FULL, false).map(|()| true)
    }

    /// Copy the vault, its key file and its merge records into folders of the broker account's profile.
    ///
    /// The user's files stay as they are. The copy of an earlier run is used only when the record says that this vault
    /// made it; any other copy there is kept under a new name.
    pub(super) fn move_vault(&mut self) -> Result<()> {
        if self.moved {
            return Ok(());
        }
        let (host, account) = (self.host, self.names.account.clone());
        let profile = self.account_sid.as_deref().and_then(|sid| host.profile(sid));
        if profile.is_none() && !self.dry {
            return refused(format!("the profile of {account} does not exist yet; run this again"));
        }
        let has_profile = profile.is_some();
        let base = profile.unwrap_or_else(|| WinPath::new(&format!("<the profile of {account}>")));
        // The key file has its own folder: no name of the vault's folder can be the same.
        let folders = [base.join("vault"), base.join("key")];
        let (vault, keyfile) = (self.set.vault.clone(), self.set.keyfile.clone());
        self.served_vault = Some(folders[0].join(vault.name()));
        self.served_key = keyfile.as_ref().map(|key| folders[1].join(key.name()));
        // Earlier copies, also a key folder that this vault does not use, are kept under new names.
        let stamp = stamp();
        let earlier = folders.iter().filter(|folder| has_profile && host.exists(folder));
        let earlier: Vec<(WinPath, WinPath)> = earlier
            .map(|folder| (folder.clone(), folder.with_name(&format!("{}.previous-{stamp}", folder.name()))))
            .collect();
        self.restart_pending = true;
        self.save_record()?;
        let key = keyfile.as_ref().map_or_else(String::new, |key| format!(" and {key}"));
        let kept = earlier
            .iter()
            .map(|(folder, aside)| format!("; keep the earlier copy {folder} as {}", aside.name()));
        let text = format!(
            "copy {vault}{key} and its merge records into {base} for {account} (the broker uses only that copy: do \
             not edit your file; --undo copies the vault back){}",
            kept.collect::<String>()
        );
        self.change(text, |this| this.copy_to_account(&folders, &earlier))
    }

    fn copy_to_account(&mut self, folders: &[WinPath; 2], earlier: &[(WinPath, WinPath)]) -> Result<()> {
        let host = self.host;
        let lists = Lists::moved(self.account_sid.as_deref().unwrap_or_default());
        for (folder, aside) in earlier {
            host.rename(folder, aside)?;
            self.note(format!("the earlier copy in {folder} is kept as {aside}"));
        }
        let (vault, keyfile) = (self.set.vault.clone(), self.set.keyfile.clone());
        host.make_folder(&folders[0], &lists.folder)?;
        if keyfile.is_some() {
            host.make_folder(&folders[1], &lists.folder)?;
        }
        for name in self.sorted_names(&vault.parent())? {
            if is_recovery(&name, vault.name()) {
                self.copy_tree(&vault.with_name(&name), &folders[0].join(&name), &lists, Copy::New)?;
            }
        }
        if let Some(key) = keyfile {
            host.copy_file(&key, &folders[1].join(key.name()), &lists.file)?;
        }
        // The vault comes last: its copy marks a complete move.
        host.copy_file(&vault, &folders[0].join(vault.name()), &lists.file)?;
        self.moved = true;
        self.save_record()
    }

    /// Put the broker account's current vault, merge records and new backups back in the user's place.
    ///
    /// The user's file, when it differs from the broker's vault, is kept beside it under a new name first.
    pub(super) fn copy_back(&mut self, record: &mut Object) -> Result<()> {
        let host = self.host;
        let path = |key: &str| WinPath::new(text(record, key).unwrap_or_default());
        let (served, vault) = (path("served_vault"), path("vault"));
        let lists = Lists::returned(text(record, "user_sid").unwrap_or_default());
        if host.exact(&served, Access::Look)?.is_none() {
            return refused(format!(
                "the broker's vault {served} is gone or a link; nothing was copied back"
            ));
        }
        let current = match host.exact(&vault, Access::Look)? {
            Some(item) => Some(item.security()?),
            None if host.exists(&vault) => {
                return refused(format!(
                    "{vault} is a link or leads to another place; nothing was copied back"
                ));
            }
            None => None,
        };
        // The returned vault keeps the owner and access list of the user's file, as a save does: as the first try found
        // them, which the record keeps, when a try stopped after the copy had the vault's name.
        let earlier = text(record, "return_sddl").map(str::to_owned);
        let sddl = earlier.clone().or_else(|| current.clone());
        let is_same = current.is_some() && host.digest(&vault)? == host.digest(&served)?;
        if let Some(sddl) = sddl.as_ref().filter(|_| current.is_some() && !is_same) {
            let aside = vault.with_name(&aside_name(vault.name(), &stamp()));
            host.copy_file(&vault, &aside, sddl)?;
            self.note(format!(
                "your earlier {} differed from the broker's vault; it is kept as {aside}",
                vault.name()
            ));
        }
        // The merge records of the broker account are the current ones; its backups have new names.
        for name in self.sorted_names(&served.parent())? {
            let copy = if is_recovery(&name, served.name()) {
                Copy::Replacing
            } else if is_backup(&name, served.name()) {
                Copy::Adding
            } else {
                continue;
            };
            self.copy_tree(&served.with_name(&name), &vault.with_name(&name), &lists, copy)?;
        }
        if !is_same {
            // Without a file of the user the vault is private.
            let sddl = sddl.unwrap_or(lists.file);
            if earlier.as_ref() != Some(&sddl) {
                record.insert("return_sddl".into(), sddl.as_str().into());
                self.write_record(&record.clone().into(), 0)?;
            }
            return host.copy_file(&served, &vault, &sddl);
        }
        if let (Some(sddl), Some(item)) = (earlier, host.exact(&vault, Access::Change)?) {
            item.set_security(&sddl)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_records_of_a_vault_go_with_its_copy() {
        for name in [".V.KDBX.akdbx-Merge-1", ".v.kdbx.akdbx-commit-2.json", ".v.kdbx.AKDBX-admission.JSON"] {
            assert!(is_recovery(name, "v.kdbx") && !is_backup(name, "v.kdbx"), "{name}");
        }
        for name in
            [".v.kdbx.akdbx.lock", ".v.kdbx.akdbx-admission.json.bak", "v.kdbx", ".w.kdbx.akdbx-merge-1"]
        {
            assert!(!is_recovery(name, "v.kdbx"), "{name}");
        }
        assert!(is_backup(".v.kdbx.akdbx-Backup-77", "V.KDBX"));
    }
}
