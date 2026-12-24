//! `--undo`: give the vault, the trust file and the logon task back to the desktop user.

use super::access::{kind, left_as_it_is};
use super::host::Access;
use super::placement::private_lists;
use super::plan::is_own_service;
use super::record::granted;
use super::*;
use crate::cli::isolate::{PLACE_MOVE, extension_pairing, is_yes, text};
use base64::prelude::*;

/// Half-second checks that the user's own broker keeps running after its start.
const START_CHECKS: usize = 6;
/// The policy of a snapshot locator that the vault store accepts.
const ADMISSION_POLICY: &str = crate::admission::POLICY;
const LOCATOR_LIMIT: usize = 4096;

/// The snapshot folder that a locator binds. The error says why the vault store does not accept the locator.
fn bound_folder(data: &[u8]) -> std::result::Result<WinPath, String> {
    let locator: Object = serde_json::from_slice(data).map_err(|error| error.to_string())?;
    let folder = locator.get("snapshot_directory").ok_or("it names no folder")?;
    match folder.as_str().filter(|_| text(&locator, "policy") == Some(ADMISSION_POLICY)) {
        // Another spelling of a path is no folder that the vault store wrote.
        Some(folder) if WinPath::new(folder).as_str() == folder => Ok(WinPath::new(folder)),
        Some(_) => Ok(WinPath::new("")),
        None => Err("an unknown policy".to_owned()),
    }
}

impl Isolation<'_> {
    /// Stop the service and give the vault of a record back.
    pub(super) fn release(&mut self, record: &Object) -> Result<()> {
        let part = |key: &str| text(record, key).unwrap_or_default();
        if self.host.service(part("service"))?.is_some() && !self.is_of_another_user(part("account"))? {
            self.host.stop_service(part("service"))?;
        }
        self.give_back(&mut record.clone())
    }

    /// Give a file or folder that the broker account made to the user, or take the account's entries away. Return
    /// whether it is a folder.
    fn back(&mut self, path: &WinPath, sid: &str, user: &str, before: Option<&str>) -> Result<bool> {
        let Some(item) = self.host.exact(path, Access::Change)? else {
            self.note(left_as_it_is(path));
            return Ok(false);
        };
        let is_folder = item.is_folder()?;
        if item.owner()? == sid {
            let (file, folder) = private_lists(user);
            item.set_security(before.unwrap_or(if is_folder { &folder } else { &file }))?;
        } else {
            item.revoke(sid)?;
        }
        Ok(is_folder)
    }

    fn back_tree(&mut self, path: &WinPath, sid: &str, user: &str) -> Result<()> {
        if self.back(path, sid, user, None)? {
            for name in self.host.names(path)? {
                self.back_tree(&path.join(&name), sid, user)?;
            }
        }
        Ok(())
    }

    /// Take the broker account's access entries away, and give the files that it made back to the user.
    fn give_back(&mut self, record: &mut Object) -> Result<()> {
        let part = |key: &str| text(record, key).unwrap_or_default().to_owned();
        let (sid, user, vault) = (part("account_sid"), part("user_sid"), WinPath::new(&part("vault")));
        let is_move = part("vault_place") == PLACE_MOVE;
        // A move that stopped before the vault copy: the broker has used nothing of the user's.
        if sid.is_empty() || is_move && !is_yes(record, "moved") {
            return Ok(());
        }
        let mut done: Vec<String> = Vec::new();
        if is_move {
            self.copy_back(record)?;
        } else {
            let before = text(record, "vault_sddl");
            for (path, of) in granted(record).into_iter().rev() {
                if done.contains(&path) {
                    continue;
                }
                let place = WinPath::new(&path);
                done.push(path);
                if of == kind::VAULT {
                    self.back(&place, &sid, &user, before)?;
                } else if !self.revoke(&place, &sid)? {
                    self.note(left_as_it_is(&place));
                }
            }
        }
        // The vault's akdbx files (backups, save and merge records, the snapshot locator), also those that the broker
        // made after the run, and the admission bundles in the snapshot folder that the locator binds.
        let bound = self.snapshot_folder(&vault)?;
        let own = (!is_move).then(|| vault.parent());
        for folder in own.iter().chain(&bound) {
            let items = match self.akdbx_items(folder, vault.name()) {
                Err(fault) if fault.is_missing() => continue,
                items => items?,
            };
            for item in items.iter().filter(|item| !done.iter().any(|path| path == item.as_str())) {
                self.back_tree(item, &sid, &user)?;
            }
        }
        if let Some(folder) = bound {
            // Only the account's entries: the folder keeps its owner.
            self.revoke(&folder, &sid)?;
        }
        Ok(())
    }

    /// The admission snapshot folder that the vault's locator binds, as the vault store accepts it.
    ///
    /// A locator that cannot be read (other than a missing one) stops `--undo`, which keeps its record.
    fn snapshot_folder(&mut self, vault: &WinPath) -> Result<Option<WinPath>> {
        let locator = vault.with_name(&format!(".{}.akdbx-admission.json", vault.name()));
        let data = match self.host.exact(&locator, Access::Read)? {
            Some(item) => item.read(LOCATOR_LIMIT)?,
            None => return Ok(None),
        };
        match bound_folder(&data) {
            Ok(folder) => {
                let own = vault.parent();
                let is_valid = folder.is_on_drive()
                    && !folder.has_parent_part()
                    && folder != own
                    && !folder.is_below(&own);
                Ok(is_valid.then_some(folder))
            }
            Err(problem) => {
                // The user's broker refuses it too (recovery required); there is nothing of the broker's to find.
                self.note(format!(
                    "{locator} is not a snapshot locator that akdbx accepts ({problem}); its folder is left as it is"
                ));
                Ok(None)
            }
        }
    }

    pub(super) fn undo(&mut self) -> Result<Value> {
        self.resolve()?;
        let path = self.names.record();
        let user = self.names.user.clone();
        let Some(mut record) = self.load_record()? else {
            return refused(format!("{user} has no isolated broker (no {path})"));
        };
        self.recorded = true;
        let account = text(&record, "account").unwrap_or_default().to_owned();
        self.remove_service(&record, &account)?;
        self.restore_trust(&record)?;
        if !is_yes(&record, "given_back") {
            self.change(give_back_text(&record, &user, &account), |this| this.give_back(&mut record))?;
            // A retry (after a failed start of the user's broker) must not copy the broker's vault over later work.
            record.insert("given_back".into(), true.into());
            if !self.dry {
                self.write_record(&record.clone().into(), 0)?;
            }
        }
        self.restore_task(&record)?;
        // Only a copy that this user's run made: an account that it made (its SID), not another user's broker.
        let account_sid = text(&record, "account_sid").map(str::to_owned);
        let is_own = account_sid.is_some() && !self.is_of_another_user(&account)?;
        let sinks = self.names.sinks(&account);
        if is_own && self.host.exists(&sinks) {
            let text = format!("remove the broker's sink configuration {sinks}");
            self.change(text, |this| this.host.remove_file(&sinks))?;
        }
        self.change(format!("remove the record {path}"), |this| this.host.remove_file(&path))?;
        self.undo_steps(&record, &account, account_sid.filter(|_| is_own));
        Ok(json!({
            "ok": true, "dry_run": self.dry, "undone": true, "user": user, "changes": self.changes,
            "notes": self.notes, "next": self.next,
        }))
    }

    fn remove_service(&mut self, record: &Object, account: &str) -> Result<()> {
        let name = text(record, "service").unwrap_or_default().to_owned();
        let Some(service) = self.host.service(&name)? else { return Ok(()) };
        if self.is_of_another_user(account)? {
            // This user's run stopped before it made its account, and another user's broker took the name.
            self.note(format!("the service {name} is the broker of another user; it is left as it is"));
            return Ok(());
        }
        if !is_own_service(&service, Some(record)) {
            return refused(format!("the service {name} was not made by akdbx isolate"));
        }
        self.change(format!("stop and remove the service {name}"), |this| {
            this.host.stop_service(&name)?;
            this.host.delete_service(&name)
        })
    }

    fn restore_trust(&mut self, record: &Object) -> Result<()> {
        let path = self.names.trust();
        if let Some(before) = record.get("trust_before").and_then(Value::as_str) {
            let data = BASE64_STANDARD.decode(before);
            return self.change(format!("put the earlier trust file {path} back"), |this| {
                let data = data.map_err(|error| Fault::other("ValueError", error.to_string()))?;
                this.host.write_machine(&path, &data)
            });
        }
        if self.host.exists(&path) {
            self.change(format!("remove the trust file {path}"), |this| this.host.remove_file(&path))?;
        }
        Ok(())
    }

    /// Enable and start the logon task of the user's own broker, as it was before the first run.
    fn restore_task(&mut self, record: &Object) -> Result<()> {
        let before = record.get("task_before").and_then(Value::as_object);
        let was = |key: &str| before.is_some_and(|task| is_yes(task, key));
        let (enabled, running) = (was("enabled"), was("running"));
        if !enabled && !running {
            return Ok(());
        }
        let user = self.names.user.clone();
        if !self.host.task(TASK_NAME)?.is_some_and(|task| self.is_own_task(&task)) {
            self.note(format!(
                "{user}'s logon task {TASK_NAME} is gone or now belongs to another user; it is left as it is (as \
                 {user}, akdbx setup makes it again)"
            ));
            return Ok(());
        }
        if enabled {
            let text = format!("enable {user}'s own broker (the logon task {TASK_NAME})");
            self.change(text, |this| this.host.enable_task(TASK_NAME, true))?;
        }
        if !running {
            return Ok(());
        }
        self.change(format!("start {user}'s own broker (the logon task {TASK_NAME})"), |this| {
            this.host.run_task(TASK_NAME)?;
            for _ in 0..START_CHECKS {
                this.host.sleep(HALF_SECOND);
                if !this.host.task(TASK_NAME)?.is_some_and(|task| task.running) {
                    return refused(format!(
                        "{user}'s own broker did not keep running after its start: run akdbx serve as that user to \
                         see why, fix it, and run --undo again"
                    ));
                }
            }
            Ok(())
        })
    }

    /// What the user does next. `account_sid`: the account that this user's runs made.
    fn undo_steps(&mut self, record: &Object, account: &str, account_sid: Option<String>) {
        let user = &self.names.user;
        self.next.push(format!("As {user}, run 'akdbx status' to check that your own broker answers."));
        self.next.push(extension_pairing("your own broker"));
        self.next.push(
            "If you installed the browser extension's launcher with --socket, run akdbx --socket YOUR_BROKER_PIPE \
             extension refresh again."
                .to_owned(),
        );
        if text(record, "vault_place") == Some(PLACE_MOVE) && !is_yes(record, "moved") {
            let vault = text(record, "vault").unwrap_or_default();
            self.next.push(format!("The vault was not moved: {vault} is still your current vault."));
        }
        if let Some(sid) = account_sid {
            let install = self.names.install(account);
            let profile = self.host.profile(&sid);
            let profile =
                profile.map_or_else(String::new, |path| format!(" and the account's profile folder {path}"));
            self.next.push(format!(
                "The account {account} and {install} stay. To remove them, as an administrator: net user {account} \
                 /delete, then delete {install}{profile}."
            ));
        }
        self.say_next();
    }
}

fn give_back_text(record: &Object, user: &str, account: &str) -> String {
    let vault = text(record, "vault").unwrap_or_default();
    if text(record, "vault_place") != Some(PLACE_MOVE) {
        return format!(
            "give {vault} and its akdbx files back to {user}, and take the access entries of {account} away"
        );
    }
    if !is_yes(record, "moved") {
        return format!("leave {vault} as it is (the vault was not moved)");
    }
    let served = text(record, "served_vault").unwrap_or("None");
    format!("copy the broker's vault {served}, its merge records and new backups back to {vault}")
}
