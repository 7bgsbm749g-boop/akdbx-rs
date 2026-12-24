//! macOS: the hidden account, the LaunchDaemon, the user's own LaunchAgent and the lock watch.
//!
//! `dscl` makes a hidden account, a LaunchDaemon runs the broker as that account, and the trust file is in
//! `/private/etc/akdbx`. The broker runs outside the user's login session, so a LaunchAgent of the user runs
//! `akdbx lock-watch`, which reports the session's lock events to the broker.
//!
//! By default the vault moves into the account's home. With `--vault-place keep` it stays in the user's folder, and
//! extended ACL entries give the account access there; a broker in its own account accepts entries for itself and the
//! user only.

use super::chain::*;
use super::linux::{START_CHECKS, is_broker};
use super::steps::remove_file;
use super::system::{Entry, acl};
use super::vault::{damaged_record, identity};
use super::*;
use rustix::fs::{AtFlags, CWD, Mode, OFlags};
use rustix::io::Errno;
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsFd;

/// The LaunchAgent of `akdbx setup`.
const OWN_LABEL: &str = "org.akdbx.broker";
const WATCH_LABEL: &str = "org.akdbx.lock-watch";
const COMMENT: &str =
    "akdbx-isolate: written by sudo akdbx isolate. Run it again to change it, or with --undo to remove it.";
/// Hidden accounts: macOS shows no account with a number below 500 at login.
const FIRST_ID: i64 = 401;
const LAST_ID: i64 = 499;
/// Quarter-second checks that launchd has removed a job after its stop.
const STOP_CHECKS: u32 = 40;
/// The privacy protection of macOS keeps programs out of these folders of a user's home unless that user allows them;
/// the broker's LaunchDaemon cannot ask, so a vault there cannot stay in place.
const PRIVATE_FOLDERS: [&str; 5] =
    ["Desktop", "Documents", "Downloads", "Library/Mobile Documents", "Library/CloudStorage"];

/// The number of a group.
pub(super) fn group_number(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    let mut buffer: Vec<libc::c_char> = vec![0; 1024];
    loop {
        // SAFETY: a zeroed `group` is valid: it holds null pointers and a number.
        let mut entry: libc::group = unsafe { std::mem::zeroed() };
        let mut found = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call, and the size is that of the buffer.
        let error = unsafe {
            libc::getgrnam_r(name.as_ptr(), &mut entry, buffer.as_mut_ptr(), buffer.len(), &mut found)
        };
        if error == libc::ERANGE && buffer.len() < 1 << 20 {
            buffer.resize(buffer.len() * 4, 0);
            continue;
        }
        return (error == 0 && !found.is_null()).then_some(entry.gr_gid);
    }
}

/// The value after a name at the start of a line, as `launchctl print` shows it: `state = running`.
fn printed<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().find_map(|line| line.trim_start().strip_prefix(name)?.strip_prefix(" = "))
}

/// Whether `launchctl print-disabled` lists a job as one that does not start at login.
fn is_listed_off(text: &str, label: &str) -> bool {
    let quoted = format!("\"{label}\"");
    text.match_indices(&quoted).any(|(place, _)| {
        let rest = text[place + quoted.len()..].trim_start();
        rest.strip_prefix("=>")
            .map(str::trim_start)
            .is_some_and(|value| value.starts_with("true") || value.starts_with("disabled"))
    })
}

impl Isolation<'_> {
    pub(super) fn macos_names(&self, user: User) -> Result<Names> {
        let is_name = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-');
        let first = user.name.bytes().next();
        if !user.name.bytes().all(is_name)
            || matches!(first, None | Some(b'.' | b'-'))
            || user.name.len() > 64
        {
            let name = repr(&user.name);
            return refused(format!(
                "the user name {name} has characters that akdbx isolate does not use in an account name"
            ));
        }
        let paths = &self.system.paths;
        let base = paths.homes.join(&user.name);
        let venv = paths.install.join(&user.name).join("venv");
        let unit_name = format!("org.akdbx.{}", user.name);
        Ok(Names {
            account: format!("_akdbx-{}", user.name),
            home: base.join("home"),
            // Short names: a Unix socket path has at most 104 bytes on macOS.
            socket: base.join("run").join("s"),
            base,
            runtime: String::new(),
            program: venv.join("bin").join("akdbx"),
            venv,
            unit_path: paths.units.join(format!("{unit_name}.plist")),
            unit_name,
            user,
        })
    }

    /// The log is in a root-owned folder: launchd opens it as root, so the account must not be able to put a link
    /// there.
    pub(super) fn log_path(&self) -> PathBuf {
        self.names.base.join("broker.log")
    }

    fn agent_path(&self, label: &str) -> PathBuf {
        self.names.user.home.join("Library").join("LaunchAgents").join(format!("{label}.plist"))
    }

    /// The name of the user's login session, or of a job in it, for launchctl.
    fn session(&self, label: &str) -> String {
        let uid = self.names.user.uid;
        if label.is_empty() { format!("gui/{uid}") } else { format!("gui/{uid}/{label}") }
    }

    fn daemon(&self) -> String {
        format!("system/{}", self.names.unit_name)
    }

    fn launchctl(&self, arguments: &[&str]) -> Result<Finished> {
        self.checked(&self.command("launchctl", arguments)?, 60)
    }

    fn try_launchctl(&self, arguments: &[&str], seconds: u64) -> Result<Finished> {
        self.run(&self.command("launchctl", arguments)?, seconds)
    }

    fn is_loaded(&self, target: &str) -> Result<bool> {
        Ok(self.try_launchctl(&["print", target], 30)?.status == 0)
    }

    /// The dictionary of a small property list that belongs to an account. `None` when there is no file.
    fn read_plist(&self, path: &Path, uid: u32) -> Result<Option<Object>> {
        let Some(data) = read_small(path, uid, "owner")? else { return Ok(None) };
        match self.system.rights.read_plist(&data) {
            Some(Value::Object(value)) => Ok(Some(value)),
            Some(_) => Ok(None),
            None => refused(format!("{} is not a property list", path.display())),
        }
    }

    /// The property list of a job that this command wrote.
    fn is_own_plist(&self, path: &Path, uid: u32) -> bool {
        let value = self.read_plist(path, uid).ok().flatten();
        value.is_some_and(|value| value.get("Comment").and_then(Value::as_str) == Some(COMMENT))
    }

    /// The XDG config folder that `akdbx setup` gave its LaunchAgent.
    pub(super) fn agent_config_home(&mut self) -> Option<String> {
        let path = self.agent_path(OWN_LABEL);
        match self.read_plist(&path, self.names.user.uid) {
            Ok(agent) => {
                Some(agent?.get("EnvironmentVariables")?.get("XDG_CONFIG_HOME")?.as_str()?.to_owned())
            }
            Err(error) => {
                self.note(format!("{} is not used ({})", path.display(), error.text()));
                None
            }
        }
    }

    // ----- checks before the first change

    pub(super) fn macos_preflight(&mut self) -> Result<()> {
        for name in ["launchctl", "dscl", "dscacheutil", "sudo", "ps"] {
            self.tool(name)?;
        }
        if self.system.rights.macos_version().is_none_or(|version| version < 13) {
            return refused(
                "a broker in its own account on macOS needs macOS 13 or newer (the CLI opens its socket folder for \
                 search only)",
            );
        }
        self.check_unit()?;
        self.check_watch()?;
        self.check_files()?;
        if !self.snapshots.is_empty() {
            return refused(
                "a vault with a bound snapshot folder (admit --snapshot-dir) cannot be used by a broker account on \
                 macOS yet",
            );
        }
        if self.set.place == PLACE_KEEP {
            self.check_keep()?;
        }
        // Before the wheel download: without a login session the run can stop here.
        self.unit_state = self.own_agent_state()?;
        self.plan_install()?;
        if let Err(problem) = self.service_text() {
            return refused(format!("the LaunchDaemon cannot name these paths: {problem}"));
        }
        let others = self.agent_processes()?;
        if !others.is_empty() {
            let others: Vec<_> = others.iter().map(u64::to_string).collect();
            return refused(format!(
                "{} runs a broker outside its LaunchAgent (process {}): stop it first (Ctrl-C locks it), then run \
                 this again",
                self.names.user.name,
                others.join(", ")
            ));
        }
        Ok(())
    }

    fn check_keep(&self) -> Result<()> {
        let vault = &self.set.vault;
        for path in [Some(vault), self.set.keyfile.as_ref()].into_iter().flatten() {
            if let Some(problem) = self.keep_problem(path, path == vault) {
                return refused(format!("{problem}, or use --vault-place move"));
            }
        }
        let chain = Chain::file(vault)?;
        let vault = vault.display();
        let entries = self.system.rights.acl_entries(chain.fd()).map_err(|error| {
            Fault::Refused(format!("cannot read the ACL of {vault} ({})", Fault::from(error).text()))
        })?;
        let owners = self.owners();
        let is_outsider = |entry: &Entry| {
            entry.kind != acl::DENY
                && (entry.kind != acl::ALLOW || entry.uid.is_none_or(|uid| !owners.contains(&uid)))
        };
        if entries.iter().any(is_outsider) {
            return refused(format!(
                "{vault} has an ACL entry that gives a group or another account access, which the broker refuses \
                 (ls -le shows it): remove that entry, or use --vault-place move"
            ));
        }
        Ok(())
    }

    /// Why the vault or its key file cannot stay in place for the broker account.
    ///
    /// Folders are told apart by their identity, so a volume that tells letter case apart is judged right.
    fn keep_problem(&self, path: &Path, is_vault: bool) -> Option<String> {
        use std::os::unix::fs::MetadataExt;
        let identity = |path: &Path| path.metadata().ok().map(|info| (info.dev(), info.ino()));
        let home = &self.names.user.home;
        let known = [home.clone()].into_iter().chain(PRIVATE_FOLDERS.map(|name| home.join(name)));
        let known: Vec<_> = known.filter_map(|folder| Some((identity(&folder)?, folder))).collect();
        for (index, parent) in path.ancestors().skip(1).enumerate() {
            let Some(found) = identity(parent) else { continue };
            for (_, folder) in known.iter().filter(|(known, _)| *known == found) {
                let shown = path.display();
                if folder != home {
                    let folder = folder.display();
                    return Some(format!(
                        "{shown} is in {folder}, which macOS privacy protection keeps closed to the broker account: \
                         keep the vault and its key file in another folder"
                    ));
                }
                if is_vault && index == 0 {
                    // The broker account would change the home folder and get each new file there; akdbx's own checks
                    // of the folders above ~/.config/akdbx refuse a folder that another account can change.
                    return Some(format!(
                        "{shown} is directly in your home folder, where the broker account would get each new file: \
                         keep the vault in a folder of its own (for example {})",
                        home.join("Vaults").display()
                    ));
                }
            }
        }
        None
    }

    /// Whether the LaunchAgent of `akdbx setup` exists, is enabled at login, is loaded in the user's session, and
    /// runs. A loaded job can be stopped (launchd keeps it after its exit): `active` is only a running one.
    fn own_agent_state(&mut self) -> Result<Object> {
        let mut present = exists(&self.agent_path(OWN_LABEL));
        let result = self.try_launchctl(&["print", &self.session(OWN_LABEL)], 30)?;
        let loaded = result.status == 0;
        let is_running = |state: &str| state.trim_end() == "running";
        let active = loaded && printed(&result.stdout, "state").is_some_and(is_running);
        if active {
            self.unit_pid = printed(&result.stdout, "pid").and_then(leading_number).unwrap_or(0).into();
        }
        present |= loaded;
        let mut off = if present { self.is_disabled(OWN_LABEL)? } else { Some(true) };
        let previous = self.previous.clone().unwrap_or_default();
        let found = previous.get("user_unit").and_then(Value::as_object);
        let found = found.is_some_and(|state| is_yes(state, "present"));
        if off.is_none() && is_yes(&previous, "completed") && !self.fresh && found {
            // Without a login session the job is not loaded, and launchd cannot show its login setting. A completed
            // run that found this LaunchAgent turned that setting off and checked it (or found it off), and `--undo`
            // uses that run's record.
            off = Some(true);
        }
        let Some(off) = off else {
            // The record keeps this state for `--undo`: an unknown state would give back the wrong one.
            let user = &self.names.user.name;
            return refused(format!(
                "launchd cannot show whether {user}'s own broker ({OWN_LABEL}) starts at login (no login session); \
                 log in as {user} and run this again"
            ));
        };
        let mut state = no_unit();
        for (key, value) in
            [("present", present), ("enabled", present && !off), ("active", active), ("loaded", loaded)]
        {
            state.insert(key.into(), value.into());
        }
        Ok(state)
    }

    /// Whether the user's launchd keeps a job from starting at login. `None` without a login session.
    fn is_disabled(&self, label: &str) -> Result<Option<bool>> {
        let result = self.try_launchctl(&["print-disabled", &self.session("")], 30)?;
        Ok((result.status == 0).then(|| is_listed_off(&result.stdout, label)))
    }

    /// The user's processes that run an akdbx broker (`akdbx serve`), other than their LaunchAgent's.
    fn agent_processes(&self) -> Result<Vec<u64>> {
        let result = self.run(&self.command("ps", &["-axww", "-o", "pid=,uid=,command="])?, 30)?;
        let mut found = Vec::new();
        for line in result.stdout.lines().filter(|_| result.status == 0) {
            let words: Vec<_> = line.split_whitespace().collect();
            let [pid, uid, words @ ..] = words.as_slice() else { continue };
            let (Ok(pid), Ok(uid)) = (pid.parse::<u64>(), uid.parse::<u32>()) else { continue };
            if uid == self.names.user.uid && pid != self.unit_pid && is_broker(words) {
                found.push(pid);
            }
        }
        found.sort_unstable();
        Ok(found)
    }

    pub(super) fn is_own_daemon(&self) -> bool {
        self.is_own_plist(&self.names.unit_path, self.system.root_uid)
    }

    /// A lock watch LaunchAgent that this command did not write (one set up by hand) is the user's: refuse it.
    fn check_watch(&self) -> Result<()> {
        let path = self.agent_path(WATCH_LABEL);
        if !exists(&path) || self.is_own_plist(&path, self.names.user.uid) {
            return Ok(());
        }
        let (path, user) = (path.display(), &self.names.user.name);
        refused(format!(
            "{path} exists and was not written by akdbx isolate (a lock watch set up by hand?). As {user}, stop and \
             remove it (launchctl bootout {}; rm {path}), then run this again: akdbx isolate writes its own",
            self.session(WATCH_LABEL)
        ))
    }

    // ----- the vault in place

    /// Allow an account the permissions with an explicit entry; return true when the ACL changed.
    ///
    /// The record gets the entry before the change, so that `--undo` removes it even when this run stops right after
    /// the change. An entry that was there before is not recorded: `--undo` leaves it.
    fn macos_grant(
        &mut self,
        file: &Opened,
        uid: u32,
        permissions: u32,
        kind: &str,
        flags: u32,
    ) -> Result<bool> {
        let rights = self.system.rights;
        // An inherited entry (a file that a program of the user made in the vault folder) counts as there.
        let is_there = |entry: &Entry| {
            entry.kind == acl::ALLOW
                && entry.uid == Some(uid)
                && entry.permissions == permissions
                && entry.flags & !acl::INHERITED == flags
        };
        if rights.acl_entries(file.fd.as_fd())?.iter().any(is_there) {
            return Ok(false);
        }
        let item = json!([show(&file.path), kind, permissions, flags]);
        if !self.granted.contains(&item) {
            self.granted.push(item);
            self.save_record()?;
        }
        Ok(rights.acl_add(file.fd.as_fd(), uid, permissions, flags)?)
    }

    /// The broker needs list and search on each folder. Only folders that other accounts cannot list and search get an
    /// entry. It names one account and allows no change, so akdbx's own checks of the folders above the user's private
    /// paths accept it.
    pub(super) fn macos_grant_pass(&mut self, folder: &Opened, uid: u32) -> Result<()> {
        if permissions(&folder.info) & 0o005 != 0o005 {
            self.macos_grant(folder, uid, acl::PASS, "pass", 0)?;
        }
        Ok(())
    }

    /// The broker account makes, renames and removes files in the vault folder, and reads and writes the files that the
    /// user makes there (an inherited entry). A vault that the broker saves gets an entry for the user.
    pub(super) fn macos_grant_vault_folder(&mut self, folder: &Opened, uid: u32) -> Result<()> {
        self.macos_grant(folder, uid, acl::FOLDER, "folder", 0)?;
        self.macos_grant(folder, uid, acl::FILE, "files", acl::FILE_INHERIT | acl::ONLY_INHERIT)?;
        Ok(())
    }

    pub(super) fn macos_grant_file(&mut self, file: &Opened, uid: u32, write: bool) -> Result<bool> {
        self.macos_grant(file, uid, if write { acl::FILE } else { acl::READ | acl::LOOK }, "file", 0)
    }

    /// Remove each ACL entry that a run added, the last one first.
    pub(super) fn macos_restore_acls(&mut self, record: &Object) -> Result<()> {
        let account = (self.system.user)(&self.names.account).map(|account| account.uid);
        for item in list(record, "granted").iter().rev() {
            let number = |value: &Value| value.as_u64().and_then(|number| u32::try_from(number).ok());
            let fields = match item.as_array().map(Vec::as_slice) {
                Some([Value::String(path), Value::String(kind), permissions, flags]) => {
                    number(permissions).zip(number(flags)).map(|numbers| (path, kind, numbers))
                }
                _ => None,
            };
            let (path, kind, (permissions, flags)) = fields.ok_or_else(damaged_record)?;
            let chain =
                if kind == "file" { Chain::file(path.as_ref()) } else { Chain::folder(path.as_ref()) };
            let note = |why: &str| format!("the ACL of {path} is left as it is ({why})");
            if let (Some(chain), Some(account)) = (self.or_note(chain, note)?, account) {
                self.system.rights.acl_remove(chain.fd(), account, permissions, flags)?;
            }
        }
        Ok(())
    }

    /// Remove the account's inherited entry from each file made in the vault folder while the broker had it.
    pub(super) fn macos_remove_inherited(&mut self, record: &Object, vault: &Path) -> Result<()> {
        let account = (self.system.user)(&self.names.account).map(|account| account.uid);
        let has_files = list(record, "granted").iter().any(|item| item.get(1) == Some(&json!("files")));
        let (Some(account), true) = (account, has_files) else { return Ok(()) };
        let folder_path = vault.parent().unwrap_or(vault);
        let chain = match Chain::folder(folder_path) {
            Err(error) if error.is_missing() || error.is_refusal() => return Ok(()),
            chain => chain?,
        };
        // The vault's ACL is back as it was before the first run. The identity of the file that got it tells it apart:
        // on a volume that does not tell letter case apart, the folder can spell its name in another way.
        let before = record.get("vault_before").and_then(Value::as_object);
        let restored =
            self.restored_vault.filter(|_| before.is_some_and(|state| state.contains_key("macos_acl")));
        let inherited =
            Entry { kind: acl::ALLOW, uid: Some(account), permissions: acl::FILE, flags: acl::INHERITED };
        let rights = self.system.rights;
        let (mut kept, mut unchecked) = (BTreeMap::new(), BTreeMap::new());
        let reason = |error: Fault| match error {
            Fault::Io { error, .. } => crate::relay::strerror(&error),
            error => error.text(),
        };
        for name in names(chain.fd())? {
            let is_present = || -> Result<Option<std::os::fd::OwnedFd>> {
                // Only regular files: an open of a pipe or a device can wait or act.
                if !look(chain.fd(), &name)?.is_some_and(|info| is_file(&info)) {
                    return Ok(None);
                }
                let file = open(chain.fd(), &name, FILE)?;
                let info = rustix::fs::fstat(&file)?;
                if !is_file(&info) || restored == Some(identity(&info)) {
                    return Ok(None);
                }
                Ok(rights.acl_entries(file.as_fd())?.contains(&inherited).then_some(file))
            };
            match is_present() {
                Ok(None) => {}
                Err(error) if error.is_missing() => {}
                Err(error) => drop(unchecked.insert(name, reason(error))),
                Ok(Some(file)) => {
                    if let Err(error) = rights.acl_remove(file.as_fd(), account, acl::FILE, acl::INHERITED) {
                        kept.insert(name, reason(error.into()));
                    }
                }
            }
        }
        let mut problems = Vec::new();
        if !kept.is_empty() {
            let kept = Self::named_problems(folder_path, &kept);
            problems.push(format!("the broker account keeps its ACL entry on {kept}"));
        }
        if !unchecked.is_empty() {
            let unchecked = Self::named_problems(folder_path, &unchecked);
            problems.push(format!("the ACL of {unchecked} could not be checked"));
        }
        if problems.is_empty() {
            return Ok(());
        }
        // The record stays, so that the command can run again when the cause is gone.
        refused(format!(
            "{}: remove the cause (for example, unlock a file that Finder locked) and run the command again",
            problems.join("; ")
        ))
    }

    // ----- steps

    pub(super) fn stop_own_agent(&mut self) -> Result<()> {
        let job = self.session(OWN_LABEL);
        let user = self.names.user.name.clone();
        let state = self.unit_state.clone();
        if is_yes(&state, "enabled") {
            let text = format!("keep {user}'s own broker from starting at login ({OWN_LABEL})");
            self.change(text, |this| {
                this.try_launchctl(&["disable", &job], 60)?;
                if this.is_disabled(OWN_LABEL)? == Some(true) {
                    return Ok(());
                }
                refused(format!(
                    "launchd did not keep {user}'s own broker ({OWN_LABEL}) from starting at login; log in as {user} \
                     and run this again"
                ))
            })?;
        }
        if is_yes(&state, "loaded") {
            let text = format!("stop {user}'s own broker ({OWN_LABEL})");
            self.change(text, |this| this.launchctl(&["bootout", &job]))?;
        }
        Ok(())
    }

    /// The numbers of the accounts and groups of this computer.
    fn used_ids(&self) -> Result<BTreeSet<i64>> {
        let mut used = BTreeSet::new();
        for (folder, key) in [("/Users", "UniqueID"), ("/Groups", "PrimaryGroupID")] {
            let result = self.checked(&self.command("dscl", &[".", "-list", folder, key])?, 60)?;
            let numbers =
                result.stdout.lines().filter_map(|line| line.split_whitespace().last()?.parse::<i64>().ok());
            used.extend(numbers);
        }
        Ok(used)
    }

    fn create_macos_account(&mut self) -> Result<()> {
        self.tool("dscl")?;
        let account = self.names.account.clone();
        let used = self.used_ids()?;
        // An earlier run that stopped part way made the group.
        let group_id = (self.system.group)(&account).map(i64::from);
        let free = |id: &i64| (FIRST_ID..=LAST_ID).contains(id) && !used.contains(id);
        let Some(first) = (FIRST_ID..=LAST_ID).rev().find(free) else {
            return refused(format!("no free ID from {FIRST_ID} to {LAST_ID} for the hidden account"));
        };
        let gid = group_id.unwrap_or(first);
        // The same number for the account and its group when it is free.
        let uid = if free(&gid) { gid } else { first };
        let label = format!("akdbx broker of {}", self.names.user.name);
        let (group, user) = (format!("/Groups/{account}"), format!("/Users/{account}"));
        let (gid, uid, home) = (gid.to_string(), uid.to_string(), show(&self.names.home));
        let mut steps = Vec::new();
        if group_id.is_none() {
            steps.extend([
                [&*group, "PrimaryGroupID", &gid],
                [&group, "RealName", &label],
                [&group, "Password", "*"],
            ]);
        }
        steps.extend([
            [&*user, "UniqueID", &uid],
            [&user, "PrimaryGroupID", &gid],
            [&user, "UserShell", "/usr/bin/false"],
            [&user, "NFSHomeDirectory", &home],
            [&user, "RealName", &label],
            [&user, "Password", "*"],
            [&user, "IsHidden", "1"],
        ]);
        for step in steps {
            self.checked(&self.command("dscl", &[&[".", "-create"], &step[..]].concat())?, 60)?;
        }
        self.run(&self.command("dscacheutil", &["-flushcache"])?, 60)?;
        if (self.system.user)(&account).is_none() {
            return refused(format!("macOS does not show the new account {account} yet; run this again"));
        }
        Ok(())
    }

    pub(super) fn ensure_macos_account(&mut self, is_there: bool) -> Result<()> {
        let (home, sockets) = (self.names.home.clone(), self.names.base.join("run"));
        let log = self.log_path();
        if !is_there {
            let text = format!("create the hidden account {} (home {})", self.names.account, home.display());
            self.change(text, Self::create_macos_account)?;
        }
        if !is_there || !home.is_dir() || !sockets.is_dir() || !exists(&log) {
            let text = format!(
                "create the private folders {} and {} (mode 0700) and the log {}",
                home.display(),
                sockets.display(),
                log.display()
            );
            self.change(text, Self::make_macos_folders)?;
        } else if !self.dry {
            self.make_macos_folders()?;
        }
        Ok(())
    }

    fn make_macos_folders(&mut self) -> Result<()> {
        let rights = self.system.rights;
        let base = &self.names.base;
        for path in [&self.system.paths.homes, base] {
            make_folders(path)?;
            let folder = rustix::fs::openat(CWD, path, FOLDER, Mode::empty())
                .map_err(|error| Fault::at(error.into(), path))?;
            rights.give(folder.as_fd(), Some(0), Some(0))?;
            rustix::fs::fchmod(&folder, Mode::from_raw_mode(0o755))?;
        }
        self.give_private_folder(&self.names.home, true)?;
        // The broker sets the mode of its socket folder itself.
        self.give_private_folder(&base.join("run"), false)?;
        // launchd opens the log as the broker account, which cannot make a file in its root-owned folder.
        let log = self.log_path();
        let not_a_file = || Fault::Refused(format!("{} is not a file", log.display()));
        let flags = OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::APPEND
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC;
        let private = Mode::RUSR | Mode::WUSR;
        let folder = rustix::fs::openat(CWD, base, FOLDER, Mode::empty())
            .map_err(|error| Fault::at(error.into(), base))?;
        let name = log.file_name().unwrap_or_default();
        let file = rustix::fs::openat(&folder, name, flags, private).map_err(|_| not_a_file())?;
        if !is_file(&rustix::fs::fstat(&file)?) {
            return Err(not_a_file());
        }
        let account = (self.system.user)(&self.names.account).ok_or_else(not_a_file)?;
        rights.give(file.as_fd(), Some(account.uid), Some(account.gid))?;
        rustix::fs::fchmod(&file, private)?;
        Ok(())
    }

    // ----- the LaunchDaemon and the lock watch

    pub(super) fn daemon_text(&self) -> std::result::Result<String, String> {
        let argv = self.serve_argv();
        if argv.iter().any(|word| word.contains('\0')) {
            return Err("a path holds a NUL character".to_owned());
        }
        let (account, log) = (&self.names.account, show(&self.log_path()));
        self.system.rights.write_plist(&json!({
            "Label": self.names.unit_name, "Comment": COMMENT, "UserName": account, "GroupName": account,
            "ProgramArguments": argv, "WorkingDirectory": "/", "Umask": 0o077,
            "EnvironmentVariables":
                {"HOME": show(&self.names.home), "LANG": "en_US.UTF-8", "PATH": "/usr/bin:/bin"},
            "RunAtLoad": true, "ProcessType": "Standard",
            // Exit status 0 is a stop; anything else (a crash, a refusal) starts it again after 10 seconds.
            "KeepAlive": {"SuccessfulExit": false}, "ThrottleInterval": 10,
            "StandardOutPath": log, "StandardErrorPath": log,
        }))
    }

    /// Remove a launchd job and wait until launchd no longer has it (a new start fails before then).
    fn boot_out(&self, target: &str) -> Result<()> {
        self.try_launchctl(&["bootout", target], 60)?;
        for _ in 0..STOP_CHECKS {
            if !self.is_loaded(target)? {
                return Ok(());
            }
            (self.system.sleep)(QUARTER_SECOND);
        }
        let log = self.log_path();
        refused(format!("launchd still has {target} after its stop; see sudo cat {}", log.display()))
    }

    pub(super) fn start_daemon(&mut self, restart: bool) -> Result<()> {
        let verb = if restart { "restart" } else { "start" };
        let text = format!("enable and {verb} the LaunchDaemon {}", self.names.unit_name);
        self.change(text, |this| {
            let target = this.daemon();
            this.launchctl(&["enable", &target])?;
            let mut loaded = this.is_loaded(&target)?;
            if loaded && restart {
                // A new plist, install, relay registration or vault file: launchd reads the plist again.
                this.boot_out(&target)?;
                loaded = false;
            }
            if loaded {
                this.launchctl(&["kickstart", &target])
            } else {
                this.launchctl(&["bootstrap", "system", &show(&this.names.unit_path)])
            }
        })?;
        Ok(())
    }

    pub(super) fn stop_daemon(&mut self) -> Result<()> {
        let target = self.daemon();
        if exists(&self.names.unit_path) && self.is_loaded(&target)? {
            self.boot_out(&target)?;
        }
        Ok(())
    }

    fn watch_text(&self) -> Result<String> {
        // The root-owned install: the user's programs cannot change the watch's code.
        let text = self.system.rights.write_plist(&json!({
            "Label": WATCH_LABEL, "Comment": COMMENT,
            "ProgramArguments": [show(&self.names.program), "lock-watch"],
            "RunAtLoad": true, "KeepAlive": true, "LimitLoadToSessionType": "Aqua", "ProcessType": "Interactive",
        }));
        text.map_err(|error| Fault::other("ValueError", error))
    }

    /// The lock watch: a LaunchAgent of the user reports the session's lock events to the broker.
    pub(super) fn load_lock_watch(&mut self) -> Result<()> {
        let path = self.agent_path(WATCH_LABEL);
        let user = self.names.user.name.clone();
        let text = self.watch_text()?;
        let current = match read_small(&path, self.names.user.uid, "user") {
            Err(error) if !error.is_refusal() => return Err(error),
            current => current.ok().flatten(),
        };
        let (session, target) = (self.session(""), self.session(WATCH_LABEL));
        if current.as_deref() != Some(text.as_bytes()) {
            let what = format!("write the lock watch LaunchAgent {} for {user}", path.display());
            self.change(what, |this| {
                // A stop between the write and the reload leaves the old job loaded: the record keeps the reload.
                this.watch_reload = true;
                this.save_record()?;
                this.write_user_file(&path, text.as_bytes())
            })?;
        }
        if self.dry {
            return Ok(());
        }
        if !self.is_loaded(&session)? {
            self.note(format!(
                "the lock watch starts at the next login of {user} (no login session now); until then the broker \
                 locks only after its idle time"
            ));
            // launchd loads the file at that login.
            self.watch_reload = false;
            return self.save_record();
        }
        let loaded = self.is_loaded(&target)?;
        if loaded && !self.watch_reload {
            return Ok(());
        }
        self.change(format!("load the lock watch in the login session of {user}"), |this| {
            this.launchctl(&["enable", &target])?;
            if loaded {
                this.boot_out(&target)?;
            }
            this.launchctl(&["bootstrap", &session, &show(&path)])?;
            this.watch_reload = false;
            this.save_record()
        })?;
        Ok(())
    }

    /// Write a file in a folder of the user (made when missing), without following links.
    fn write_user_file(&self, path: &Path, data: &[u8]) -> Result<()> {
        use std::io::Write;
        let rights = self.system.rights;
        let (uid, gid) = (self.names.user.uid, self.names.user.gid);
        let folder_path = path.parent().unwrap_or(path);
        let above = Chain::folder(folder_path.parent().unwrap_or(folder_path))?;
        let is_users = |info: &rustix::fs::Stat, path: &Path| {
            if info.st_uid == uid {
                return Ok(());
            }
            refused(format!("{} does not belong to its user", path.display()))
        };
        is_users(&above.leaf().info, &above.leaf().path)?;
        let name = folder_path.file_name().unwrap_or_default();
        let made = match rustix::fs::mkdirat(above.fd(), name, Mode::from_raw_mode(0o755)) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(error) => return Err(Fault::at(error.into(), name)),
        };
        let folder = open(above.fd(), name, FOLDER)?;
        if made {
            rights.give(folder.as_fd(), Some(uid), Some(gid))?;
        } else {
            is_users(&rustix::fs::fstat(&folder)?, folder_path)?;
        }
        put_file(folder.as_fd(), path.file_name().unwrap_or_default(), ".akdbx-", |out| {
            out.write_all(data)?;
            rights.give(out.as_fd(), Some(uid), Some(gid))?;
            // launchd loads no agent that a group or other users can write.
            rustix::fs::fchmod(&*out, Mode::from_raw_mode(0o644))?;
            Ok(rights.sync(out.as_fd())?)
        })
    }

    /// Remove a file of the user without following links.
    fn remove_user_file(&self, path: &Path) -> Result<()> {
        let folder = match Chain::folder(path.parent().unwrap_or(path)) {
            Err(error) if error.is_missing() => return Ok(()),
            folder => folder?,
        };
        let name = path.file_name().unwrap_or_default();
        let Some(info) = look(folder.fd(), name)? else { return Ok(()) };
        if !is_file(&info) || info.st_uid != self.names.user.uid {
            return refused(format!("{} is not a regular file of its user", path.display()));
        }
        rustix::fs::unlinkat(folder.fd(), name, AtFlags::empty())
            .map_err(|error| Fault::at(error.into(), name))
    }

    // ----- undo

    pub(super) fn remove_daemon(&mut self) -> Result<()> {
        let path = self.agent_path(WATCH_LABEL);
        if self.is_own_plist(&path, self.names.user.uid) {
            let target = self.session(WATCH_LABEL);
            let text = format!("stop and remove the lock watch LaunchAgent {}", path.display());
            self.change(text, |this| {
                if this.is_loaded(&target)? {
                    this.boot_out(&target)?;
                }
                this.remove_user_file(&path)
            })?;
        }
        if exists(&self.names.unit_path) {
            self.check_unit()?;
            let text = format!("stop and remove the LaunchDaemon {}", self.names.unit_path.display());
            self.change(text, |this| {
                this.stop_daemon()?;
                remove_file(&this.names.unit_path)
            })?;
        }
        Ok(())
    }

    pub(super) fn restore_own_agent(&mut self, state: &Object) -> Result<()> {
        if !is_yes(state, "present") {
            return Ok(());
        }
        let user = self.names.user.name.clone();
        let (session, job) = (self.session(""), self.session(OWN_LABEL));
        if is_yes(state, "enabled") {
            let text = format!("let {user}'s own broker start at login again ({OWN_LABEL})");
            self.change(text, |this| this.launchctl(&["enable", &job]))?;
        }
        if !is_yes(state, "active") {
            return Ok(());
        }
        if !self.dry && !self.is_loaded(&session)? {
            self.note(format!("{user}'s own broker starts at their next login (no login session now)"));
            return Ok(());
        }
        self.change(format!("start {user}'s own broker ({OWN_LABEL})"), |this| {
            // A job that a retried `--undo` finds loaded can have exited: kickstart starts it again.
            if this.is_loaded(&job)? {
                this.launchctl(&["kickstart", &job])?;
            } else {
                this.launchctl(&["bootstrap", &session, &show(&this.agent_path(OWN_LABEL))])?;
            }
            if this.own_agent_runs(&job)? {
                return Ok(());
            }
            refused(format!(
                "{user}'s own broker did not keep running after its start; as {user}, run akdbx setup again or start \
                 it by hand, then run --undo again"
            ))
        })?;
        Ok(())
    }

    fn own_agent_runs(&self, job: &str) -> Result<bool> {
        for _ in 0..START_CHECKS {
            (self.system.sleep)(HALF_SECOND);
            let result = self.try_launchctl(&["print", job], 30)?;
            let running = printed(&result.stdout, "state").is_some_and(|state| state.starts_with("running"));
            if result.status != 0 || !running {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
