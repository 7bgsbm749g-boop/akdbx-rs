//! `akdbx isolate` on Windows: run a desktop user's broker in its own Windows account, as a service.
//!
//! As an administrator, the command creates the account `akdbx-USER`, installs akdbx for it under Program Files (the
//! release wheel, checked against `SHA256SUMS`, or `--wheel`), stops the user's own logon task, gives the account the
//! vault in place (access entries) or as a copy in its profile, enables the account's relay registration, creates and
//! starts the Windows service `akdbx-USER`, and writes the trust file that the user's command line and browser hosts
//! follow. `--undo` gives the broker back to the user.
//!
//! The command keeps a record of each change under Program Files (written before the change), so that `--undo` can
//! reverse an interrupted run too. It changes access entries in the user's folder only through handles that it opened
//! without following links, and only when the handle's final path is the path that it meant: a program of the user
//! cannot point a change at another file.
//!
//! Everything that asks or changes the computer goes through [`host::Host`]. The decisions here make no system call, so
//! they build and run on every system.

mod access;
mod account;
pub mod host;
mod messages;
pub mod path;
mod placement;
mod plan;
mod record;
#[cfg(windows)]
mod system;
#[cfg(test)]
mod tests;
mod trust;
mod undo;

use super::wheel::{Fetch, Wheel};
use super::{Fault, Result, answer, print, refused};
use crate::args::Matches;
use crate::json::{Object, Value, json};
use crate::versions::sha256_hex;
use crate::windows::names::{AGENT_SUFFIX, CAPTURE_SUFFIX, is_account_sid, is_canonical_sid};
use host::Host;
use path::WinPath;
use record::Task;
use std::time::Duration;
use zeroize::Zeroizing;

const ACCOUNT_PREFIX: &str = "akdbx-";
/// In the comment of the account and the description of the service.
const ACCOUNT_MARKER: &str = "made by akdbx isolate";
const SERVICE_MARKER: &str = "made by akdbx isolate.";
const PIPES: &str = r"\\.\pipe\";
/// The logon task of `akdbx setup`, and its mark.
const TASK_NAME: &str = "akdbx-broker";
const SETUP_MARKER: &str = "akdbx-setup";
/// The size limit of a record, a trust file and the like.
const STATE_LIMIT: usize = 64 * 1024;
const HALF_SECOND: Duration = Duration::from_millis(500);
const AS_ADMINISTRATOR: &str =
    "run akdbx isolate as an administrator: in a terminal that you opened with \"Run as administrator\"";

/// The computer and the ways out of it.
#[derive(Clone, Copy)]
pub struct Computer<'a> {
    pub host: &'a dyn Host,
    pub fetch: &'a Fetch<'a>,
    /// Print a line for the user.
    pub say: &'a dyn Fn(&str),
}

/// The desktop user, the broker account and its places.
struct Names {
    /// `DOMAIN\name`.
    user: String,
    /// The name alone.
    short: String,
    user_sid: String,
    profile: WinPath,
    /// The broker account. The service and the pipe have this name too.
    account: String,
    pipe: String,
    /// `%ProgramFiles%\akdbx`.
    root: WinPath,
}

impl Names {
    fn trust(&self) -> WinPath {
        self.root.join("trust").join(&format!("client-{}.json", self.user_sid))
    }

    fn record(&self) -> WinPath {
        self.root.join("isolated").join(&format!("{}.json", self.user_sid))
    }

    /// The folder of the installed programs and of the broker's configuration.
    fn install(&self, account: &str) -> WinPath {
        self.root.join(account)
    }

    /// The installed programs.
    fn lib(&self) -> WinPath {
        self.install(&self.account).join("lib")
    }

    /// The broker account's copy of the user's sink configuration: administrators change it, the account reads it.
    fn sinks(&self, account: &str) -> WinPath {
        self.install(account).join("sinks.json")
    }
}

/// The settings of a run: from the flags, the last run and the answers that `akdbx setup` saved.
struct Settings {
    vault: WinPath,
    keyfile: Option<WinPath>,
    place: String,
    /// The last relay URL that worked, and the one that this run asks for.
    relay_url: Option<String>,
    asked_relay: Option<String>,
    /// Kept in the record for an older akdbx, which installs with it.
    python: Value,
    installed_with: Value,
    ssh_agent: bool,
    agent_pipe: String,
    /// The sink configuration of the user's helper.
    sinks: Option<WinPath>,
    cdp_profile: Option<WinPath>,
    default_route: &'static str,
    cdp_from_flag: bool,
}

/// The sink configuration that the broker account gets a copy of.
struct Sinks {
    data: Vec<u8>,
    /// What it delivers where.
    shown: String,
}

struct Isolation<'a> {
    args: &'a Matches,
    computer: Computer<'a>,
    host: &'a dyn Host,
    dry: bool,
    names: Names,
    set: Settings,
    changes: Vec<String>,
    notes: Vec<String>,
    next: Vec<String>,
    previous: Option<Object>,
    /// A record of this run exists: `--undo` can reverse it.
    recorded: bool,
    /// The vault, key file or place changes: the last placement goes back first.
    transition: bool,
    restart_pending: bool,
    /// A run of this record reached a working broker.
    completed: bool,
    /// An interrupted `--undo` gave the last placement back: start a new one.
    fresh: bool,
    /// The CDP profile and the default route of the last run whose service started.
    applied_routes: Value,
    /// The version of the akdbx that this run leaves installed.
    broker_version: String,
    install_needed: bool,
    /// The programs to install, read and checked before the first change.
    wheel: Option<Wheel>,
    sinks: Option<Sinks>,
    agent_failed: bool,
    /// The user's logon task before the first run that stops it, and as it is now.
    task_before: Value,
    task_now: Task,
    /// The trust file before the first run, in base64.
    trust_before: Value,
    /// The access entries that the runs gave: a path and the kind of the entry.
    granted: Vec<(String, String)>,
    /// The folders above the vault and the key file whose entries this run needs.
    needed_folders: Vec<String>,
    /// The owner and access list of the vault before the first run.
    vault_sddl: Option<String>,
    /// The broker account has its complete copy of the vault.
    moved: bool,
    /// A changed placement took the account's access to folders outside of the vault's away.
    remind_access: bool,
    /// The files that the broker opens.
    served_vault: Option<WinPath>,
    served_key: Option<WinPath>,
    service_command: Option<String>,
    password: Zeroizing<String>,
    account_sid: Option<String>,
    origin: Option<String>,
}

fn digest_name(sid: &str) -> String {
    format!("{ACCOUNT_PREFIX}{}", &sha256_hex(sid.as_bytes())[..12])
}

/// The broker account of a user: `akdbx-USER`, or `akdbx-` and a digest of the SID for a name that does not fit.
///
/// The name is also the service name and the pipe name, so it keeps to letters, digits and hyphens, and it does not end
/// like the broker's capture or SSH agent pipe (another user's broker would take that name).
fn account_name(user: &str, sid: &str) -> String {
    let fits = (1..=14).contains(&user.len()) && user.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-');
    let name = format!("{ACCOUNT_PREFIX}{}", user.to_lowercase());
    if fits && !name.ends_with(CAPTURE_SUFFIX) && !name.ends_with(AGENT_SUFFIX) {
        name
    } else {
        digest_name(sid)
    }
}

/// Whether a record can name this account.
fn is_recorded_account(name: &str) -> bool {
    name.strip_prefix(ACCOUNT_PREFIX).is_some_and(|part| {
        (1..=14).contains(&part.len())
            && part.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    })
}

impl<'a> Isolation<'a> {
    fn new(args: &'a Matches, computer: Computer<'a>) -> Isolation<'a> {
        let nowhere = || WinPath::new("");
        Isolation {
            args,
            computer,
            host: computer.host,
            dry: args.flag("dry_run"),
            names: Names {
                user: String::new(),
                short: String::new(),
                user_sid: String::new(),
                profile: nowhere(),
                account: String::new(),
                pipe: String::new(),
                root: nowhere(),
            },
            set: Settings {
                vault: nowhere(),
                keyfile: None,
                place: String::new(),
                relay_url: None,
                asked_relay: None,
                python: Value::Null,
                installed_with: Value::Null,
                ssh_agent: false,
                agent_pipe: String::new(),
                sinks: None,
                cdp_profile: None,
                default_route: "extension",
                cdp_from_flag: false,
            },
            changes: Vec::new(),
            notes: Vec::new(),
            next: Vec::new(),
            previous: None,
            recorded: false,
            transition: false,
            restart_pending: false,
            completed: false,
            fresh: false,
            applied_routes: Value::Null,
            broker_version: String::new(),
            install_needed: false,
            wheel: None,
            sinks: None,
            agent_failed: false,
            task_before: Task::NONE.into(),
            task_now: Task::NONE,
            trust_before: Value::Null,
            granted: Vec::new(),
            needed_folders: Vec::new(),
            vault_sddl: None,
            moved: false,
            remind_access: false,
            served_vault: None,
            served_key: None,
            service_command: None,
            password: Zeroizing::default(),
            account_sid: None,
            origin: None,
        }
    }

    // ----- output

    fn say(&self, text: &str) {
        if !self.args.flag("json") {
            (self.computer.say)(text);
        }
    }

    /// Record a change that a step already made or that has no action of its own.
    fn planned(&mut self, text: String) {
        self.say(&format!("{}{text}", if self.dry { "would " } else { "" }));
        self.changes.push(text);
    }

    /// Record one change; run it unless this is a dry run.
    fn change(&mut self, text: String, action: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        self.planned(text);
        if self.dry { Ok(()) } else { action(self) }
    }

    fn note(&mut self, text: String) {
        self.say(&format!("note: {text}"));
        self.notes.push(text);
    }

    fn say_next(&self) {
        for line in &self.next {
            self.say(&format!("next: {line}"));
        }
    }

    // ----- who

    fn resolve(&mut self) -> Result<()> {
        let host = self.host;
        if !host.is_elevated()? {
            return refused(AS_ADMINISTRATOR);
        }
        self.names.root = host.program_files()?.join("akdbx");
        let name = self.args.text("user").filter(|name| !name.is_empty()).map(str::to_owned);
        let name = match name.or_else(|| host.console_user().filter(|name| !name.is_empty())) {
            Some(name) => name,
            None => host.current_user()?,
        };
        let Some(found) = host.lookup(&name) else { return refused(format!("no user \"{name}\"")) };
        if !is_account_sid(&found.sid) || !is_canonical_sid(&found.sid) || !found.is_user {
            return refused(format!("{name} is not a user account"));
        }
        let user = host.user_name(&found.sid)?;
        let Some(profile) = host.profile(&found.sid) else {
            return refused(format!(
                "{user} has no profile on this computer: log on as {user} once, then run this again"
            ));
        };
        user.rsplit('\\').next().unwrap_or_default().clone_into(&mut self.names.short);
        (self.names.user, self.names.user_sid, self.names.profile) = (user, found.sid, profile);
        let record = self.load_record()?.unwrap_or_default();
        // The broker of an earlier run, also after a rename of the user.
        let earlier = record.get("account").and_then(Value::as_str).filter(|name| is_recorded_account(name));
        let named = || account_name(&self.names.short, &self.names.user_sid);
        let mut account = earlier.map_or_else(named, str::to_owned);
        if self.is_of_another_user(&account)? {
            // The broker of another desktop user with the same short name (a local and a domain account), also one
            // that took the name after a run of this user stopped before it made its account.
            account = digest_name(&self.names.user_sid);
        }
        self.names.pipe = format!("{PIPES}{account}");
        self.names.account = account;
        Ok(())
    }

    /// An account of that name exists, and this command made it for another desktop user.
    fn is_of_another_user(&self, name: &str) -> Result<bool> {
        let own = format!("({}, {ACCOUNT_MARKER})", self.names.user_sid);
        let existing = self.host.account(name)?;
        Ok(existing.is_some_and(|account| {
            account.comment.contains(ACCOUNT_MARKER) && !account.comment.contains(&own)
        }))
    }

    /// A path of the desktop user as an absolute path (`~` is that user's profile folder).
    fn absolute(&self, path: &str) -> Result<WinPath> {
        let text = match path.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => {
                format!("{}{rest}", self.names.profile)
            }
            _ => path.to_owned(),
        };
        Ok(WinPath::normal(self.host.absolute(&text)?.as_str()))
    }

    /// The path of an option.
    fn option_path(&self, name: &str) -> Result<Option<WinPath>> {
        let Some(path) = self.args.path(name) else { return Ok(None) };
        match path.to_str() {
            Some(path) => self.absolute(path).map(Some),
            None => refused(format!("{}: a path must be valid Unicode", path.display())),
        }
    }

    /// The same file or folder, as the file system decides: in any capitals in a normal folder, but not in a
    /// case-sensitive one, and not for names that only look alike. A path that is gone matches only its spelling.
    fn is_same_path(&self, first: &WinPath, second: &WinPath) -> bool {
        first.as_str() == second.as_str() || self.host.same_file(first, second)
    }
}

/// Run the command on a computer and give its status.
pub fn run_with(args: &Matches, computer: Computer) -> i32 {
    let mut isolation = Isolation::new(args, computer);
    let undo = args.flag("undo");
    let result = if undo { isolation.undo() } else { isolation.execute() };
    let recorded = isolation.recorded && !isolation.dry;
    print(args, answer(result, undo, recorded, &isolation.changes, &isolation.notes), computer.say)
}

#[cfg(windows)]
pub fn run(args: &Matches) -> crate::cli::output::Step<i32> {
    let computer =
        Computer { host: &system::ThisComputer, fetch: &super::wheel::fetch, say: &crate::cli::output::say };
    Ok(run_with(args, computer))
}
