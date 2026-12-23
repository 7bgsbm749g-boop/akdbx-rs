//! `sudo akdbx isolate`: run a desktop user's broker in its own system account.
//!
//! Programs of the desktop user can stop a broker that runs as that user, change the files that start it, and start a
//! fake broker with a fake unlock page. This command moves the broker into a system account that those programs cannot
//! reach: it creates the account, installs akdbx in a folder that only root can change, writes a system unit and the
//! trust file that the user's command line and browser extension host follow, and gives the account the vault (in
//! place, with access list entries, or as a copy in the account's home). `--undo` gives the broker back to the user.
//!
//! The command runs as root and works on the user's files only through file descriptors that it opened without
//! following symbolic links. It checks what it can before the first change, and it keeps a root-owned record of each
//! change (written before the change), so that `--undo` can reverse an interrupted run too.

pub mod account;
mod chain;
mod linux;
mod macos;
mod steps;
pub mod system;
#[cfg(all(test, target_os = "linux"))]
mod tests;
mod vault;
pub mod wheel;

use super::output::{Step, say};
use super::process::{self, Finished, Limits, RunError};
use super::shell;
use crate::args::{Matches, repr};
use crate::json::{self, Object, Value, json};
use crate::relay::{os_error_name, os_error_text};
use crate::users::{self, User};
use chain::{STATE_LIMIT, indented, read_private_json, read_text, write_root_file};
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
pub use system::{Paths, Rights, System, ThisComputer};
use wheel::Wheel;

const MARKER: &str = "akdbx-isolate";
const RECORD_VERSION: u64 = 1;
const PLACE_KEEP: &str = "keep";
const PLACE_MOVE: &str = "move";
const DEFAULT_TAILNET_PORT: i64 = 9443;
/// The folders where root looks for system tools.
const TOOLS: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const LOCAL_REFUSAL: &str = "local access cannot be isolated: when the broker is stopped, a program of your user can \
                             serve a fake page on its loopback port, with a certificate from your own mkcert \
                             authority. Use --access tailscale (Tailscale Serve to the broker's Unix socket, which \
                             only root can reach) or --access relay.";
const AS_ROOT: &str = "run akdbx isolate as root, for example: sudo \"$(command -v akdbx)\" isolate";

/// Why a step did not work.
#[derive(Debug)]
pub enum Fault {
    /// A reason to stop before (or between) changes. The message says what to do.
    Refused(String),
    /// A failure of the system, with the path that it is about.
    Io { error: io::Error, path: Option<String> },
    /// Another failure, with its stable name.
    Other { name: &'static str, text: String },
}

type Result<T> = std::result::Result<T, Fault>;

impl Fault {
    fn at(error: io::Error, path: impl AsRef<OsStr>) -> Fault {
        Fault::Io { error, path: Some(path.as_ref().to_string_lossy().into_owned()) }
    }

    fn other(name: &'static str, text: impl Into<String>) -> Fault {
        Fault::Other { name, text: text.into() }
    }

    fn is_missing(&self) -> bool {
        matches!(self, Fault::Io { error, .. } if error.kind() == io::ErrorKind::NotFound)
    }

    fn is_refusal(&self) -> bool {
        matches!(self, Fault::Refused(_))
    }

    fn text(&self) -> String {
        match self {
            Fault::Refused(text) | Fault::Other { text, .. } => text.clone(),
            Fault::Io { error, path: Some(path) } => format!("{}: {}", os_error_text(error), repr(path)),
            Fault::Io { error, path: None } => os_error_text(error),
        }
    }

    /// The text with the name of the failure; a refusal is complete without one.
    fn named(&self) -> String {
        let name = match self {
            Fault::Refused(text) => return text.clone(),
            // An access list that the file system or this program cannot keep.
            Fault::Io { error, .. } if error.raw_os_error().is_none() => "AclError",
            Fault::Io { error, .. } => os_error_name(error),
            Fault::Other { name, .. } => name,
        };
        format!("{name}: {}", self.text())
    }
}

impl From<io::Error> for Fault {
    fn from(error: io::Error) -> Fault {
        Fault::Io { error, path: None }
    }
}

impl From<rustix::io::Errno> for Fault {
    fn from(error: rustix::io::Errno) -> Fault {
        io::Error::from(error).into()
    }
}

impl From<RunError> for Fault {
    fn from(error: RunError) -> Fault {
        match error {
            RunError::Start { program, error } => Fault::at(error, program),
            RunError::TimedOut { .. } => Fault::other("TimeoutExpired", error.to_string()),
        }
    }
}

fn refused<T>(message: impl Into<String>) -> Result<T> {
    Err(Fault::Refused(message.into()))
}

/// Whether a saved value counts as given.
fn is_given(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => false,
        Value::Bool(true) => true,
        Value::Number(number) => number.as_f64() != Some(0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(items) => !items.is_empty(),
    }
}

fn is_yes(object: &Object, key: &str) -> bool {
    object.get(key).is_some_and(is_given)
}

/// A saved text that is not empty.
fn text<'a>(object: &'a Object, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str).filter(|text| !text.is_empty())
}

fn list<'a>(object: &'a Object, key: &str) -> &'a [Value] {
    object.get(key).and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default()
}

fn show(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn shown(path: Option<&PathBuf>) -> Value {
    path.map_or(Value::Null, |path| show(path).into())
}

/// The account of the desktop user, the broker account and their places.
struct Names {
    user: User,
    account: String,
    home: PathBuf,
    /// macOS: the root-owned folder of the account, with its home, its sockets and its log.
    base: PathBuf,
    runtime: String,
    socket: PathBuf,
    venv: PathBuf,
    program: PathBuf,
    unit_name: String,
    unit_path: PathBuf,
}

/// The settings of a run: from the flags, the last run and the answers that `akdbx setup` saved.
#[derive(Default)]
struct Settings {
    vault: PathBuf,
    keyfile: Option<PathBuf>,
    place: String,
    access: String,
    tailscale_name: Value,
    tailnet_port: Value,
    /// The last relay URL that worked, and the one that this run asks for.
    relay_url: Value,
    asked_relay: Option<String>,
    /// Kept in the record for an older akdbx, which installs with it.
    python: String,
    ssh_agent: bool,
    cdp_profile: Option<PathBuf>,
    default_route: String,
    cdp_from_flag: bool,
    served_vault: PathBuf,
    served_key: Option<PathBuf>,
}

struct Isolation<'a> {
    args: &'a Matches,
    system: System<'a>,
    dry: bool,
    names: Names,
    set: Settings,
    /// The unlock origin. The relay registration of the broker account decides it with relay access.
    origin: Option<String>,
    changes: Vec<String>,
    notes: Vec<String>,
    next: Vec<String>,
    previous: Option<Object>,
    /// A record of this run exists: `--undo` can reverse it.
    recorded: bool,
    install_needed: bool,
    /// The programs to install, read and checked before the first change.
    wheel: Option<Wheel>,
    /// The version of the akdbx that this run leaves installed.
    broker_version: String,
    moved: bool,
    /// The vault, key file or place changes: the last placement goes back first.
    transition: bool,
    restart_pending: bool,
    /// An interrupted `--undo` gave the last placement back: start a new one.
    fresh: bool,
    /// A run of this record reached a working broker.
    completed: bool,
    /// The vault's mode and access list before the first placement.
    vault_before: Value,
    /// The CDP profile and the default route of the last run that reached a working broker.
    applied_routes: Value,
    granted: Vec<Value>,
    snapshots: Vec<String>,
    tailscale_ports: Vec<Value>,
    /// The user's own broker as it is now, and as it was before the first run.
    unit_state: Object,
    user_unit: Value,
    unit_pid: u64,
    trust_before: Value,
    config_home: Option<PathBuf>,
    ssh_socket: Option<String>,
    /// macOS: a written lock watch that launchd has not loaded yet.
    watch_reload: bool,
    /// The identity of the vault file whose state was put back.
    restored_vault: Option<(u64, u64)>,
}

fn no_unit() -> Object {
    let mut state = Object::new();
    for key in ["present", "enabled", "runtime", "active"] {
        state.insert(key.into(), false.into());
    }
    state
}

impl<'a> Isolation<'a> {
    fn new(args: &'a Matches, system: System<'a>) -> Isolation<'a> {
        let nobody =
            User { name: String::new(), uid: 0, gid: 0, home: PathBuf::new(), shell: PathBuf::new() };
        Isolation {
            args,
            dry: args.flag("dry_run"),
            names: Names {
                user: nobody,
                account: String::new(),
                home: PathBuf::new(),
                base: PathBuf::new(),
                runtime: String::new(),
                socket: PathBuf::new(),
                venv: PathBuf::new(),
                program: PathBuf::new(),
                unit_name: String::new(),
                unit_path: PathBuf::new(),
            },
            system,
            set: Settings::default(),
            origin: None,
            changes: Vec::new(),
            notes: Vec::new(),
            next: Vec::new(),
            previous: None,
            recorded: false,
            install_needed: false,
            wheel: None,
            broker_version: String::new(),
            moved: false,
            transition: false,
            restart_pending: false,
            fresh: false,
            completed: false,
            vault_before: Value::Null,
            applied_routes: Value::Null,
            granted: Vec::new(),
            snapshots: Vec::new(),
            tailscale_ports: Vec::new(),
            unit_state: no_unit(),
            user_unit: no_unit().into(),
            unit_pid: 0,
            trust_before: Value::Null,
            config_home: None,
            ssh_socket: None,
            watch_reload: false,
            restored_vault: None,
        }
    }

    // ----- output

    fn say(&self, text: &str) {
        if !self.args.flag("json") {
            (self.system.say)(text);
        }
    }

    /// Record a change that a step already made or that has no action of its own.
    fn planned(&mut self, text: String) {
        self.say(&format!("{}{text}", if self.dry { "would " } else { "" }));
        self.changes.push(text);
    }

    /// Record one change; run it unless this is a dry run.
    fn change<T>(&mut self, text: String, action: impl FnOnce(&mut Self) -> Result<T>) -> Result<Option<T>> {
        self.planned(text);
        if self.dry { Ok(None) } else { action(self).map(Some) }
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

    // ----- commands

    fn run(&self, argv: &[String], seconds: u64) -> Result<Finished> {
        Ok((self.system.run)(argv, Limits::seconds(seconds))?)
    }

    /// Run a command that must end well.
    fn checked(&self, argv: &[String], seconds: u64) -> Result<Finished> {
        let result = self.run(argv, seconds)?;
        if result.status == 0 {
            return Ok(result);
        }
        let text = if result.stderr.is_empty() { &result.stdout } else { &result.stderr };
        let detail = match process::last(crate::text::strip(text), 400) {
            "" => format!("exit status {}", result.status),
            text => text.to_owned(),
        };
        refused(format!("{} failed: {detail}", shell::command(argv, false)))
    }

    fn tool(&self, name: &str) -> Result<String> {
        match (self.system.which)(name) {
            Some(path) => Ok(show(&path)),
            None => refused(format!("this system has no {name}")),
        }
    }

    /// A command line of a system tool.
    fn command<S: AsRef<str>>(&self, tool: &str, arguments: &[S]) -> Result<Vec<String>> {
        let mut argv = vec![self.tool(tool)?];
        argv.extend(arguments.iter().map(|word| word.as_ref().to_owned()));
        Ok(argv)
    }

    /// The installed program as another account, with nothing of root's environment.
    fn program_as(&self, name: &str, home: &Path, arguments: &[&str]) -> Result<Vec<String>> {
        let home = format!("HOME={}", show(home));
        let mut argv = if self.system.macos {
            let argv = ["-n", "-u", name, "--", "/usr/bin/env", "-i", &home, "PATH=/usr/bin:/bin"];
            self.command("sudo", &[&argv[..], &["LANG=en_US.UTF-8"]].concat())?
        } else {
            let argv = ["-u", name, "--", "env", "-i", &home, "PATH=/usr/bin:/bin", "LANG=C.UTF-8"];
            self.command("runuser", &argv)?
        };
        argv.push(show(&self.names.program));
        argv.extend(arguments.iter().map(|word| (*word).to_owned()));
        Ok(argv)
    }

    fn as_account(&self, arguments: &[&str]) -> Result<Vec<String>> {
        self.program_as(&self.names.account, &self.names.home, arguments)
    }

    fn as_user(&self, arguments: &[&str]) -> Result<Vec<String>> {
        self.program_as(&self.names.user.name, &self.names.user.home, arguments)
    }

    // ----- who and what

    fn resolve(&mut self) -> Result<()> {
        if !self.system.is_root {
            return refused(AS_ROOT);
        }
        let name = self.args.text("user").filter(|name| !name.is_empty()).map(str::to_owned);
        let name = name.or_else(|| self.system.sudo_user.clone().filter(|name| !name.is_empty()));
        let Some(name) = name else {
            return refused("name the desktop user with --user (or run it with sudo from that user)");
        };
        let Some(user) = (self.system.user)(&name) else {
            return refused(format!("no user {}", repr(&name)));
        };
        if user.uid == 0 {
            return refused("the desktop user must not be root");
        }
        self.names = if self.system.macos { self.macos_names(user)? } else { self.linux_names(user)? };
        Ok(())
    }

    /// A path of the desktop user as an absolute path (`~` is that user's home, not root's).
    fn absolute(&self, path: &Path) -> Result<PathBuf> {
        let Some(text) = path.to_str() else {
            return refused(format!("{}: a path must be valid UTF-8", path.display()));
        };
        let path = match text.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => {
                PathBuf::from(format!("{}{rest}", show(&self.names.user.home)))
            }
            _ => PathBuf::from(text),
        };
        Ok(crate::paths::absolute(&path))
    }

    /// The path of an option.
    fn option_path(&self, name: &str) -> Result<Option<PathBuf>> {
        self.args.path(name).map(|path| self.absolute(path)).transpose()
    }

    /// The user's XDG config folder, as their service manager knows it (setup puts its files there).
    fn config_home(&mut self) -> Result<PathBuf> {
        if let Some(path) = &self.config_home {
            return Ok(path.clone());
        }
        let base = if self.system.macos { self.agent_config_home() } else { self.service_config_home()? };
        let base = base.map(PathBuf::from).filter(|base| base.is_absolute());
        let base = base.unwrap_or_else(|| self.names.user.home.join(".config"));
        self.config_home = Some(base.clone());
        Ok(base)
    }

    /// The answers that `akdbx setup` saved for the desktop user (empty when there are none).
    fn saved_answers(&mut self) -> Result<Object> {
        let path = self.config_home()?.join("akdbx").join("setup.json");
        match read_private_json(&path, self.names.user.uid) {
            Ok(answers) => Ok(answers.unwrap_or_default()),
            Err(error) => {
                let path = path.display();
                self.note(format!("the saved setup answers in {path} are not used ({})", error.text()));
                Ok(Object::new())
            }
        }
    }

    /// Refuse the options of akdbx isolate on Windows, for a run and for `--undo`.
    fn refuse_windows_options(&self) -> Result<()> {
        if !self.args.is_set("secret_sinks") {
            return Ok(());
        }
        let mut message = "--secret-sinks and --no-secret-sinks are Windows options".to_owned();
        if !self.system.macos {
            message += ": on Linux the broker account takes its sinks from serve --secret-sinks and the root helper \
                        (docs/secret-sinks.md)";
        }
        refused(message)
    }

    fn settings(&mut self) -> Result<()> {
        self.previous = self.load_record()?;
        self.recorded = self.previous.is_some();
        let prior = self.previous.clone().unwrap_or_default();
        let saved = self.saved_answers()?;
        let args = self.args;
        let no_keyfile = args.flag("no_keyfile");
        let asked_key = if no_keyfile { None } else { self.option_path("keyfile")? };
        let saved_vault = text(&saved, "vault").map(|vault| self.absolute(vault.as_ref())).transpose()?;
        // The saved key file goes with the saved vault only.
        let saved_key = |vault: &Path| -> Result<Option<PathBuf>> {
            let key = text(&saved, "keyfile").filter(|_| saved_vault.as_deref() == Some(vault));
            key.map(|key| self.absolute(key.as_ref())).transpose()
        };
        let place = args.text("vault_place").map(str::to_owned);
        let mut set = Settings::default();
        let mut transition = false;
        if self.recorded {
            let (Some(old_vault), Some(old_place)) = (text(&prior, "vault"), text(&prior, "vault_place"))
            else {
                return self.unknown_record();
            };
            let old_vault = PathBuf::from(old_vault);
            let old_key = text(&prior, "keyfile").map(PathBuf::from);
            set.vault = self.option_path("vault")?.unwrap_or_else(|| old_vault.clone());
            set.keyfile = if no_keyfile || asked_key.is_some() {
                asked_key
            } else if set.vault == old_vault {
                old_key.clone()
            } else {
                saved_key(&set.vault)?
            };
            set.place = place.unwrap_or_else(|| old_place.to_owned());
            // A new vault, key file or place: the last run's placement is given back first.
            transition = set.vault != old_vault || set.keyfile != old_key || set.place != old_place;
        } else {
            let Some(vault) = self.option_path("vault")?.or_else(|| saved_vault.clone()) else {
                return refused("name the vault with --vault (akdbx setup saved none for this user)");
            };
            set.keyfile = match asked_key {
                None if !no_keyfile => saved_key(&vault)?,
                key => key,
            };
            set.vault = vault;
            set.place =
                place.unwrap_or_else(|| if self.system.macos { PLACE_MOVE } else { PLACE_KEEP }.to_owned());
        }
        let access =
            args.text("access").or_else(|| text(&prior, "access")).or_else(|| text(&saved, "access"));
        set.access = access.unwrap_or("local").to_owned();
        let saved_value = |object: &Object, key: &str| object.get(key).cloned().unwrap_or_default();
        let mut origin = None;
        match set.access.as_str() {
            "tailscale" => {
                let name = args.text("tailscale_name").filter(|name| !name.is_empty());
                let name = name.or_else(|| text(&prior, "tailscale_name"));
                let name = name.or_else(|| text(&saved, "tailscale_name")).unwrap_or_default();
                let port = args.int("tailnet_port").map_or(Value::Null, Value::from);
                let port = [port, saved_value(&prior, "tailnet_port"), saved_value(&saved, "tailnet_port")];
                let port = port.iter().find(|port| !port.is_null());
                let port = port.map_or(DEFAULT_TAILNET_PORT, |port| whole_number(port).unwrap_or(0));
                if !is_tailnet_name(name) || !(1..65536).contains(&port) {
                    return refused(
                        "Tailscale access needs --tailscale-name (the MagicDNS name) and a --tailnet-port from 1 to \
                         65535",
                    );
                }
                let shown = if port == 443 { String::new() } else { format!(":{port}") };
                origin = Some(format!("https://{name}{shown}"));
                (set.tailscale_name, set.tailnet_port) = (name.into(), port.into());
            }
            "relay" => {
                // Kept for a later change back to Tailscale.
                set.tailscale_name = saved_value(&prior, "tailscale_name");
                set.tailnet_port = saved_value(&prior, "tailnet_port");
            }
            "local" => return refused(LOCAL_REFUSAL),
            other => {
                return refused(format!(
                    "{other} access cannot be isolated; use --access tailscale or --access relay"
                ));
            }
        }
        // The record keeps the last relay URL that worked; a new one is saved after its registration works.
        set.relay_url = saved_value(&prior, "relay_url");
        let asked =
            args.text("relay_url").filter(|url| !url.is_empty()).or_else(|| text(&prior, "relay_url"));
        set.asked_relay = asked.map(str::to_owned);
        set.python = match args.path("python") {
            Some(path) => show(&crate::paths::clean(path.as_os_str())),
            None => text(&prior, "python").unwrap_or(self.default_python()).to_owned(),
        };
        set.ssh_agent = if args.is_set("ssh_agent") {
            args.flag("ssh_agent")
        } else {
            is_yes(if prior.contains_key("ssh_agent") { &prior } else { &saved }, "ssh_agent")
        };
        self.choose_routes(&mut set, &saved, &prior)?;
        (set.served_vault, set.served_key) = if set.place == PLACE_KEEP {
            (set.vault.clone(), set.keyfile.clone())
        } else {
            // The key file has its own folder: no name of the vault's folder can be the same.
            let copy = |folder: &str, path: &Path| {
                self.names.home.join(folder).join(path.file_name().unwrap_or_default())
            };
            (copy("vault", &set.vault), set.keyfile.as_deref().map(|key| copy("key", key)))
        };
        self.set = set;
        self.origin = origin;
        self.transition = transition;
        self.fresh = is_yes(&prior, "given_back");
        self.watch_reload = is_yes(&prior, "watch_reload");
        Ok(())
    }

    fn default_python(&self) -> &'static str {
        if self.system.macos {
            "/Library/Frameworks/Python.framework/Versions/Current/bin/python3"
        } else {
            "/usr/bin/python3"
        }
    }

    /// The CDP profile and the default route of the broker account, and whether an option chose the profile.
    ///
    /// The profile, in order: `--cdp-profile DIR` or `--no-cdp-profile`; else the choice of an earlier run that one of
    /// them made (a later run without the option keeps it); else the setup answers; else the last run's. The user's
    /// command line connects to the Chrome of the profile and passes that connection to the broker, which never opens
    /// the profile itself. The default route: the extension without a profile, and also when setup paired the
    /// extension; without setup answers to use (none, or a file that is not used), the last run's for the same profile.
    fn choose_routes(&self, set: &mut Settings, saved: &Object, prior: &Object) -> Result<()> {
        let option = self.args.is_set("cdp_profile");
        let chosen = option || prior.get("cdp_from_flag") == Some(&Value::Bool(true));
        let answers = saved.contains_key("cdp_profile") || saved.contains_key("browsers");
        let last = text(prior, "cdp_profile").map(PathBuf::from).filter(|path| path.is_absolute());
        let profile = if option {
            self.option_path("cdp_profile")?
        } else if chosen || !answers {
            last.clone()
        } else {
            text(saved, "cdp_profile").map(|path| self.absolute(path.as_ref())).transpose()?
        };
        let route = prior.get("default_route").and_then(Value::as_str);
        let extension =
            if answers { is_yes(saved, "browsers") } else { profile == last && route == Some("extension") };
        let route = if profile.is_none() || extension { "extension" } else { "cdp" };
        set.cdp_profile = profile;
        set.default_route = route.to_owned();
        set.cdp_from_flag = chosen;
        Ok(())
    }

    // ----- the record

    fn record(&self) -> Object {
        let set = &self.set;
        let mut record = json!({
            "version": RECORD_VERSION, "user": self.names.user.name, "account": self.names.account,
            "unit": self.names.unit_name, "vault": show(&set.vault), "keyfile": shown(set.keyfile.as_ref()),
            "vault_place": set.place, "served_vault": show(&set.served_vault),
            "served_keyfile": shown(set.served_key.as_ref()), "moved": self.moved, "access": set.access,
            "origin": self.origin, "tailscale_name": set.tailscale_name, "tailnet_port": set.tailnet_port,
            "tailscale_ports": self.tailscale_ports, "relay_url": set.relay_url, "ssh_agent": set.ssh_agent,
            "python": set.python, "cdp_profile": shown(set.cdp_profile.as_ref()),
            "cdp_from_flag": set.cdp_from_flag, "default_route": set.default_route,
            "applied_routes": self.applied_routes, "user_unit": self.user_unit, "trust_before": self.trust_before,
            "restart_pending": self.restart_pending, "completed": self.completed, "granted": self.granted,
            "snapshots": self.snapshots, "vault_before": self.vault_before,
        });
        if self.system.macos {
            record["watch_reload"] = self.watch_reload.into();
        }
        match record {
            Value::Object(record) => record,
            _ => Object::new(),
        }
    }

    fn record_path(&self) -> PathBuf {
        self.system.paths.record(self.names.user.uid)
    }

    fn trust_path(&self) -> PathBuf {
        self.system.paths.trust(self.names.user.uid)
    }

    fn write_record(&self, record: Object) -> Result<()> {
        write_root_file(self.system.rights, &self.record_path(), &indented(&record.into()), 0o600)
    }

    fn save_record(&mut self) -> Result<()> {
        if !self.dry {
            self.write_record(self.record())?;
            self.recorded = true;
        }
        Ok(())
    }

    fn unknown_record<T>(&self) -> Result<T> {
        let path = self.record_path();
        refused(format!("{} is not a record of this version of akdbx isolate", path.display()))
    }

    /// The record of the last run for this user.
    fn load_record(&self) -> Result<Option<Object>> {
        use std::os::unix::fs::MetadataExt;
        let path = self.record_path();
        let info = match path.symlink_metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            info => info.map_err(|error| Fault::at(error, &path))?,
        };
        if !info.is_file() || info.uid() != self.system.root_uid || info.mode() & 0o022 != 0 {
            let path = path.display();
            return refused(format!("{path} must be a regular file of root, writable by root only"));
        }
        let record = read_text(&path)?.and_then(|text| serde_json::from_str::<Object>(&text).ok());
        let is_version =
            |record: &Object| record.get("version").and_then(Value::as_u64) == Some(RECORD_VERSION);
        match record.filter(is_version) {
            Some(record) => Ok(Some(record)),
            None => self.unknown_record(),
        }
    }

    /// The trust file that exists before the first run (an administrator's own setup).
    fn read_trust(&self) -> Result<Option<String>> {
        let path = self.trust_path();
        match path.symlink_metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Fault::at(error, &path)),
            Ok(info) if !info.is_file() || info.len() > STATE_LIMIT => {
                refused(format!("{} is not a small regular file", path.display()))
            }
            Ok(_) => read_text(&path),
        }
    }

    /// Take over what earlier runs changed, and write the record before the first change.
    fn begin_record(&mut self) -> Result<()> {
        let previous = self.previous.clone().unwrap_or_default();
        // The state of the user's own broker and trust file before the first run is what `--undo` gives back.
        let state = previous.get("user_unit").filter(|state| is_given(state)).cloned();
        self.user_unit = state.unwrap_or_else(|| self.unit_state.clone().into());
        self.trust_before = match previous.get("trust_before") {
            Some(before) => before.clone(),
            None => self.read_trust()?.map_or(Value::Null, Value::from),
        };
        self.tailscale_ports = list(&previous, "tailscale_ports").to_vec();
        if self.set.access == "tailscale" && !self.tailscale_ports.contains(&self.set.tailnet_port) {
            self.tailscale_ports.push(self.set.tailnet_port.clone());
        }
        self.restart_pending = is_yes(&previous, "restart_pending");
        self.applied_routes = previous.get("applied_routes").cloned().unwrap_or_default();
        // After an interrupted `--undo` the vault is back with the user: the next placement starts from their file.
        if !self.fresh {
            self.completed = is_yes(&previous, "completed");
        }
        if !(self.transition || self.fresh) {
            self.granted = list(&previous, "granted").to_vec();
            let found = std::mem::take(&mut self.snapshots);
            let earlier = list(&previous, "snapshots").iter().filter_map(Value::as_str).map(str::to_owned);
            for snapshot in earlier.chain(found) {
                if !self.snapshots.contains(&snapshot) {
                    self.snapshots.push(snapshot);
                }
            }
            self.moved = is_yes(&previous, "moved") && self.set.place == PLACE_MOVE;
            self.vault_before = previous.get("vault_before").cloned().unwrap_or_default();
        }
        self.save_record()
    }
}

/// A saved port: a number, or its text.
fn whole_number(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64().or_else(|| number.as_f64().map(|number| number as i64)),
        Value::String(text) => crate::text::strip(text).parse().ok(),
        _ => None,
    }
}

/// A MagicDNS name: two or more labels of small letters, digits and inner hyphens.
fn is_tailnet_name(name: &str) -> bool {
    let is_label = |label: &str| {
        label.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            && !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    name.contains('.') && name.split('.').all(is_label)
}

/// Run the command on a system and give its status.
pub fn run_with(args: &Matches, system: System) -> i32 {
    let output = system.say;
    let mut isolation = Isolation::new(args, system);
    let undo = args.flag("undo");
    let result = if undo { isolation.undo() } else { isolation.execute() };
    let (code, answer) = match result {
        Ok(answer) => (0, answer),
        Err(fault) => {
            let mut error = fault.named();
            if isolation.recorded && !isolation.dry {
                error += if undo {
                    ". Run --undo again after the fix."
                } else {
                    ". Fix this and run akdbx isolate again, or run it with --undo to give the broker back."
                };
            }
            isolation.say(&format!("akdbx isolate: {error}"));
            let answer =
                json!({"ok": false, "error": error, "changes": isolation.changes, "notes": isolation.notes});
            (if fault.is_refusal() { 2 } else { 1 }, answer)
        }
    };
    if args.flag("json") {
        output(&json::spaced(&answer));
    }
    code
}

/// The version of the running system manager, or 0.
fn systemd_version(tool: Option<PathBuf>) -> u32 {
    let Some(tool) = tool else { return 0 };
    let argv = [show(&tool), "show".into(), "--property=Version".into(), "--value".into()];
    match process::run(&argv, Limits::seconds(10)) {
        Ok(result) if result.status == 0 => leading_number(crate::text::strip(&result.stdout)).unwrap_or(0),
        _ => 0,
    }
}

fn leading_number(text: &str) -> Option<u32> {
    text[..text.bytes().take_while(u8::is_ascii_digit).count()].parse().ok()
}

pub fn run(args: &Matches) -> Step<i32> {
    let which = |name: &str| process::which_in(name, TOOLS.as_ref());
    let macos = cfg!(target_os = "macos");
    // Folders that this command makes must be readable by the broker account and the desktop user, whatever the
    // administrator's umask (for example 077). Files get their modes explicitly.
    let umask = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let system = System {
        run: &process::run,
        which: &which,
        sleep: &std::thread::sleep,
        fetch: &wheel::fetch,
        user: &|name| users::by(users::Key::Name(name)),
        group: &macos::group_number,
        rights: &ThisComputer,
        systemd: &|| systemd_version(which("systemctl")),
        say: &say,
        macos,
        paths: Paths::new("/".as_ref(), macos),
        root_uid: 0,
        sudo_user: std::env::var("SUDO_USER").ok(),
        program: process::own_program().unwrap_or_default(),
        is_root: rustix::process::geteuid().is_root(),
    };
    let code = run_with(args, system);
    rustix::process::umask(umask);
    Ok(code)
}

const QUARTER_SECOND: Duration = Duration::from_millis(250);
const HALF_SECOND: Duration = Duration::from_millis(500);
