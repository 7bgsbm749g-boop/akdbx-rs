//! `akdbx setup`: one guided command from install to a working broker.
//!
//! The broker is the only required part. Every other part is an optional stage that can be skipped. Each stage
//! checks what is already done, shows what it will change before it changes it, and changes only after a
//! confirmation: an answer at the terminal, or `--yes` together with the flag that selects the change. `--dry-run`
//! changes nothing, and `--json` prints a machine-readable summary on standard output.
//!
//! Setup uses the existing commands and checks: the broker's own checks of the vault path and of the TLS files,
//! `akdbx relay enable`, `akdbx extension install` and `build`, `akdbx-browser-import install-host`, and the checks
//! of the broker's socket or pipe of `akdbx status`. It never creates, copies, opens, decrypts or reads the vault,
//! never asks for or handles the master password, never installs system software or a certificate authority, and
//! never prints or stores a secret. The unlock link that it prints is the broker's own private link.

mod answers;
pub mod host;
mod login;
mod prompter;
mod stages;
#[cfg(all(test, target_os = "linux"))]
mod tests;

pub use prompter::Prompter;

use super::output::Step;
use super::process::{Finished, Limits, RunError, Runner};
use super::request::{Client, DEFAULT_UNLOCK_ORIGIN, RequestError, Requests};
use super::shell;
use crate::VERSION;
use crate::args::{Matches, repr};
use crate::json::{self, Object, Value, json};
use crate::relay::os_error_text;
use host::{Parts, ThisComputer};
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

const TITLES: [(&str, &str); 9] = [
    ("system", "1. System check"),
    ("vault", "2. Vault"),
    ("page", "3. Local page"),
    ("access", "4. Access"),
    ("login", "5. Start at login"),
    ("fill", "6. Fill route"),
    ("features", "7. Optional features"),
    ("skill", "8. Agent skill"),
    ("final", "9. Final check"),
];
const ACCESS: [(&str, &str); 5] = [
    ("local", "Local only: open the page on this computer; nothing else can reach it (always available)."),
    (
        "tailscale",
        "A private proxy such as Tailscale Serve: open the page on any device in your tailnet (RECOMMENDED for \
         remote use; setup prints the tailscale serve command).",
    ),
    (
        "relay",
        "The akdbx relay: open the page on any device, with no open port; the relay forwards encrypted traffic \
         that it cannot read.",
    ),
    (
        "tunnel",
        "Another public tunnel that does not decrypt, such as Tailscale Funnel: anyone on the internet can reach \
         the page (instructions only).",
    ),
    (
        "decrypting",
        "A proxy that decrypts HTTPS, such as Cloudflare Tunnel: STRONGLY DISCOURAGED; setup does not configure \
         it.",
    ),
];
const CHROMIUM_BROWSERS: [&str; 5] = ["helium", "chrome", "edge", "chromium", "brave"];
const BROWSERS: [&str; 6] = ["helium", "chrome", "edge", "chromium", "brave", "firefox"];
const SERVICE_NAME: &str = "akdbx.service";
const TASK_NAME: &str = "akdbx-broker";
/// In each file that setup writes for the login, so that it recognizes its own.
const MARKER: &str = "akdbx-setup";
const STATE_LIMIT: usize = 64 * 1024;
const STATE_KEYS: [&str; 20] = [
    "vault",
    "keyfile",
    "tls_cert",
    "tls_key",
    "access",
    "tailscale_name",
    "tailnet_port",
    "local_port",
    "start_at_login",
    "browsers",
    "extension_dir",
    "firefox_extension_dir",
    "cdp_profile",
    "capture_host",
    "capture_browser",
    "capture_dir",
    "capture_extension_id",
    "link_skill",
    "skill_dirs",
    "ssh_agent",
];

fn is_chromium(browser: &str) -> bool {
    CHROMIUM_BROWSERS.contains(&browser)
}

/// Why setup ends early.
#[derive(Debug, PartialEq, Eq)]
pub enum End {
    /// Answers that cannot work together: nothing was changed.
    Refused(String),
    /// The input ended.
    Stopped,
}

fn refused<T>(message: impl Into<String>) -> Result<T, End> {
    Err(End::Refused(message.into()))
}

/// What the status request of the broker gave.
#[derive(Debug, Clone, PartialEq)]
pub enum Status {
    Answer(Object),
    NotRunning,
    /// The stable name of the failure.
    Failed(&'static str),
}

/// What setup uses of this computer. Tests give scripted parts.
pub struct System<'a> {
    pub run: &'a Runner<'a>,
    /// The broker's status, checked against an unlock origin.
    pub status: &'a dyn Fn(&str) -> Status,
    pub which: &'a dyn Fn(&str) -> Option<String>,
    pub sleep: &'a dyn Fn(Duration),
    pub parts: &'a dyn Parts,
    pub environment: HashMap<String, String>,
    pub home: PathBuf,
    /// The path of this program, for the commands that setup writes and runs.
    pub program: PathBuf,
    pub platform: Platform,
    pub uid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Linux,
    Macos,
    Windows,
}

impl Platform {
    pub const OWN: Platform = if cfg!(windows) {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::Macos
    } else {
        Platform::Linux
    };

    fn name(self) -> &'static str {
        match self {
            Platform::Linux => "linux",
            Platform::Macos => "macos",
            Platform::Windows => "windows",
        }
    }
}

/// How the global options name the broker.
pub struct Broker {
    pub socket: PathBuf,
    /// `--socket` was given: the commands that setup writes name it too.
    pub socket_explicit: bool,
    /// The unlock origin from an option, the administrator or the environment.
    pub origin: Option<String>,
}

/// What became of a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Applied {
    Yes,
    No,
    Failed,
}

/// The broker as the last check found it.
struct Found {
    running: Value,
    response: Option<Object>,
    error: &'static str,
}

impl Found {
    fn is_stopped(&self) -> bool {
        self.running == json!(false)
    }
}

struct Setup<'a> {
    args: &'a Matches,
    ui: Prompter<'a>,
    system: System<'a>,
    broker: Broker,
    dry_run: bool,
    stages: Object,
    user_steps: Vec<String>,
    commands_run: std::cell::RefCell<Vec<String>>,
    origin: String,
    started_service: bool,
    service_ready: bool,
    tools: Object,
    choice: Object,
    /// Selections whose change was declined: never saved as selected.
    declined: BTreeSet<String>,
    /// Selections that `--yes` left out: the earlier saved answer is kept.
    unselected: BTreeSet<&'static str>,
    state: Object,
    state_problem: Option<String>,
}

fn text_of(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// A system error with the path that it is about.
fn path_error(error: &io::Error, path: &Path) -> String {
    format!("{}: {}", os_error_text(error), repr(&path.to_string_lossy()))
}

/// Create a folder that only this user can open, and the folders above it.
fn make_folder(path: &Path, private: bool, exist_ok: bool) -> Result<(), String> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, if private { 0o700 } else { 0o777 });
    let _ = private;
    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or_else(|| path_error(&error, path))?;
            make_folder(parent, false, true)?;
            builder.create(path).or_else(|error| {
                if exist_ok && path.is_dir() { Ok(()) } else { Err(path_error(&error, path)) }
            })
        }
        Err(_) if exist_ok && path.is_dir() => Ok(()),
        Err(error) => Err(path_error(&error, path)),
    }
}

/// The path with every link resolved, as far as it exists.
fn real_path(path: &Path) -> PathBuf {
    fn resolve(path: &Path, links: u32) -> PathBuf {
        if let Ok(found) = path.canonicalize() {
            return found;
        }
        let Some(parent) = path.parent() else { return path.to_owned() };
        if links < 40
            && let Ok(target) = path.read_link()
        {
            return resolve(&parent.join(target), links + 1);
        }
        let mut found = resolve(parent, links);
        match path.file_name() {
            Some(name) => found.push(name),
            None => drop(found.pop()),
        }
        found
    }
    resolve(&std::path::absolute(path).unwrap_or_else(|_| path.to_owned()), 0)
}

fn same_folder(left: &Path, right: &Path) -> bool {
    real_path(left) == real_path(right)
}

/// Read a regular file, never through a link. `None` for anything else, and at most one byte beyond the limit.
fn read_regular(path: &Path, limit: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut data = Vec::new();
    options.open(path).ok()?.take(limit + 1).read_to_end(&mut data).ok()?;
    Some(data)
}

fn value_text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_owned(),
        Some(Value::String(text)) => text.clone(),
        Some(value) => json::spaced(value),
    }
}

impl<'a> Setup<'a> {
    fn new(args: &'a Matches, ui: Prompter<'a>, system: System<'a>, broker: Broker) -> Setup<'a> {
        let mut setup = Setup {
            args,
            ui,
            system,
            broker,
            dry_run: args.flag("dry_run"),
            stages: Object::new(),
            user_steps: Vec::new(),
            commands_run: Default::default(),
            origin: DEFAULT_UNLOCK_ORIGIN.to_owned(),
            started_service: false,
            service_ready: false,
            tools: Object::new(),
            choice: Object::new(),
            declined: BTreeSet::new(),
            unselected: BTreeSet::new(),
            state: Object::new(),
            state_problem: None,
        };
        match setup.load_state() {
            Ok(state) => setup.state = state,
            Err(problem) => {
                let path = setup.state_path();
                setup.state_problem =
                    Some(format!("the saved answers in {} are not used ({problem})", path.display()));
            }
        }
        setup
    }

    fn windows(&self) -> bool {
        self.system.platform == Platform::Windows
    }

    fn macos(&self) -> bool {
        self.system.platform == Platform::Macos
    }

    /// A variable that is set and not empty.
    fn variable(&self, name: &str) -> Option<&str> {
        self.system.environment.get(name).map(String::as_str).filter(|value| !value.is_empty())
    }

    // ----- paths

    fn base_folder(&self, variable: &str, default: &str) -> PathBuf {
        let set = self.variable(variable).map(PathBuf::from).filter(|path| path.is_absolute());
        set.unwrap_or_else(|| self.system.home.join(default))
    }

    fn private_folder(&self) -> PathBuf {
        if self.windows() {
            PathBuf::from(self.variable("LOCALAPPDATA").unwrap_or_default()).join("akdbx")
        } else {
            self.base_folder("XDG_CONFIG_HOME", ".config").join("akdbx")
        }
    }

    fn state_path(&self) -> PathBuf {
        self.private_folder().join("setup.json")
    }

    fn default_tls(&self) -> [PathBuf; 2] {
        let folder = if self.windows() { self.private_folder() } else { self.private_folder().join("tls") };
        [folder.join("localhost.pem"), folder.join("localhost-key.pem")]
    }

    fn unit_path(&self) -> PathBuf {
        self.base_folder("XDG_CONFIG_HOME", ".config").join("systemd").join("user").join(SERVICE_NAME)
    }

    fn task_path(&self) -> PathBuf {
        self.private_folder().join(format!("{TASK_NAME}.task.xml"))
    }

    /// A folder of this program for files that a browser loads.
    fn data_folder(&self, name: &str) -> PathBuf {
        let base = if self.windows() {
            self.private_folder()
        } else {
            self.base_folder("XDG_DATA_HOME", ".local/share").join("akdbx")
        };
        base.join(name)
    }

    // ----- recording

    fn stage(&mut self, stage: &str) -> &mut Object {
        let entry = self.stages.entry(stage).or_insert_with(|| json!({"state": "ok"}));
        entry.as_object_mut().expect("a stage is an object")
    }

    /// Set the state of a stage, with details.
    fn record(&mut self, stage: &str, state: &str, details: Value) {
        let entry = self.stage(stage);
        entry.insert("state".into(), state.into());
        if let Value::Object(details) = details {
            entry.extend(details);
        }
    }

    fn state_of(&self, stage: &str) -> Option<&str> {
        self.stages.get(stage)?.get("state")?.as_str()
    }

    /// Whether a change of the stage was applied.
    fn is_changed(&self, stage: &str) -> bool {
        self.stages.get(stage).is_some_and(|entry| entry.get("changed").is_some())
    }

    fn note(&mut self, stage: &str, key: &str, value: &str) {
        let list = self.stage(stage).entry(key).or_insert_with(|| json!([]));
        if let Value::Array(list) = list {
            list.push(value.into());
        }
    }

    /// Tell the user what they must do themselves.
    fn step(&mut self, text: &str, stage: &str) {
        if !self.user_steps.iter().any(|step| step == text) {
            self.user_steps.push(text.to_owned());
        }
        self.note(stage, "user_steps", text);
        self.ui.say(&format!("  Your step: {text}"));
    }

    fn say(&self, text: &str) {
        self.ui.say(&format!("  {text}"));
    }

    /// Show a change, then apply it after confirmation.
    ///
    /// `key` names the saved selection that the change belongs to: a declined change keeps it from being saved as
    /// selected. A failed one stays selected, so the next run offers it again.
    fn change(
        &mut self,
        (stage, what): (&str, &str),
        show: &[String],
        selected: bool,
        key: Option<&str>,
        action: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<Applied, End> {
        self.say(&format!("Will {what}:"));
        for line in show {
            self.ui.say(&format!("    {line}"));
        }
        if self.dry_run {
            self.note(stage, "planned", what);
            return Ok(Applied::No);
        }
        let interactive = self.ui.interactive;
        if !(if interactive { self.ui.confirm("  Apply this change?", true)? } else { selected }) {
            self.note(stage, "not_applied", what);
            // Without questions, a change that no flag selected keeps the earlier answer.
            if let Some(key) = key.filter(|_| interactive) {
                self.declined.insert(key.to_owned());
            }
            return Ok(Applied::No);
        }
        if let Err(error) = action(self) {
            self.note(stage, "errors", &format!("{what}: {error}"));
            self.say(&format!("Failed: {error}"));
            return Ok(Applied::Failed);
        }
        self.note(stage, "changed", what);
        Ok(Applied::Yes)
    }

    fn outcome(&self, applied: Applied) -> &'static str {
        match applied {
            Applied::Yes => "changed",
            Applied::Failed => "failed",
            Applied::No if self.dry_run => "planned",
            Applied::No => "todo",
        }
    }

    // ----- commands

    fn shell(&self, argv: &[String]) -> String {
        shell::command(argv, self.windows())
    }

    fn run(&self, argv: &[String], limits: Limits) -> Result<Finished, RunError> {
        self.commands_run.borrow_mut().push(self.shell(argv));
        (self.system.run)(argv, limits)
    }

    /// Run a command that must end well.
    fn checked(&self, argv: &[String]) -> Result<Finished, String> {
        let result = self.run(argv, Limits::seconds(60)).map_err(|error| error.to_string())?;
        if result.status == 0 {
            return Ok(result);
        }
        let message = result.message();
        Err(if message.is_empty() { format!("exit status {}", result.status) } else { message.to_owned() })
    }

    /// A command line of this program with the user's socket.
    fn own_command(&self, arguments: &[&str]) -> Vec<String> {
        let mut argv = vec![text_of(&self.system.program)];
        if self.broker.socket_explicit {
            argv.extend(["--socket".to_owned(), text_of(&self.broker.socket)]);
        }
        argv.extend(arguments.iter().map(|argument| (*argument).to_owned()));
        argv
    }

    /// Run a command of this program and read its JSON answer. An error is short.
    fn run_own(&self, argv: &[String], seconds: u64) -> Result<Value, String> {
        let result = self.run(argv, Limits::seconds(seconds)).map_err(|error| error.to_string())?;
        let parsed =
            [&result.stdout, &result.stderr].into_iter().find_map(|text| serde_json::from_str(text).ok());
        let parsed: Value = parsed.unwrap_or_default();
        if result.status == 0 {
            return Ok(parsed);
        }
        let error = parsed.get("error").filter(|error| !matches!(error, Value::Null) && **error != json!(""));
        let message = result.message();
        Err(match error {
            Some(error) => value_text(Some(error)),
            None if message.is_empty() => "failed".to_owned(),
            None => message.to_owned(),
        })
    }

    // ----- saved answers

    #[cfg(unix)]
    fn read_state(&self, path: &Path) -> Result<Option<Vec<u8>>, String> {
        use crate::relay::os_error_name;
        use crate::runtime::{RuntimeError, RuntimeFolder, open_runtime_folder, own_uid};
        use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
        use std::io::Read;
        if self.windows() {
            return self.system.parts.read_private(path, STATE_LIMIT);
        }
        let system = |error: io::Error| format!("{}: {}", os_error_name(&error), os_error_text(&error));
        let folder = match open_runtime_folder(path.parent().unwrap_or(path), RuntimeFolder::default()) {
            Ok((_, folder)) => folder,
            Err(RuntimeError::Missing(_)) => return Ok(None),
            Err(RuntimeError::Io(error)) => return Err(system(error)),
            Err(error @ RuntimeError::UntrustedAncestor(..)) => {
                return Err(format!("UntrustedAncestor: {error}"));
            }
            Err(error) => return Err(format!("RuntimeError: {error}")),
        };
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let name = path.file_name().unwrap_or_default();
        let file = match openat(&folder, name, flags, Mode::empty()) {
            Ok(file) => file,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => {
                let error = io::Error::from(error);
                return Err(format!("{}: {}", os_error_name(&error), path_error(&error, Path::new(name))));
            }
        };
        let info = fstat(&file).map_err(|error| system(error.into()))?;
        if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile
            || info.st_uid != own_uid()
            || info.st_mode & 0o077 != 0
            || info.st_size > STATE_LIMIT as i64
        {
            return Err("ValueError: not a private file".to_owned());
        }
        let mut data = Vec::new();
        std::fs::File::from(file).take(STATE_LIMIT as u64 + 1).read_to_end(&mut data).map_err(system)?;
        Ok(Some(data))
    }

    #[cfg(not(unix))]
    fn read_state(&self, path: &Path) -> Result<Option<Vec<u8>>, String> {
        self.system.parts.read_private(path, STATE_LIMIT)
    }

    fn load_state(&self) -> Result<Object, String> {
        let path = self.state_path();
        if path.symlink_metadata().is_err_and(|error| error.kind() == io::ErrorKind::NotFound) {
            return Ok(Object::new());
        }
        let Some(data) = self.read_state(&path)? else { return Ok(Object::new()) };
        let state = serde_json::from_slice(&data).map_err(|error| format!("JSONDecodeError: {error}"))?;
        let Value::Object(mut state) = state else { return Err("ValueError: not an object".to_owned()) };
        state.retain(|key, _| STATE_KEYS.contains(&key.as_str()));
        Ok(state)
    }

    /// The answers to save. A selection is saved as selected only when no change of it was declined; one that
    /// `--yes` left out keeps the earlier answer.
    fn saved_choices(&self) -> Object {
        let mut choices = self.choice.clone();
        for key in &self.unselected {
            choices.insert((*key).to_owned(), self.state.get(*key).cloned().unwrap_or_default());
        }
        let declined = |key: &str| self.declined.contains(key);
        let mut browsers = choices.get("browsers").and_then(Value::as_array).cloned().unwrap_or_default();
        browsers.retain(|name| {
            !declined("browsers") && !declined(&format!("browser:{}", value_text(Some(name))))
        });
        choices.insert("browsers".into(), browsers.into());
        for key in ["start_at_login", "capture_host", "link_skill"] {
            if declined(key) {
                choices.insert(key.into(), false.into());
            }
        }
        if declined("cdp_profile") {
            choices.insert("cdp_profile".into(), Value::Null);
        }
        if declined("access") {
            let known = |value: &&Value| ACCESS.iter().any(|(key, _)| **value == *key);
            let earlier = self.state.get("access").filter(known);
            let earlier = earlier.filter(|earlier| choices.get("access") != Some(earlier)).cloned();
            choices.insert("access".into(), earlier.unwrap_or_default());
        }
        choices
    }

    fn save_state(&mut self) {
        if self.dry_run {
            return;
        }
        let mut state = Object::new();
        state.insert("version".into(), VERSION.into());
        let saved = |(key, value): &(String, Value)| STATE_KEYS.contains(&key.as_str()) && !value.is_null();
        state.extend(self.saved_choices().into_iter().filter(saved));
        let data = json::indented(&state.into(), 2);
        let path = self.state_path();
        // The answers only give defaults to the next run: a folder that fails the private-file checks is reported
        // and never repaired.
        if let Err(error) = self.write_state(&path, data.as_bytes()) {
            let warning = format!(
                "the answers were not saved in {} ({error}); the next run asks again. A folder above it must not be \
                 writable by group or others (chmod go-w)",
                path.display()
            );
            self.note("final", "warnings", &warning);
            self.say(&format!("Note: {warning}"));
        }
    }

    #[cfg(unix)]
    fn write_state(&self, path: &Path, data: &[u8]) -> Result<(), String> {
        use crate::runtime::{RuntimeError, RuntimeFolder, open_runtime_folder};
        use rustix::fs::{AtFlags, Mode, OFlags, openat, renameat, unlinkat};
        use std::io::Write;
        if self.windows() {
            return self.replace_private(path, data);
        }
        let folder = path.parent().unwrap_or(path);
        make_folder(folder.parent().unwrap_or(folder), true, true)?;
        let how = RuntimeFolder { create: true, ..Default::default() };
        let (_, folder) = open_runtime_folder(folder, how).map_err(|error| match error {
            RuntimeError::Io(error) => os_error_text(&error),
            error => error.to_string(),
        })?;
        let name = path.file_name().unwrap_or_default();
        let temporary = format!(".{}.tmp", name.to_string_lossy());
        let write = || -> io::Result<()> {
            match unlinkat(&folder, &temporary, AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(error) => return Err(error.into()),
            }
            let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let mut file: std::fs::File =
                openat(&folder, &temporary, flags, Mode::from_raw_mode(0o600))?.into();
            file.write_all(data)?;
            file.sync_all()?;
            Ok(renameat(&folder, &temporary, &folder, name)?)
        };
        write().map_err(|error| path_error(&error, Path::new(&temporary)))
    }

    #[cfg(not(unix))]
    fn write_state(&self, path: &Path, data: &[u8]) -> Result<(), String> {
        self.replace_private(path, data)
    }

    /// Write a file on Windows for this user and the system only.
    fn replace_private(&self, path: &Path, data: &[u8]) -> Result<(), String> {
        self.system.parts.private_folder(path.parent().unwrap_or(path))?;
        self.system.parts.replace_private(path, data)
    }

    // ----- broker status

    /// Whether a broker runs, with the checks of every other command.
    fn broker_status(&mut self) -> Found {
        self.follow_relay_origin();
        let mut again = true;
        loop {
            let origin = self.origin.clone();
            match (self.system.status)(&origin) {
                Status::Answer(response) => {
                    return Found { running: json!(true), response: Some(response), error: "" };
                }
                Status::NotRunning => return Found { running: json!(false), response: None, error: "" },
                Status::Failed(error) => {
                    // The broker may have saved a relay move after the read above: read it again once.
                    self.follow_relay_origin();
                    if !again || self.origin == origin {
                        return Found { running: json!("unknown"), response: None, error };
                    }
                    again = false;
                }
            }
        }
    }

    /// Use the relay origin that is saved now: a broker moves to the relay's new port when it starts.
    ///
    /// This only reads, without a network request. The broker that serves the pages saves the move, so later stages
    /// get the origin that it serves.
    fn follow_relay_origin(&mut self) {
        if self.chosen("access") != Some("relay") || self.dry_run {
            return;
        }
        if let Ok(Some(relay)) = self.system.parts.saved_relay()
            && relay.enabled
        {
            self.origin = relay.origin;
        }
    }

    // ----- the run

    fn skips(&self, stage: &str) -> bool {
        self.args.texts("skip").contains(&stage)
    }

    fn title(&self, stage: &str) {
        let title = TITLES.iter().find(|(name, _)| *name == stage).map_or("", |(_, title)| title);
        self.ui.say(&format!("\n{title}"));
    }

    fn skip(&mut self, stage: &str) {
        self.ui.say("  Skipped.");
        self.record(stage, "skipped", json!({}));
    }

    fn execute(&mut self) -> Result<Value, End> {
        let dry = if self.dry_run { " (dry run: nothing changes)" } else { "" };
        self.ui.say(&format!("akdbx setup {VERSION}{dry}"));
        if let Some(problem) = &self.state_problem {
            self.ui.say(&format!("Note: {problem}"));
        }
        self.title("system");
        let supported = if self.skips("system") {
            self.skip("system");
            self.tools.insert("browsers".into(), json!({}));
            let root = self.macos() && self.system.uid == 0;
            if root {
                self.record("system", "failed", json!({"error": "run setup as the desktop user"}));
            }
            !root
        } else {
            self.stage_system()
        };
        if !supported {
            return Ok(self.summary(json!({"ready": false, "running": false})));
        }
        if self.ui.interactive {
            self.ui.say("\nAnswers (press Enter for the default in brackets)");
        }
        self.collect()?;
        let mut ready = true;
        for stage in ["vault", "page", "access"] {
            self.title(stage);
            if self.skips(stage) {
                self.skip(stage);
                match stage {
                    "vault" => ready = false,
                    "access" => self.origin = self.origin_for_access(),
                    _ => {}
                }
                continue;
            }
            match stage {
                "vault" => ready &= self.stage_vault(),
                "page" => ready &= self.stage_page()?,
                _ => self.stage_access()?,
            }
        }
        // A failed access stage blocks the broker, and the relay route needs an enabled relay. The instructions for
        // Tailscale do not: the broker works on loopback.
        let access = self.state_of("access");
        if access == Some("failed")
            || self.chosen("access") == Some("relay") && !matches!(access, Some("done" | "changed"))
        {
            ready = false;
        }
        for stage in ["login", "fill", "features", "skill"] {
            self.title(stage);
            if self.skips(stage) {
                self.skip(stage);
                continue;
            }
            match stage {
                "login" => {
                    self.stage_login(ready)?;
                    self.check_started_relay();
                }
                "fill" => self.stage_fill()?,
                "features" => self.stage_features()?,
                _ => self.stage_skill()?,
            }
        }
        self.save_state();
        self.title("final");
        let broker = self.stage_final(ready);
        Ok(self.summary(broker))
    }

    fn summary(&mut self, broker: Value) -> Value {
        let is_failed = |stage: &Value| stage["state"] == "failed" || stage.get("errors").is_some();
        let failed: Vec<_> =
            self.stages.iter().filter(|(_, stage)| is_failed(stage)).map(|(name, _)| name.as_str()).collect();
        self.ui.say("\nSummary");
        for (name, title) in TITLES {
            if let Some(state) = self.state_of(name) {
                self.ui.say(&format!("  {title}: {state}"));
            }
        }
        if !self.user_steps.is_empty() {
            self.ui.say("What remains for you:");
            for (index, text) in self.user_steps.iter().enumerate() {
                self.ui.say(&format!("  {}. {text}", index + 1));
            }
        }
        if !failed.is_empty() {
            let failed = failed.join(", ");
            self.ui.say(&format!("Failed or refused: {failed}. Fix them and run akdbx setup again."));
        }
        json!({"ok": failed.is_empty(), "version": VERSION, "dry_run": self.dry_run, "broker": broker,
               "stages": self.stages, "user_steps": self.user_steps, "commands_run": *self.commands_run.borrow()})
    }
}

/// Where the output of a run goes.
pub struct Output<'a> {
    pub out: &'a dyn Fn(&str),
    pub err: &'a dyn Fn(&str),
}

/// Run setup with the given parts and give its exit status.
pub fn run_with(
    args: &Matches,
    broker: Broker,
    system: System<'_>,
    output: &Output<'_>,
    ask: Option<&dyn Fn() -> Option<String>>,
) -> i32 {
    let (json, dry_run) = (args.flag("json"), args.flag("dry_run"));
    let interactive = ask.is_some() && !args.flag("yes");
    if !interactive && !args.flag("yes") && !dry_run {
        (output.err)(
            "akdbx setup: no terminal to ask questions: add --yes to apply the selected changes, or --dry-run to \
             show the plan\n",
        );
        return 2;
    }
    let out = if json { output.err } else { output.out };
    let ui = Prompter { interactive, out, ask: ask.unwrap_or(&|| None) };
    let print = |value: &Value| (output.out)(&format!("{}\n", json::indented(value, 2)));
    match Setup::new(args, ui, system, broker).execute() {
        Ok(result) => {
            if json {
                print(&result);
            }
            if result["ok"] == true { 0 } else { 1 }
        }
        Err(End::Refused(message)) => {
            (output.err)(&format!("akdbx setup: refused: {message}\n"));
            if json {
                print(&json!({"ok": false, "version": VERSION, "dry_run": dry_run, "error": message}));
            }
            2
        }
        Err(End::Stopped) => {
            (output.err)(STOPPED);
            130
        }
    }
}

const STOPPED: &str = "\nakdbx setup stopped; nothing more was changed. Run it again to continue.\n";

/// Ctrl+C ends the run with a message. Every file is written complete before it gets its name, so the end can come
/// at any time.
#[cfg(unix)]
fn stop_on_interrupt() {
    if let Ok(mut signals) = signal_hook::iterator::Signals::new([signal_hook::consts::SIGINT]) {
        std::thread::spawn(move || {
            if signals.forever().next().is_some() {
                super::output::warn(STOPPED.trim_end_matches('\n'));
                std::process::exit(130);
            }
        });
    }
}

/// `akdbx setup` on this computer.
pub fn run(args: &Matches, client: &Client, socket_explicit: bool, origin: Option<String>) -> Step<i32> {
    use std::io::{BufRead, IsTerminal, Write};
    let Ok(program) = super::process::own_program() else {
        return super::output::stop("akdbx setup: the path of this program is not known");
    };
    let Some(home) = crate::paths::home() else {
        return super::output::stop("akdbx setup: this user has no home folder");
    };
    let named = args.values().any(|(_, value)| match value {
        Some(crate::args::Value::Path(path)) => path.to_str().is_none(),
        Some(crate::args::Value::List(items)) => {
            items.iter().any(|item| matches!(item, crate::args::Value::Path(path) if path.to_str().is_none()))
        }
        _ => false,
    });
    // The units, the saved answers and the commands are texts: another path would be written wrong.
    if named || program.to_str().is_none() || home.to_str().is_none() {
        return super::output::stop("akdbx setup: a path is not valid UTF-8");
    }
    #[cfg(unix)]
    stop_on_interrupt();
    let environment: HashMap<String, String> = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .collect();
    let write = |mut stream: Box<dyn Write>, text: &str| {
        let _ = stream.write_all(text.as_bytes()).and_then(|()| stream.flush());
    };
    let output = Output {
        out: &|text| write(Box::new(std::io::stdout()), text),
        err: &|text| write(Box::new(std::io::stderr()), text),
    };
    let ask = || {
        let mut line = String::new();
        let read = std::io::stdin().lock().read_line(&mut line).unwrap_or(0);
        (read > 0).then_some(line)
    };
    let status = |origin: &str| {
        let client = Client { unlock_origin: origin.to_owned(), ..client.clone() };
        match client.ping() {
            Ok(response) => Status::Answer(response),
            Err(RequestError::NotRunning) => Status::NotRunning,
            Err(error) => Status::Failed(error.name()),
        }
    };
    let parts = ThisComputer { environment: environment.clone(), home: home.clone() };
    let system = System {
        run: &super::process::run,
        status: &status,
        which: &|name| super::process::which(name).map(|path| text_of(&path)),
        sleep: &std::thread::sleep,
        parts: &parts,
        environment,
        home,
        program,
        platform: Platform::OWN,
        #[cfg(unix)]
        uid: crate::runtime::own_uid(),
        #[cfg(not(unix))]
        uid: u32::MAX,
    };
    let broker = Broker { socket: client.socket.clone(), socket_explicit, origin };
    let terminal = std::io::stdin().is_terminal();
    Ok(run_with(args, broker, system, &output, terminal.then_some(&ask)))
}
