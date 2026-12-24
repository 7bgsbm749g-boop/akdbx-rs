//! The start of the broker at login: a systemd user unit, a LaunchAgent or a logon task.

use super::answers::texts;
use super::{Applied, End, Found, MARKER, SERVICE_NAME, Setup, TASK_NAME, make_folder, path_error, text_of};
use crate::args;
use crate::cli::process::Limits;
use crate::cli::shell;
use crate::json::{Value, json};
use crate::windows::names::BACKGROUND;
use std::io::Write;
use std::path::Path;

const AGENT_LABEL: &str = "org.akdbx.broker";
const LAUNCHCTL: &str = "/bin/launchctl";

/// The systemd user unit that runs the broker, with a mark so that setup recognizes its own file.
pub(super) fn unit_text(
    argv: &[String],
    environment: &[(&str, &str)],
    graphical: bool,
) -> Result<String, &'static str> {
    let exec = format!("ExecStart={}", shell::systemd_exec(argv)?);
    let mark = format!("# {MARKER}: written by akdbx setup. Run akdbx setup again to change it.");
    let mut lines = vec![
        mark.as_str(),
        "[Unit]",
        "Description=akdbx KeePass autofill broker (starts locked; unlock on its private page)",
    ];
    if graphical {
        lines.extend(["PartOf=graphical-session.target", "After=graphical-session-pre.target"]);
    } else {
        lines.push("After=graphical-session.target");
    }
    lines.extend(["", "[Service]", "Type=simple", &exec]);
    let variables: Vec<_> = environment
        .iter()
        .map(|(name, value)| shell::systemd_environment(name, value))
        .collect::<Result<_, _>>()?;
    lines.extend(variables.iter().map(String::as_str));
    lines.extend([
        // The origin is on the command line, or comes from the relay: an imported variable must not change it.
        "UnsetEnvironment=AKDBX_UNLOCK_ORIGIN",
        "UMask=0077",
        // Exit status 2 is a refusal, for example of a live broker or untrusted files: a restart would only repeat
        // it.
        "Restart=on-failure",
        "RestartSec=10",
        "RestartPreventExitStatus=2",
        "",
        "[Install]",
        if graphical { "WantedBy=graphical-session.target" } else { "WantedBy=default.target" },
        "",
    ]);
    Ok(lines.join("\n"))
}

fn xml_text(text: &str) -> String {
    text.replace('&', "&amp;").replace('>', "&gt;").replace('<', "&lt;")
}

/// A task of the Windows Task Scheduler: at this user's logon, as this user, without elevation.
pub(super) fn task_xml(command: &str, arguments: &str, user: &str) -> String {
    let [command, arguments, user] = [command, arguments, user].map(xml_text);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{MARKER}: akdbx broker at logon (starts locked; unlock on its private page). Run akdbx setup again to change it.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>{arguments}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// Whether setup made the queried task, and its command with the arguments.
pub(super) fn task_action(xml: &str) -> (bool, Option<String>, Option<String>) {
    let field = |name: &str| {
        let (_, rest) = xml.split_once(&format!("<{name}>"))?;
        let (text, _) = rest.split_once(&format!("</{name}>"))?;
        let text = crate::text::strip(text);
        Some(text.replace("&gt;", ">").replace("&lt;", "<").replace("&amp;", "&"))
    };
    let ours = field("Description").is_some_and(|text| text.contains(MARKER));
    (ours, field("Command"), field("Arguments"))
}

/// The unit file as it is now.
#[derive(PartialEq, Eq)]
enum OwnFile {
    Missing,
    Ours(String),
    Foreign,
}

fn read_own_file(path: &Path) -> OwnFile {
    match path.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return OwnFile::Missing,
        Ok(info) if info.is_file() => {}
        _ => return OwnFile::Foreign,
    }
    match std::fs::read_to_string(path) {
        Ok(text) if text.starts_with(&format!("# {MARKER}:")) => OwnFile::Ours(text),
        _ => OwnFile::Foreign,
    }
}

fn write_unit(path: &Path, text: &str) -> Result<(), String> {
    make_folder(path.parent().unwrap_or(path), true, true)?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let temporary = path.with_file_name(format!(".{name}.tmp"));
    let failed = |error: std::io::Error| path_error(&error, &temporary);
    match std::fs::remove_file(&temporary) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(failed(error)),
        _ => {}
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temporary).map_err(failed)?;
    file.write_all(text.as_bytes()).map_err(failed)?;
    drop(file);
    if read_own_file(path) == OwnFile::Foreign {
        let _ = std::fs::remove_file(&temporary);
        return Err(format!("{} appeared and was not written by setup", path.display()));
    }
    std::fs::rename(&temporary, path).map_err(failed)
}

fn lines(text: &str) -> Vec<String> {
    text.trim_end_matches('\n').lines().map(str::to_owned).collect()
}

fn words(argv: &[&str]) -> Vec<String> {
    argv.iter().map(|word| (*word).to_owned()).collect()
}

impl Setup<'_> {
    /// The exact `akdbx serve` command for the chosen settings.
    ///
    /// `service` is for the login unit or task, whose output a log keeps: the broker then prints no unlock link at
    /// its start (`akdbx status` shows it).
    pub(super) fn serve_command(&self, service: bool) -> Vec<String> {
        let access = self.chosen("access").unwrap_or_default();
        let relay = access == "relay";
        let mut options: Vec<&str> = Vec::new();
        if !relay {
            // Explicit, so that an enabled relay cannot take over this broker.
            options.extend(["--unlock-origin", &self.origin]);
        }
        options.extend(["serve", self.chosen("vault").unwrap_or_default()]);
        if relay {
            // Refuse to start without the relay, instead of serving another origin.
            options.push("--relay");
        }
        if service {
            options.push("--no-print-unlock-link");
        }
        // A selection that `--yes` left out keeps its saved value: it belongs to this login change.
        let value =
            |key: &str| if self.unselected.contains(key) { &self.state } else { &self.choice }.get(key);
        if value("ssh_agent") == Some(&json!(true)) {
            options.push("--ssh-agent");
        }
        if let Some(keyfile) = self.chosen("keyfile") {
            options.extend(["--keyfile", keyfile]);
        }
        let port = self.chosen_port("local_port").to_string();
        if !relay {
            options.extend(["--tls-cert", self.chosen("tls_cert").unwrap_or_default()]);
            options.extend(["--tls-key", self.chosen("tls_key").unwrap_or_default()]);
            if ["tailscale", "tunnel"].contains(&access) {
                options.extend(["--local-port", &port]);
            }
        }
        let profile = value("cdp_profile").and_then(Value::as_str).filter(|profile| !profile.is_empty());
        if let Some(profile) = profile.filter(|_| !self.macos()) {
            options.extend(["--password-browser-profile", profile, "--card-browser-profile", profile]);
        }
        if !texts(value("browsers")).is_empty() {
            options.extend(["--default-fill-route", "extension"]);
        }
        self.own_command(&options)
    }

    pub(super) fn stage_login(&mut self, broker_ready: bool) -> Result<(), End> {
        if !self.is_chosen("start_at_login") {
            self.say("Not selected. Add --start-at-login to start the broker when you log in.");
            self.record("login", "skipped", json!({"reason": "not selected"}));
            return Ok(());
        }
        if !broker_ready {
            self.say("Waiting for the required parts above; the broker cannot start yet.");
            let reason = "the vault, the page or the access stage is not ready";
            self.record("login", "todo", json!({"reason": reason}));
            return Ok(());
        }
        let broker = self.broker_status();
        if self.windows() {
            self.login_windows(&broker)
        } else if self.macos() {
            match self.login_macos(&broker)? {
                Ok(()) => Ok(()),
                Err(error) => {
                    self.record("login", "failed", json!({"error": error}));
                    Ok(())
                }
            }
        } else {
            self.login_linux(&broker)
        }
    }

    /// The inner error fails the stage.
    fn login_macos(&mut self, broker: &Found) -> Result<Result<(), String>, End> {
        let path = self.system.home.join("Library/LaunchAgents").join(format!("{AGENT_LABEL}.plist"));
        let plist = text_of(&path);
        let domain = format!("gui/{}", self.system.uid);
        let environment: Vec<_> = ["XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"]
            .iter()
            .filter_map(|name| Some(((*name).to_owned(), self.variable(name)?.to_owned())))
            .collect();
        let mut argv = self.serve_command(true);
        if let Some(value) = self.system.environment.get("AKDBX_LOCK_TIMEOUT") {
            let seconds = match args::int(value.as_ref()) {
                Ok(args::Value::Int(seconds)) => {
                    crate::vault_lock::timeout_seconds(seconds).map_err(str::to_owned)
                }
                _ => Err(format!("invalid literal for int() with base 10: {}", args::repr(value))),
            };
            match seconds {
                Ok(seconds) => argv.extend(["--lock-timeout".to_owned(), seconds.to_string()]),
                Err(error) => return Ok(Err(error)),
            }
        }
        let data = match self.system.parts.agent_configuration(&argv, &environment) {
            Ok(data) => data,
            Err(error) => return Ok(Err(error)),
        };
        let previous = match self.system.parts.agent_read(&path) {
            Ok(previous) => previous,
            Err(error) => {
                self.record("login", "failed", json!({"plist": plist, "error": error}));
                return Ok(Ok(()));
            }
        };
        let job = format!("{domain}/{AGENT_LABEL}");
        let loaded = match self.run(&words(&[LAUNCHCTL, "print", &job]), Limits::seconds(10)) {
            Ok(loaded) => loaded,
            Err(error) => return Ok(Err(error.to_string())),
        };
        let is_loaded = loaded.status == 0;
        let named = format!("path = {plist}");
        if is_loaded
            && (previous.is_none() || !loaded.stdout.lines().any(|line| crate::text::strip(line) == named))
        {
            self.record("login", "failed", json!({"error": "another LaunchAgent uses this label"}));
            return Ok(Ok(()));
        }
        if previous.as_deref() != Some(&data) {
            let what = format!("write the login LaunchAgent {plist}");
            let show = lines(&String::from_utf8_lossy(&data));
            let install =
                |setup: &mut Self| setup.system.parts.agent_install(&path, &data, previous.as_deref());
            let applied = self.change(("login", &what), &show, true, Some("start_at_login"), install)?;
            if applied != Applied::Yes {
                self.record("login", self.outcome(applied), json!({"plist": plist}));
                return Ok(Ok(()));
            }
        }
        if is_loaded || !broker.is_stopped() {
            self.say(
                "The job is loaded or a broker may already run. Saved changes take effect at next login.",
            );
        } else {
            let command = words(&[LAUNCHCTL, "bootstrap", &domain, &plist]);
            let what = "load the LaunchAgent in the current login session";
            let applied = self.change(
                ("login", what),
                &[shell::command(&command, false)],
                true,
                None,
                |setup: &mut Self| setup.checked(&command).map(drop),
            )?;
            if applied != Applied::Yes {
                self.record("login", self.outcome(applied), json!({"plist": plist}));
                return Ok(Ok(()));
            }
            self.started_service = true;
        }
        self.finish_login(json!({"plist": plist}));
        Ok(Ok(()))
    }

    /// The service is in place.
    fn finish_login(&mut self, details: Value) {
        self.service_ready = true;
        let state = if self.is_changed("login") { "changed" } else { "done" };
        self.record("login", state, details);
    }

    fn login_linux(&mut self, broker: &Found) -> Result<(), End> {
        let path = self.unit_path();
        let unit = text_of(&path);
        let details = || json!({"unit": text_of(&path)});
        let graphical = self.variable("WAYLAND_DISPLAY").is_some()
            || self.variable("XDG_SESSION_TYPE") == Some("wayland");
        // The socket names of Wayland and XWayland can change at each login. A graphical user unit inherits the
        // session that the desktop imports.
        let display: Vec<_> = ["DISPLAY", "XAUTHORITY"]
            .into_iter()
            .filter(|_| !graphical)
            .filter_map(|name| Some((name, self.variable(name)?)))
            .collect();
        let serve = self.serve_command(true);
        let text = match unit_text(&serve, &display, graphical) {
            Ok(text) => text,
            Err(error) => {
                self.record("login", "failed", json!({"error": error}));
                return Ok(());
            }
        };
        let systemctl = self.tools.get("systemctl").and_then(Value::as_str).map(str::to_owned);
        let current = read_own_file(&path);
        if current == OwnFile::Foreign {
            self.say(&format!("{unit} exists and was not written by akdbx setup. Setup never replaces it."));
            let serve = shell::command(&serve, false);
            self.step(&format!("Move {unit} away or start the broker your own way: {serve}"), "login");
            let error = "a unit that setup did not write exists";
            self.record("login", "failed", json!({"unit": unit, "error": error}));
            return Ok(());
        }
        if current != OwnFile::Ours(text.clone()) {
            let what = format!("write the systemd user unit {unit}");
            let write = |_: &mut Self| write_unit(&path, &text);
            let applied =
                self.change(("login", &what), &lines(&text), true, Some("start_at_login"), write)?;
            if applied != Applied::Yes {
                self.record("login", self.outcome(applied), details());
                return Ok(());
            }
            if let Some(systemctl) = &systemctl
                && let Err(error) =
                    self.run(&words(&[systemctl, "--user", "daemon-reload"]), Limits::seconds(30))
            {
                self.note("login", "errors", &error.to_string());
            }
        }
        let Some(systemctl) = systemctl else {
            let serve = shell::command(&serve, false);
            self.step(
                &format!(
                    "This system has no systemctl: start the broker at login with your desktop session, using {serve}"
                ),
                "login",
            );
            self.record("login", "todo", details());
            return Ok(());
        };
        let enabled = self
            .run(&words(&[&systemctl, "--user", "is-enabled", SERVICE_NAME]), Limits::seconds(30))
            .is_ok_and(|result| crate::text::strip(&result.stdout) == "enabled");
        let old_target = if graphical { "default.target" } else { "graphical-session.target" };
        let old_link = path.with_file_name(format!("{old_target}.wants")).join(SERVICE_NAME);
        if !enabled || old_link.is_symlink() {
            let verb = if enabled { "reenable" } else { "enable" };
            let applied = self.change(
                ("login", &format!("{verb} {SERVICE_NAME} so it starts at login")),
                &[format!("{systemctl} --user {verb} {SERVICE_NAME}")],
                true,
                Some("start_at_login"),
                |setup| setup.checked(&words(&[&systemctl, "--user", verb, SERVICE_NAME])).map(drop),
            )?;
            if applied != Applied::Yes {
                self.record("login", self.outcome(applied), details());
                return Ok(());
            }
        }
        if graphical {
            self.say(
                "Wayland login needs the desktop to import its environment into systemd and start \
                 graphical-session.target. For standalone Hyprland, see the login hook at \
                 https://docs.akdbx.org/unlock/#private-unlock-page.",
            );
        }
        if broker.is_stopped() {
            let commands = self.start_commands(&systemctl, graphical);
            let show: Vec<_> = commands.iter().map(|argv| shell::command(argv, false)).collect();
            let applied = self.change(
                ("login", &format!("start {SERVICE_NAME} now (no broker runs yet)")),
                &show,
                true,
                None,
                |setup| commands.iter().try_for_each(|argv| setup.checked(argv).map(drop)),
            )?;
            self.started_service = applied == Applied::Yes;
            if applied == Applied::Failed {
                self.record("login", "failed", details());
                return Ok(());
            }
        } else {
            self.say(
                "A broker already runs (or its check failed): setup does not start a second one. The service starts \
                 at the next login.",
            );
        }
        self.finish_login(details());
        Ok(())
    }

    fn start_commands(&self, systemctl: &str, graphical: bool) -> Vec<Vec<String>> {
        const SESSION: [&str; 6] = [
            "DISPLAY",
            "XAUTHORITY",
            "WAYLAND_DISPLAY",
            "XDG_CURRENT_DESKTOP",
            "HYPRLAND_INSTANCE_SIGNATURE",
            "XDG_SESSION_TYPE",
        ];
        let mut commands = Vec::new();
        if graphical {
            let (present, absent): (Vec<_>, Vec<_>) =
                SESSION.into_iter().partition(|name| self.variable(name).is_some());
            if !absent.is_empty() {
                commands.push(words(&[&[systemctl, "--user", "unset-environment"], &absent[..]].concat()));
            }
            commands.push(words(&[&[systemctl, "--user", "import-environment"], &present[..]].concat()));
        }
        commands.push(words(&[systemctl, "--user", "start", SERVICE_NAME]));
        commands
    }

    pub(super) fn login_windows(&mut self, broker: &Found) -> Result<(), End> {
        let mut argv = self.serve_command(true);
        let command = argv.remove(0);
        // The task scheduler would show a console window for as long as the broker runs.
        argv.insert(0, BACKGROUND.to_owned());
        let arguments = shell::windows_arguments(&argv);
        let user = self.system.parts.windows_user().unwrap_or_else(|| {
            let user = self.variable("USERNAME").unwrap_or_default();
            self.variable("USERDOMAIN").map_or_else(|| user.to_owned(), |domain| format!("{domain}\\{user}"))
        });
        let xml = task_xml(&command, &arguments, &user);
        let path = self.task_path();
        let file = text_of(&path);
        let schtasks = (self.system.which)("schtasks").unwrap_or_else(|| "schtasks".to_owned());
        let query = words(&[&schtasks, "/Query", "/TN", TASK_NAME, "/XML"]);
        let query = match self.run(&query, Limits::seconds(30)) {
            Ok(query) => query,
            Err(error) => {
                self.record("login", "failed", json!({"task": TASK_NAME, "error": error.to_string()}));
                return Ok(());
            }
        };
        let exists = query.status == 0;
        if exists {
            let (ours, old_command, old_arguments) = task_action(&query.stdout);
            if !ours {
                self.say(&format!(
                    "A task named {TASK_NAME} exists and was not made by akdbx setup. Setup never replaces it."
                ));
                let error = "a task that setup did not make exists";
                self.record("login", "failed", json!({"task": TASK_NAME, "error": error}));
                return Ok(());
            }
            if (old_command, old_arguments) == (Some(command), Some(arguments)) {
                self.say(&format!("The logon task {TASK_NAME} is already set up."));
                self.service_ready = true;
                self.start_task(&schtasks, broker)?;
                let state = if self.started_service { "changed" } else { "done" };
                self.record("login", state, json!({"task": TASK_NAME}));
                return Ok(());
            }
        }
        let mut create = words(&[&schtasks, "/Create", "/TN", TASK_NAME, "/XML", &file]);
        if exists {
            create.push("/F".to_owned());
        }
        let mut show = lines(&xml);
        show.push(shell::command(&create, true));
        let verb = if exists { "replace" } else { "create" };
        let what = format!("{verb} the logon task {TASK_NAME} for this user (no elevation), from {file}");
        let applied = self.change(("login", &what), &show, true, Some("start_at_login"), |setup| {
            setup.system.parts.private_folder(path.parent().unwrap_or(&path))?;
            // The task scheduler reads UTF-16 with a byte order mark.
            let data: Vec<u8> =
                "\u{feff}".encode_utf16().chain(xml.encode_utf16()).flat_map(u16::to_le_bytes).collect();
            setup.system.parts.replace_private(&path, &data)?;
            setup.checked(&create).map(drop)
        })?;
        if applied != Applied::Yes {
            self.record("login", self.outcome(applied), json!({"task": TASK_NAME}));
            return Ok(());
        }
        self.service_ready = true;
        self.start_task(&schtasks, broker)?;
        self.record("login", "changed", json!({"task": TASK_NAME, "task_file": file}));
        Ok(())
    }

    fn start_task(&mut self, schtasks: &str, broker: &Found) -> Result<(), End> {
        if !broker.is_stopped() {
            self.say("A broker already runs (or its check failed): setup does not start a second one.");
            return Ok(());
        }
        let argv = words(&[schtasks, "/Run", "/TN", TASK_NAME]);
        let applied = self.change(
            ("login", &format!("start the task {TASK_NAME} now (no broker runs yet)")),
            &[shell::command(&argv, true)],
            true,
            None,
            |setup| setup.checked(&argv).map(drop),
        )?;
        self.started_service = applied == Applied::Yes;
        Ok(())
    }
}
