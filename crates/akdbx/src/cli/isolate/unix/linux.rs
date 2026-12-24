//! Linux: the system account, the systemd units and the user's own broker service.

use super::chain::{FOLDER, exists, make_folders, read_text};
use super::steps::remove_file;
use super::*;
use rustix::fs::{CWD, Mode};
use std::collections::HashMap;
use std::os::fd::AsFd;

const USER_UNIT: &str = "akdbx.service";
/// Tells the broker that its unit keeps descriptors for the next broker.
const RESTART_HANDOFF: &str = "AKDBX_RESTART_HANDOFF";
/// The restart hand-off needs `BARRIER=1` (systemd 246), with named stores and `FDSTOREREMOVE` (older).
const HANDOFF_SYSTEMD: u32 = 246;
/// Half-second checks that the user's own broker keeps running after `--undo` starts it.
pub(super) const START_CHECKS: u32 = 6;

fn properties(text: &str) -> HashMap<&str, &str> {
    text.lines().filter_map(|line| line.split_once('=')).collect()
}

/// Whether the words of a process are those of `akdbx serve`.
pub(super) fn is_broker<S: AsRef<str>>(words: &[S]) -> bool {
    let head = words.iter().map(AsRef::as_ref).take_while(|word| *word != "serve");
    let found = head.filter(|word| *word == "akdbx.cli" || word.rsplit('/').next() == Some("akdbx")).count();
    found > 0 && words.iter().any(|word| word.as_ref() == "serve")
}

/// A value as `systemctl show-environment` prints it: plain, `"quoted"`, or `$'quoted with escapes'`.
pub(super) fn systemd_value(text: &str) -> String {
    if let Some(inner) = text.strip_prefix('"').and_then(|text| text.strip_suffix('"')) {
        let mut value = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            value.push(if c == '\\' { chars.next().unwrap_or(c) } else { c });
        }
        return value;
    }
    let Some(inner) = text.strip_prefix("$'").and_then(|text| text.strip_suffix('\'')) else {
        return text.to_owned();
    };
    let mut value = Vec::new();
    let mut rest = inner.as_bytes();
    while let [first, after @ ..] = rest {
        let [code, tail @ ..] = after else {
            value.push(*first);
            break;
        };
        if *first != b'\\' {
            value.push(*first);
            rest = after;
            continue;
        }
        let digits = |bytes: &[u8], base: u32, most: usize| {
            let count = bytes.iter().take(most).take_while(|c| char::from(**c).is_digit(base)).count();
            let text = std::str::from_utf8(&bytes[..count]).unwrap_or_default();
            (count, u32::from_str_radix(text, base).unwrap_or(0) as u8)
        };
        rest = tail;
        match code {
            b'a' => value.push(7),
            b'b' => value.push(8),
            b'e' => value.push(27),
            b'f' => value.push(12),
            b'n' => value.push(b'\n'),
            b'r' => value.push(b'\r'),
            b't' => value.push(b'\t'),
            b'v' => value.push(11),
            b'\\' | b'\'' | b'"' => value.push(*code),
            b'x' if digits(tail, 16, 2).0 == 2 => {
                value.push(digits(tail, 16, 2).1);
                rest = &tail[2..];
            }
            b'0'..=b'7' => {
                let (count, byte) = digits(after, 8, 3);
                value.push(byte);
                rest = &after[count..];
            }
            _ => value.extend([b'\\', *code]),
        }
    }
    String::from_utf8_lossy(&value).into_owned()
}

impl Isolation<'_> {
    pub(super) fn linux_names(&self, user: User) -> Result<Names> {
        let account = format!("akdbx-{}", user.name);
        let is_name = user.name.bytes().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
        if !is_name || account.len() > 32 {
            let account = repr(&account);
            return refused(format!(
                "the account name {account} is not a valid user name (at most 32 characters)"
            ));
        }
        let paths = &self.system.paths;
        let home = paths.homes.join(&user.name);
        // Each broker account has its own install: an update for one user never changes another user's broker.
        let venv = paths.install.join(&user.name).join("venv");
        let unit_name = format!("akdbx-{}.service", user.name);
        Ok(Names {
            socket: paths.run.join(&account).join("akdbx.sock"),
            runtime: account.clone(),
            base: home.clone(),
            home,
            program: venv.join("bin").join("akdbx"),
            venv,
            unit_path: paths.units.join(&unit_name),
            unit_name,
            account,
            user,
        })
    }

    fn user_systemctl(&self, arguments: &[&str]) -> Result<Vec<String>> {
        let user = format!("{}@", self.names.user.name);
        self.command("systemctl", &[&["--user", "-M", &user], arguments].concat())
    }

    pub(super) fn service_config_home(&self) -> Result<Option<String>> {
        let result = self.run(&self.user_systemctl(&["show-environment"])?, 30)?;
        let value = result.stdout.lines().find_map(|line| line.strip_prefix("XDG_CONFIG_HOME="));
        Ok(value.filter(|_| result.status == 0).map(systemd_value))
    }

    pub(super) fn linux_preflight(&mut self) -> Result<()> {
        for name in ["systemctl", "runuser", "useradd"] {
            self.tool(name)?;
        }
        self.check_unit()?;
        self.check_files()?;
        self.plan_install()?;
        self.unit_state = self.user_unit_state()?;
        if let Err(problem) = self.service_text() {
            return refused(format!("the system unit cannot name these paths: {problem}"));
        }
        let others = self.broker_processes();
        if !others.is_empty() {
            return refused(format!(
                "{} runs a broker outside its login service (process {}): stop it first (Ctrl-C locks it), then run \
                 this again",
                self.names.user.name,
                others.join(", ")
            ));
        }
        Ok(())
    }

    /// Whether the user's own broker service exists, is enabled and runs, from their service manager.
    fn user_unit_state(&mut self) -> Result<Object> {
        let argv = ["show", USER_UNIT, "--property=LoadState,UnitFileState,ActiveState,MainPID"];
        let result = self.run(&self.user_systemctl(&argv)?, 30)?;
        let mut state = no_unit();
        if result.status == 0 {
            let values = properties(&result.stdout);
            let value = |name: &str| values.get(name).copied().unwrap_or_default();
            if matches!(values.get("LoadState"), None | Some(&"not-found")) {
                return Ok(state);
            }
            self.unit_pid = value("MainPID").parse().unwrap_or(0);
            let enabled = value("UnitFileState");
            let active = matches!(value("ActiveState"), "active" | "activating" | "reloading");
            for (key, value) in [
                ("present", true),
                ("enabled", matches!(enabled, "enabled" | "enabled-runtime")),
                ("runtime", enabled == "enabled-runtime"),
                ("active", active),
            ] {
                state.insert(key.into(), value.into());
            }
            return Ok(state);
        }
        for config in [self.config_home()?, self.names.user.home.join(".config")] {
            let path = config.join("systemd").join("user").join(USER_UNIT);
            if exists(&path) {
                let (path, user) = (path.display(), &self.names.user.name);
                return refused(format!(
                    "{path} exists, but {user}'s service manager does not answer, so their own broker cannot be \
                     stopped or started: log in as {user} (or run loginctl enable-linger {user}) and run this again"
                ));
            }
        }
        Ok(state)
    }

    /// The user's processes that run an akdbx broker (`akdbx serve`), other than their login service's.
    fn broker_processes(&self) -> Vec<String> {
        let Ok(folder) = std::fs::read_dir(&self.system.paths.proc) else { return Vec::new() };
        let mut found: Vec<u64> = folder
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .filter(|pid| *pid != self.unit_pid && self.is_user_broker(*pid) == Some(true))
            .collect();
        found.sort_unstable();
        found.iter().map(u64::to_string).collect()
    }

    fn is_user_broker(&self, pid: u64) -> Option<bool> {
        use std::io::Read;
        let folder = self.system.paths.proc.join(pid.to_string());
        // The real user ID: a broker's folder there belongs to root (it is not dumpable).
        let status = std::fs::read(folder.join("status")).ok()?;
        let status = String::from_utf8_lossy(&status);
        let uid = status.lines().find_map(|line| line.strip_prefix("Uid:")?.split_whitespace().next())?;
        if uid.parse() != Ok(self.names.user.uid) {
            return Some(false);
        }
        let mut line = Vec::new();
        std::fs::File::open(folder.join("cmdline")).ok()?.take(65536).read_to_end(&mut line).ok()?;
        let words = line.split(|byte| *byte == 0).filter(|word| !word.is_empty());
        Some(is_broker(&words.map(String::from_utf8_lossy).collect::<Vec<_>>()))
    }

    pub(super) fn is_own_unit(&self) -> Result<bool> {
        let path = &self.names.unit_path;
        let text = if path.is_file() { read_text(path)?.unwrap_or_default() } else { String::new() };
        Ok(text.starts_with(&format!("# {MARKER}:")))
    }

    pub(super) fn stop_own_service(&mut self) -> Result<()> {
        let state = self.unit_state.clone();
        if !is_yes(&state, "present") || !(is_yes(&state, "enabled") || is_yes(&state, "active")) {
            return Ok(());
        }
        let runtime: &[&str] = if is_yes(&state, "runtime") { &["--runtime"] } else { &[] };
        let argv = [&["disable", "--now"], runtime, &[USER_UNIT]].concat();
        let text = format!("stop and disable {}'s own broker ({USER_UNIT})", self.names.user.name);
        self.change(text, |this| this.checked(&this.user_systemctl(&argv)?, 60))?;
        Ok(())
    }

    pub(super) fn ensure_linux_account(&mut self, exists: bool) -> Result<()> {
        let account = self.names.account.clone();
        let home = self.names.home.clone();
        if !exists {
            let text = format!("create the system account {account} (home {})", home.display());
            self.change(text, |this| {
                let comment = format!("akdbx broker of {}", this.names.user.name);
                let argv = [
                    "--system",
                    "--user-group",
                    "--home-dir",
                    &show(&home),
                    "--no-create-home",
                    "--shell",
                    "/usr/sbin/nologin",
                    "--comment",
                    &comment,
                    &account,
                ];
                this.checked(&this.command("useradd", &argv)?, 120)
            })?;
        }
        if !exists || !home.is_dir() {
            let text = format!("create the private home {} (mode 0700)", home.display());
            self.change(text, Self::make_home)?;
        } else if !self.dry {
            self.make_home()?;
        }
        Ok(())
    }

    fn make_home(&mut self) -> Result<()> {
        let homes = &self.system.paths.homes;
        make_folders(homes)?;
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(homes, mode).map_err(|error| Fault::at(error, homes))?;
        self.give_private_folder(&self.names.home, true)
    }

    /// Create a folder of the broker account that no other account can open.
    pub(super) fn give_private_folder(&self, path: &Path, set_mode: bool) -> Result<()> {
        let Some(account) = (self.system.user)(&self.names.account) else {
            return refused(format!("the account {} does not exist", self.names.account));
        };
        let private = Mode::from_raw_mode(0o700);
        match rustix::fs::mkdirat(CWD, path, private) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(Fault::at(error.into(), path)),
        }
        let Ok(folder) = rustix::fs::openat(CWD, path, FOLDER, Mode::empty()) else {
            return refused(format!("{} is not a folder", path.display()));
        };
        self.system.rights.give(folder.as_fd(), Some(account.uid), Some(account.gid))?;
        if set_mode {
            rustix::fs::fchmod(&folder, private)?;
        }
        Ok(())
    }

    // ----- the unit

    /// The system unit of the broker account.
    pub(super) fn unit_text(&self) -> std::result::Result<String, String> {
        let handoff = (self.system.systemd)() >= HANDOFF_SYSTEMD;
        unit_text(
            &self.names.account,
            &show(&self.names.home),
            &self.names.runtime,
            &self.serve_argv(),
            handoff,
        )
        .map_err(str::to_owned)
    }

    pub(super) fn start_unit(&mut self, restart: bool) -> Result<()> {
        let verb = if restart { "restart" } else { "start" };
        let unit = self.names.unit_name.clone();
        self.change(format!("enable and {verb} {unit}"), |this| {
            for argv in [&["daemon-reload"][..], &["enable", &unit], &[verb, &unit]] {
                this.checked(&this.command("systemctl", argv)?, 60)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    pub(super) fn stop_unit(&mut self) -> Result<()> {
        if exists(&self.names.unit_path) {
            self.checked(&self.command("systemctl", &["stop", &self.names.unit_name])?, 60)?;
        }
        Ok(())
    }

    pub(super) fn remove_unit(&mut self) -> Result<()> {
        self.tool("systemctl")?;
        if !exists(&self.names.unit_path) {
            return Ok(());
        }
        self.check_unit()?;
        let unit = self.names.unit_name.clone();
        self.change(format!("stop, disable and remove {unit}"), |this| {
            this.checked(&this.command("systemctl", &["disable", "--now", &unit])?, 60)?;
            remove_file(&this.names.unit_path)?;
            this.checked(&this.command("systemctl", &["daemon-reload"])?, 60)
        })?;
        Ok(())
    }

    // ----- undo

    /// Enable and start the user's own broker again as it was before the first run.
    pub(super) fn restore_own_service(&mut self, state: &Object) -> Result<()> {
        let user = self.names.user.name.clone();
        if is_yes(state, "enabled") {
            let runtime: &[&str] = if is_yes(state, "runtime") { &["--runtime"] } else { &[] };
            let argv = [&["enable"], runtime, &[USER_UNIT]].concat();
            self.change(format!("enable {user}'s own broker ({USER_UNIT})"), |this| {
                this.checked(&this.user_systemctl(&argv)?, 60)
            })?;
        }
        if is_yes(state, "active") {
            self.change(format!("start {user}'s own broker ({USER_UNIT})"), |this| {
                this.checked(&this.user_systemctl(&["start", USER_UNIT])?, 60)?;
                if this.user_service_runs()? {
                    return Ok(());
                }
                refused(format!(
                    "{user}'s own broker did not keep running after its start; as {user}, see journalctl --user -u \
                     {USER_UNIT}, fix it, and run --undo again"
                ))
            })?;
        }
        Ok(())
    }

    /// The user's own broker service still runs a moment after its start (a simple service can fail late).
    fn user_service_runs(&self) -> Result<bool> {
        for _ in 0..START_CHECKS {
            (self.system.sleep)(HALF_SECOND);
            let argv = self.user_systemctl(&["show", USER_UNIT, "--property=ActiveState,SubState"])?;
            let result = self.run(&argv, 30)?;
            let values = properties(&result.stdout);
            let is = |name: &str, wanted: &str| values.get(name) == Some(&wanted);
            if result.status != 0 || !is("ActiveState", "active") || !is("SubState", "running") {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// The system unit of a broker account. `handoff`: name the descriptor store for the restart hand-off.
pub(super) fn unit_text(
    account: &str,
    home: &str,
    runtime: &str,
    argv: &[String],
    handoff: bool,
) -> std::result::Result<String, &'static str> {
    let mut lines = vec![
        format!(
            "# {MARKER}: written by sudo akdbx isolate. Run it again to change it, or with --undo to remove it."
        ),
        "[Unit]".into(),
        format!("Description=akdbx broker in its own account ({account})"),
        "Wants=network-online.target".into(),
        "After=network-online.target".into(),
        String::new(),
        "[Service]".into(),
        "Type=simple".into(),
        format!("User={account}"),
        format!("Group={account}"),
        shell::systemd_environment("HOME", home)?,
        shell::systemd_environment("LANG", "C.UTF-8")?,
        format!("RuntimeDirectory={runtime}"),
        "RuntimeDirectoryMode=0711".into(),
        "UMask=0077".into(),
        "NoNewPrivileges=yes".into(),
    ];
    // A restart keeps the open vault and the paired browsers: the old broker gives them to the next one through
    // systemd's descriptor store, which only PID 1 and this account reach. A stop, a failed unit and a reboot drop the
    // store. FDSTORE is set from systemd 254; the marker names the same unit for an older systemd. An older systemd
    // ignores FileDescriptorStorePreserve= (its store already lasts through a restart only).
    if handoff {
        lines.push(shell::systemd_environment(RESTART_HANDOFF, "1")?);
    }
    let end = [
        "NotifyAccess=main",
        "FileDescriptorStoreMax=1",
        "FileDescriptorStorePreserve=restart",
        // SIGTERM goes to the broker only: its lock watch (gdbus) must outlive the hand-off, and the broker counts a
        // watch that ends as a lock. systemd stops the helpers once the broker has exited.
        "KillMode=mixed",
        &format!("ExecStart={}", shell::systemd_exec(argv)?),
        // Exit status 2 is a refusal (for example untrusted files): restarting would only repeat it.
        "Restart=on-failure",
        "RestartSec=10",
        "RestartPreventExitStatus=2",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ]
    .join("\n");
    Ok(format!("{}\n{end}", lines.join("\n")))
}
