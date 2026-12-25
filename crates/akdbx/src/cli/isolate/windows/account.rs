//! The steps of a run: the account, the programs, its relay registration and the service.

use super::host::{NewService, State};
use super::plan::error_of;
use super::*;
use crate::cli::isolate::wheel::{PROGRAMS, Platform};
use crate::cli::isolate::{PLACE_KEEP, account, is_given, is_yes, parsed, text};
use crate::cli::process::{Finished, last};
use crate::cli::shell::windows_arguments;
use crate::random;
use crate::text::strip;
use crate::windows::names::SERVICE_COMMAND;

/// The service's own limit for its start is longer. A start with the relay normally takes seconds.
const START_TIMEOUT: Duration = Duration::from_secs(150);
/// Half-second checks that the pipes of the user's broker are gone.
const TASK_STOP_CHECKS: usize = 20;
const LOG_LIMIT: usize = 1 << 20;

impl Isolation<'_> {
    pub(super) fn execute(&mut self) -> Result<Value> {
        self.resolve()?;
        self.settings()?;
        self.preflight()?;
        if self.transition && !self.fresh {
            let previous = self.previous.clone().unwrap_or_default();
            let text = format!(
                "stop {} and give {} back as it was (the vault, key file or vault place changes)",
                self.names.account,
                text(&previous, "vault").unwrap_or_default()
            );
            self.change(text, |this| this.release(&previous))?;
        }
        self.begin_record()?;
        let result = self.place();
        self.save_record()?;
        result?;
        let state = self.host.service(&self.names.account)?.map(|service| service.state);
        if self.restart_pending || state != Some(State::Running) {
            let verb = if self.restart_pending { "restart" } else { "start" };
            self.change(format!("{verb} the service {}", self.names.account), |this| this.start())?;
        }
        let first = !self.completed;
        // The route note compares with the routes of the last service that started, not with a failed run's.
        let routes = self.routes();
        let routes_changed = self.applied_routes != routes;
        let mut remind = self.remind_access;
        let mut status = Value::Null;
        if !self.dry {
            self.restart_pending = false;
            self.follow_relay_origin()?;
            status = self.check_from_user();
            // The reminder counts from the state before this run ended.
            remind = std::mem::take(&mut self.remind_access);
            self.completed = true;
            self.applied_routes = routes;
            self.save_record()?;
        }
        self.next_steps(first, routes_changed, remind);
        let agent = self.set.ssh_agent && !self.agent_failed;
        let served = self.served_vault.as_ref().map_or("None", WinPath::as_str);
        Ok(json!({
            "ok": true, "dry_run": self.dry, "user": self.names.user, "account": self.names.account,
            "service": self.names.account, "pipe": self.names.pipe, "vault": self.set.vault.as_str(),
            "vault_place": self.set.place, "served_vault": served, "access": "relay", "origin": self.origin,
            "ssh_auth_sock": if agent { self.set.agent_pipe.as_str().into() } else { Value::Null },
            "status": status, "changes": self.changes, "notes": self.notes, "next": self.next,
        }))
    }

    /// Move the broker into its account, up to the service and the trust file. Each change is listed when it is needed:
    /// a run with nothing new lists none.
    fn place(&mut self) -> Result<()> {
        self.stop_own_broker()?;
        self.ensure_account()?;
        self.install()?;
        let is_move = self.set.place != PLACE_KEEP;
        if !is_move {
            self.keep_in_place()?;
        }
        let account = self.names.account.clone();
        let registration = format!("enable the relay registration of {account}");
        if self.dry {
            if is_move {
                self.move_vault()?;
            }
            if !self.keeps_relay() {
                self.planned(registration);
            }
            if self.origin.is_some() {
                self.note(
                    "a dry run cannot ask the broker account whether the relay moved it to a new port; a run writes \
                     the new address to the trust file then"
                        .to_owned(),
                );
            }
            self.origin.get_or_insert_with(|| "https://NEW-NAME.<relay>".to_owned());
        } else {
            let (origin, changed) = self.relay_origin()?;
            if changed || self.origin.as_ref() != Some(&origin) {
                self.planned(registration);
            }
            self.origin = Some(origin);
            if is_move {
                // After the first command of the account, which makes its profile.
                self.move_vault()?;
            }
            self.check_location()?;
        }
        self.write_sinks()?;
        self.write_service()?;
        self.write_trust()
    }

    fn stop_own_broker(&mut self) -> Result<()> {
        let state = self.task_now;
        if !state.present || !(state.enabled || state.running) {
            return Ok(());
        }
        let user = &self.names.user;
        self.change(format!("stop and disable {user}'s own broker (the logon task {TASK_NAME})"), |this| {
            if state.enabled {
                this.host.enable_task(TASK_NAME, false)?;
            }
            if state.running {
                this.host.stop_task(TASK_NAME)?;
            }
            for _ in 0..TASK_STOP_CHECKS {
                if this.user_pipes().is_empty() {
                    return Ok(());
                }
                this.host.sleep(HALF_SECOND);
            }
            refused(format!(
                "{} still runs a broker ({}) after its logon task stopped: stop it (Ctrl-C locks it), then run this \
                 again",
                this.names.user,
                this.user_pipes().join(", ")
            ))
        })
    }

    fn ensure_account(&mut self) -> Result<()> {
        let (host, name) = (self.host, self.names.account.clone());
        // New for each run, and written nowhere: only the service and the commands of this run use it.
        self.password = Zeroizing::new(format!("Aa1!{}", *Zeroizing::new(random::url_safe(32))));
        if host.account(&name)?.is_none() {
            let comment =
                format!("akdbx broker of {} ({}, {ACCOUNT_MARKER})", self.names.user, self.names.user_sid);
            let text = format!(
                "create the local account {name} (a random password that is not kept; it is hidden from the sign-in \
                 screen)"
            );
            self.change(text, |this| host.create_account(&this.names.account, &this.password, &comment))?;
        } else if !self.dry {
            host.set_password(&name, &self.password)?;
            if host.service(&name)?.is_some() {
                host.set_service_password(&name, &format!(r".\{name}"), &self.password)?;
            }
        }
        self.account_sid = host.lookup(&name).map(|found| found.sid);
        if self.dry {
            return Ok(());
        }
        let Some(sid) = self.account_sid.clone() else {
            return refused(format!("the account {name} does not exist"));
        };
        self.save_record()?;
        host.grant_service_logon(&sid)?;
        host.hide_account(&name)
    }

    // ----- the programs

    pub(super) fn program(&self) -> String {
        self.names.lib().join(&Platform::Windows.file_name(PROGRAMS[0])).to_string()
    }

    fn install(&mut self) -> Result<()> {
        if !self.install_needed {
            return Ok(());
        }
        let source = match self.option_path("wheel")? {
            Some(path) => path.to_string(),
            None => format!("the {} release wheel (checked against SHA256SUMS)", crate::VERSION),
        };
        self.restart_pending = true;
        // A stop after the install must still restart the broker at the next run.
        self.save_record()?;
        let text = format!("install akdbx for {} in {} from {source}", self.names.account, self.names.lib());
        self.change(text, Self::replace_programs)
    }

    /// Put the programs into a new folder and give it the name of the earlier one, whatever that holds. The files take
    /// the entries of the install folder: the broker account (one of Users) can read them, administrators change them.
    fn replace_programs(&mut self) -> Result<()> {
        let (host, lib) = (self.host, self.names.lib());
        let Some(wheel) = &self.wheel else { return refused("there is no wheel to install") };
        let (new, old) = (lib.with_name("lib.new"), lib.with_name("lib.old"));
        host.remove_tree(&new);
        if host.exists(&new) {
            return refused(format!(
                "{new} is left from an earlier run and cannot be removed: remove it, then run this again"
            ));
        }
        host.create_folders(&new)?;
        let names = PROGRAMS.map(|name| Platform::Windows.file_name(name));
        for (name, data) in names.iter().zip(&wheel.programs) {
            host.create_file(&new.join(name), data)?;
        }
        let service = host.service(&self.names.account)?;
        if service.is_some_and(|service| service.state != State::Stopped) {
            host.stop_service(&self.names.account)?;
        }
        host.remove_tree(&old);
        if host.exists(&lib) {
            host.rename(&lib, &old)?;
        }
        host.rename(&new, &lib)?;
        host.remove_tree(&old);
        for path in std::iter::once(lib.clone()).chain(names.iter().map(|name| lib.join(name))) {
            if let Some(problem) = host.machine_problem(&path)? {
                return refused(format!(
                    "{problem}: the install must be in folders that only administrators can change"
                ));
            }
        }
        self.set.installed_with = Value::Null;
        Ok(())
    }

    // ----- the commands of the broker account

    fn as_account(&self, arguments: &[&str], seconds: u64) -> Result<Finished> {
        let mut argv = vec![self.program()];
        argv.extend(arguments.iter().map(|word| (*word).to_owned()));
        self.host.run_as(&self.names.account, &self.password, &argv, seconds)
    }

    /// Enable the relay of the broker account. Give its origin, and whether the registration changed.
    fn relay_origin(&mut self) -> Result<(String, bool)> {
        if self.set.relay_url.is_none() && self.set.asked_relay.is_some() && self.origin.is_none() {
            // The relay saves a first registration before its certificate: a retry without --relay-url resumes there.
            // A registration that is there refuses another host, so a refused change keeps the relay of the record.
            self.set.relay_url.clone_from(&self.set.asked_relay);
            self.save_record()?;
        }
        let mut arguments = vec!["--socket", &self.names.pipe, "relay", "enable"];
        if let Some(relay) = &self.set.asked_relay {
            arguments.extend(["--relay", relay]);
        }
        let result = self.as_account(&arguments, 600)?;
        let value = parsed(&result.stdout);
        let origin = text(&value, "origin").filter(|origin| origin.starts_with("https://"));
        let Some(origin) = origin.filter(|_| result.status == 0 && is_yes(&value, "ok")) else {
            let end = match last(strip(&result.stderr), 2000) {
                "" => "no answer",
                text => text,
            };
            let error = error_of(&value).unwrap_or_else(|| end.to_owned());
            return refused(format!("the broker account could not enable its relay: {error}"));
        };
        let changed = value.get("changed").is_none_or(is_given);
        if changed {
            self.restart_pending = true;
        }
        self.set.relay_url.clone_from(&self.set.asked_relay);
        Ok((origin.to_owned(), changed))
    }

    /// Take the relay origin that the broker account saved: a broker moves to the relay's new port at its start.
    fn follow_relay_origin(&mut self) -> Result<()> {
        let result = self.as_account(&[account::COMMAND, account::RELAY_ORIGIN], 60)?;
        let origin = if result.status == 0 { strip(&result.stdout) } else { "" };
        if !origin.starts_with("https://") || self.origin.as_deref() == Some(origin) {
            return Ok(());
        }
        self.origin = Some(origin.to_owned());
        self.write_trust()?;
        self.save_record()
    }

    /// Refuse when the broker account could not open the vault, and note when it could not save it. The account looks
    /// only at metadata.
    fn check_location(&mut self) -> Result<()> {
        let vault = self.served_vault.as_ref().map_or("None", WinPath::as_str);
        let mut arguments = vec![account::COMMAND, account::LOCATION, vault, &self.names.user_sid];
        arguments.extend(self.served_key.as_ref().map(WinPath::as_str));
        let result = self.as_account(&arguments, 60)?;
        if result.status != 0 {
            let problem = strip(&result.stderr).lines().last().unwrap_or("no answer");
            return refused(format!("the broker account cannot open the vault or its key file: {problem}"));
        }
        let problem = strip(&result.stdout);
        if !problem.is_empty() {
            self.note(format!("the broker can open the vault but not save it: {problem}"));
        }
        Ok(())
    }

    // ----- the service

    /// The command line of the service: the installed akdbx with the broker's files, its routes and its extras.
    pub(super) fn service_argv(&self) -> Vec<String> {
        let mut argv = vec![self.program()];
        let mut add = |words: &[&str]| argv.extend(words.iter().map(|word| (*word).to_owned()));
        let vault = self.served_vault.as_ref().map_or("None", WinPath::as_str);
        add(&[SERVICE_COMMAND, "--socket", &self.names.pipe, "serve", vault]);
        add(&["--client-sid", &self.names.user_sid, "--relay"]);
        add(&["--default-fill-route", self.set.default_route]);
        if let Some(profile) = &self.set.cdp_profile {
            // Only a path for the capabilities: the broker account never opens it.
            let profile = profile.as_str();
            add(&["--password-browser-profile", profile, "--card-browser-profile", profile]);
        }
        if let Some(key) = &self.served_key {
            add(&["--keyfile", key.as_str()]);
        }
        if self.set.ssh_agent {
            add(&["--ssh-agent"]);
            if self.set.agent_pipe != format!("{}{AGENT_SUFFIX}", self.names.pipe) {
                add(&["--ssh-agent-socket", &self.set.agent_pipe]);
            }
        }
        if self.sinks.is_some() {
            add(&["--secret-sinks", self.names.sinks(&self.names.account).as_str()]);
        }
        argv
    }

    fn write_service(&mut self) -> Result<()> {
        let command = windows_arguments(&self.service_argv());
        let current = self.host.service(&self.names.account)?;
        let is_same = |service: &host::Service| {
            service.command == command && service.description.contains(SERVICE_MARKER)
        };
        if current.as_ref().is_some_and(is_same) {
            return Ok(());
        }
        self.restart_pending = true;
        self.service_command = Some(command.clone());
        self.save_record()?;
        let verb = if current.is_some() { "change" } else { "create" };
        let name = &self.names.account;
        let text =
            format!("{verb} the Windows service {name} (it runs as {name} and starts with the computer)");
        self.change(text, |this| {
            let Names { user, account, .. } = &this.names;
            this.host.write_service(&NewService {
                name: account,
                display: &format!("akdbx broker of {user}"),
                description: &format!(
                    "akdbx broker of {user}, {SERVICE_MARKER} Run akdbx isolate again to change it, or with --undo to \
                     remove it."
                ),
                command: &command,
                account: &format!(r".\{account}"),
                password: &this.password,
            })
        })
    }

    /// The last lines that the service wrote, or an empty text.
    fn service_log(&self) -> String {
        let profile = self.account_sid.as_deref().and_then(|sid| self.host.profile(sid));
        let Some(profile) = profile else { return String::new() };
        let path =
            ["AppData", "Local", "akdbx", "service.log"].iter().fold(profile, |path, name| path.join(name));
        let Ok(data) = self.host.read_private(&path, LOG_LIMIT) else { return String::new() };
        let text = String::from_utf8_lossy(&data);
        let lines: Vec<&str> = strip(&text).lines().collect();
        lines[lines.len().saturating_sub(5)..].join(" | ")
    }

    fn start(&mut self) -> Result<()> {
        let (host, name) = (self.host, &self.names.account);
        let mut state = host.service_state(name)?;
        if state != State::Stopped && self.restart_pending {
            host.stop_service(name)?;
            state = State::Stopped;
        }
        if state == State::Stopped {
            host.start_service(name)?;
        }
        let until = host.clock() + START_TIMEOUT;
        loop {
            match host.service_state(name)? {
                // The service reports this once the pipe of the broker answers.
                State::Running => return Ok(()),
                State::Stopped => {
                    let log = match self.service_log() {
                        log if log.is_empty() => log,
                        log => format!(": {log}"),
                    };
                    return refused(format!(
                        r"the service {name} stopped{log} (see {name}'s %LOCALAPPDATA%\akdbx\service.log)"
                    ));
                }
                State::Changing if host.clock() > until => {
                    let seconds = START_TIMEOUT.as_secs();
                    return refused(format!("the service {name} did not start within {seconds} seconds"));
                }
                State::Changing => host.sleep(HALF_SECOND),
            }
        }
    }

    /// The answer of the broker on its pipe, when this administrator is the desktop user. The service runs already, so
    /// no answer is only a note.
    fn check_from_user(&mut self) -> Value {
        let sid = self.account_sid.clone().unwrap_or_default();
        let status = match self.host.ping(&self.names.user_sid, &self.names.pipe, &sid) {
            Ok(status) => status.unwrap_or_default(),
            Err(fault) => {
                self.note(format!("the broker runs, but this check could not reach it ({})", fault.text()));
                Value::Null
            }
        };
        if self.set.ssh_agent && status.is_object() && status["ssh_agent"] != true {
            self.agent_failed = true;
            let (name, pipe) = (&self.names.account, &self.set.agent_pipe);
            self.note(format!(
                "the broker runs without its SSH agent: another program may hold {pipe} (see {name}'s \
                 %LOCALAPPDATA%\\akdbx\\service.log). Close it, then restart the service (Restart-Service -Name \
                 {name})."
            ));
        }
        status
    }

    /// The CDP profile and the default route as the installed broker uses them.
    pub(super) fn routes(&self) -> Value {
        if self.is_without_cdp() {
            return json!([null, "extension"]);
        }
        json!([self.set.cdp_profile.as_ref().map(WinPath::as_str), self.set.default_route])
    }
}
