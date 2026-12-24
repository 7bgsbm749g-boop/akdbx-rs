//! The steps of a run and of its undo, in their order.

use super::chain::{exists, indented, read_text, write_root_file};
use super::*;
use std::time::Instant;

const START_TIMEOUT: Duration = Duration::from_secs(90);

/// The browser extension trusts one broker key; a broker in another account has another key.
fn extension_pairing(who: &str) -> String {
    format!(
        "The browser extension trusts one broker key. To pair it with {who}: in its popup, click Reset broker \
         trust... and then Reset and pair again when the address stays the same, or Forget this broker... and then \
         Forget and confirm again when the address changes (see \"Reset\" and \"Forget\" in docs/private-pages.md)."
    )
}

/// Whether an akdbx version is another one or newer. An unknown version counts as this akdbx.
fn at_least(version: &str, wanted: [u64; 3]) -> bool {
    let mut parts = version.splitn(3, '.');
    let mut number = || {
        let part = parts.next()?;
        part[..part.bytes().take_while(u8::is_ascii_digit).count()].parse::<u64>().ok()
    };
    let found = [number(), number(), number()];
    let is_plain = version.split('.').take(2).all(|part| part.bytes().all(|c| c.is_ascii_digit()));
    match found {
        [Some(major), Some(minor), Some(patch)] if is_plain => [major, minor, patch] >= wanted,
        _ => true,
    }
}

fn error_end(result: &Finished, empty: &str) -> String {
    match process::last(crate::text::strip(&result.stderr), 300) {
        "" => empty.to_owned(),
        text => text.to_owned(),
    }
}

fn parsed(text: &str) -> Object {
    serde_json::from_str(text).unwrap_or_default()
}

impl Isolation<'_> {
    // ----- checks before the first change

    /// Get the programs now, before the user's broker stops.
    pub(super) fn plan_install(&mut self) -> Result<()> {
        let named = self.option_path("wheel")?;
        let complete = wheel::is_complete(&self.system, &self.names.venv)?;
        if let Some(path) = named {
            let wheel = wheel::read_file(&path, self.system.macos)?;
            self.broker_version.clone_from(&wheel.version);
            self.wheel = Some(wheel);
        } else {
            self.broker_version = crate::VERSION.to_owned();
            if complete && self.installed_version()?.as_deref() == Some(crate::VERSION) {
                return Ok(());
            }
            if !self.dry {
                self.wheel = Some(wheel::release(&self.system)?);
            }
        }
        self.install_needed = true;
        Ok(())
    }

    /// The version of the installed programs. Only root can change them, so root can run them.
    fn installed_version(&self) -> Result<Option<String>> {
        let result = self.run(&[show(&self.names.program), "--version".into()], 60)?;
        let version = crate::text::strip(&result.stdout).strip_prefix("akdbx ").map(str::to_owned);
        Ok(version.filter(|_| result.status == 0))
    }

    /// Say when this command runs from files that a user other than root can change.
    fn own_code_note(&mut self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let program = self.system.program.canonicalize();
        let program = program.map_err(|error| Fault::at(error, &self.system.program))?;
        for path in program.ancestors() {
            let info = path.metadata().map_err(|error| Fault::at(error, path))?;
            if info.uid() != 0 || info.mode() & 0o022 != 0 && info.mode() & 0o1000 == 0 {
                self.note(format!(
                    "this akdbx runs from {}, which another user than root can change; after this run, use {}",
                    program.parent().unwrap_or(&program).display(),
                    self.names.program.display()
                ));
                break;
            }
        }
        Ok(())
    }

    // ----- steps

    fn install(&mut self) -> Result<()> {
        if !self.install_needed {
            return Ok(());
        }
        let source = match self.option_path("wheel")? {
            Some(path) => show(&path),
            None => format!("the {} release wheel (checked against SHA256SUMS)", crate::VERSION),
        };
        self.restart_pending = true;
        // A stop after the install must still restart the broker at the next run.
        self.save_record()?;
        let text = format!("install akdbx in {} from {source}", self.names.venv.display());
        self.change(text, |this| match &this.wheel {
            Some(wheel) => wheel::install(&this.system, &this.names.venv, wheel),
            None => refused("there is no wheel to install"),
        })?;
        Ok(())
    }

    fn relay_origin(&mut self) -> Result<String> {
        let socket = show(&self.names.socket);
        let mut arguments = vec!["--socket", &socket, "relay", "enable"];
        if let Some(relay) = &self.set.asked_relay {
            arguments.extend(["--relay", relay]);
        }
        let result = self.run(&self.as_account(&arguments)?, 600)?;
        let value = parsed(&result.stdout);
        let origin = text(&value, "origin").filter(|origin| origin.starts_with("https://"));
        let Some(origin) = origin.filter(|_| result.status == 0 && is_yes(&value, "ok")) else {
            let error = match value.get("error").filter(|error| is_given(error)) {
                Some(Value::String(error)) => error.clone(),
                Some(error) => json::spaced(error),
                None => error_end(&result, "no answer"),
            };
            return refused(format!("the broker account could not enable its relay: {error}"));
        };
        if value.get("changed").is_none_or(is_given) {
            self.restart_pending = true;
        }
        self.set.relay_url = self.set.asked_relay.clone().into();
        Ok(origin.to_owned())
    }

    /// Take the relay origin that the broker account saved: a broker moves to the relay's new port at its start.
    fn follow_relay_origin(&mut self, uid: u32, expected: Option<&str>) -> Result<bool> {
        let result = self.run(&self.as_account(&[account::COMMAND, account::RELAY_ORIGIN])?, 60)?;
        let origin = if result.status == 0 { crate::text::strip(&result.stdout) } else { "" };
        let is_origin = origin.starts_with("https://");
        if expected.is_some_and(|expected| !is_origin || origin != expected) {
            return refused(
                "the running relay origin does not match the saved registration; run isolate again",
            );
        }
        if !is_origin || self.origin.as_deref() == Some(origin) {
            return Ok(false);
        }
        self.origin = Some(origin.to_owned());
        self.write_trust(uid)?;
        self.save_record()?;
        Ok(true)
    }

    /// The command line of the broker in its account.
    pub(super) fn serve_argv(&self) -> Vec<String> {
        let mut argv = vec![show(&self.names.program), "--socket".into(), show(&self.names.socket)];
        let mut add = |words: &[&str]| argv.extend(words.iter().map(|word| (*word).to_owned()));
        if self.set.access == "tailscale" {
            add(&["--unlock-origin", self.origin.as_deref().unwrap_or_default()]);
        }
        // Pending unlock subscriptions must outlive a restart; the runtime folder does not.
        let (profile, route) = self.routes();
        let state = show(&self.names.home.join("unlock-notifications.json"));
        add(&["serve", &show(&self.set.served_vault), "--client-uid", &self.names.user.uid.to_string()]);
        add(&["--no-print-unlock-link", "--default-fill-route", route, "--notification-state", &state]);
        if let Some(profile) = profile {
            // Only a path for the capabilities: the broker account never opens it.
            add(&["--password-browser-profile", &profile, "--card-browser-profile", &profile]);
        }
        if self.set.access == "relay" {
            add(&["--relay"]);
        }
        if let Some(key) = &self.set.served_key {
            add(&["--keyfile", &show(key)]);
        }
        if self.set.ssh_agent {
            add(&["--ssh-agent"]);
        }
        argv
    }

    fn write_unit(&mut self) -> Result<()> {
        let unit = self.service_text().map_err(|error| Fault::other("ValueError", error))?;
        self.check_unit()?;
        let path = self.names.unit_path.clone();
        if path.is_file() && read_text(&path)?.as_ref() == Some(&unit) {
            return Ok(());
        }
        self.restart_pending = true;
        self.save_record()?;
        let kind = if self.system.macos { "the LaunchDaemon" } else { "the system unit" };
        self.change(format!("write {kind} {}", path.display()), |this| {
            write_root_file(this.system.rights, &path, &unit, 0o644)
        })?;
        Ok(())
    }

    fn write_if_changed(&mut self, path: &Path, text: &str, what: &str) -> Result<()> {
        if read_text(path)?.as_deref() == Some(text) {
            return Ok(());
        }
        self.change(format!("write {what} {}", path.display()), |this| {
            write_root_file(this.system.rights, path, text, 0o644)
        })?;
        Ok(())
    }

    fn write_trust(&mut self, uid: impl Into<Value>) -> Result<()> {
        let trust = json!({"version": 1, "broker_uid": uid.into(), "socket": show(&self.names.socket),
                           "unlock_origin": self.origin});
        self.write_if_changed(&self.trust_path(), &indented(&trust), "the trust file")
    }

    /// Ask the broker for its status as the desktop user until it answers (or the start time ends).
    fn wait_and_check(&mut self, uid: u32) -> Result<Object> {
        let until = Instant::now() + START_TIMEOUT;
        let relay = self.set.access == "relay";
        let mut detail = format!("{} does not exist", self.names.socket.display());
        let status = loop {
            // Only the latest answer counts: a broker that stopped answering is not running.
            let mut restoring = None;
            if self.names.socket.exists() {
                let result = self.run(&self.as_user(&["status"])?, 60)?;
                let value = parsed(&result.stdout);
                if is_yes(&value, "ok") {
                    // A restart hand-off may still be opening the vault: wait for the final state.
                    if !is_yes(&value, "restoring") {
                        break value;
                    }
                    restoring = Some(value);
                } else {
                    let output = process::last(crate::text::strip(&result.stdout), 300);
                    detail = error_end(&result, if output.is_empty() { "no answer" } else { output });
                    if relay && self.follow_relay_origin(uid, None)? {
                        continue;
                    }
                }
            }
            if Instant::now() > until {
                if let Some(value) = restoring {
                    // The broker runs; only its restore takes longer.
                    self.note(
                        "the broker still opens the vault of the last broker; run 'akdbx status' later"
                            .into(),
                    );
                    break value;
                }
                return refused(format!(
                    "{} could not reach the isolated broker ({detail}); see {}",
                    self.names.user.name,
                    self.log_hint()
                ));
            }
            (self.system.sleep)(HALF_SECOND);
        };
        // A restored broker can answer without a private URL, so status did not necessarily check the client's
        // trusted origin. Only the broker account's saved registration can change it.
        let active = status.get("relay").and_then(Value::as_object).and_then(|relay| text(relay, "origin"));
        if let Some(active) = active.filter(|active| relay && self.origin.as_deref() != Some(active)) {
            self.follow_relay_origin(uid, Some(active))?;
        }
        if self.set.ssh_agent {
            match text(&status, "ssh_auth_sock").filter(|_| is_yes(&status, "ssh_agent")) {
                Some(socket) => self.ssh_socket = Some(socket.to_owned()),
                None => self.note(format!("the broker runs without its SSH agent; see {}", self.log_hint())),
            }
        }
        Ok(status)
    }

    /// Refuse when the broker account could not open the vault, and note when it could not save it. The account
    /// looks only at metadata.
    fn check_location(&mut self) -> Result<()> {
        let (vault, uid) = (show(&self.set.served_vault), self.names.user.uid.to_string());
        let key = self.set.served_key.as_deref().map(show);
        let mut arguments = vec![account::COMMAND, account::LOCATION, &vault, &uid];
        arguments.extend(key.as_deref());
        let result = self.run(&self.as_account(&arguments)?, 60)?;
        if result.status != 0 {
            let problem = crate::text::strip(&result.stderr).lines().last().unwrap_or("no answer").to_owned();
            return refused(format!("the broker account cannot open the vault or its key file: {problem}"));
        }
        let problem = crate::text::strip(&result.stdout);
        if !problem.is_empty() {
            self.note(format!("the broker can open the vault but not save it: {problem}"));
        }
        Ok(())
    }

    pub(super) fn execute(&mut self) -> Result<Value> {
        self.refuse_windows_options()?;
        self.resolve()?;
        self.own_code_note()?;
        self.settings()?;
        if self.system.macos { self.macos_preflight() } else { self.linux_preflight() }?;
        if self.transition && !self.fresh {
            let previous = self.previous.clone().unwrap_or_default();
            let text = format!(
                "stop {} and give {} back as it was (the vault, key file or vault place changes)",
                self.names.unit_name,
                text(&previous, "vault").unwrap_or_default()
            );
            self.change(text, |this| {
                this.stop_service()?;
                this.release_vault(&previous)
            })?;
        }
        self.begin_record()?;
        let result = self.place();
        self.save_record()?;
        let uid = result?;
        // A changed unit, install, relay registration or vault file needs a restart (the vault is then locked again);
        // so does one that an earlier run planned but did not finish.
        self.start_service(self.restart_pending)?;
        if self.system.macos {
            self.load_lock_watch()?;
        }
        let first = !self.completed;
        let (profile, route) = self.routes();
        let routes = json!([profile, route]);
        // The route note compares with the routes of the last broker that answered, not with a failed run's.
        let routes_changed = self.applied_routes != routes;
        let mut status = Value::Null;
        if let Some(uid) = uid.filter(|_| !self.dry) {
            status = self.wait_and_check(uid)?.into();
            self.restart_pending = false;
            self.completed = true;
            self.applied_routes = routes;
            self.save_record()?;
        }
        self.next_steps(first, routes_changed);
        Ok(json!({
            "ok": true, "dry_run": self.dry, "user": self.names.user.name, "account": self.names.account,
            "unit": self.names.unit_name, "socket": show(&self.names.socket),
            "vault": show(&self.set.served_vault), "vault_place": self.set.place, "access": self.set.access,
            "origin": self.origin, "status": status, "changes": self.changes, "notes": self.notes,
            "next": self.next,
        }))
    }

    /// Move the broker into its account, up to the unit and the trust file. Give the number of the account; a dry run
    /// has none before the account exists.
    fn place(&mut self) -> Result<Option<u32>> {
        self.stop_own_broker()?;
        self.ensure_account()?;
        let account = (self.system.user)(&self.names.account).map(|account| (account.uid, account.gid));
        if account.is_none() && !self.dry {
            return refused(format!("the account {} does not exist", self.names.account));
        }
        // A dry run does not use the numbers.
        let ids = account.unwrap_or_default();
        self.install()?;
        let (name, vault) = (self.names.account.clone(), self.set.vault.display().to_string());
        if self.set.place == PLACE_KEEP {
            let kind = if self.system.macos { "macOS ACL entries" } else { "POSIX ACLs" };
            let text = format!("give {name} access to {vault} in place ({kind}) and its akdbx files");
            self.change(text, |this| this.keep_vault(ids))?;
        } else if !self.moved {
            let folder = self.set.served_vault.parent().unwrap_or(&self.set.served_vault).display();
            let text = format!(
                "copy {vault} and its merge records into {folder} (your file is not used until --undo copies the \
                 vault back)"
            );
            self.change(text, |this| this.move_vault(ids))?;
        }
        if !self.snapshots.is_empty() {
            let text = format!("give {name} the snapshot folder {}", self.snapshots.join(", "));
            self.change(text, |this| this.give_snapshots(ids))?;
        }
        if self.set.access == "relay" {
            let text = format!("enable the relay registration of {name}");
            let origin = self.change(text, Self::relay_origin)?;
            self.origin = Some(origin.unwrap_or_else(|| "https://NEW-NAME.<relay>".to_owned()));
        }
        self.write_unit()?;
        if !self.dry {
            self.check_location()?;
        }
        let uid = account.map(|(uid, _)| uid);
        self.write_trust(uid)?;
        Ok(uid)
    }

    // ----- what comes next

    /// The CDP profile and the default route as the installed broker uses them: an older one (`--wheel`) takes no
    /// Chrome connection, so its pins use the extension route.
    fn routes(&self) -> (Option<String>, &str) {
        if self.is_without_cdp() {
            return (None, "extension");
        }
        (self.set.cdp_profile.as_deref().map(show), &self.set.default_route)
    }

    /// The first akdbx whose broker in its own account takes the Chrome connection on this system.
    fn cdp_version(&self) -> ([u64; 3], &'static str) {
        if self.system.macos { ([0, 93, 0], "0.93.0") } else { ([0, 77, 0], "0.77.0") }
    }

    fn is_without_cdp(&self) -> bool {
        self.set.cdp_profile.is_some() && !at_least(&self.broker_version, self.cdp_version().0)
    }

    /// The page socket of the broker, which only root reaches.
    fn unlock_socket(&self) -> String {
        let name = if self.system.macos { "u" } else { "akdbx-unlock.sock" };
        show(&self.names.socket.with_file_name(name))
    }

    /// What the administrator and the user do next. `first`: no earlier run of this record reached a broker.
    fn next_steps(&mut self, first: bool, routes_changed: bool) {
        let unlock = self.unlock_socket();
        let user = self.names.user.name.clone();
        let mut next = Vec::new();
        let port = json::spaced(&self.set.tailnet_port);
        let tailscale = self.set.access == "tailscale";
        if tailscale {
            next.push(format!(
                "Point Tailscale Serve at the broker's Unix socket: first run sudo tailscale serve status. If port \
                 {port} already shows \"unix:{unlock}\", nothing more is needed. If it serves something other than \
                 your own broker (another user's broker, another service), run this command again with another \
                 --tailnet-port instead of replacing it. Otherwise run: sudo tailscale serve --bg --https={port} \
                 \"unix:{unlock}\""
            ));
        } else {
            let earlier = self.previous.as_ref().and_then(|previous| previous.get("origin")?.as_str());
            if first || earlier != self.origin.as_deref() {
                let origin = self.origin.as_deref().unwrap_or("None");
                next.push(format!(
                    "The page now opens at {origin}. Forget the old address: it is no longer used."
                ));
            }
            // The broker moves to a new relay port at a later start of its own; the trust file names the origin.
            next.push(
                "If the unlock link later fails because the relay moved the broker to a new port, run this command \
                 again: it writes the broker's new address to the trust file."
                    .to_owned(),
            );
        }
        for port in self.tailscale_ports.iter().filter(|port| !tailscale || **port != self.set.tailnet_port) {
            let port = json::spaced(port);
            next.push(format!(
                "If sudo tailscale serve status still shows port {port} with \"unix:{unlock}\", remove that earlier \
                 route: sudo tailscale serve --https={port} off"
            ));
        }
        // A restart of a broker that already ran in its own account can keep the open vault.
        next.push(format!(
            "As {user}, run 'akdbx status'. If it shows the vault locked (and not restoring), open its unlock link \
             and unlock the vault."
        ));
        if first {
            next.push(extension_pairing("the isolated broker"));
            next.push(format!(
                "If you installed the extension's launcher with --socket, run as {user}: akdbx --socket {} extension \
                 refresh",
                self.names.socket.display()
            ));
        }
        if let Some(socket) = &self.ssh_socket {
            next.push(format!("Use SSH_AUTH_SOCK={socket} for ssh and Git."));
        }
        if self.set.place == PLACE_MOVE {
            next.push(format!(
                "Your vault now lives in {}; your old file is not used until --undo copies the vault back. Do not \
                 edit it in KeePassXC: changes there do not reach the broker.",
                self.set.served_vault.parent().unwrap_or(&self.set.served_vault).display()
            ));
        }
        if self.is_without_cdp() {
            next.push(format!(
                "The installed broker {} takes no Chrome connection with a broker in its own account, so pins use the \
                 browser extension route. Run this command of akdbx {} or newer without --wheel to install a broker \
                 with the CDP route.",
                self.broker_version,
                self.cdp_version().1
            ));
        } else if first || routes_changed {
            next.push(self.routes_note());
        }
        if first {
            next.push(
                "The broker account keeps its own SMS sources (none at its first start), not those of your own \
                 broker: add them there."
                    .to_owned(),
            );
        }
        self.next.extend(next);
        self.say_next();
    }

    fn routes_note(&self) -> String {
        let (routes, missing) = if !self.system.macos {
            (self.cdp_note(), "Window pins (X11), native field pins (AT-SPI)")
        } else if self.set.cdp_profile.is_none() && !self.set.cdp_from_flag {
            // Guided setup on macOS saves no CDP profile: only the option sets one.
            let note = "Pins use the browser extension route. To use the CDP route, run this command again with \
                        --cdp-profile DIR (a private Chrome profile folder of yours).";
            (note.to_owned(), "Native field pins")
        } else {
            (self.cdp_note(), "Native field pins")
        };
        format!(
            "{routes} {missing} and Android devices over adb are not available with a broker in its own account (the \
             Android credential provider pairs over HTTPS and is not part of this refusal)."
        )
    }

    /// Which route pins use, and the oldest command line of the user that passes the Chrome connection.
    fn cdp_note(&self) -> String {
        let Some(profile) = &self.set.cdp_profile else {
            let start = "Pins use the browser extension route:";
            let again = "To use the CDP route, run this command again with --cdp-profile DIR (a private Chrome \
                         profile folder of yours)";
            return if self.set.cdp_from_flag {
                format!("{start} --no-cdp-profile chose no CDP profile. {again}.")
            } else {
                format!(
                    "{start} akdbx setup saved no CDP profile for you. {again}, or run akdbx setup with a CDP profile \
                     and then this command."
                )
            };
        };
        let profile = profile.display();
        let route = if self.set.default_route == "cdp" {
            format!("Pins use the CDP route by default, with the Chrome of {profile}.")
        } else {
            format!(
                "Pins use the browser extension route by default. With --route cdp they use the Chrome of {profile}."
            )
        };
        format!(
            "{route} Your akdbx CLI connects to that Chrome and passes the connection to the broker, so run akdbx {} \
             or newer as you.",
            self.cdp_version().1
        )
    }

    // ----- undo

    pub(super) fn undo(&mut self) -> Result<Value> {
        self.refuse_windows_options()?;
        self.resolve()?;
        let path = self.record_path();
        let user = self.names.user.name.clone();
        let Some(mut record) = self.load_record()? else {
            return refused(format!("{user} has no isolated broker (no {})", path.display()));
        };
        self.recorded = true;
        self.remove_service()?;
        let trust = self.trust_path();
        if let Some(before) = record.get("trust_before").and_then(Value::as_str) {
            self.write_if_changed(&trust, before, "the earlier trust file")?;
        } else if exists(&trust) {
            self.change(format!("remove the trust file {}", trust.display()), |_| remove_file(&trust))?;
        }
        let vault = text(&record, "vault").unwrap_or_default();
        let what = if text(&record, "vault_place") == Some(PLACE_KEEP) {
            format!("give {vault} and its akdbx files back to {user}")
        } else if is_yes(&record, "moved") {
            let served = text(&record, "served_vault").unwrap_or_default();
            format!("copy the broker account's vault {served}, its merge records and backups back to {vault}")
        } else {
            format!("give back what the interrupted run changed for {vault}")
        };
        if !is_yes(&record, "given_back") {
            self.change(format!("{what}, and put the ACL entries back as they were"), |this| {
                this.release_vault(&record)
            })?;
            // A retry (after a failed start of the user's broker) must not copy the broker's vault over later work.
            record.insert("given_back".into(), true.into());
            if !self.dry {
                self.write_record(record.clone())?;
            }
        }
        let state = record.get("user_unit").and_then(Value::as_object).cloned().unwrap_or_else(no_unit);
        self.restore_own_broker(&state)?;
        self.change(format!("remove the record {}", path.display()), |_| remove_file(&path))?;
        self.undo_steps(&record)?;
        Ok(json!({
            "ok": true, "dry_run": self.dry, "undone": true, "user": user, "changes": self.changes,
            "notes": self.notes, "next": self.next,
        }))
    }

    fn undo_steps(&mut self, record: &Object) -> Result<()> {
        let saved = self.saved_answers()?;
        let socket = self.unlock_socket();
        let local = saved.get("local_port").filter(|port| is_given(port));
        let local = local.filter(|_| text(&saved, "access") == Some("tailscale")).map(json::spaced);
        let own = saved.get("tailnet_port").filter(|port| is_given(port)).cloned();
        let own = own.unwrap_or_else(|| DEFAULT_TAILNET_PORT.into());
        for port in list(record, "tailscale_ports") {
            let shown = json::spaced(port);
            self.next.push(match local.as_ref().filter(|_| *port == own) {
                Some(local) => format!(
                    "If sudo tailscale serve status shows port {shown} with \"unix:{socket}\", or does not show port \
                     {shown} at all, point it back at your own broker: sudo tailscale serve --bg --https={shown} \
                     https://127.0.0.1:{local}"
                ),
                None => format!(
                    "If sudo tailscale serve status still shows port {shown} with \"unix:{socket}\", remove that \
                     route of the broker account: sudo tailscale serve --https={shown} off"
                ),
            });
        }
        let user = &self.names.user.name;
        self.next.push(format!("As {user}, run 'akdbx status' to check that your own broker answers."));
        self.next.push(extension_pairing("your own broker"));
        self.next.push(
            "If you installed the browser extension's launcher with --socket, run akdbx --socket \
             YOUR_BROKER_SOCKET extension refresh again."
                .to_owned(),
        );
        if text(record, "vault_place") == Some(PLACE_MOVE) && !is_yes(record, "moved") {
            let vault = text(record, "vault").unwrap_or_default();
            self.next.push(format!("The vault was not moved: {vault} is still your current vault."));
        }
        self.next.push(self.leftovers_note());
        self.say_next();
        Ok(())
    }

    fn leftovers_note(&self) -> String {
        let account = &self.names.account;
        let install = self.names.venv.parent().unwrap_or(&self.names.venv).display();
        if self.system.macos {
            let base = self.names.base.display();
            return format!(
                "The account {account}, its folder {base} and {install} stay. To remove them: sudo dscl . -delete \
                 /Users/{account} && sudo dscl . -delete /Groups/{account} && sudo rm -rf {base} {install}"
            );
        }
        let home = self.names.home.display();
        format!(
            "The account {account}, its home {home} and {install} stay. To remove them: sudo userdel {account} && \
             sudo rm -rf {home} {install}"
        )
    }

    // ----- the parts that the systems do in their own way

    /// The unit or the LaunchDaemon. The error names what it cannot hold.
    pub(super) fn service_text(&self) -> std::result::Result<String, String> {
        if self.system.macos { self.daemon_text() } else { self.unit_text() }
    }

    fn log_hint(&self) -> String {
        if self.system.macos {
            format!("sudo cat {}", self.log_path().display())
        } else {
            format!("journalctl -u {}", self.names.unit_name)
        }
    }

    pub(super) fn check_unit(&self) -> Result<()> {
        if exists(&self.names.unit_path)
            && !(if self.system.macos { self.is_own_daemon() } else { self.is_own_unit()? })
        {
            let path = self.names.unit_path.display();
            return refused(format!("{path} exists and was not written by akdbx isolate"));
        }
        Ok(())
    }

    fn stop_own_broker(&mut self) -> Result<()> {
        if self.system.macos { self.stop_own_agent() } else { self.stop_own_service() }
    }

    fn ensure_account(&mut self) -> Result<()> {
        let existing = (self.system.user)(&self.names.account);
        if let Some(existing) = existing.as_ref().filter(|existing| existing.home != self.names.home) {
            return refused(format!(
                "the account {} exists with another home ({})",
                self.names.account,
                existing.home.display()
            ));
        }
        if self.system.macos {
            self.ensure_macos_account(existing.is_some())
        } else {
            self.ensure_linux_account(existing.is_some())
        }
    }

    fn start_service(&mut self, restart: bool) -> Result<()> {
        if self.system.macos { self.start_daemon(restart) } else { self.start_unit(restart) }
    }

    fn stop_service(&mut self) -> Result<()> {
        if self.system.macos { self.stop_daemon() } else { self.stop_unit() }
    }

    fn remove_service(&mut self) -> Result<()> {
        if self.system.macos { self.remove_daemon() } else { self.remove_unit() }
    }

    fn restore_own_broker(&mut self, state: &Object) -> Result<()> {
        if self.system.macos { self.restore_own_agent(state) } else { self.restore_own_service(state) }
    }
}

pub(super) fn remove_file(path: &Path) -> Result<()> {
    std::fs::remove_file(path).map_err(|error| Fault::at(error, path))
}
