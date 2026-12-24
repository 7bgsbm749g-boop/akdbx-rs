//! The settings of a run and the checks before its first change.

use super::host::{Access, LocalAccount, Service};
use super::record::Task;
use super::*;
use crate::cli::isolate::wheel::{self, PROGRAMS, Platform, WHEEL_LIMIT};
use crate::cli::isolate::{PLACE_KEEP, PLACE_MOVE, at_least, choose_routes, is_given, is_yes, text};
use crate::sink_helper::{self, windows::parse_config};

const TAILSCALE_REFUSAL: &str = "Tailscale access cannot be isolated on Windows: Tailscale Serve forwards the page to a loopback port, and a \
     program of your user can take that port while the broker is stopped. Use --access relay (the default here).";
/// The first version whose broker in its own account takes a sink configuration.
const SINKS_VERSION: [u64; 3] = [0, 85, 0];

/// This command made the service: it has the mark, or the command line that the record wrote before the service.
pub fn is_own_service(service: &Service, record: Option<&Object>) -> bool {
    service.description.contains(SERVICE_MARKER)
        || record.and_then(|record| text(record, "service_command")) == Some(service.command.as_str())
}

impl Isolation<'_> {
    /// The answers that `akdbx setup` saved for the desktop user (empty when there are none).
    fn saved_answers(&mut self) -> Object {
        let folder = ["AppData", "Local", "akdbx"]
            .iter()
            .fold(self.names.profile.clone(), |path, name| path.join(name));
        let path = folder.join("setup.json");
        let read = self.host.read_private(&path, STATE_LIMIT).and_then(|data| {
            serde_json::from_slice(&data).map_err(|error| Fault::other("JSONDecodeError", error.to_string()))
        });
        match read {
            Ok(Value::Object(answers)) => answers,
            Ok(_) => Object::new(),
            Err(fault) if fault.is_missing() => Object::new(),
            Err(fault) => {
                self.note(format!("the saved setup answers in {path} are not used ({})", fault.text()));
                Object::new()
            }
        }
    }

    pub(super) fn settings(&mut self) -> Result<()> {
        self.previous = self.load_record()?;
        self.recorded = self.previous.is_some();
        let prior = self.previous.clone().unwrap_or_default();
        let saved = self.saved_answers();
        let args = self.args;
        let given = |name: &str| args.text(name).filter(|text| !text.is_empty());
        if given("access") == Some("tailscale")
            || given("tailscale_name").is_some()
            || args.int("tailnet_port").is_some_and(|port| port != 0)
        {
            return refused(TAILSCALE_REFUSAL);
        }
        if let Some(access @ ("local" | "tailscale")) = text(&saved, "access").filter(|_| !self.recorded) {
            self.note(format!("akdbx setup chose {access} access; the isolated broker uses the relay"));
        }
        let place = given("vault_place").or_else(|| text(&prior, "vault_place")).unwrap_or(PLACE_KEEP);
        place.clone_into(&mut self.set.place);
        self.choose_files(&prior, &saved)?;
        self.set.relay_url = text(&prior, "relay_url").map(str::to_owned);
        self.set.asked_relay = given("relay_url").map(str::to_owned).or_else(|| self.set.relay_url.clone());
        self.set.python = prior.get("python").cloned().unwrap_or_default();
        self.set.installed_with = prior.get("installed_with").cloned().unwrap_or_default();
        self.origin = text(&prior, "origin").map(str::to_owned);
        self.set.ssh_agent = if args.is_set("ssh_agent") {
            args.flag("ssh_agent")
        } else {
            is_yes(if prior.contains_key("ssh_agent") { &prior } else { &saved }, "ssh_agent")
        };
        // The agent pipe is the broker's pipe name with a suffix. An older akdbx could give another user's broker that
        // name; then the agent takes a name from the digest of the SID, which no account has.
        self.set.agent_pipe = format!("{}{AGENT_SUFFIX}", self.names.pipe);
        if self.host.service(&format!("{}{AGENT_SUFFIX}", self.names.account))?.is_some() {
            self.set.agent_pipe = format!("{PIPES}{}{AGENT_SUFFIX}", digest_name(&self.names.user_sid));
        }
        let earlier = |key: &str| text(&prior, key).map(WinPath::new).filter(WinPath::is_absolute);
        // `--secret-sinks FILE`, else the last run's file; `--no-secret-sinks` removes them.
        self.set.sinks = if args.is_set("secret_sinks") {
            self.option_path("secret_sinks")?
        } else {
            earlier("secret_sinks").map(|path| self.absolute(path.as_str())).transpose()?
        };
        let option = args.is_set("cdp_profile").then(|| self.option_path("cdp_profile")).transpose()?;
        let routes =
            choose_routes(option, earlier("cdp_profile"), &saved, &prior, |path| self.absolute(path))?;
        (self.set.cdp_profile, self.set.default_route, self.set.cdp_from_flag) =
            (routes.profile, routes.default, routes.from_flag);
        Ok(())
    }

    /// The vault and the key file, and whether the last placement must go back first.
    fn choose_files(&mut self, prior: &Object, saved: &Object) -> Result<()> {
        let no_keyfile = self.args.flag("no_keyfile");
        let asked_key = if no_keyfile { None } else { self.option_path("keyfile")? };
        let earlier = |key: &str| text(prior, key).map(WinPath::new);
        let vault = match self.option_path("vault")? {
            Some(vault) => vault,
            None => match text(prior, "vault").or_else(|| text(saved, "vault")) {
                Some(vault) => self.absolute(vault)?,
                None => return refused("name the vault with --vault (akdbx setup saved none for this user)"),
            },
        };
        // One decision for the key file, the spelling and the transition: the same file in other capitals.
        let old_vault = earlier("vault").filter(|old| self.is_same_path(&vault, old));
        let old_key = earlier("keyfile");
        let is_old_key = |key: &WinPath| old_key.as_ref().is_some_and(|old| self.is_same_path(key, old));
        let mut keyfile = if no_keyfile || asked_key.is_some() {
            asked_key
        } else if old_vault.is_some() {
            old_key.clone()
        } else {
            // The saved key file goes with the saved vault only.
            let saved_vault = text(saved, "vault").map(|vault| self.absolute(vault)).transpose()?;
            let is_saved = saved_vault.is_some_and(|saved| self.is_same_path(&saved, &vault));
            text(saved, "keyfile").filter(|_| is_saved).map(|key| self.absolute(key)).transpose()?
        };
        if self.recorded {
            let is_same_key = keyfile.as_ref().map_or(old_key.is_none(), is_old_key);
            if is_same_key {
                keyfile.clone_from(&old_key);
            }
            // A new vault or place: the old placement goes back first. A new key file alone: in place, the vault and
            // its akdbx files stay with the broker (its merge records stay its own), and the entries that the run no
            // longer needs go; a moved vault is moved again with it.
            let is_move = self.set.place == PLACE_MOVE;
            let old_place = text(prior, "vault_place").unwrap_or(PLACE_KEEP);
            self.transition = old_vault.is_none() || self.set.place != old_place || is_move && !is_same_key;
            self.fresh = is_yes(prior, "given_back");
            if is_move && is_yes(prior, "moved") && !(self.transition || self.fresh) {
                self.moved = true;
                self.served_vault = earlier("served_vault");
                self.served_key = earlier("served_key");
            }
        }
        // The same file keeps the spelling of the earlier run: the service command, the install and the record stay the
        // same, and nothing restarts.
        (self.set.vault, self.set.keyfile) = (old_vault.unwrap_or(vault), keyfile);
        Ok(())
    }

    // ----- checks before the first change

    fn check_file(&self, path: &WinPath, what: &str) -> Result<()> {
        let Some(item) = self.host.exact(path, Access::Look)? else {
            return refused(format!(
                "{path} must be the {what} itself: no link, and no link in a folder above it (use its real path)"
            ));
        };
        if item.is_folder()? { refused(format!("{path} is a folder, not the {what}")) } else { Ok(()) }
    }

    fn check_marks(&self) -> Result<()> {
        let name = &self.names.account;
        let is_foreign = |account: &LocalAccount| !account.comment.contains(ACCOUNT_MARKER);
        if self.host.account(name)?.as_ref().is_some_and(is_foreign) {
            return refused(format!("the account {name} exists and was not made by akdbx isolate"));
        }
        let service = self.host.service(name)?;
        if service.is_some_and(|service| !is_own_service(&service, self.previous.as_ref())) {
            return refused(format!("the service {name} exists and was not made by akdbx isolate"));
        }
        Ok(())
    }

    /// The version of the installed programs. `None` when the folder holds something else, or something that an
    /// ordinary account could change: this administrator does not run that.
    fn installed_version(&self) -> Result<Option<String>> {
        let lib = self.names.lib();
        let mut found = match self.host.names(&lib) {
            Err(fault) if fault.is_missing() => return Ok(None),
            names => names?,
        };
        found.sort();
        let mut programs = PROGRAMS.map(|name| Platform::Windows.file_name(name));
        programs.sort();
        if found != programs {
            return Ok(None);
        }
        for program in &programs {
            if self.host.machine_problem(&lib.join(program))?.is_some() {
                return Ok(None);
            }
        }
        let result = self.host.run(&[self.program(), "--version".to_owned()], 60)?;
        let version = crate::text::strip(&result.stdout).strip_prefix("akdbx ").map(str::to_owned);
        Ok(version.filter(|_| result.status == 0))
    }

    /// The bytes of the user's sink configuration, checked as the helper and the broker check them.
    fn read_sinks(&self, path: &WinPath) -> Result<Sinks> {
        let data = match self.host.read_private(path, sink_helper::MAX_CONFIG) {
            Err(fault) if fault.is_missing() => {
                return refused(format!(
                    "{path} does not exist: give the sink configuration of your secret sink helper \
                     (docs/secret-sinks.md), or --no-secret-sinks"
                ));
            }
            Err(fault) => return refused(format!("{path} could not be read: {}", fault.text())),
            Ok(data) => data,
        };
        let mut config = parse_config(&data).map_err(|error| Fault::Refused(format!("{path}: {error}")))?;
        // The copy decides what the broker delivers where: the change names it, for the administrator to check.
        config.sinks.sort_by(|one, two| one.name.cmp(&two.name));
        let sinks =
            config.sinks.iter().map(|sink| format!("{} ({} to {})", sink.name, sink.field, sink.path));
        let shown = sinks.collect::<Vec<_>>().join(", ");
        Ok(Sinks { data, shown: if shown.is_empty() { "none".to_owned() } else { shown } })
    }

    /// Get the programs now, before the user's broker stops.
    fn plan_install(&mut self) -> Result<()> {
        if let Some(path) = self.option_path("wheel")? {
            let Some(data) = self.host.read_file(&path, WHEEL_LIMIT)? else {
                return refused(format!("{path} is not a file"));
            };
            let wheel = wheel::named(path.as_str(), path.name(), &data, Platform::Windows)?;
            self.broker_version.clone_from(&wheel.version);
            self.wheel = Some(wheel);
        } else {
            crate::VERSION.clone_into(&mut self.broker_version);
            if self.installed_version()?.as_deref() == Some(crate::VERSION) {
                return Ok(());
            }
            if !self.dry {
                self.wheel = Some(wheel::release(self.computer.fetch, Platform::Windows)?);
            }
        }
        self.install_needed = true;
        Ok(())
    }

    /// The pipes of brokers that run as the desktop user.
    pub(super) fn user_pipes(&self) -> Vec<String> {
        let prefix = format!("akdbx-{}-", self.names.user_sid);
        let mut pipes = self.host.pipes();
        pipes.retain(|name| name.starts_with(&prefix));
        pipes.sort();
        pipes
    }

    /// `akdbx setup` made the task (its mark), for this user.
    pub(super) fn is_own_task(&self, task: &host::Task) -> bool {
        let names = &self.names;
        let user = task.user.to_lowercase();
        task.description.contains(SETUP_MARKER)
            && !user.is_empty()
            && (task.user == names.user_sid
                || user == names.user.to_lowercase()
                || user == names.short.to_lowercase())
    }

    fn task_state(&mut self) -> Result<Task> {
        let Some(task) = self.host.task(TASK_NAME)? else { return Ok(Task::NONE) };
        if self.is_own_task(&task) {
            return Ok(Task { present: true, enabled: task.enabled, running: task.running });
        }
        let who = if task.description.contains(SETUP_MARKER) {
            let owner = if task.user.is_empty() { "another user" } else { &task.user };
            format!("belongs to {owner}, not {}", self.names.user)
        } else {
            "was not made by akdbx setup".to_owned()
        };
        self.note(format!("the logon task {TASK_NAME} {who}; it is left as it is"));
        Ok(Task::NONE)
    }

    pub(super) fn preflight(&mut self) -> Result<()> {
        self.check_marks()?;
        let vault = &self.set.vault;
        // With a copy, the broker account does not need the user's files.
        if !self.moved {
            self.check_file(vault, "vault")?;
            if let Some(keyfile) = &self.set.keyfile {
                self.check_file(keyfile, "key file")?;
            }
        }
        let folder = vault.parent();
        if self.set.place == PLACE_KEEP && (folder == self.names.profile || folder.as_str() == vault.anchor())
        {
            return refused(format!(
                "{vault}: put the vault in a folder of its own (the broker account gets change access to the vault \
                 folder), not in your user folder or a drive root, or use --vault-place move"
            ));
        }
        self.sinks = self.set.sinks.as_ref().map(|path| self.read_sinks(path)).transpose()?;
        self.plan_install()?;
        if self.sinks.is_some() && !at_least(&self.broker_version, SINKS_VERSION) {
            // The service would not start.
            return refused(format!(
                "the broker that this run installs ({}) has no secret sinks in its own account: they need akdbx \
                 0.85.0 or newer. Use a newer --wheel, or --no-secret-sinks to install this wheel without them",
                self.broker_version
            ));
        }
        self.task_now = self.task_state()?;
        let (user, pipes) = (&self.names.user, self.user_pipes());
        if !pipes.is_empty() && !self.task_now.running {
            return refused(format!(
                "{user} runs a broker outside its logon task ({}): stop it first (Ctrl-C locks it), then run this \
                 again",
                pipes.join(", ")
            ));
        }
        if self.host.is_administrator(user) {
            let mut advice =
                "your desktop user is an administrator, and a program that runs elevated gets past the \
                              broker account. Use a standard account for daily work if you can"
                    .to_owned();
            if !self.host.uac_always_notifies() {
                advice += ", and set User Account Control to \"Always notify\" (the top position)";
            }
            self.note(advice + ".");
        }
        Ok(())
    }

    /// Whether the relay registration of the broker account can stay as it is, for a dry run.
    pub(super) fn keeps_relay(&self) -> bool {
        self.origin.is_some() && self.set.asked_relay == self.set.relay_url
    }
}

/// The error of an answer: its text, or the JSON of another value.
pub fn error_of(answer: &Object) -> Option<String> {
    match answer.get("error").filter(|error| is_given(error))? {
        Value::String(error) => Some(error.clone()),
        error => Some(crate::json::spaced(error)),
    }
}
