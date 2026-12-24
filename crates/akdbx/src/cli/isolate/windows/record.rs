//! The record of the changes, which `--undo` reads.

use super::*;
use crate::cli::isolate::{RECORD_VERSION, indented, is_yes, list, text};
use base64::prelude::*;

/// The state of the user's logon task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Task {
    pub present: bool,
    pub enabled: bool,
    pub running: bool,
}

impl Task {
    pub const NONE: Task = Task { present: false, enabled: false, running: false };
}

impl From<Task> for Value {
    fn from(task: Task) -> Value {
        json!({"present": task.present, "enabled": task.enabled, "running": task.running})
    }
}

/// The space that a run leaves in its record for the marks of `--undo`.
pub const ROOM: usize = 256;

fn shown(path: Option<&WinPath>) -> Value {
    path.map_or(Value::Null, |path| path.as_str().into())
}

impl Isolation<'_> {
    fn record(&self) -> Value {
        let (names, set) = (&self.names, &self.set);
        json!({
            "version": RECORD_VERSION, "os": "windows", "user": names.user, "user_sid": names.user_sid,
            "account": names.account, "account_sid": self.account_sid, "service": names.account,
            "pipe": names.pipe, "vault": set.vault.as_str(), "keyfile": shown(set.keyfile.as_ref()),
            "vault_place": set.place, "moved": self.moved, "served_vault": shown(self.served_vault.as_ref()),
            "served_key": shown(self.served_key.as_ref()), "access": "relay", "origin": self.origin,
            "relay_url": set.relay_url, "ssh_agent": set.ssh_agent, "secret_sinks": shown(set.sinks.as_ref()),
            "cdp_profile": shown(set.cdp_profile.as_ref()), "cdp_from_flag": set.cdp_from_flag,
            "default_route": set.default_route, "applied_routes": self.applied_routes, "python": set.python,
            "installed_with": set.installed_with, "task_before": self.task_before,
            "trust_before": self.trust_before, "granted": self.granted, "service_command": self.service_command,
            "vault_sddl": self.vault_sddl, "restart_pending": self.restart_pending,
            "remind_access": self.remind_access, "completed": self.completed,
        })
    }

    /// The record of the last run for this user.
    pub(super) fn load_record(&self) -> Result<Option<Object>> {
        let path = self.names.record();
        let data = match self.host.read_machine(&path) {
            Ok(data) => data,
            Err(fault) if fault.is_missing() => return Ok(None),
            Err(fault) if fault.is_rule() => {
                return refused(format!(
                    "{path} and its folders must belong to the system or Administrators, and no other account may \
                     change them"
                ));
            }
            Err(fault) => return Err(fault),
        };
        let is_known = |record: &Object| {
            record.get("version").and_then(Value::as_u64) == Some(RECORD_VERSION)
                && text(record, "os") == Some("windows")
                && ["user_sid", "account", "service", "vault"].iter().all(|key| text(record, key).is_some())
        };
        match serde_json::from_slice(&data).ok().filter(is_known) {
            Some(record) => Ok(Some(record)),
            None => refused(format!("{path} is not a record of this version of akdbx isolate")),
        }
    }

    pub(super) fn save_record(&mut self) -> Result<()> {
        if !self.dry {
            self.write_record(&self.record(), ROOM)?;
            self.recorded = true;
        }
        Ok(())
    }

    pub(super) fn write_record(&self, record: &Value, room: usize) -> Result<()> {
        let data = indented(record);
        // Before the last readable record is replaced.
        if data.len() + room > STATE_LIMIT {
            return refused(format!(
                "the record of this run would be larger than {STATE_LIMIT} bytes; nothing more changes"
            ));
        }
        self.host.write_machine(&self.names.record(), data.as_bytes())
    }

    /// The earlier trust file, in base64: it can be UTF-8 or UTF-16, and `--undo` puts back the same bytes.
    fn read_trust(&self) -> Result<Value> {
        let path = self.names.trust();
        match self.host.read_machine(&path) {
            Ok(data) => Ok(BASE64_STANDARD.encode(data).into()),
            Err(fault) if fault.is_missing() => Ok(Value::Null),
            Err(fault) if fault.is_rule() => {
                refused(format!("{path} is not a trust file that akdbx can read; remove it first"))
            }
            Err(fault) => Err(fault),
        }
    }

    /// Take over what earlier runs changed, and write the record before the first change.
    pub(super) fn begin_record(&mut self) -> Result<()> {
        let previous = self.previous.clone().unwrap_or_default();
        let saved = |key: &str| text(&previous, key).map(str::to_owned);
        // The task as it was before the first run that stops or disables it, also one made after an earlier run.
        let before = previous.get("task_before").and_then(Value::as_object);
        let before = before.filter(|task| is_yes(task, "enabled") || is_yes(task, "running"));
        self.task_before = before.map_or_else(|| self.task_now.into(), |task| task.clone().into());
        self.trust_before = match previous.get("trust_before") {
            Some(before) => before.clone(),
            None => self.read_trust()?,
        };
        self.service_command = saved("service_command");
        self.restart_pending = is_yes(&previous, "restart_pending");
        self.account_sid = saved("account_sid");
        self.applied_routes = previous.get("applied_routes").cloned().unwrap_or_default();
        if !self.fresh {
            self.completed = is_yes(&previous, "completed");
        }
        // Kept until a run starts the broker: a run that stops before it says it again.
        self.remind_access = self.transition || is_yes(&previous, "remind_access");
        if !(self.transition || self.fresh) {
            self.granted = granted(&previous);
            self.vault_sddl = saved("vault_sddl");
        }
        self.save_record()
    }
}

/// The access entries of a record: a path and the kind of the entry.
pub fn granted(record: &Object) -> Vec<(String, String)> {
    let part = |item: &Value, place: usize| item[place].as_str().map(str::to_owned);
    list(record, "granted").iter().filter_map(|item| Some((part(item, 0)?, part(item, 1)?))).collect()
}
