//! One request in, one answer out. No answer holds a secret, and no backend error text reaches a caller.

use super::Broker;
use crate::failure::{Failure, Outcome};
use crate::json::{Object, Value, json, refused};
use crate::writes::{self, Writes};
use crate::{browser_slots, reasons, totp};

/// The seconds that a fill may wait for its start.
pub const FILL_START_TIMEOUT: f64 = 4.0;
pub const UNLOCK_LINK_MAX_FAILURES: u32 = 3;
const UNLOCK_LINK_PROTOCOL: i64 = 1;

/// Whether the caller still waits, asked just before a secret leaves the vault. `None` for a request that
/// comes from the broker itself.
pub type Ready<'a> = Option<&'a (dyn Fn() -> bool + 'a)>;

/// Requests that do not restart the idle timer: an open wait is no use of the vault.
const PASSIVE: [&str; 5] =
    ["write-status", "sms-wait", "sms-subscription-status", "passkey-result", "ssh-list"];

fn starts_fill(request: &Object, action: &str) -> bool {
    match action {
        "fill" | "fill-generated" | "fill-totp" | "fill-card" | "fill-identity" | "capture-secret"
        | "capture-totp" | "fill-sms-code" => true,
        "sms-add-source" => request.contains_key("target"),
        _ => false,
    }
}

type WriteAction = fn(&Writes, &Broker, &Object) -> Outcome<Value>;

/// The operations of the write store, with the message for a failure without a text of its own.
fn write_action(action: &str) -> Option<(WriteAction, &'static str)> {
    Some(match action {
        "edit-entry" => (Writes::edit_entry, "vault change failed; vault update not confirmed"),
        "create-group" => (Writes::create_group, "vault change failed; vault update not confirmed"),
        "move-entry" | "delete-entry" => {
            (Writes::organize_entry, "entry move failed; vault update not confirmed")
        }
        "add-url" | "remove-url" => {
            (Writes::change_additional_url, "additional URL save failed; vault update not confirmed")
        }
        "request-cross-site-url" => {
            (Writes::stage_cross_site_url, "cross-site URL request failed; nothing was staged")
        }
        "save-secret" => (Writes::save_secret, "secret save failed; vault update not confirmed"),
        "create-sso-entry" => (Writes::create_sso, "passwordless save failed; vault update not confirmed"),
        "create-passwordless-entry" => {
            (Writes::create_passwordless, "passwordless save failed; vault update not confirmed")
        }
        "create-entry" | "update-password" | "generate-password" | "generate-entry" | "setup-totp" => {
            (Writes::begin, "password operation failed")
        }
        "write-status" => {
            (|writes, broker, request| Ok(writes.status(broker, request.get("write_handle"), false)), "")
        }
        "cancel-write" => {
            (|writes, broker, request| Ok(writes.status(broker, request.get("write_handle"), true)), "")
        }
        "commit-password" => (Writes::commit_generated, "password operation failed"),
        _ => return None,
    })
}

impl Broker {
    pub fn dispatch(&self, request: &Object, ready: Ready) -> Value {
        let action = request.get("action").and_then(Value::as_str).unwrap_or("");
        match action {
            "lock" => {
                if request.len() != 1 {
                    return refused("invalid lock request");
                }
                self.lock();
                return json!({"ok": true, "locked": true});
            }
            "ping" => return self.ping(),
            _ => {}
        }
        self.session.run(
            !PASSIVE.contains(&action),
            |answer: &Value| answer["ok"] == true,
            || self.operate(action, request, ready),
            || self.locked_answer(),
        )
    }

    fn operate(&self, action: &str, request: &Object, ready: Ready) -> Value {
        let mut request = request.clone();
        if ready.is_none() && starts_fill(&request, action) && !request.contains_key("start_deadline") {
            request.insert("start_deadline".into(), json!(self.clock.now() + FILL_START_TIMEOUT));
        }
        let connected = || ready.is_none_or(|ready| ready());
        if self.locked() {
            return self.locked_answer();
        }
        if self.recovery_required() {
            return refused("save outcome uncertain; restart and unlock");
        }
        if let Some((run, other)) = write_action(action) {
            let _vault = self.lock_vault();
            return run(&self.writes, self, &request).unwrap_or_else(|error| error.answer(other));
        }
        match action {
            "search" => {
                let _vault = self.lock_vault();
                self.search(&request)
            }
            "fill-generated" => {
                let _vault = self.lock_vault();
                let filled = self.writes.fill(self, &request, &connected);
                filled.unwrap_or_else(|error: Failure| error.answer("password operation failed"))
            }
            "pin-passkey" => {
                let _vault = self.lock_vault();
                match browser_slots::refuse_extension(&request) {
                    Ok(()) => self.passkeys.pin(self, &request),
                    Err(error) => refused(error.0),
                }
            }
            // This waits for the page, so it holds no lock of the vault.
            "passkey-result" => {
                let open = || connected() && !self.session.state().closing;
                self.passkeys.result(self, &request, &open)
            }
            "commit-passkey" => {
                let _vault = self.lock_vault();
                self.passkeys.commit(self, &request)
            }
            _ => refused("unknown action"),
        }
    }

    pub(crate) fn locked_answer(&self) -> Value {
        if !self.locked() {
            return refused("vault busy at lock boundary; retry after the current operation");
        }
        refused("vault locked")
    }

    fn ping(&self) -> Value {
        let mut answer = Object::new();
        let mut add = |more: Value| {
            if let Value::Object(more) = more {
                answer.extend(more);
            }
        };
        add(json!({"ok": true, "version": crate::VERSION, "lock_timeout_seconds": self.session.timeout}));
        add(self.extension.capabilities(self));
        add(writes::page_lifetime_capabilities());
        add(writes::sso_capabilities());
        add(writes::passwordless_capabilities());
        add(writes::additional_urls_capabilities());
        add(writes::cross_site_url_capabilities());
        add(reasons::capabilities());
        add(writes::app_approval_capabilities());
        add(writes::entry_organize_capabilities());
        add(writes::entry_edit_capabilities());
        add(writes::secret_save_capabilities());
        add(totp::capabilities());
        add(self.passkeys.capabilities());
        add(self.passkey_window.capabilities());
        add(writes::generated_capabilities());
        add(json!({
            "blank_entry_protocol": writes::BLANK_ENTRY_PROTOCOL,
            "writes_available": self.writes.available(self, true),
            "recovery_required": self.recovery_required(),
            "unlock_link_protocol": UNLOCK_LINK_PROTOCOL,
            "unlock_link_max_failures": UNLOCK_LINK_MAX_FAILURES,
            "locked": self.locked(),
        }));
        Value::Object(answer)
    }
}
