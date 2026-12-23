//! Records of accounts without a site password: single sign-on, email codes and passkeys.

use super::*;
use crate::entries::{
    self, AUTH_METHOD, PASSWORDLESS, PASSWORDLESS_METHODS, SSO, SSO_METHODS, append_entry, duplicate,
    group_for, validate_identity_metadata,
};

pub fn sso_capabilities() -> Value {
    json!({"sso_identity_supported": true, "sso_identity_protocol": 1, "sso_auth_methods": SSO_METHODS,
           "sso_auth_method_edit_protocol": 1})
}

pub fn passwordless_capabilities() -> Value {
    json!({"passwordless_identity_supported": true, "passwordless_identity_protocol": 1,
           "passwordless_auth_methods": PASSWORDLESS_METHODS})
}

/// The methods as text: `a, b or c`.
pub(super) fn choices(methods: &[&str]) -> String {
    match methods {
        [first @ .., last] if !first.is_empty() => format!("{} or {last}", first.join(", ")),
        _ => methods.concat(),
    }
}

/// The note of a new record. An edit of the method changes the note only while it is still this text.
pub fn sso_note(method: &str) -> String {
    let label = match method {
        "google" => "Google SSO",
        "github" => "GitHub SSO",
        "apple" => "Apple SSO",
        "passkey" => "Passkey",
        _ => "Email code",
    };
    format!("Sign-in method: {label}. No separate site password.")
}

impl Writes {
    pub fn create_sso(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        self.create_without_password(broker, request, &SSO_METHODS, SSO, "SSO")
    }

    pub fn create_passwordless(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        self.create_without_password(broker, request, &PASSWORDLESS_METHODS, PASSWORDLESS, "passwordless")
    }

    /// Save a record from metadata alone. The request cannot carry a secret.
    fn create_without_password(
        &self,
        broker: &Broker,
        request: &Object,
        methods: &[&'static str],
        marker: &str,
        kind: &str,
    ) -> Outcome<Value> {
        if !has_keys(request, &["action", "metadata", "auth_method"], &[]) {
            return refuse(format!("{kind} creation accepts only destination metadata and auth_method"));
        }
        let method = request.get("auth_method").and_then(Value::as_str);
        let Some(method) = methods.iter().find(|known| method == Some(known)) else {
            return refuse(format!("{kind} auth_method must be {}", choices(methods)));
        };
        let values = validate_identity_metadata(request.get("metadata"), kind)?;
        self.require_available(broker)?;
        let open = broker.vault().ok_or(Failure::Other)?;
        group_for(&open.vault, &values["group"], false)?;
        if duplicate(&open.vault, &values) {
            return refuse(DUPLICATE);
        }
        broker
            .commit(
                |candidate| {
                    let group = group_for(candidate, &values["group"], false)?;
                    if duplicate(candidate, &values) {
                        return refuse(DUPLICATE);
                    }
                    let entry = append_entry(candidate, group, &values, "", Some(&sso_note(method)));
                    entry.set_field(candidate, marker, "v1", Some(false));
                    entry.set_field(candidate, AUTH_METHOD, method, Some(false));
                    Ok(())
                },
                |_| Ok(()),
            )
            .map_err(|error| error.or(NOT_CONFIRMED))?;
        self.invalidate_revision(broker, None);
        Ok(json!({"ok": true, "state": "saved", "metadata": entries::to_json(&values), "auth_method": method,
                  "passwordless": true}))
    }
}
