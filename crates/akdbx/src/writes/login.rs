//! Passwords and new logins: the private password page, the new-entry page, and a secret from the operator.

use super::*;
use crate::entries::{
    self, append_entry, check_write_clock, count_with, duplicate, group_for, is_card, is_identity, metadata,
    next_version_time, passwordless_method, selected, validate_metadata, with_uuid,
};
use crate::json::refused;
use crate::site_url::normalize_site_url;
use crate::text;
use akdbx_kdbx::{Entry, Vault};
use icu_properties::props::GeneralCategory;

const PASSWORD: &str = "Password";

/// Why an entry cannot take part in a login write.
pub(super) fn check_login(vault: &Vault, entry: Entry) -> Outcome<()> {
    if is_identity(vault, entry) {
        return refuse("identity record cannot be used for login writes");
    }
    if is_card(vault, entry) {
        return refuse("card record requires card save");
    }
    Ok(())
}

pub(super) fn check_has_password(vault: &Vault, entry: Entry) -> Outcome<()> {
    if passwordless_method(vault, entry).is_some() { refuse(NO_PASSWORD) } else { Ok(()) }
}

/// The agent's metadata must select this one active entry.
pub(super) fn check_selection(vault: &Vault, entry: Entry, uuid: Uuid, values: &Fields) -> Outcome<()> {
    if metadata(vault, entry) != *values
        || count_with(vault, values) != 1
        || with_uuid(vault, uuid).is_empty()
    {
        return refuse("entry metadata mismatch; search again");
    }
    Ok(())
}

impl Writes {
    /// Start a password write, a new login, a generated password or a TOTP setup.
    pub fn begin(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        let action = request.get("action").and_then(Value::as_str).unwrap_or("");
        let lasting = request.contains_key("valid_minutes");
        if lasting && !matches!(action, "create-entry" | "update-password") {
            return refuse("valid_minutes applies to create-entry and update-password only");
        }
        let has_only =
            |keys: &[&str]| request.keys().all(|key| key == "valid_minutes" || keys.contains(&key.as_str()));
        let is_totp = action == "setup-totp";
        let flag = |key: &str| match request.get(key) {
            None => Some(false),
            Some(value) => value.as_bool(),
        };
        let replace = flag("replace");
        if is_totp && (!has_only(&["action", "handle", "metadata", "replace"]) || replace.is_none()) {
            return refuse("TOTP setup accepts only selected entry metadata and an explicit replace flag");
        }
        let replace = replace.unwrap_or(false);
        if action == "generate-entry"
            && !has_only(&["action", "metadata", "length", "symbols", "single_field"])
        {
            return refuse("generated entry accepts only destination metadata and generation policy");
        }
        let generated = matches!(action, "generate-password" | "generate-entry");
        let single_field = match flag("single_field") {
            Some(value) if generated || !request.contains_key("single_field") => value,
            _ => {
                return refuse(
                    "single_field is a boolean generation option for generate-password and generate-entry only",
                );
            }
        };
        let mut entry = None;
        if matches!(action, "update-password" | "generate-password" | "setup-totp") {
            let found = broker.resolve(request.get("handle")).map_err(|_| Failure::from(UNKNOWN_HANDLE))?;
            check_login(found.vault(), found.entry)?;
            if !is_totp {
                check_has_password(found.vault(), found.entry)?;
            }
            entry = Some(found);
        }
        self.require_available(broker)?;
        let open = broker.vault().ok_or(Failure::Other)?;
        let vault = &open.vault;
        let blank = action == "create-entry" && !request.contains_key("metadata");
        let values = if blank {
            if !has_only(&["action"]) {
                return refuse("blank entry accepts no destination metadata or password in the request");
            }
            Fields::new()
        } else {
            let values = entries::fields(request.get("metadata"));
            let values = values.ok_or(Failure::from("invalid destination metadata"))?;
            // A login that was saved without a site can still get a new password.
            validate_metadata(&values, action == "update-password")?;
            values
        };
        let mut uuid = None;
        if let Some(found) = &entry {
            let id = found.uuid().ok_or(Failure::Other)?;
            check_selection(found.vault(), found.entry, id, &values)?;
            uuid = Some(id);
            if action == "generate-password" {
                check_write_clock(found.vault(), found.entry, &broker.wall_clock)?;
            }
            if is_totp {
                crate::totp::https_origin(values.get("url").map(String::as_str))?;
                if crate::totp::configured(found.vault(), found.entry) && !replace {
                    return refuse("TOTP already configured; explicit --replace is required");
                }
            }
        } else if !blank {
            group_for(vault, &values["group"], false)?;
            if duplicate(vault, &values) {
                return refuse(DUPLICATE);
            }
        }
        // A page on which the user types has its own lifetime. The other writes live as long as a handle.
        let lifetime = if lasting || blank {
            Some(page_lifetime(request, broker.session.timeout, BLANK_ENTRY_MINUTES)?)
        } else {
            None
        };
        self.prune(broker);
        self.check_room(
            "too many recent write requests; wait for earlier requests to expire, then start again",
        )?;
        let kind = if is_totp { Kind::Totp } else { Kind::Password };
        let expires = broker.clock.now() + lifetime.map_or(broker.handle_ttl, |seconds| seconds as f64);
        let mut write = Write::new(kind, expires, self.revision(), values, uuid);
        write.expires_at = lifetime.map(|seconds| broker.wall_clock.now() + seconds as f64);
        write.replace = replace;
        if generated {
            let receipt = self.stage_generated(&mut write, request, single_field)?;
            self.insert(write);
            return Ok(receipt);
        }
        let route = if is_totp { "totp" } else { "write" };
        let mut receipt = json!({"ok": true, "write_handle": write.handle,
                                 "private_url": self.page_url(route, &write.token), "state": "pending"});
        if lasting {
            // Only a caller that asked for a lifetime gets these keys: an older CLI refuses a receipt with
            // keys that it does not know.
            receipt["expires_in"] = json!(lifetime);
            receipt["expires_at"] = json!(write.expires_at.map(time_text));
        }
        self.insert(write);
        Ok(receipt)
    }

    /// Save the password from the private page. `confirmation` and `confirmed` are `None` on the new-entry
    /// page, which asks for the password once; pressing its button is the confirmation.
    pub fn submit(
        &self,
        broker: &Broker,
        handle: &str,
        password: &str,
        confirmation: Option<&str>,
        confirmed: Option<bool>,
        destination: Option<Fields>,
    ) -> Value {
        let Some(write) = self.live(broker, handle, Kind::Password) else {
            return refused("unknown or expired write; start again");
        };
        let blank = write.needs_destination();
        let repeated = confirmation.map_or(blank, |confirmation| confirmation == password);
        let confirmed = confirmed.unwrap_or(blank);
        if !confirmed
            || password.is_empty()
            || !repeated
            || broker.check_credential_text(&[password]).is_err()
        {
            return refused(if blank {
                "confirm the destination and a safe nonempty password"
            } else {
                "confirm destination and matching safe nonempty passwords"
            });
        }
        let mut values = write.values.clone();
        if blank {
            match destination
                .ok_or(Failure::Invalid)
                .and_then(|values| self.check_destination(broker, values))
            {
                Ok(checked) => values = checked,
                Err(error) => return error.answer("invalid destination metadata"),
            }
        }
        const CONFLICT: &str = "stale or conflicting destination; search and start again";
        self.attempt(broker, &write, CONFLICT, NOT_CONFIRMED, || {
            self.check_revision(&write, STALE)?;
            broker.commit(
                |candidate| {
                    let Some(uuid) = write.uuid else {
                        if duplicate(candidate, &values) {
                            return refuse(DUPLICATE);
                        }
                        let group = group_for(candidate, &values["group"], blank)?;
                        append_entry(candidate, group, &values, password, None);
                        return Ok(());
                    };
                    let entry = selected(candidate, uuid, &values)?;
                    check_has_password(candidate, entry)?;
                    let changed = next_version_time(candidate, entry, &broker.wall_clock, None)?;
                    entry.save_history(candidate);
                    entry.set_password(candidate, password);
                    entries::set_modified(candidate, entry, changed);
                    Ok(())
                },
                |_| Ok(()),
            )?;
            self.invalidate_revision(broker, Some(handle));
            Ok(())
        })
    }

    /// The destination that a person typed on the new-entry page. `x.com` is enough as a site.
    fn check_destination(&self, broker: &Broker, mut values: Fields) -> Outcome<Fields> {
        if let Some(url) = values.get_mut("url") {
            let typed = text::strip(url);
            if typed.chars().any(text::is_space) {
                return refuse("use a site URL without spaces");
            }
            *url = normalize_site_url(typed)?;
        }
        validate_metadata(&values, true)?;
        let open = broker.vault().ok_or(Failure::Invalid)?;
        group_for(&open.vault, &values["group"], true)?;
        if duplicate(&open.vault, &values) {
            return refuse("duplicate site/account; correct the account details or select an existing entry");
        }
        Ok(values)
    }

    /// Save a secret that the operator piped to the CLI. No message or answer holds any part of it.
    pub fn save_secret(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        if !has_keys(request, &["action", "metadata", "secret", "secret_save_protocol"], &["handle"])
            || !is_protocol(request, "secret_save_protocol", SECRET_SAVE_PROTOCOL)
        {
            return refuse("secret save accepts only destination metadata, one secret and protocol 1");
        }
        let separator = |c| {
            matches!(text::category(c), GeneralCategory::LineSeparator | GeneralCategory::ParagraphSeparator)
        };
        let secret = request.get("secret").and_then(Value::as_str).filter(|secret| {
            !secret.is_empty()
                && !secret.starts_with('\u{feff}')
                && broker.check_credential_text(&[secret]).is_ok()
                && !secret.chars().any(separator)
        });
        let secret = secret.ok_or(Failure::from(
            "secret must be nonempty UTF-8 text of at most 64 KiB without control characters, line separators \
             or a byte order mark",
        ))?;
        let values = entries::fields(request.get("metadata"));
        let values = values.ok_or(Failure::from("invalid destination metadata"))?;
        validate_metadata(&values, false)?;
        let mut entry = None;
        if request.contains_key("handle") {
            let found = broker.resolve(request.get("handle")).map_err(|_| Failure::from(UNKNOWN_HANDLE))?;
            check_login(found.vault(), found.entry)?;
            check_has_password(found.vault(), found.entry)?;
            entry = Some(found);
        }
        self.require_available(broker)?;
        let open = broker.vault().ok_or(Failure::Other)?;
        let vault = &open.vault;
        let uuid = match &entry {
            Some(found) => {
                let uuid = found.uuid().ok_or(Failure::Other)?;
                check_selection(found.vault(), found.entry, uuid, &values)?;
                check_write_clock(found.vault(), found.entry, &broker.wall_clock)?;
                Some(uuid)
            }
            None => {
                group_for(vault, &values["group"], false)?;
                if duplicate(vault, &values) {
                    return refuse(DUPLICATE);
                }
                None
            }
        };
        broker
            .commit(
                |candidate| {
                    let entry = match uuid {
                        Some(uuid) => {
                            let entry = selected(candidate, uuid, &values)?;
                            check_has_password(candidate, entry)?;
                            let changed = next_version_time(candidate, entry, &broker.wall_clock, None)?;
                            entry.save_history(candidate);
                            entries::set_modified(candidate, entry, changed);
                            entry
                        }
                        None => {
                            if duplicate(candidate, &values) {
                                return refuse(DUPLICATE);
                            }
                            let group = group_for(candidate, &values["group"], false)?;
                            append_entry(candidate, group, &values, "", None)
                        }
                    };
                    entry.set_field(candidate, PASSWORD, secret, Some(true));
                    Ok(())
                },
                |candidate| {
                    let found: Vec<Entry> = match uuid {
                        Some(uuid) => with_uuid(candidate, uuid),
                        None => crate::versions::active_entries(candidate)
                            .into_iter()
                            .filter(|entry| metadata(candidate, *entry) == values)
                            .collect(),
                    };
                    match found[..] {
                        [entry] if metadata(candidate, entry) == values => {
                            if entry.password(candidate) == Some(secret)
                                && entry.is_protected(candidate, PASSWORD)
                            {
                                Ok(())
                            } else {
                                refuse("secret save verification failed; vault update not confirmed")
                            }
                        }
                        _ => refuse("entry changed; search again"),
                    }
                },
            )
            .map_err(|error| error.or(NOT_CONFIRMED))?;
        self.invalidate_revision(broker, None);
        let saved = if uuid.is_some() { "updated" } else { "created" };
        Ok(json!({"ok": true, "state": "saved", "saved": saved, "metadata": entries::to_json(&values)}))
    }
}
