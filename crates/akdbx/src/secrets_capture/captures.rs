//! Save a secret that a website shows once, and give a saved one to a sink of the operator.
//!
//! The broker reads the pinned element itself, over its own connection to the browser or through the paired browser
//! extension, and saves the value as a protected custom field. A delivery writes such a field only to a sink from
//! the operator's file.

use super::{DELIVERY_FAILED, deliver};
use crate::broker::{Broker, EntryRef};
use crate::entries::{
    self, CAPTURED_FIELDS, Fields, SECRET_RECORD, allowed_origins, append_entry, captured_fields,
    check_write_clock, duplicate, exact_origin, group_for, is_card, is_identity, metadata, next_version_time,
    set_modified, validate_identity_metadata, with_uuid,
};
use crate::failure::{Failure, Outcome, refuse};
use crate::field_pin::{FieldPin, READ_DELIVERY};
use crate::json::{Object, Value, has_only, json};
use crate::namecheap;
use crate::sink_helper::{Config, MAX_VALUE, PROTOCOL as SINK_PROTOCOL, Sink};
use crate::site_url::Origin;
use crate::text;
use crate::versions::active_entries;
use crate::writes::{has_keys, is_protocol};
use akdbx_kdbx::{Entry, Vault};
use parking_lot::Mutex;
use std::collections::{BTreeSet, HashMap};
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

const CAPTURE_PROTOCOL: i64 = 1;
const REFUSED: &str = "secret capture refused: target missing, expired, changed, hidden, empty, multi-line or not on \
                       the entry origin; nothing saved";
const NOT_VERIFIED: &str = "secret save verification failed; vault update not confirmed";
const PROTECTED_LIST: &str = "entry has a protected akdbx.captured-fields value; not changed";
const DUPLICATE: &str = "duplicate site/account; select an existing entry";
const MISMATCH: &str = "entry metadata mismatch; search again";
const CHANGED: &str = "entry changed; search again";
/// How far in the future a request may put its deadline, in seconds.
const MAX_WAIT: f64 = 4.0;
/// How long a delivery waits for an earlier one to the same file.
const SINK_WAIT: Duration = Duration::from_secs(30);

/// One visible line: no whitespace, control, format or separator characters.
fn is_line(value: &str) -> bool {
    let length = value.chars().count();
    (1..=MAX_VALUE).contains(&length) && !value.chars().any(|c| text::is_space(c) || text::is_other(c))
}

/// The value of a captured field that may leave the vault.
fn captured_value(vault: &Vault, entry: Entry, field: &str) -> Option<Zeroizing<String>> {
    let listed = captured_fields(vault, entry).iter().any(|name| name == field);
    let value = entry.field(vault, field).filter(|value| listed && is_line(value))?;
    Some(Zeroizing::new(value.to_owned()))
}

/// Where a captured value goes: an entry that the caller selected, or a new record.
struct Destination {
    entry: Option<EntryRef>,
    uuid: Option<Uuid>,
    values: Fields,
    /// The origins on which the field may be read.
    origins: Vec<Origin>,
    field: String,
    /// The value is the API key of a registrar. The entry then keeps the account that the key belongs to.
    registrar: bool,
}

impl Destination {
    fn of(broker: &Broker, request: &Object, field: &str, registrar: bool) -> Outcome<Self> {
        let destination = if request.get("create") == Some(&Value::Bool(true)) {
            let values = validate_identity_metadata(request.get("metadata"), "secret record")?;
            let origin = exact_origin(&values["url"]);
            let origins = vec![origin.ok_or(Failure::from("invalid secret record metadata; nothing saved"))?];
            Destination { entry: None, uuid: None, values, origins, field: field.to_owned(), registrar }
        } else {
            Self::existing(broker, request, field, registrar)?
        };
        broker.writes.require_available(broker)?;
        let open = broker.vault().ok_or(Failure::Other)?;
        match destination.uuid {
            None => {
                group_for(&open.vault, &destination.values["group"], false)?;
                if duplicate(&open.vault, &destination.values) {
                    return refuse(DUPLICATE);
                }
            }
            Some(uuid) if with_uuid(&open.vault, uuid).len() != 1 => return refuse(MISMATCH),
            Some(_) => {}
        }
        Ok(destination)
    }

    fn existing(broker: &Broker, request: &Object, field: &str, registrar: bool) -> Outcome<Self> {
        let entry = broker
            .resolve(request.get("handle"))
            .map_err(|_| Failure::from("unknown or expired handle; search again"))?;
        let (vault, item) = (entry.vault(), entry.entry);
        if is_card(vault, item) || is_identity(vault, item) {
            return refuse("card and identity records cannot hold captured secrets");
        }
        let values =
            entries::fields(request.get("metadata")).filter(|values| metadata(vault, item) == *values);
        let values = values.ok_or(Failure::from(MISMATCH))?;
        // A plain field of the registrar's name can be replaced until a registrar key binds it to an account.
        if registrar && !namecheap::is_user(item.username(vault).unwrap_or(""))
            || field == namecheap::FIELD && item.field(vault, namecheap::OWNER).is_some()
        {
            return refuse(REFUSED);
        }
        if item.field(vault, field).is_some() && request.get("replace") != Some(&Value::Bool(true)) {
            return refuse("entry already has this field; pass --replace to replace it");
        }
        if item.is_protected(vault, CAPTURED_FIELDS) {
            return refuse(PROTECTED_LIST);
        }
        check_write_clock(vault, item, &broker.wall_clock)?;
        let uuid = Some(entry.uuid().ok_or(Failure::Other)?);
        let origins = allowed_origins(vault, item);
        Ok(Destination { entry: Some(entry), uuid, values, origins, field: field.to_owned(), registrar })
    }

    /// The entry in another revision of the vault.
    fn selected(&self, vault: &Vault) -> Outcome<Entry> {
        let is_this = |entry: &Entry| match self.uuid {
            Some(uuid) => entry.uuid(vault) == Some(uuid),
            None => entry.field(vault, SECRET_RECORD).is_some() && metadata(vault, *entry) == self.values,
        };
        let found: Vec<Entry> = active_entries(vault).into_iter().filter(is_this).collect();
        match found[..] {
            [entry] if metadata(vault, entry) == self.values => Ok(entry),
            _ => refuse(CHANGED),
        }
    }

    /// The entry to change: a new record, or a new version of the selected entry.
    fn open(&self, broker: &Broker, vault: &mut Vault) -> Outcome<Entry> {
        if self.uuid.is_none() {
            let group = group_for(vault, &self.values["group"], false)?;
            if duplicate(vault, &self.values) {
                return refuse(DUPLICATE);
            }
            let notes = Some("Captured secret record. It has no site password.");
            let entry = append_entry(vault, group, &self.values, "", notes);
            entry.set_field(vault, SECRET_RECORD, "v1", Some(false));
            return Ok(entry);
        }
        let entry = self.selected(vault)?;
        if entry.is_protected(vault, CAPTURED_FIELDS) {
            return refuse(PROTECTED_LIST);
        }
        let changed = next_version_time(vault, entry, &broker.wall_clock, None)?;
        entry.save_history(vault);
        set_modified(vault, entry, changed);
        Ok(entry)
    }

    fn save(&self, broker: &Broker, value: &str) -> Outcome<()> {
        let password = |vault: &Vault, entry: Entry| {
            entry.password(vault).map(|password| Zeroizing::new(password.to_owned()))
        };
        let before = self.entry.as_ref().map(|entry| password(entry.vault(), entry.entry));
        let has = |vault: &Vault, entry: Entry, name: &str, value: Option<&str>| {
            entry.field(vault, name) == value && entry.is_protected(vault, name)
        };
        broker.commit(
            |vault| {
                let entry = self.open(broker, vault)?;
                let mut names: BTreeSet<String> = captured_fields(vault, entry).into_iter().collect();
                names.insert(self.field.clone());
                entry.set_field(vault, &self.field, value, Some(true));
                if self.registrar {
                    let owner = entry.username(vault).unwrap_or("").to_owned();
                    entry.set_field(vault, namecheap::OWNER, &owner, Some(true));
                }
                let names: Vec<String> = names.into_iter().collect();
                entry.set_field(vault, CAPTURED_FIELDS, &names.join(","), Some(false));
                Ok(())
            },
            |vault| {
                let entry = self.selected(vault)?;
                let whole = has(vault, entry, &self.field, Some(value))
                    && captured_fields(vault, entry).contains(&self.field)
                    && before.as_ref().is_none_or(|before| password(vault, entry) == *before)
                    && (!self.registrar || has(vault, entry, namecheap::OWNER, entry.username(vault)));
                if whole { Ok(()) } else { refuse(NOT_VERIFIED) }
            },
        )?;
        broker.writes.invalidate_revision(broker, None);
        Ok(())
    }
}

/// The secret requests of the broker.
#[derive(Default)]
pub struct SecretCaptures {
    config: Config,
    /// One delivery at a time for each file, from the read of the field to the end of the restart, so that an older
    /// value cannot come after a newer one. Two sinks can name one file.
    files: HashMap<String, Mutex<()>>,
}

impl SecretCaptures {
    pub fn new(config: Config) -> Self {
        let files = config.sinks.iter().map(|sink| (sink.path.clone(), Mutex::new(()))).collect();
        SecretCaptures { config, files }
    }

    pub fn capabilities(&self) -> Value {
        let sinks: BTreeSet<&str> = self.config.sinks.iter().map(|sink| sink.name.as_str()).collect();
        let mut answer = json!({
            "secret_capture_protocol": CAPTURE_PROTOCOL, "secret_capture_delivery": READ_DELIVERY,
            "secret_sink_protocol": SINK_PROTOCOL, "secret_sinks": sinks,
        });
        if cfg!(windows) {
            answer["windows_secret_sink_pipe"] = json!(true);
        }
        answer
    }

    /// Read a pinned element and save it as a protected field. The caller holds the vault lock.
    pub fn capture(&self, broker: &Broker, request: &Object, ready: &dyn Fn() -> bool) -> Outcome<Value> {
        // The pin is spent first, whatever the request says.
        let pin = broker.take_field(request.get("target"), "read").map_err(|_| Failure::from(REFUSED))?;
        let registrar = pin.read_kind() == "namecheap";
        // The code in a picture is only for an authenticator.
        if !pin.is_read() || !registrar && pin.read_kind() != "text" {
            return refuse(REFUSED);
        }
        if registrar && !is_registrar_request(&pin, request) {
            return refuse(REFUSED);
        }
        let delivery = pin.read_delivery();
        store(broker, request, registrar, delivery, |origins, deadline| {
            let started = || ready() && broker.clock.now() < deadline;
            pin.read(broker, origins, &started, deadline).ok()
        })
    }

    /// Write a captured field to a sink. Only the read of the field holds the vault lock.
    pub fn deliver(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        let keys = ["action", "sink_protocol", "sink", "field", "handle"];
        if !has_only(request, &keys) || !is_protocol(request, "sink_protocol", SINK_PROTOCOL as i64) {
            return refuse("invalid secret delivery request; nothing written");
        }
        let sink = request["sink"].as_str().and_then(|name| self.config.sink(name));
        let file = sink.and_then(|sink| self.files.get(&sink.path));
        let turn = file.map(|file| file.try_lock_for(SINK_WAIT));
        if matches!(turn, Some(None)) {
            let _vault = broker.lock_vault();
            // One use of the handle, also when the request is refused.
            let _ = broker.resolve(request.get("handle"));
            return refuse("sink busy with another delivery; nothing written");
        }
        let (sink, value) = self.read(broker, request, sink)?;
        let restarted = deliver(&self.config, sink, &value)?;
        Ok(json!({"ok": true, "state": "delivered", "sink": sink.name, "field": sink.field,
                  "restarted": restarted}))
    }

    fn read<'a>(
        &self,
        broker: &Broker,
        request: &Object,
        sink: Option<&'a Sink>,
    ) -> Outcome<(&'a Sink, Zeroizing<String>)> {
        let _vault = broker.lock_vault();
        let entry = broker
            .resolve(request.get("handle"))
            .map_err(|_| Failure::from("unknown or expired handle; search again"))?;
        let sink = sink.ok_or(Failure::from(
            "unknown sink; only sinks configured at broker start are allowed; nothing written",
        ))?;
        if request["field"] != sink.field.as_str() {
            return refuse("field does not match the sink; nothing written");
        }
        let (vault, item) = (entry.vault(), entry.entry);
        let origin = exact_origin(&sink.entry_origin);
        if !origin.is_some_and(|origin| allowed_origins(vault, item).contains(&origin)) {
            return refuse("entry is not on the sink origin; nothing written");
        }
        let value = captured_value(vault, item, &sink.field).ok_or(Failure::from(
            "entry has no valid captured protected field of this name; nothing written",
        ))?;
        Ok((sink, value))
    }

    /// The answer to a request, without the text of an unexpected error.
    pub fn dispatch(&self, broker: &Broker, request: &Object, ready: &dyn Fn() -> bool) -> Value {
        if request["action"] == "deliver-secret" {
            return self.deliver(broker, request).unwrap_or_else(|error| error.answer(DELIVERY_FAILED));
        }
        let _vault = broker.lock_vault();
        self.capture(broker, request, ready)
            .unwrap_or_else(|error| error.answer("secret capture failed; vault update not confirmed"))
    }
}

/// A registrar's key goes only from its own page into its own field of a login that exists already.
fn is_registrar_request(pin: &FieldPin, request: &Object) -> bool {
    let unset = |key: &str| matches!(request.get(key), None | Some(Value::Null | Value::Bool(false)));
    request.get("field").is_some_and(|field| field == namecheap::FIELD)
        && pin.top_url().is_some_and(|url| namecheap::KEY_PAGES.contains(&url))
        && unset("create")
        && unset("replace")
}

/// Check a capture request, read its value on the origins of its entry, and save it.
fn store(
    broker: &Broker,
    request: &Object,
    registrar: bool,
    delivery: &str,
    read: impl FnOnce(&[Origin], f64) -> Option<Zeroizing<String>>,
) -> Outcome<Value> {
    let create = request.get("create") == Some(&Value::Bool(true));
    let required = ["action", "capture_protocol", "target", "field", "metadata"];
    let optional: &[&str] =
        if create { &["start_deadline", "create"] } else { &["start_deadline", "handle", "replace"] };
    if !has_keys(request, &required, optional)
        || !is_protocol(request, "capture_protocol", CAPTURE_PROTOCOL)
        || request.get("replace").is_some_and(|replace| !replace.is_boolean())
    {
        return refuse("invalid secret capture request; nothing saved");
    }
    let field = request["field"].as_str().filter(|name| entries::is_capture_field(name));
    let field = field.ok_or(Failure::from(
        "invalid field name; use letters, digits and underscores, not a standard or akdbx field",
    ))?;
    let now = broker.clock.now();
    let deadline = request.get("start_deadline").and_then(Value::as_f64);
    let deadline = deadline
        .filter(|deadline| now < *deadline && *deadline <= now + MAX_WAIT)
        .ok_or(Failure::from("secret capture not started: request expired; nothing saved"))?;
    let destination = Destination::of(broker, request, field, registrar)?;
    let value = read(&destination.origins, deadline)
        .filter(|value| is_line(value) && (!registrar || namecheap::is_key(value)))
        .ok_or(Failure::from(REFUSED))?;
    destination
        .save(broker, &value)
        .map_err(|error| Failure::from(error.text("secret save failed; vault update not confirmed")))?;
    Ok(json!({"ok": true, "state": "saved", "created": create, "field": field,
              "length": value.chars().count(), "metadata": request["metadata"], "capture_delivery": delivery}))
}

#[cfg(test)]
mod tests;
