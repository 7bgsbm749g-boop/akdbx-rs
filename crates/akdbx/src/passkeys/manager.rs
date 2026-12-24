//! Pins, the answers to pages, receipts and commits. Work on the vault runs under the broker's vault lock.

use super::credential::{Registration, credential_bytes};
use super::options::{CreateOptions, GetOptions};
use super::record::same_fields;
use super::*;
use crate::broker::{Broker, EntryRef};
use crate::entries::{
    self, Fields, PASSKEY_PENDING, allowed_origins, is_card, is_identity, is_secret_record,
};
use crate::extension_route::facts::document_origin;
use crate::extension_route::refusals::{ExtensionError, Result as RouteResult, require};
use crate::extension_route::{Channel, ExtensionPin, Needs, PinCall, PinKind};
use crate::failure::{Failure, Outcome, refuse};
use crate::json::{Object, SecretObject, Value, has_only, json, refused};
use crate::page_url::LIMIT;
use crate::site_url::Origin;
use crate::writes::has_keys;
use akdbx_kdbx::{Entry, Vault};
use indexmap::IndexMap;
use parking_lot::{Condvar, Mutex};
use std::time::Duration;
use uuid::Uuid;

const INVALID: &str = "invalid passkey request; nothing changed";
const NOT_ON_ORIGIN: &str = "passkey refused: the page origin is not one of the entry origins";
const NO_PASSKEY: &str =
    "passkey refused: the entry has no passkey for this site; register one first (pin-passkey --mode create)";
/// One registration of an entry at a time: a commit names only the entry, so a second one could replace the first.
const PENDING: &str =
    "passkey refused: the entry has a pending passkey; commit-passkey --site-accepted or --discard it first";
const NOT_PINNED: &str = "passkey pin refused: page missing, changed or not the top document, or no paired fill \
                          extension 0.22.0 or newer; list frames and pin again";
const NOT_VERIFIED: &str = "passkey save verification failed; vault update not confirmed";
const NOT_SAVED: &str = "passkey save failed; vault update not confirmed";
const MISMATCH: &str = "entry metadata mismatch; search again";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Create,
    Get,
}

impl Mode {
    fn parse(name: &str) -> Option<Mode> {
        match name {
            "create" => Some(Mode::Create),
            "get" => Some(Mode::Get),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Mode::Create => "create",
            Mode::Get => "get",
        }
    }
}

/// What an agent approved with one pin.
#[derive(Clone)]
struct Record {
    token: String,
    mode: Mode,
    origin: Origin,
    rp_id: Option<String>,
    entry: Uuid,
    metadata: Fields,
    expires: f64,
    /// The page's request took the pin, and its receipt comes soon. A wait for the result then never says expired.
    answering: bool,
}

#[derive(Default)]
struct Tables {
    /// By the browser's number of the pin.
    records: IndexMap<String, Record>,
    /// The receipts by the agent's token, with the end of their time.
    results: IndexMap<String, (Value, f64)>,
}

impl Tables {
    fn prune(&mut self, now: f64) {
        self.records.retain(|_, record| record.expires + RESULT_TTL > now);
        self.results.retain(|_, (_, expires)| *expires > now);
        while self.results.len() > MAX_RESULTS {
            self.results.shift_remove_index(0);
        }
    }

    fn finish(&mut self, record: &Record, receipt: Value, now: f64) {
        self.results.insert(record.token.clone(), (receipt, now + RESULT_TTL));
        self.prune(now);
    }
}

/// Lock order: the tables, then the extension hub's state.
#[derive(Default)]
pub struct PasskeyManager {
    tables: Mutex<Tables>,
    changed: Condvar,
}

/// Whether an entry may be used on an origin.
pub fn on_origin(vault: &Vault, entry: Entry, origin: &Origin) -> bool {
    allowed_origins(vault, entry).contains(origin)
}

impl PasskeyManager {
    pub fn capabilities(&self) -> Value {
        capabilities()
    }

    /// Use up a search handle, and check that its entry is still the one that the agent saw.
    fn selected(&self, broker: &Broker, request: &Object, write: bool) -> Outcome<(EntryRef, Uuid, Fields)> {
        let found = broker.resolve(request.get("handle"));
        let found = found.map_err(|_| Failure::from("unknown or expired handle; search again"))?;
        let (vault, entry) = (found.vault(), found.entry);
        if is_card(vault, entry) || is_identity(vault, entry) || is_secret_record(vault, entry) {
            return refuse("card, identity and secret records cannot hold a passkey");
        }
        let values = entries::fields(request.get("metadata"));
        let values = values.filter(|values| *values == entries::metadata(vault, entry));
        let values = values.ok_or(Failure::from(MISMATCH))?;
        entries::validate_metadata(&values, false)?;
        if write {
            entries::check_write_clock(vault, entry, &broker.wall_clock)?;
            broker.writes.require_available(broker)?;
        }
        let present = broker.vault().ok_or(Failure::Other)?;
        let uuid = found.uuid().ok_or(Failure::from(MISMATCH))?;
        if entries::with_uuid(&present.vault, uuid).len() != 1 {
            return refuse(MISMATCH);
        }
        Ok((found, uuid, values))
    }

    // ----- pin -----

    /// Arm the document of a page for one WebAuthn call. The caller holds the vault lock.
    pub fn pin(&self, broker: &Broker, request: &Object) -> Value {
        self.try_pin(broker, request)
            .unwrap_or_else(|error| error.answer("passkey pin refused; nothing changed"))
    }

    fn try_pin(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        let required = [
            "action",
            "passkey_protocol",
            "route",
            "page_id",
            "frame_id",
            "top_url",
            "mode",
            "handle",
            "metadata",
        ];
        let known = has_keys(request, &required, &["rp_id"])
            && request["route"] == "extension"
            && is_protocol(request);
        if !known {
            return refuse(INVALID);
        }
        let mode = Mode::parse(word(&request["mode"])?).ok_or(Failure::from(INVALID))?;
        let rp_id = request.get("rp_id");
        if rp_id.is_some_and(|rp_id| !rp_id.is_string()) {
            return refuse(INVALID);
        }
        let top_url = request["top_url"].as_str().unwrap_or_default();
        let origin = document_origin(top_url).map_err(|_| Failure::from(INVALID))?;
        let mut rp_id = rp_id.and_then(Value::as_str).map(str::to_owned);
        if rp_id.as_ref().is_some_and(|rp_id| !rp_id_valid(rp_id, &origin)) {
            return refuse("passkey refused: --rp-id is not valid for the page origin");
        }
        let (found, uuid, metadata) = self.selected(broker, request, mode == Mode::Create)?;
        let (vault, entry) = (found.vault(), found.entry);
        if !on_origin(vault, entry, &origin) {
            return refuse(NOT_ON_ORIGIN);
        }
        match mode {
            Mode::Create if pending(vault, entry) => return refuse(PENDING),
            Mode::Create => {}
            Mode::Get => {
                let known = stored(vault, entry).map(|stored| stored.rp_id);
                let known = known.filter(|known| {
                    rp_id_valid(known, &origin) && rp_id.as_ref().is_none_or(|rp_id| rp_id == known)
                });
                rp_id = Some(known.ok_or(Failure::from(NO_PASSKEY))?);
            }
        }
        let call = PinCall {
            kind: PinKind::Passkey,
            mode: mode.name(),
            spec: json!({"mode": mode.name(), "ttl_ms": (PIN_TTL * 1000.0) as i64}),
            frame_url: None,
            hardened: true,
            needs: Needs::Version(EXTENSION_VERSION),
            timeout: ARM_TIMEOUT,
            ttl: PIN_TTL,
        };
        let pin = broker.extension.arm(request, call).map_err(|error| match error {
            ExtensionError::Build(error) => Failure::from(error.0),
            ExtensionError::Reason(code) => {
                Failure::from(format!("passkey pin refused ({code}): {}", describe(code)))
            }
            _ => Failure::from(NOT_PINNED),
        })?;
        if pin.chain().depth() != 1 || broker.clock.now() >= pin.expires {
            return refuse("passkey pin refused: the page changed; list frames and pin again");
        }
        let (pin_id, expires) = (pin.pin_id().to_owned(), pin.expires);
        let token = broker.extension.publish(pin);
        let token = token.map_err(|_| Failure::from("passkey pin refused: too many open pins; retry"))?;
        let record = Record {
            token: token.clone(),
            mode,
            origin: origin.clone(),
            rp_id,
            entry: uuid,
            metadata,
            expires,
            answering: false,
        };
        {
            let mut tables = self.tables.lock();
            tables.prune(broker.clock.now());
            tables.records.insert(pin_id, record);
        }
        Ok(json!({"ok": true, "target": token, "mode": mode.name(), "origin": origin.to_string(),
                  "expires_in": PIN_TTL as i64, "passkey_delivery": DELIVERY}))
    }

    // ----- the page's request -----

    /// Answer one sealed request of a page for an armed pin. The caller holds the vault lock.
    pub fn answer(&self, broker: &Broker, channel: &Channel, message: &Object) -> RouteResult<Value> {
        require(has_only(message, &["type", "id", "op", "pin_id", "sealed"]))?;
        let pin_id = message["pin_id"].as_str().unwrap_or_default();
        let (pin, record) = {
            // One step, so that a waiting `passkey-result` never sees the pin gone before `answering` is set.
            let mut tables = self.tables.lock();
            let Some((token, pin)) = broker.extension.take_passkey(channel, pin_id) else {
                return Err(ExtensionError::Refused);
            };
            let record = tables.records.get_mut(pin_id).filter(|record| record.token == token);
            let record = record.map(|record| {
                record.answering = true;
                record.clone()
            });
            (pin, record)
        };
        let record = record.ok_or(ExtensionError::Refused)?;
        let refusal = |error: &str| json!({"ok": false, "state": "refused", "mode": record.mode.name(), "error": error});
        let (receipt, answer) = match self.answer_page(broker, channel, &pin, &record, message.get("sealed"))
        {
            Ok((response, receipt)) => {
                let facts = json!({"tab_id": pin.tab_id(), "document_id": pin.document_id(), "pin_id": pin_id,
                                   "kind": record.mode.name()});
                let sealed = channel.seal(SecretObject::of(&response), &facts, &format!("passkey:{pin_id}"));
                (receipt, json!({"ok": true, "sealed": sealed}))
            }
            Err(PasskeyError::Refused(error)) => (refusal(&error.reason), refused(error.name)),
            Err(PasskeyError::Failed) => {
                let receipt = refusal("passkey refused: the request could not be answered; nothing saved");
                (receipt, refused("NotAllowedError"))
            }
        };
        self.finish(broker, &record, receipt);
        Ok(answer)
    }

    fn finish(&self, broker: &Broker, record: &Record, receipt: Value) {
        self.tables.lock().finish(record, receipt, broker.clock.now());
        self.changed.notify_all();
    }

    /// The credential for the page, and the receipt for the agent.
    fn answer_page(
        &self,
        broker: &Broker,
        channel: &Channel,
        pin: &ExtensionPin,
        record: &Record,
        sealed: Option<&Value>,
    ) -> Result<(Value, Value)> {
        if pin.expires <= broker.clock.now() {
            return refuse_page("passkey refused: the pin expired before the page asked; pin again");
        }
        let payload = channel.open(sealed, &format!("passkey-request:{}", pin.pin_id()));
        let asked = payload.as_ref().and_then(|payload| PageRequest::parse(payload, pin));
        let Some(PageRequest { kind, url, text }) = asked else {
            return refuse_page("passkey refused: the request did not come from the pinned document");
        };
        if kind != record.mode.name() {
            return refuse_page(
                "passkey refused: the page asked for another WebAuthn operation than the pin",
            );
        }
        if !document_origin(url).is_ok_and(|origin| origin == record.origin) {
            const GONE: &str = "passkey refused: the pinned document is no longer on the pinned origin";
            return Err(Refusal::with_name(GONE, "SecurityError").into());
        }
        let options = page_options(text, kind).ok_or(super::options::INVALID)?;
        let present = broker.vault().ok_or(PasskeyError::Failed)?;
        let entry = entries::selected(&present.vault, record.entry, &record.metadata).map_err(|_| {
            Refusal::new("passkey refused: the entry changed after the pin; search and pin again")
        })?;
        let entry = EntryRef { open: present, entry };
        if !on_origin(entry.vault(), entry.entry, &record.origin) {
            return Err(Refusal::with_name(NOT_ON_ORIGIN, "SecurityError").into());
        }
        match record.mode {
            Mode::Create => self.create(broker, &entry, record, &options),
            Mode::Get => self.sign(&entry, record, &options),
        }
    }

    /// Make a credential and save it as the entry's pending passkey.
    fn create(
        &self,
        broker: &Broker,
        found: &EntryRef,
        record: &Record,
        options: &Object,
    ) -> Result<(Value, Value)> {
        let (vault, entry) = (found.vault(), found.entry);
        let origin = record.origin.to_string();
        let options = CreateOptions::parse(options, &record.origin)?;
        if record.rp_id.as_ref().is_some_and(|rp_id| *rp_id != options.rp_id) {
            let reason = format!(
                "passkey refused: the page asked for relying party ID {}, not the pinned --rp-id",
                options.rp_id
            );
            return Err(Refusal { reason: reason.into(), name: "SecurityError" }.into());
        }
        if pending(vault, entry) {
            return Err(Refusal::with_name(PENDING, "InvalidStateError").into());
        }
        let existing = stored(vault, entry);
        let same = existing.as_ref().filter(|stored| stored.rp_id == options.rp_id);
        let known = same.and_then(|stored| credential_bytes(&stored.credential_id));
        if known.is_some_and(|id| options.exclude.contains(&id)) {
            const KNOWN: &str = "passkey refused: the site already has this entry's passkey";
            return Err(Refusal::with_name(KNOWN, "InvalidStateError").into());
        }
        let registration = Registration {
            rp_id: &options.rp_id,
            origin: &origin,
            challenge: &options.challenge,
            attachment: options.attachment.name(),
            cred_props: options.cred_props,
            backed_up: true,
        };
        let (passkey, response) = NewPasskey::new(registration.create(), &options, true);
        let text = passkey.pending_text();
        drop(passkey);
        change_entry(
            broker,
            found,
            record.entry,
            &record.metadata,
            |vault, entry| {
                if pending(vault, entry) {
                    return refuse(PENDING);
                }
                let changed = entries::next_version_time(vault, entry, &broker.wall_clock, None)?;
                entry.save_history(vault);
                entry.set_field(vault, PASSKEY_PENDING, &text, Some(true));
                entries::set_modified(vault, entry, changed);
                Ok(())
            },
            |saved, target| {
                NewPasskey::from_pending(saved, target).is_some()
                    && target.field(saved, PASSKEY_PENDING) == Some(text.as_str())
                    && same_fields((saved, target), (vault, entry))
            },
        )?;
        let receipt = json!({
            "ok": true, "state": "pending", "mode": "create", "rp_id": options.rp_id, "origin": origin,
            "passkey_configured": existing.is_some(), "metadata": entries::to_json(&record.metadata),
            "passkey_delivery": DELIVERY,
        });
        Ok((response, receipt))
    }

    fn sign(&self, found: &EntryRef, record: &Record, options: &Object) -> Result<(Value, Value)> {
        let origin = record.origin.to_string();
        let options = GetOptions::parse(options, &record.origin)?;
        let stored = stored(found.vault(), found.entry)
            .filter(|stored| Some(&stored.rp_id) == record.rp_id.as_ref() && options.rp_id == stored.rp_id)
            .ok_or_else(|| Refusal::new(NO_PASSKEY))?;
        let credential = credential_bytes(&stored.credential_id)
            .ok_or_else(|| Refusal::new("passkey refused: the stored credential ID is not base64url"))?;
        if !options.allow.is_empty() && !options.allow.contains(&credential) {
            return refuse_page(
                "passkey refused: the site asked for another credential than this entry's passkey",
            );
        }
        let response = stored
            .sign(&origin, &options.challenge)
            .map_err(|_| Refusal::new("passkey refused: the stored private key could not sign"))?;
        let receipt = json!({
            "ok": true, "state": "signed", "mode": "get", "rp_id": stored.rp_id, "origin": origin,
            "metadata": entries::to_json(&record.metadata), "passkey_delivery": DELIVERY,
        });
        Ok((response, receipt))
    }

    /// End a pin that the browser used up, but whose page request never came here.
    pub fn note(&self, broker: &Broker, channel: &Channel, message: &Object) -> RouteResult<Value> {
        require(has_only(message, &["type", "id", "op", "pin_id", "reason"]))?;
        let pin_id = message["pin_id"].as_str().filter(|id| crate::extension_route::facts::is_pin_id(id));
        let pin_id = pin_id.ok_or(ExtensionError::Refused)?;
        let text = match message["reason"].as_str() {
            Some("untrusted") => format!("passkey refused: {}", describe("untrusted")),
            Some("seal") => {
                "passkey refused: the extension could not seal the page's request; nothing saved; pin \
                             again"
                    .to_owned()
            }
            Some("no-reply") => {
                "passkey refused: the broker did not answer the extension in time; search the entry \
                                 (passkey_pending) before any retry"
                    .to_owned()
            }
            _ => return Err(ExtensionError::Refused),
        };
        let taken = {
            // The end of the pin and its receipt in one step: a waiting `passkey-result` never sees the pin gone first.
            let mut tables = self.tables.lock();
            let taken = broker.extension.take_passkey(channel, pin_id);
            let token = taken.as_ref().map(|(token, _)| token);
            let record = tables.records.get(pin_id).filter(|record| Some(&record.token) == token).cloned();
            if let Some(record) = record {
                let receipt =
                    json!({"ok": false, "state": "refused", "mode": record.mode.name(), "error": text});
                tables.finish(&record, receipt, broker.clock.now());
            }
            taken
        };
        self.changed.notify_all();
        // The end of the pin sends a message to the browser, outside the lock. Without a pin there is nothing to end.
        drop(taken);
        Ok(json!({"ok": true}))
    }

    // ----- receipts -----

    /// Wait for the receipt of a pin. The vault lock is not needed.
    pub fn result(&self, broker: &Broker, request: &Object, ready: &dyn Fn() -> bool) -> Value {
        let timeout = request.get("timeout").map_or(Some(0), Value::as_i64);
        let timeout = timeout.filter(|timeout| (0..=MAX_RESULT_WAIT).contains(timeout));
        let token = request.get("target").and_then(Value::as_str);
        let valid = has_keys(request, &["action", "passkey_protocol", "target"], &["timeout"]);
        let (Some(timeout), Some(token), true) = (timeout, token, valid && is_protocol(request)) else {
            return refused(INVALID);
        };
        let deadline = broker.clock.now() + timeout as f64;
        let mut tables = self.tables.lock();
        loop {
            if let Some((receipt, _)) = tables.results.get(token) {
                return receipt.clone();
            }
            let Some(record) = tables.records.values().find(|record| record.token == token) else {
                return refused("unknown or expired passkey pin");
            };
            let now = broker.clock.now();
            if !record.answering && (record.expires <= now || !broker.extension.has_pin(token)) {
                let error = "passkey pin ended before the page asked; nothing changed; pin again";
                return json!({"ok": false, "state": "expired", "mode": record.mode.name(), "error": error});
            }
            if now >= deadline || !ready() {
                let left = (record.expires - now).max(0.0) as i64;
                return json!({"ok": true, "state": "waiting", "mode": record.mode.name(), "expires_in": left});
            }
            let wait = Duration::try_from_secs_f64((deadline - now).min(0.25)).unwrap_or_default();
            self.changed.wait_for(&mut tables, wait);
        }
    }

    // ----- commit or discard -----

    /// Move the pending passkey into the fields of KeePassXC, or remove it. The caller holds the vault lock.
    pub fn commit(&self, broker: &Broker, request: &Object) -> Value {
        self.try_commit(broker, request).unwrap_or_else(|error| error.answer(NOT_SAVED))
    }

    fn try_commit(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        let required = ["action", "passkey_protocol", "handle", "metadata", "decision"];
        if !has_keys(request, &required, &["replace"]) || !is_protocol(request) {
            return refuse(INVALID);
        }
        let accept = match word(&request["decision"])? {
            "site-accepted" => true,
            "discard" => false,
            _ => return refuse(INVALID),
        };
        let replace = request.get("replace");
        if replace.is_some_and(|replace| !replace.is_boolean() || !accept) {
            return refuse(INVALID);
        }
        let (found, uuid, values) = self.selected(broker, request, true)?;
        let (vault, entry) = (found.vault(), found.entry);
        let Some(passkey) = NewPasskey::from_pending(vault, entry) else {
            return refuse("no pending passkey on this entry; nothing changed");
        };
        let replaced = has_parts(vault, entry);
        if accept && replaced && replace != Some(&Value::Bool(true)) {
            return refuse(
                "passkey already configured; explicit --replace is required; pending passkey kept",
            );
        }
        change_entry(
            broker,
            &found,
            uuid,
            &values,
            |target_vault, target| {
                if target.field(target_vault, PASSKEY_PENDING) != entry.field(vault, PASSKEY_PENDING)
                    || !same_fields((target_vault, target), (vault, entry))
                {
                    return refuse("entry changed; search again");
                }
                let changed = entries::next_version_time(target_vault, target, &broker.wall_clock, None)?;
                target.save_history(target_vault);
                if accept {
                    passkey.write(target_vault, target);
                }
                target.remove_field(target_vault, PASSKEY_PENDING);
                entries::set_modified(target_vault, target, changed);
                Ok(())
            },
            |saved, target| {
                let expected = if accept {
                    passkey.is_saved(saved, target)
                } else {
                    same_fields((saved, target), (vault, entry))
                };
                expected && !pending(saved, target)
            },
        )?;
        let metadata = entries::to_json(&values);
        Ok(if accept {
            json!({"ok": true, "state": "saved", "replaced": replaced, "metadata": metadata})
        } else {
            json!({"ok": true, "state": "discarded", "metadata": metadata})
        })
    }
}

/// Change the one entry with this identifier and metadata, and save the vault. `saved` checks the encrypted result,
/// which must also have the same password.
pub(crate) fn change_entry(
    broker: &Broker,
    found: &EntryRef,
    uuid: Uuid,
    values: &Fields,
    change: impl FnOnce(&mut Vault, Entry) -> Outcome<()>,
    saved: impl FnOnce(&Vault, Entry) -> bool,
) -> Outcome<()> {
    let password = found.entry.password(found.vault());
    broker.commit(
        |candidate| {
            let entry = entries::selected(candidate, uuid, values)?;
            change(candidate, entry)
        },
        |candidate| {
            let entry = entries::selected(candidate, uuid, values)?;
            if saved(candidate, entry) && entry.password(candidate) == password {
                Ok(())
            } else {
                refuse(NOT_VERIFIED)
            }
        },
    )?;
    broker.writes.invalidate_revision(broker, None);
    Ok(())
}

pub(crate) fn not_verified() -> Failure {
    NOT_VERIFIED.into()
}

fn is_protocol(request: &Object) -> bool {
    crate::writes::is_protocol(request, "passkey_protocol", PROTOCOL)
}

fn refuse_page<T>(reason: &'static str) -> Result<T> {
    Err(Refusal::new(reason).into())
}

/// The unsealed request of a page: the browser's facts and the page's text.
struct PageRequest<'a> {
    kind: &'a str,
    url: &'a str,
    text: &'a str,
}

impl<'a> PageRequest<'a> {
    /// `None` when the request is not from the pinned document.
    fn parse(payload: &'a Object, pin: &ExtensionPin) -> Option<Self> {
        let text = payload.get("value")?.as_str().filter(|text| text.chars().count() <= MAX_REQUEST)?;
        let facts = payload.get("facts")?.as_object()?;
        let same = facts.get("tab_id")?.as_i64() == Some(pin.tab_id())
            && *facts.get("document_id")? == pin.document_id()
            && *facts.get("pin_id")? == pin.pin_id();
        let keys = ["tab_id", "document_id", "pin_id", "kind", "url"];
        if payload.len() != 2 || !has_only(facts, &keys) || !same {
            return None;
        }
        // A value of another type is another operation, or no address.
        let kind = facts["kind"].as_str().unwrap_or_default();
        let url = facts["url"].as_str().filter(|url| url.chars().count() <= LIMIT).unwrap_or_default();
        Some(PageRequest { kind, url, text })
    }
}

/// A name from a request, empty for a number. A list or an object is not an invalid name: the operation fails.
fn word(value: &Value) -> Outcome<&str> {
    match value {
        Value::Array(_) | Value::Object(_) => Err(Failure::Other),
        value => Ok(value.as_str().unwrap_or_default()),
    }
}

/// The page's `publicKey` options from `{"kind": ..., "options": ...}`.
pub fn page_options(text: &str, kind: &str) -> Option<Object> {
    let Ok(Value::Object(mut request)) = serde_json::from_str(text) else { return None };
    match request.remove("options") {
        Some(Value::Object(options)) if request.len() == 1 && request.get("kind")? == kind => Some(options),
        _ => None,
    }
}
