//! Automatic authenticator enrollment: take a site's setup key directly from its page.
//!
//! The caller pins the element where the page shows its setup key, or the picture of its QR code. The broker reads
//! the element itself, checks that the page is on an origin of the selected entry, and saves the key as the entry's
//! pending authenticator: a protected field beside the authenticator that the entry has. That one does not change,
//! so a failed or repeated enrollment cannot destroy it.
//!
//! A fill can then use the pending key for the site's check of a first code. After the site accepted it, a commit
//! moves the key into the standard field, or discards it. No key or code is in an answer, a log or an error.

use crate::broker::{Broker, EntryRef};
use crate::entries::{
    self, Fields, TOTP_PENDING, allowed_origins, check_write_clock, is_card, is_identity, metadata,
    next_version_time, selected, set_modified, validate_metadata, with_uuid,
};
use crate::failure::{Failure, Outcome, refuse};
use crate::field_pin::FieldPin;
use crate::json::{Object, Value, json, refused};
use crate::totp::{self, Configuration, TotpError, parse_setup};
use akdbx_kdbx::{Entry, Vault};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const PROTOCOL: i64 = 1;
/// A read pin that decodes a QR code. The code must hold an `otpauth` address.
pub const QR_PROTOCOL: i64 = 1;
pub const REFUSED: &str = "authenticator capture refused: target missing, expired, changed, hidden, not a supported \
                           TOTP setup key or URI, or not on the entry origin; nothing saved";
/// All the reasons at once: the text never tells which check failed.
pub const QR_REFUSED: &str = "authenticator QR capture refused: target missing, expired, changed, hidden, \
                              cross-origin, not exactly one QR code, not an otpauth TOTP URI, or not on the entry \
                              origin; nothing saved";
const NATIVE_REFUSED: &str =
    "authenticator capture refused: native controls cannot verify the site origin; nothing saved";
const INVALID: &str = "invalid authenticator capture request; nothing saved";
const NOT_SAVED: &str = "authenticator save failed; vault update not confirmed";
const NOT_VERIFIED: &str = "authenticator save verification failed; vault update not confirmed";
const OTP: &str = "otp";
/// How far in the future a request may put its deadline.
const MAX_WAIT: f64 = 4.0;

pub fn capabilities() -> Value {
    json!({"totp_capture_protocol": PROTOCOL, "totp_qr_capture_protocol": QR_PROTOCOL})
}

/// The address of the pending key. Only a value that this broker wrote: the normal form of a valid setup.
fn pending_uri(vault: &Vault, entry: Entry) -> Option<Zeroizing<String>> {
    if !entry.is_protected(vault, TOTP_PENDING) {
        return None;
    }
    let value = entry.field(vault, TOTP_PENDING).filter(|value| value.starts_with("otpauth://totp/"))?;
    let uri = parse_setup(value, "").ok()?.uri();
    (uri.as_str() == value).then_some(uri)
}

pub fn read_pending(vault: &Vault, entry: Entry) -> Result<Configuration, TotpError> {
    let uri = pending_uri(vault, entry)
        .ok_or(TotpError("no pending captured authenticator on this entry; capture it first"))?;
    parse_setup(&uri, "")
}

/// The exact saved authenticator, to prove that a capture left it alone.
fn saved_state(vault: &Vault, entry: Entry) -> (bool, bool, Option<Zeroizing<String>>) {
    let value = entry.field(vault, OTP).map(|value| Zeroizing::new(value.to_owned()));
    (entry.has_field(vault, OTP), entry.is_protected(vault, OTP), value)
}

fn password(vault: &Vault, entry: Entry) -> Option<Zeroizing<String>> {
    entry.password(vault).map(|value| Zeroizing::new(value.to_owned()))
}

fn has_protocol(request: &Object) -> bool {
    request.get("totp_capture_protocol").and_then(Value::as_i64) == Some(PROTOCOL)
}

/// The selected entry, checked against the metadata that the caller saw.
struct Selection {
    entry: EntryRef,
    uuid: Uuid,
    values: Fields,
}

impl Selection {
    fn new(broker: &Broker, request: &Object) -> Outcome<Self> {
        const MISMATCH: &str = "entry metadata mismatch; search again";
        let entry = broker
            .resolve(request.get("handle"))
            .map_err(|_| Failure::from("unknown or expired handle; search again"))?;
        let (vault, item) = (entry.vault(), entry.entry);
        if is_card(vault, item) || is_identity(vault, item) {
            return refuse("card and identity records cannot hold an authenticator");
        }
        let values =
            entries::fields(request.get("metadata")).filter(|values| metadata(vault, item) == *values);
        let values = values.ok_or(Failure::from(MISMATCH))?;
        // As for an import: a title, an account for the key's label, and a site address.
        validate_metadata(&values, false)?;
        check_write_clock(vault, item, &broker.wall_clock)?;
        broker.writes.require_available(broker)?;
        let uuid = entry.uuid().ok_or(Failure::Other)?;
        let open = broker.vault().ok_or(Failure::Other)?;
        if with_uuid(&open.vault, uuid).len() != 1 {
            return refuse(MISMATCH);
        }
        Ok(Selection { entry, uuid, values })
    }

    /// Save a change of the entry. `mutate` and `verify` get the entry in the vault to save.
    fn commit(
        &self,
        broker: &Broker,
        mutate: impl FnOnce(&mut Vault, Entry) -> Outcome<()>,
        verify: impl FnOnce(&Vault, Entry) -> bool,
    ) -> Outcome<()> {
        let before = password(self.entry.vault(), self.entry.entry);
        broker.commit(
            |candidate| {
                let entry = selected(candidate, self.uuid, &self.values)?;
                mutate(candidate, entry)
            },
            |candidate| {
                let entry = selected(candidate, self.uuid, &self.values)?;
                let whole = verify(candidate, entry) && password(candidate, entry) == before;
                if whole { Ok(()) } else { refuse(NOT_VERIFIED) }
            },
        )?;
        broker.writes.invalidate_revision(broker, None);
        Ok(())
    }
}

/// Read the setup key of a pinned element and save it as the entry's pending authenticator. The caller holds the
/// vault lock.
pub fn capture(broker: &Broker, request: &Object, ready: &dyn Fn() -> bool) -> Value {
    let qr = request.get("read_kind").and_then(Value::as_str) == Some("qr");
    let refusal = refused(if qr { QR_REFUSED } else { REFUSED });
    // The pin is spent first, also one of a native control, which has no verified origin.
    let pin = match broker.take_field(request.get("target"), "read") {
        Err(_) => return refusal,
        Ok(FieldPin::Native(_)) => return refused(NATIVE_REFUSED),
        Ok(pin) if !pin.is_read() => return refusal,
        Ok(pin) => pin,
    };
    let keys = ["action", "totp_capture_protocol", "target", "handle", "metadata", "start_deadline"];
    let whole = keys.iter().all(|key| request.contains_key(*key))
        && request.len() == keys.len() + usize::from(request.contains_key("read_kind"));
    if !whole || request.contains_key("read_kind") && !qr || !has_protocol(request) {
        return refused(INVALID);
    }
    // The pin and the request must agree on what is read.
    if pin.read_kind() != (if qr { "qr" } else { "text" }) {
        return refusal;
    }
    let now = broker.clock.now();
    let deadline = request["start_deadline"].as_f64().filter(|deadline| *deadline > now);
    let Some(deadline) = deadline.filter(|deadline| *deadline <= now + MAX_WAIT) else {
        return refused("authenticator capture not started: request expired; nothing saved");
    };
    let selection = match Selection::new(broker, request) {
        Ok(selection) => selection,
        Err(error) => return error.answer("authenticator capture failed; vault update not confirmed"),
    };
    let (vault, item) = (selection.entry.vault(), selection.entry.entry);
    let delivery = pin.read_delivery();
    let started = || ready() && broker.clock.now() < deadline;
    let read = || {
        let value = pin.read(broker, &allowed_origins(vault, item), &started, deadline).ok()?;
        if qr && !value.starts_with("otpauth:") {
            return None;
        }
        let uri = parse_setup(&value, &selection.values["username"]).ok()?.uri();
        // The check of the save reads the address back in the same way.
        (parse_setup(&uri, "").ok()?.uri() == uri).then_some(uri)
    };
    let Some(uri) = read() else { return refusal };
    let had_otp = totp::configured(vault, item);
    let before = saved_state(vault, item);
    let saved = selection.commit(
        broker,
        |candidate, entry| {
            let changed = next_version_time(candidate, entry, &broker.wall_clock, None)?;
            entry.save_history(candidate);
            entry.set_field(candidate, TOTP_PENDING, &uri, Some(true));
            set_modified(candidate, entry, changed);
            Ok(())
        },
        |candidate, entry| {
            pending_uri(candidate, entry).as_ref() == Some(&uri) && saved_state(candidate, entry) == before
        },
    );
    if let Err(error) = saved {
        return error.answer(NOT_SAVED);
    }
    json!({"ok": true, "state": "pending", "totp_configured": had_otp, "metadata": request["metadata"],
           "capture_delivery": delivery})
}

/// Move the pending key into the standard field after the site accepted it, or discard it. The caller holds the
/// vault lock.
pub fn commit(broker: &Broker, request: &Object) -> Value {
    let keys = ["action", "totp_capture_protocol", "handle", "metadata", "decision"];
    let decision = request.get("decision").and_then(Value::as_str);
    let accept = decision == Some("site-accepted");
    let replace = request.get("replace");
    let valid = keys.iter().all(|key| request.contains_key(*key))
        && request.len() == keys.len() + usize::from(replace.is_some())
        && has_protocol(request)
        && (accept || decision == Some("discard"))
        && replace.is_none_or(|replace| replace.is_boolean() && accept);
    if !valid {
        return refused("invalid authenticator commit request; nothing changed");
    }
    let selection = match Selection::new(broker, request) {
        Ok(selection) => selection,
        Err(error) => return error.answer(NOT_SAVED),
    };
    let (vault, item) = (selection.entry.vault(), selection.entry.entry);
    let Some(uri) = pending_uri(vault, item) else {
        return refused("no pending captured authenticator on this entry; nothing changed");
    };
    let replaced = totp::configured(vault, item);
    if accept && replaced && replace != Some(&Value::Bool(true)) {
        return refused("TOTP already configured; explicit --replace is required; pending key kept");
    }
    let before = saved_state(vault, item);
    let saved = selection.commit(
        broker,
        |candidate, entry| {
            if pending_uri(candidate, entry).as_ref() != Some(&uri) || saved_state(candidate, entry) != before
            {
                return refuse("entry changed; search again");
            }
            let changed = next_version_time(candidate, entry, &broker.wall_clock, None)?;
            entry.save_history(candidate);
            if accept {
                // Protected also when the field was there before without protection.
                entry.set_field(candidate, OTP, &uri, Some(true));
            }
            entry.remove_field(candidate, TOTP_PENDING);
            set_modified(candidate, entry, changed);
            Ok(())
        },
        |candidate, entry| {
            let state = saved_state(candidate, entry);
            let right = if accept { state == (true, true, Some(uri.clone())) } else { state == before };
            right && !entry.has_field(candidate, TOTP_PENDING)
        },
    );
    if let Err(error) = saved {
        return error.answer(NOT_SAVED);
    }
    if accept {
        json!({"ok": true, "state": "saved", "replaced": replaced, "metadata": request["metadata"]})
    } else {
        json!({"ok": true, "state": "discarded", "metadata": request["metadata"]})
    }
}
