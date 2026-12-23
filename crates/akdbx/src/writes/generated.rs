//! Generated passwords: filled into a site's form first, and saved only after the site accepted them.

use super::*;
use crate::broker::Source;
use crate::entries::{additional_origins, check_time, check_write_clock, selected};
use crate::site_url::{Origin, https_origin};
use std::cell::RefCell;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";

pub fn generated_capabilities() -> Value {
    json!({"generated_entry_protocol": 1, "generated_single_field": true, "generated_additional_urls": true})
}

fn generated_origin(url: &str) -> Outcome<Origin> {
    https_origin(url)
        .map_err(|_| "generated resets require a verified ASCII HTTPS site URL without credentials".into())
}

/// A password with at least one character of each class. Whole passwords are rejected instead of placing a
/// character of each class, which would favour some positions.
fn generate(length: usize, symbols: &str) -> Zeroizing<String> {
    let classes: Vec<&str> =
        [LOWER, UPPER, DIGITS, symbols].into_iter().filter(|set| !set.is_empty()).collect();
    let alphabet: Vec<char> = classes.iter().flat_map(|set| set.chars()).collect();
    loop {
        let mut password = Zeroizing::new(String::with_capacity(length));
        password.extend((0..length).map(|_| alphabet[random::below(alphabet.len() as u32) as usize]));
        if classes.iter().all(|set| password.contains(|c| set.contains(c))) {
            return password;
        }
    }
}

impl Writes {
    pub(super) fn stage_generated(
        &self,
        write: &mut Write,
        request: &Object,
        single_field: bool,
    ) -> Outcome<Value> {
        generated_origin(&write.values["url"])?;
        let length = request.get("length").map_or(Some(24), Value::as_u64);
        let symbols = request.get("symbols").map_or(Some("!@#$%*-_+=?"), Value::as_str);
        let (Some(length @ 16..=128), Some(symbols)) = (length, symbols) else {
            return refuse(POLICY);
        };
        if symbols.len() > 32 || !symbols.chars().all(|c| c.is_ascii_punctuation()) {
            return refuse(POLICY);
        }
        let mut unique = String::new();
        for symbol in symbols.chars() {
            if !unique.contains(symbol) {
                unique.push(symbol);
            }
        }
        write.password = Some(generate(length as usize, &unique));
        write.private_page = false;
        write.single_field = single_field;
        write.fill_refs =
            GeneratedField::needed(single_field).iter().map(|field| (random::hex(32), *field)).collect();
        let handles: Object =
            write.fill_refs.iter().map(|(handle, field)| (field.name().to_owned(), json!(handle))).collect();
        let mut receipt = json!({"ok": true, "write_handle": write.handle, "state": "pending",
                                 "fill_handles": handles});
        if single_field {
            receipt["single_field"] = json!(true);
        }
        Ok(receipt)
    }

    /// Fill the generated password into one field of the form.
    pub fn fill(&self, broker: &Broker, request: &Object, ready: &dyn Fn() -> bool) -> Outcome<Value> {
        self.prune(broker);
        let found = request.get("handle").and_then(Value::as_str).and_then(|reference| {
            let mut store = self.store.lock();
            store.operations.values_mut().find_map(|write| {
                let field = write.fill_refs.shift_remove(reference)?;
                Some((write.clone(), field))
            })
        });
        let Some((write, field)) = found else {
            return refuse("unknown or expired generated fill handle; start again");
        };
        broker.note_generated(&write.values, field.name());
        let password = match &write.password {
            Some(password) if write.state == State::Pending && write.revision == self.revision() => password,
            _ => return refuse("stale generated password; start again"),
        };
        self.require_available(broker)?;
        let open = broker.vault().ok_or(Failure::Other)?;
        let entry = match write.uuid {
            Some(uuid) => {
                let entry = selected(&open.vault, uuid, &write.values)?;
                Some((entry, check_write_clock(&open.vault, entry, &broker.wall_clock)?))
            }
            None => None,
        };
        const ALLOWED: [&str; 6] =
            ["action", "handle", "target_url", "start_deadline", "target", "target_protocol"];
        if !has_keys(request, &[], &ALLOWED) {
            return refuse("autofill not started: unsupported target request");
        }
        let Some(target) = request.get("target_url").and_then(Value::as_str) else {
            return refuse("verified target URL required");
        };
        let origin = generated_origin(target)?;
        // The same origins as for a login fill, from the entry as it is now. A new entry has only its URL.
        let main = generated_origin(&write.values["url"])?;
        let more = entry.map(|(entry, _)| additional_origins(&open.vault, entry)).unwrap_or_default();
        if origin != main && !more.contains(&origin) {
            return refuse("target site mismatch; no password filled");
        }
        // At the delivery boundary check only the metadata of the files: a changed key file was read before.
        let refused: RefCell<Option<Failure>> = RefCell::new(None);
        let checked = || {
            if !ready() {
                return false;
            }
            let check = if self.available(broker, false) {
                entry.map_or(Ok(()), |(_, latest)| check_time(latest, &broker.wall_clock))
            } else {
                refuse(UNAVAILABLE)
            };
            check.map_err(|error| *refused.borrow_mut() = Some(error)).is_ok()
        };
        let mut fill = Object::new();
        fill.insert("action".into(), "fill".into());
        fill.insert("mode".into(), "password".into());
        for key in ["start_deadline", "target", "target_protocol"] {
            fill.insert(key.into(), request.get(key).cloned().unwrap_or(Value::Null));
        }
        // The delivery sees only the asserted origin, so the pinned document must have exactly that one.
        let answer = broker.fill(Source::Generated { password: password.clone(), origin }, &fill, &checked);
        if let Some(error) = refused.into_inner()
            && answer["delivery"] != "uncertain"
        {
            return Err(error);
        }
        if answer["ok"] == true {
            self.update(&write.handle, |write| write.filled.insert(field));
        }
        Ok(answer)
    }

    /// Save a generated password after the site accepted it. The number of fields was fixed at the start, so
    /// a commit cannot ask for fewer.
    pub fn commit_generated(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        if !has_keys(request, &[], &["action", "write_handle", "site_accepted"]) {
            return refuse("commit accepts only a write handle and explicit site acceptance");
        }
        let write = self.get(broker, request.get("write_handle"));
        let Some(write) = write.filter(|write| write.state == State::Pending && write.is_generated()) else {
            return refuse("unknown or expired generated password; start again");
        };
        let accepted = request.get("site_accepted") == Some(&Value::Bool(true));
        if !accepted || !write.filled.iter().eq(GeneratedField::needed(write.single_field)) {
            return refuse(if write.single_field {
                "the password fill and explicit site acceptance are required"
            } else {
                "both fills and explicit site acceptance are required"
            });
        }
        let password = write.password.unwrap_or_default();
        Ok(self.submit(broker, &write.handle, &password, Some(&password), Some(true), None))
    }
}

const POLICY: &str = "generation policy requires length 16..128 and at most 32 ASCII punctuation symbols";
