//! Card processors: the user's own approved list in the vault, and signed submissions to the built-in list.
//!
//! Both widen what may receive card fields, so only a private page with the vault passkey or master password
//! finishes them.

use super::*;
use crate::entries::{self, next_version_time, set_modified};
use crate::json::refused;
use crate::processor_list::{
    self as list, APPROVAL_PROTOCOL, Action, PROCESSOR_ORIGINS, SUBMISSION_PROTOCOL, approved_covers,
    https_origin, is_built_in, processor_origin, site_of,
};

const NOT_SIGNED: &str = "the submission could not be signed";
const BUILT_IN: &str = "processor is already on the built-in list; no approval needed";
const NOT_VERIFIED: &str = "processor list save verification failed; vault update not confirmed";

/// The longest shop address that is read.
const MAX_URL: usize = 4096;

fn page_values(values: &[(&str, &str)]) -> Fields {
    values.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())).collect()
}

impl Broker {
    /// The user's approved card processor origins; none while the vault is locked.
    pub fn approved_processors(&self) -> Vec<String> {
        self.vault().map(|open| list::vault_origins(&open.vault)).unwrap_or_default()
    }
}

impl Writes {
    /// Prepare the page on which the user can approve one processor origin. This writes nothing.
    pub fn stage_processor(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        const PROTOCOL: &str = "card_processor_approval_protocol";
        if !has_keys(request, &["action", "origin", "shop", PROTOCOL], &["valid_minutes"])
            || !is_protocol(request, PROTOCOL, APPROVAL_PROTOCOL)
        {
            return refuse("processor approvals accept only one origin, the shop page and valid_minutes");
        }
        let origin = request.get("origin").and_then(Value::as_str).and_then(processor_origin);
        let origin = origin.ok_or(Failure::from(
            "processor must be an exact HTTPS origin on a registrable domain, such as https://pay.example.com (no \
             path, no IP address)",
        ))?;
        let shop = request.get("shop").and_then(Value::as_str).and_then(|shop| https_origin(shop, MAX_URL));
        let Some((shop_site, shop)) = shop.and_then(|shop| Some((site_of(&shop)?, shop))) else {
            return refuse("shop must be the HTTPS checkout page where the card frame was met");
        };
        if site_of(origin).as_ref() == Some(&shop_site) {
            return refuse("processor is on the shop's own site; card frames there need no approval");
        }
        if is_built_in(origin) {
            return refuse(BUILT_IN);
        }
        self.require_available(broker)?;
        let approved = broker.approved_processors();
        if approved.iter().any(|known| known == origin) {
            return refuse("processor is already on your approved list");
        }
        if approved_covers(origin, &approved) {
            return refuse("processor's site is already on your approved list; no approval needed");
        }
        let values = page_values(&[("origin", origin), ("shop", &shop), ("mode", "approve")]);
        let mut receipt = self.processor_page(broker, request, values)?;
        extend(&mut receipt, json!({"origin": origin, "shop": shop}));
        Ok(receipt)
    }

    /// Prepare the page for a signed submission of one origin to the built-in list.
    pub fn stage_processor_submission(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        const PROTOCOL: &str = "card_processor_submission_protocol";
        let remove = request.get("remove").and_then(Value::as_bool);
        let valid = has_keys(request, &["action", "origin", "remove", PROTOCOL], &["valid_minutes"])
            && is_protocol(request, PROTOCOL, SUBMISSION_PROTOCOL);
        let Some(remove) = remove.filter(|_| valid) else {
            return refuse("processor submissions accept only one origin, remove and valid_minutes");
        };
        self.require_pages()?;
        let open = broker.vault().ok_or(Failure::Other)?;
        let origin = request.get("origin").and_then(Value::as_str);
        let action = list::submission_action(&open.vault, *self.submitters.read(), origin, remove)?;
        let origin = origin.unwrap_or_default();
        let mode = format!("send-{}", action.name());
        let values = page_values(&[("origin", origin), ("mode", &mode)]);
        let mut receipt = self.processor_page(broker, request, values)?;
        extend(&mut receipt, json!({"origin": origin, "submission_action": action.name()}));
        Ok(receipt)
    }

    fn processor_page(&self, broker: &Broker, request: &Object, values: Fields) -> Outcome<Value> {
        let generation = broker.link_generation();
        self.prepared_page(broker, Kind::Processor, request, values, None, |write| {
            write.link_generation = generation;
        })
    }

    /// After the user's approval: add the origin to the vault list, or sign a submission, or both with `send`.
    pub fn approve_processor(&self, broker: &Broker, handle: &str, send: bool) -> Value {
        let Some(write) = self.live(broker, handle, Kind::Processor) else {
            return refused("unknown or expired request; start again");
        };
        let mode = write.values.get("mode").map_or("", String::as_str);
        let origin = write.values.get("origin").map_or("", String::as_str);
        let other = if mode == "approve" { NOT_CONFIRMED } else { NOT_SIGNED };
        self.attempt(broker, &write, other, other, || {
            self.check_revision(&write, STALE)?;
            let submission = match mode {
                "approve" => {
                    self.add_processor(broker, &write, origin)?;
                    // The approval is saved: a failure of the submission has its own message.
                    send.then(|| {
                        let open = broker.vault().ok_or(Failure::Other)?;
                        if !list::is_trusted(&open.vault, *self.submitters.read()) {
                            return refuse("this vault has no trusted submission key");
                        }
                        list::sign_submission(&open.vault, Action::Add, origin, broker.wall_clock.now())
                    })
                }
                "send-add" | "send-remove" => {
                    let open = broker.vault().ok_or(Failure::Other)?;
                    let remove = mode == "send-remove";
                    let action =
                        list::submission_action(&open.vault, *self.submitters.read(), Some(origin), remove)?;
                    let now = broker.wall_clock.now();
                    Some(Ok(list::sign_submission(&open.vault, action, origin, now)?))
                }
                _ => return refuse("unknown or expired request; start again"),
            };
            let keep = broker.clock.now() + SUBMISSION_KEEP;
            self.update(handle, |write| match submission {
                Some(Ok(submission)) => {
                    write.submission = Some(submission);
                    write.expires = write.expires.max(keep);
                }
                Some(Err(error)) => write.submission_error = Some(error.text(NOT_SIGNED)),
                None => {}
            });
            Ok(())
        })
    }

    fn add_processor(&self, broker: &Broker, write: &Write, origin: &str) -> Outcome<()> {
        self.require_available(broker)?;
        if is_built_in(origin) {
            return refuse(BUILT_IN);
        }
        let shop = write.values.get("shop").ok_or(Failure::Other)?;
        let when = time_text(broker.wall_clock.now());
        let open = broker.vault().ok_or(Failure::Other)?;
        // An update is a new version: a strictly newer time, so that merges keep it.
        let current = match list::list_entry(&open.vault) {
            Some(entry) => {
                let changed = next_version_time(&open.vault, entry, &broker.wall_clock, None)?;
                Some((entry.uuid(&open.vault), changed))
            }
            None => None,
        };
        broker.commit(
            |candidate| {
                let entry = list::append_origin(candidate, origin, shop, &when)?;
                if let Some((uuid, changed)) = current
                    && entry.uuid(candidate) == uuid
                {
                    set_modified(candidate, entry, changed);
                }
                Ok(())
            },
            |candidate| {
                let listed = list::vault_origins(candidate).iter().any(|known| known == origin);
                let updated = current.is_none_or(|(uuid, changed)| {
                    list::list_entries(candidate).into_iter().any(|entry| {
                        entry.uuid(candidate) == uuid && entries::modified(candidate, entry) == Some(changed)
                    })
                });
                if listed && updated { Ok(()) } else { refuse(NOT_VERIFIED) }
            },
        )?;
        self.invalidate_revision(broker, Some(&write.handle));
        Ok(())
    }

    /// The built-in list, the user's vault list and the public line of the submission key.
    pub fn processor_list(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        if !has_keys(request, &["action"], &[]) {
            return refuse("processor-list takes no options");
        }
        let open = broker.vault().ok_or(Failure::Other)?;
        let vault = &open.vault;
        Ok(json!({"ok": true, "built_in": *PROCESSOR_ORIGINS, "approved": list::vault_origins(vault),
                  "list_entry": list::list_entry(vault).map(|_| list::LIST_TITLE),
                  "submission_key": list::public_line(vault)?,
                  "submission_key_trusted": list::is_trusted(vault, *self.submitters.read())}))
    }

    /// Make the vault's submission key once, and answer only its public line. The key signs nothing here: that
    /// needs the user's approval, and the repository trusts the key only after a reviewed change of its file.
    pub fn processor_key(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        if !has_keys(request, &["action"], &[]) {
            return refuse("processor-key takes no options");
        }
        self.require_available(broker)?;
        let open = broker.vault().ok_or(Failure::Other)?;
        let mut key = list::public_line(&open.vault)?;
        let created = key.is_none();
        if created {
            broker
                .commit(list::create_key, |candidate| match list::public_line(candidate) {
                    Ok(Some(_)) => Ok(()),
                    Ok(None) => refuse("submission key save verification failed; vault update not confirmed"),
                    Err(_) => refuse(NOT_CONFIRMED),
                })
                .map_err(|error| error.or(NOT_CONFIRMED))?;
            self.invalidate_revision(broker, None);
            key = list::public_line(&broker.vault().ok_or(Failure::Other)?.vault)?;
        }
        let open = broker.vault().ok_or(Failure::Other)?;
        Ok(json!({"ok": true, "created": created && key.is_some(), "submission_key": key,
                  "submission_key_trusted": list::is_trusted(&open.vault, *self.submitters.read()),
                  "list_file": list::SUBMITTERS_FILE}))
    }
}

#[cfg(all(test, unix))]
mod tests;
