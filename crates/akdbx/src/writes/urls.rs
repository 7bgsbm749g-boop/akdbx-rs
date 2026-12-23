//! The additional URLs of a login: same-site origins from an agent, and other sites after the user's approval.

use super::login::check_login;
use super::*;
use crate::broker::EntryRef;
use crate::entries::{
    self, TRUST_ENTRY_REFUSAL, UrlChange, additional_origins, additional_urls, check_unique,
    check_url_change, check_write_clock, exact_origin, free_additional_key, is_card, is_identity,
    is_trust_entry, metadata, next_version_time, requested_origin, selected, with_uuid,
};
use crate::json::refused;
use crate::site_url::{Origin, https_origin};
use crate::text;
use crate::versions::active_entries;

const ADDITIONAL_URLS_PROTOCOL: i64 = 1;
/// An agent that holds the page link can click a button, so the approval needs the master password.
const CROSS_SITE_URL_PROTOCOL: i64 = 1;

pub fn additional_urls_capabilities() -> Value {
    json!({"additional_urls_protocol": ADDITIONAL_URLS_PROTOCOL, "additional_urls_policy": "kp2a-exact-origin-v1"})
}

pub fn cross_site_url_capabilities() -> Value {
    json!({"cross_site_url_protocol": CROSS_SITE_URL_PROTOCOL,
           "cross_site_url_approval": "private-page-master-password-v1"})
}

impl Writes {
    /// Add or remove one additional origin. The password is neither read out nor changed.
    pub fn change_additional_url(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        let adding = request.get("action").and_then(Value::as_str) == Some("add-url");
        if !has_keys(request, &["action", "handle", "url", "additional_urls_protocol"], &[])
            || !is_protocol(request, "additional_urls_protocol", ADDITIONAL_URLS_PROTOCOL)
        {
            return refuse("additional URL changes accept only a fresh handle and one HTTPS origin");
        }
        let origin = requested_origin(request.get("url"))?;
        let found = self.url_entry(broker, request.get("handle"))?;
        let change = if adding { UrlChange::Add } else { UrlChange::Remove };
        let values = metadata(found.vault(), found.entry);
        check_url_change(found.vault(), found.entry, &origin, change)?;
        check_write_clock(found.vault(), found.entry, &broker.wall_clock)?;
        let uuid = found.uuid().ok_or(Failure::Other)?;
        self.save_url_change(broker, uuid, &values, &origin, change)?;
        self.invalidate_revision(broker, None);
        let open = broker.vault().ok_or(Failure::Other)?;
        let saved = selected(&open.vault, uuid, &values)?;
        Ok(json!({"ok": true, "state": "saved", "metadata": entries::to_json(&values),
                  "additional_urls": additional_urls(&open.vault, saved),
                  "changed": if adding { "added" } else { "removed" }, "url": format!("{origin}/")}))
    }

    /// The login that a URL change or an app approval selects, checked for a write.
    pub(super) fn url_entry(&self, broker: &Broker, handle: Option<&Value>) -> Outcome<EntryRef> {
        let found = broker.resolve(handle).map_err(|_| Failure::from(UNKNOWN_HANDLE))?;
        let (vault, entry) = (found.vault(), found.entry);
        if is_identity(vault, entry) {
            return refuse("identity record has no site URLs");
        }
        if is_card(vault, entry) {
            return refuse("card record has no site URLs");
        }
        if is_trust_entry(vault, entry) {
            return refuse(TRUST_ENTRY_REFUSAL);
        }
        check_login(vault, entry)?;
        self.require_available(broker)?;
        let current = broker.vault().ok_or(Failure::Other)?;
        if with_uuid(&current.vault, found.uuid().ok_or(Failure::Other)?).len() != 1 {
            return refuse("entry metadata mismatch; search again");
        }
        Ok(found)
    }

    fn save_url_change(
        &self,
        broker: &Broker,
        uuid: Uuid,
        values: &Fields,
        origin: &Origin,
        change: UrlChange,
    ) -> Outcome<()> {
        let open = broker.vault().ok_or(Failure::Other)?;
        let current = selected(&open.vault, uuid, values)?;
        let password = current.password(&open.vault);
        // An approved first site goes into the entry's URL, not into an additional URL.
        let first_site = change == UrlChange::AddCrossSite && text::strip(&values["url"]).is_empty();
        let address = format!("{origin}/");
        let mut after = values.clone();
        if first_site {
            after["url"] = address.clone();
        }
        broker
            .commit(
                |candidate| {
                    let entry = selected(candidate, uuid, values)?;
                    let present = check_url_change(candidate, entry, origin, change)?;
                    let changed = next_version_time(candidate, entry, &broker.wall_clock, None)?;
                    if first_site {
                        let same = |other: &akdbx_kdbx::Entry| {
                            other.uuid(candidate) != Some(uuid) && metadata(candidate, *other) == after
                        };
                        if active_entries(candidate).iter().any(same) {
                            return refuse("another entry already has that title, username, URL and group");
                        }
                    }
                    entry.save_history(candidate);
                    if first_site {
                        entry.set_field(candidate, "URL", &address, None);
                    } else if change == UrlChange::Remove {
                        for key in present {
                            entry.remove_field(candidate, &key);
                        }
                    } else {
                        let key = free_additional_key(candidate, entry);
                        entry.set_field(candidate, &key, &address, Some(false));
                    }
                    entries::set_modified(candidate, entry, changed);
                    Ok(())
                },
                |candidate| {
                    let entry = selected(candidate, uuid, &after)?;
                    let saved = if first_site {
                        exact_origin(entry.url(candidate).unwrap_or("")).as_ref() == Some(origin)
                    } else {
                        additional_origins(candidate, entry).contains(origin) == (change != UrlChange::Remove)
                    };
                    if !saved || entry.password(candidate) != password {
                        return refuse("additional URL save verification failed; vault update not confirmed");
                    }
                    Ok(())
                },
            )
            .map_err(|error| error.or(NOT_CONFIRMED))
    }

    /// Prepare a page on which the user can approve one exact origin on another site. Nothing is written yet.
    pub fn stage_cross_site_url(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        const KEYS: [&str; 4] = ["action", "handle", "url", "cross_site_url_protocol"];
        if !has_keys(request, &KEYS, &["valid_minutes"])
            || !is_protocol(request, "cross_site_url_protocol", CROSS_SITE_URL_PROTOCOL)
        {
            return refuse(
                "cross-site URL requests accept only a fresh handle, one HTTPS origin and valid_minutes",
            );
        }
        let origin = requested_origin(request.get("url"))?;
        let found = self.url_entry(broker, request.get("handle"))?;
        let (vault, entry) = (found.vault(), found.entry);
        let values = metadata(vault, entry);
        check_url_change(vault, entry, &origin, UrlChange::AddCrossSite)?;
        check_unique(vault, &values)?;
        check_write_clock(vault, entry, &broker.wall_clock)?;
        let address = format!("{origin}/");
        let generation = broker.link_generation();
        let mut receipt =
            self.prepared_page(broker, Kind::Url, request, values.clone(), found.uuid(), |write| {
                write.url = Some(address.clone());
                write.link_generation = generation;
            })?;
        receipt["url"] = json!(address);
        receipt["metadata"] = entries::to_json(&values);
        Ok(receipt)
    }

    /// Save an origin on another site after the user approved it on its page.
    pub fn approve_cross_site_url(&self, broker: &Broker, handle: &str) -> Value {
        let Some(write) = self.live(broker, handle, Kind::Url) else {
            return refused("unknown or expired request; start again");
        };
        self.attempt(broker, &write, NOT_CONFIRMED, NOT_CONFIRMED, || {
            self.check_revision(&write, STALE)?;
            self.require_available(broker)?;
            let address = write.url.as_deref().unwrap_or("");
            let origin = https_origin(address.strip_suffix('/').unwrap_or(address))?;
            let uuid = write.uuid.ok_or(Failure::Other)?;
            let open = broker.vault().ok_or(Failure::Other)?;
            let entry = selected(&open.vault, uuid, &write.values)?;
            check_url_change(&open.vault, entry, &origin, UrlChange::AddCrossSite)?;
            check_unique(&open.vault, &write.values)?;
            self.save_url_change(broker, uuid, &write.values, &origin, UrlChange::AddCrossSite)?;
            self.invalidate_revision(broker, Some(handle));
            Ok(())
        })
    }
}
