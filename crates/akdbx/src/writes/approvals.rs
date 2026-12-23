//! Android app approvals: the user allows one app, by package and exact signing certificate, to receive one
//! login in its sign-in pages.
//!
//! The approval is two fields of the entry: Keepass2Android's `androidapp://PACKAGE` address, and akdbx's
//! record of the signing certificate. A fill needs both, so a user who deletes either one withdraws it.

use super::*;
use crate::entries::{
    self, ANDROID_APP_SCHEME, ANDROID_APP_SIGNER, MAX_ADDITIONAL_URLS, additional_fields, allowed_apps,
    check_unique, check_write_clock, free_additional_key, is_android_package, is_android_signer, metadata,
    next_version_time, selected,
};
use crate::json::refused;
use crate::text;
use akdbx_kdbx::{Entry, Vault};

const APP_APPROVAL_PROTOCOL: i64 = 1;

/// The app that a page asks about. The device helper reads these from the focused app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct App {
    pub package: String,
    pub signer: String,
    pub label: String,
}

pub fn app_approval_capabilities() -> Value {
    json!({"android_app_approval_protocol": APP_APPROVAL_PROTOCOL,
           "android_app_approval": "private-page-master-password-v1"})
}

fn check_signer(vault: &Vault, entry: Entry, app: &App) -> Outcome<()> {
    let key = format!("{ANDROID_APP_SIGNER}{}", app.package);
    if entry.field(vault, &key).is_some_and(|known| known != app.signer) {
        return refuse(
            "this app is approved for this login with another signing key; remove that approval in KeePassXC first",
        );
    }
    Ok(())
}

/// Whether the entry has the app's address already. Without it, the entry needs room for one more.
fn has_address(vault: &Vault, entry: Entry, app: &App) -> Outcome<bool> {
    let present = additional_fields(vault, entry);
    if present.iter().any(|(_, value)| value.strip_prefix(ANDROID_APP_SCHEME) == Some(&app.package)) {
        return Ok(true);
    }
    if present.len() >= MAX_ADDITIONAL_URLS {
        refuse("too many additional URLs on this entry")
    } else {
        Ok(false)
    }
}

fn is_approved(vault: &Vault, entry: Entry, app: &App) -> bool {
    allowed_apps(vault, entry)
        .iter()
        .any(|(package, signer)| (package, signer) == (&app.package, &app.signer))
}

impl Writes {
    /// Prepare the page on which the user can approve an app for a login.
    pub fn stage_app(&self, broker: &Broker, request: &Object, app: App) -> Outcome<Value> {
        const KEYS: [&str; 5] =
            ["action", "device", "handle", "android_protocol", "android_app_approval_protocol"];
        if !has_keys(request, &KEYS, &["valid_minutes"])
            || !is_protocol(request, "android_app_approval_protocol", APP_APPROVAL_PROTOCOL)
        {
            return refuse("app approvals accept only a device, a fresh handle and valid_minutes");
        }
        if !is_android_package(&app.package) || !is_android_signer(&app.signer) {
            return refuse("the focused app could not be identified");
        }
        let found = self.url_entry(broker, request.get("handle"))?;
        let (vault, entry) = (found.vault(), found.entry);
        if is_approved(vault, entry, &app) {
            return refuse("this app is already approved for this login");
        }
        check_signer(vault, entry, &app)?;
        has_address(vault, entry, &app)?;
        let values = metadata(vault, entry);
        check_unique(vault, &values)?;
        check_write_clock(vault, entry, &broker.wall_clock)?;
        let generation = broker.link_generation();
        let shown = App { label: text::truncate(&app.label, 200).to_owned(), ..app.clone() };
        let mut receipt =
            self.prepared_page(broker, Kind::App, request, values.clone(), found.uuid(), |write| {
                write.app = Some(shown);
                write.link_generation = generation;
            })?;
        receipt["metadata"] = entries::to_json(&values);
        receipt["app"] = json!({"package": app.package, "signer": app.signer});
        Ok(receipt)
    }

    /// Save the approval after the user approved it on its page.
    pub fn approve_app(&self, broker: &Broker, handle: &str) -> Value {
        let Some(write) = self.live(broker, handle, Kind::App) else {
            return refused("unknown or expired request; start again");
        };
        self.attempt(broker, &write, NOT_CONFIRMED, NOT_CONFIRMED, || {
            self.check_revision(&write, STALE)?;
            self.require_available(broker)?;
            let (Some(app), Some(uuid)) = (&write.app, write.uuid) else { return Err(Failure::Other) };
            let open = broker.vault().ok_or(Failure::Other)?;
            let current = selected(&open.vault, uuid, &write.values)?;
            check_unique(&open.vault, &write.values)?;
            let password = current.password(&open.vault);
            broker.commit(
                |candidate| {
                    let entry = selected(candidate, uuid, &write.values)?;
                    check_signer(candidate, entry, app)?;
                    let changed = next_version_time(candidate, entry, &broker.wall_clock, None)?;
                    let present = has_address(candidate, entry, app)?;
                    entry.save_history(candidate);
                    if !present {
                        let key = free_additional_key(candidate, entry);
                        let address = format!("{ANDROID_APP_SCHEME}{}", app.package);
                        entry.set_field(candidate, &key, &address, Some(false));
                    }
                    let key = format!("{ANDROID_APP_SIGNER}{}", app.package);
                    entry.set_field(candidate, &key, &app.signer, Some(false));
                    entries::set_modified(candidate, entry, changed);
                    Ok(())
                },
                |candidate| {
                    let entry = selected(candidate, uuid, &write.values)?;
                    if entry.password(candidate) != password || !is_approved(candidate, entry, app) {
                        return refuse("app approval save verification failed; vault update not confirmed");
                    }
                    Ok(())
                },
            )?;
            self.invalidate_revision(broker, Some(handle));
            Ok(())
        })
    }
}
