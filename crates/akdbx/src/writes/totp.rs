//! Authenticator setups: typed or imported on a private page, never through an agent.

use super::*;
use crate::entries::{self, next_version_time, selected};
use crate::import_totp::parse_import;
use crate::json::refused;
use crate::site_url::UrlParts;
use crate::totp::{self, parse_setup};
use akdbx_kdbx::Vault;

const OTP: &str = "otp";

impl Writes {
    /// Keep the setups that an import page or the browser helper read, until the user confirms one.
    pub fn stage_totp_import(
        &self,
        broker: &Broker,
        handle: &str,
        payloads: &[&str],
        source: &str,
    ) -> Outcome<()> {
        let write = self.live(broker, handle, Kind::Totp).filter(|write| {
            write.revision == self.revision()
                && self.available(broker, false)
                && write.import_candidates.is_empty()
        });
        let write = write.ok_or(Failure::from("stale or already captured import; start again"))?;
        let mut shown = "Private QR/key import".to_owned();
        if !source.is_empty() {
            let site = totp::https_origin(write.values.get("url").map(String::as_str))?;
            if totp::https_origin(Some(source))? != site {
                return refuse("capture site does not match selected vault entry");
            }
            // Keep only the origin: a path or query can itself carry a key.
            shown = format!("https://{}", UrlParts::parse(source)?.netloc);
        }
        let found = parse_import(payloads, &write.values["username"])?;
        if !source.is_empty() && found.len() != 1 {
            return refuse("browser capture requires one TOTP setup");
        }
        self.update(handle, |write| {
            write.import_candidates = found;
            write.import_nonce = Some(random::url_safe(32));
            write.import_source = shown;
        });
        Ok(())
    }

    pub fn confirm_totp_import(
        &self,
        broker: &Broker,
        handle: &str,
        choice: Option<usize>,
        nonce: &str,
        confirmed: bool,
    ) -> Value {
        let chosen = self.update(handle, |write| {
            let live = write.import_nonce.as_ref()?.as_bytes().ct_eq(nonce.as_bytes());
            write.import_candidates.get(choice?).filter(|_| live.into()).map(Configuration::uri)
        });
        let Some(uri) = chosen.flatten() else {
            return refused("invalid import selection; start again");
        };
        if !confirmed {
            return refused("confirm the destination and imported account");
        }
        // This checks the revision, the destination and the replacement again.
        self.submit_totp(broker, handle, &uri, true)
    }

    pub fn submit_totp(&self, broker: &Broker, handle: &str, setup: &str, confirmed: bool) -> Value {
        let Some(write) = self.live(broker, handle, Kind::Totp) else {
            return refused("unknown or expired TOTP setup; start again");
        };
        // A mistake can be corrected on the same page. The answer never repeats what was typed.
        let configuration = parse_setup(setup, &write.values["username"]).ok().filter(|_| confirmed);
        let Some(configuration) = configuration else {
            return refused("confirm the account and enter a supported TOTP setup key or URI");
        };
        let uri = configuration.uri();
        const CONFLICT: &str = "stale or conflicting TOTP destination; search and start again";
        const NOT_SAVED: &str = "TOTP save failed; vault update not confirmed";
        self.attempt(broker, &write, CONFLICT, NOT_SAVED, || {
            const STALE_SETUP: &str = "stale TOTP setup; search and start again";
            self.check_revision(&write, STALE_SETUP)?;
            if !self.available(broker, false) {
                return refuse(STALE_SETUP);
            }
            let find =
                |candidate: &Vault| selected(candidate, write.uuid.ok_or(Failure::Other)?, &write.values);
            broker.commit(
                |candidate| {
                    let entry = find(candidate)?;
                    if totp::configured(candidate, entry) && !write.replace {
                        return refuse("TOTP already configured; explicit --replace is required");
                    }
                    let changed = next_version_time(candidate, entry, &broker.wall_clock, None)?;
                    entry.save_history(candidate);
                    // Protect the key also when the field was there before without protection.
                    entry.set_field(candidate, OTP, &uri, Some(true));
                    entries::set_modified(candidate, entry, changed);
                    Ok(())
                },
                |candidate| {
                    let entry = find(candidate)?;
                    if entry.field(candidate, OTP) == Some(uri.as_str()) && entry.is_protected(candidate, OTP)
                    {
                        Ok(())
                    } else {
                        refuse("TOTP encrypted save verification failed; target not replaced")
                    }
                },
            )?;
            self.invalidate_revision(broker, Some(handle));
            Ok(())
        })
    }
}
