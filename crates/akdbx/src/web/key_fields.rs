//! The parts of the pages for a key file, a hardware key and a security key.

use super::Site;
use super::credentials::sentence;
use crate::broker::link::UnlockLink;
use crate::broker_name::isolated;
use crate::json::{self, Value, json};
use crate::page_html::escape;
use crate::quick_unlock::{MAX_CREDENTIAL_ID, MAX_RECORDS, MAX_STORED, PAGE_LIFETIME, b64u, unb64u};
use crate::unlock_keys::read_challenge;
use crate::versions::hex;
use chrono::{DateTime, Datelike};
use sha2::{Digest, Sha256};

/// The box of the unlock form that shows a hidden security key setup after this one unlock.
pub(crate) const SHOW_SETUP: &str = "show_key_setup";
const SHOW_SETUP_LABEL: &str = "Show security key setup after this unlock";
const HIDE_SETUP_LABEL: &str = "Do not show security key setup again";
const THREAT_MODEL: &str = "If a key that can replace the master password does not fit your threat model, hide this \
                            with the box below.";

pub(super) const SETUP_SHOWN: &str = "Security key setup shows after each master-password unlock again.";

pub(super) fn setup_hidden() -> String {
    format!(
        "Security key setup is hidden from now on. To show it once, select “{SHOW_SETUP_LABEL}” on the unlock page."
    )
}

/// The address of the pages as a security key knows it, when setups for this vault can be kept.
fn setup_address(link: &UnlockLink) -> Option<String> {
    link.rp_id().filter(|_| !link.quick.vault().is_empty())
}

/// A button for the security keys of this vault and address, or nothing without one. `action` is the address of the
/// form, which the key signs.
pub(crate) fn quick_button(link: &UnlockLink, action: &str, label: &str, submits: bool) -> String {
    let Some(rp_id) = setup_address(link) else { return String::new() };
    let saved = link.quick.credentials(&rp_id);
    if saved.is_empty() {
        return String::new();
    }
    let challenge = b64u(&link.quick.new_challenge(&rp_id, PAGE_LIFETIME, action));
    let saved: Vec<Value> = saved.iter().map(|key| json!({"id": key.id, "salt": key.salt})).collect();
    let credentials = escape(&json::compact_sorted(&saved.into()));
    let kind = if submits { "submit" } else { "button" };
    let rp_id = escape(&rp_id);
    format!(
        r#"<button type="{kind}" class="portal-submit unlock-submit" data-quick-credentials="{credentials}" data-rp="{rp_id}" data-challenge="{challenge}" data-idle-label="{label}" data-busy-label="Waiting for the security key…"><span class="button-label">{label}</span><span class="portal-progress unlock-progress" role="progressbar" aria-label="Waiting for the security key" hidden></span></button>"#
    )
}

/// The credential ID of a saved setup. Only its one normal spelling names a setup.
pub(super) fn registration_id(text: &str) -> Option<Vec<u8>> {
    unb64u(text, MAX_CREDENTIAL_ID).filter(|credential| b64u(credential) == text)
}

/// One saved key with its button. `None` for a damaged ID, which only the removal of the whole list can remove.
fn key_row(credential: &str, created: Option<i64>, common: &str, single: bool) -> Option<String> {
    registration_id(credential)?;
    let digest = Sha256::digest(credential);
    let digits: String = digest[..5].iter().map(|byte| format!("{byte:02X}")).collect();
    let label = format!("Key {}-{}", &digits[..5], &digits[5..]);
    let date = created
        .and_then(|time| DateTime::from_timestamp(time, 0))
        .filter(|time| (1..=9999).contains(&time.year()))
        .map_or_else(|| "Date unknown".to_owned(), |time| time.format("%Y-%m-%d %H:%M UTC").to_string());
    let remove = if single { "Remove the security key set up here" } else { "Remove" };
    Some(format!(
        r#"<div class="quick-key" data-credential="{}"><div><strong>{label}</strong><small>{date}</small><span role="status" hidden>Matched</span></div><button type="button" class="quick-forget" data-quick-forget="one"{common} aria-label="Remove {label}">{remove}</button></div>"#,
        escape(credential)
    ))
}

/// The list of the saved keys with the buttons to remove them.
fn saved_keys(link: &UnlockLink, rp_id: &str, common: &str) -> String {
    let keys = link.quick.registrations(rp_id);
    let rows: Vec<String> =
        keys.iter().filter_map(|(id, created)| key_row(id, *created, common, keys.len() == 1)).collect();
    let mut list = String::new();
    if rows.len() > 1 {
        list.push_str(
            r#"<div class="quick-heading">Security keys<button type="button" class="quick-forget" data-quick-identify>Identify a key</button></div>"#,
        );
    }
    list.extend(rows.iter().map(String::as_str));
    if rows.len() < keys.len() {
        list.push_str(r#"<p class="setup-note">Damaged key ID. Clear this list to remove it.</p>"#);
    }
    if keys.len() > 1 || rows.is_empty() {
        let scope = match keys.len() {
            1 => "the security key".to_owned(),
            count => format!("all {count} security keys"),
        };
        list.push_str(&format!(
            r#"<button type="button" class="quick-forget" data-quick-forget{common}>Remove {scope} set up here</button>"#
        ));
    }
    list
}

/// What the page after an unlock tells about the last change of the security keys.
pub(super) enum Note {
    None,
    Done(String),
    Error(String),
}

/// After an unlock: set up a security key or passkey for the next unlocks, with a token for one change.
pub(super) fn quick_setup_section(link: &UnlockLink, broker: &str, note: &Note) -> String {
    let quick = &link.quick;
    let Some(rp_id) = setup_address(link).filter(|_| quick.available()) else { return String::new() };
    let (token, salt) = quick.new_setup(&rp_id, PAGE_LIFETIME);
    let count = quick.count(&rp_id);
    let common = format!(r#" data-token="{}" data-rp="{}""#, escape(&token), escape(&rp_id));
    let note = match note {
        Note::Done(text) => format!(r#"<p class="quick-done" role="status">{}</p>"#, escape(text)),
        Note::Error(text) => format!(r#"<p class="error" role="alert">{}</p>"#, escape(text)),
        Note::None => String::new(),
    };
    let (stored, damaged) = (quick.stored(), quick.damaged());
    let (full, store_full) = (count >= MAX_RECORDS, stored >= MAX_STORED);
    let mut keys = String::new();
    if count > 0 && !damaged {
        keys = saved_keys(link, &rp_id, &common);
    }
    if (store_full || damaged) && stored > count {
        // Setups for other vaults or an old address of the broker also fill its store.
        keys.push_str(&format!(
            r#"<button type="button" class="quick-forget" data-quick-forget="all"{common}>Remove all {stored} security keys of this broker</button>"#
        ));
    }
    let intro = if damaged {
        "A saved security key setup is damaged. No setups were changed. Remove all of them to set up a key again."
            .to_owned()
    } else if full {
        format!(
            "{MAX_RECORDS} security keys are set up for this vault here, the limit. Remove one to set up another."
        )
    } else if store_full {
        format!(
            "This broker keeps {MAX_STORED} security key setups, its limit, for this and other vaults or addresses. \
             Remove them to set up another."
        )
    } else if count > 0 {
        "Add a backup key, or a passkey on this device, in case you lose the first one.".to_owned()
    } else {
        "Next time, unlock with a touch of a security key or with a passkey on this device, instead of the master \
         password. The vault file does not change."
            .to_owned()
    };
    let setup = if full || store_full || damaged {
        String::new()
    } else {
        let label = if count > 0 { "Set up another security key" } else { "Set up a security key" };
        format!(
            r#"<button type="button" class="portal-submit quick-setup-submit" data-quick-setup{common} data-salt="{}" data-name="{}"><span class="button-label">{label}</span></button>"#,
            b64u(&salt),
            escape(&format!("akdbx on {broker}"))
        )
    };
    let checked = if quick.offer_hidden() { " checked" } else { "" };
    format!(
        r#"<div class="quick-setup">{note}<p class="setup-note">{intro} {THREAT_MODEL}</p>{setup}{keys}<label><input type="checkbox" data-quick-offer{common}{checked}>{HIDE_SETUP_LABEL}</label><p id="quick-status" class="portal-status" role="status" aria-live="polite"></p></div>"#
    )
}

/// The box of the unlock form that shows a hidden setup once. `checked` keeps the choice after a failed attempt.
pub(super) fn setup_option(link: &UnlockLink, checked: bool) -> String {
    if setup_address(link).is_none() || !link.quick.available() || !link.quick.offer_hidden() {
        return String::new();
    }
    let checked = if checked { " checked" } else { "" };
    format!(
        r#"<label><input type="checkbox" name="{SHOW_SETUP}" value="on"{checked}>{SHOW_SETUP_LABEL}</label>"#
    )
}

/// Whose challenge the hardware key gets.
pub(crate) enum Challenge {
    /// The one in the header of the vault file.
    File,
    /// The one of the open vault. `None` when that vault cannot use a hardware key.
    Open(Option<Vec<u8>>),
}

/// How the key fields look after an attempt.
#[derive(Clone, Copy, Default)]
pub(crate) struct KeyChoice {
    /// Show the section open.
    pub open: bool,
    /// Offer the key of the browsing computer before the one of the broker's computer.
    pub browser_first: bool,
}

/// The key file and hardware key fields of a form, or nothing when the vault can use neither.
///
/// The key file field shows when the broker has no key file of its own, and the hardware key field for a vault that
/// can use one. When the broker's computer has a key, the user chooses between that one and a key on the browsing
/// computer; otherwise the page asks the browser extension there. The page has the broker's signed identity and a
/// new signature for the challenge, which the extension checks without a request to the site.
pub(crate) fn keys_section(
    site: &Site,
    link: &UnlockLink,
    choice: KeyChoice,
    challenge: Challenge,
) -> String {
    let (mut fields, mut names) = (String::new(), Vec::new());
    if link.keyfile.is_none() {
        names.push("key file");
        fields.push_str(
            r#"<div class="field"><label for="keyfile">Key file</label><input id="keyfile" name="keyfile" type="file" aria-describedby="keyfile-note"><p id="keyfile-note" class="setup-note">Only if the vault uses one. The broker keeps it in memory and never saves it.</p></div>"#,
        );
    }
    let challenge = match challenge {
        Challenge::File => read_challenge(&link.database),
        Challenge::Open(challenge) => challenge,
    };
    if let Some(challenge) = challenge.filter(|challenge| !challenge.is_empty()) {
        names.push("hardware key");
        fields.push_str(&hardware_field(site, choice, &challenge));
    }
    if names.is_empty() {
        return String::new();
    }
    let open = if choice.open { " open" } else { "" };
    let summary = sentence(&names.join(" or "));
    format!(
        r#"<details class="unlock-keys"{open}><summary>{summary}</summary><div class="unlock-keys-body"><p class="setup-note">No master password? Leave the password field empty.</p>{fields}</div></details>"#
    )
}

fn hardware_field(site: &Site, choice: KeyChoice, challenge: &[u8]) -> String {
    let name = site.display_name();
    let here = (site.parts.hardware_key)();
    let challenge = hex(challenge);
    let signed = site.parts.routes.identity().map_or_else(String::new, |identity| {
        let attribute = |value: &Value| escape(&json::compact_sorted(value));
        format!(
            r#" data-hardware-identity="{}" data-hardware-proof="{}""#,
            attribute(&identity.message()),
            attribute(&identity.sign_hardware(&challenge, site.broker.wall_clock.now()))
        )
    });
    let touch = escape(&format!("Touch the hardware key on {} when it flashes.", isolated(&name)));
    let (route, routes, note) = if here {
        let (own, browser) = if choice.browser_first { ("", " checked") } else { (" checked", "") };
        let routes = format!(
            r#"<div class="hardware-route" role="radiogroup" aria-label="Where the key is"><label><input type="radio" name="hardware_route" value="broker" data-route="broker"{own}><span>Plugged into <strong><bdi>{}</bdi></strong></span></label><label><input type="radio" name="hardware_route" value="browser" data-route="extension"{browser}><span>Plugged into this computer (akdbx extension)</span></label></div>"#,
            escape(&name)
        );
        ("broker", routes, "Touch the key when it flashes.")
    } else {
        let note = "Plug the key into this computer and touch it when it flashes. The akdbx browser extension talks \
                    to the key.";
        ("extension", String::new(), note)
    };
    format!(
        r#"<div class="field unlock-hardware"><label><input type="checkbox" name="hardware" value="on" data-hardware-key data-hardware-route="{route}" data-hardware-challenge="{challenge}" data-touch-text="{touch}"{signed} aria-describedby="hardware-note">Use my hardware key</label>{routes}<p id="hardware-note" class="setup-note">{note}</p><input type="hidden" name="challenge" value="{challenge}"></div>"#
    )
}
