//! `/quick-unlock`: set up or remove security keys, only with the token of an unlocked page.

use super::exchange::Exchange;
use super::form::{Form, Malformed, is_multipart, parse_form};
use super::key_fields::{Note, SETUP_SHOWN, registration_id, setup_hidden};
use super::unlock::unlocked_page;
use super::{Response, credentials::sentence};
use crate::broker::link::UnlockLink;
use crate::quick_unlock::{EnrollError, MAX_CREDENTIAL_ID, NewSetup, PRF_BYTES, unb64u};
use akdbx_kdbx::Vault;
use std::io;
use zeroize::Zeroizing;

const TITLE: &str = "Security key";
const MAX_BODY: usize = 8192;
const SETUP_FIELDS: [&str; 6] = ["action", "token", "credential", "prf", "public_key", "alg"];

/// The COSE number of a signature algorithm, or 0 for one that no key may use.
pub(super) fn algorithm(text: &str) -> i64 {
    if matches!(text, "-7" | "-8" | "-257") { text.parse().unwrap_or(0) } else { 0 }
}

enum Action {
    Setup,
    Forget,
    ForgetOne(Vec<u8>),
    ForgetAll,
    Hide(bool),
}

/// Why nothing changed: the status and the text of the page.
type Refused = (u16, String);

fn read_form(exchange: &mut Exchange<'_>) -> Result<(Action, Form), Malformed> {
    let request = exchange.request;
    if is_multipart(request.header("Content-Type")) {
        return Err(Malformed);
    }
    let form = parse_form(&exchange.read_form(MAX_BODY).ok_or(Malformed)?, true)?;
    let (Some(action), Some(token)) = (form.text("action"), form.text("token")) else {
        return Err(Malformed);
    };
    if !form.is_within(&SETUP_FIELDS) || !form.has_single_values() {
        return Err(Malformed);
    }
    // The page script also names the token in the address, which binds its kept reply. It must be the same one.
    if !request.has_no_query() && !request.has_only_token(token) {
        return Err(Malformed);
    }
    let has_only = |names: &[&str]| if form.is_exactly(names) { Ok(()) } else { Err(Malformed) };
    let action = match action {
        "setup" => Action::Setup,
        "forget-one" => {
            has_only(&["action", "token", "credential"])?;
            Action::ForgetOne(form.text("credential").and_then(registration_id).ok_or(Malformed)?)
        }
        other => {
            has_only(&["action", "token"])?;
            match other {
                "forget" => Action::Forget,
                "forget-all" => Action::ForgetAll,
                "hide" => Action::Hide(true),
                "show" => Action::Hide(false),
                _ => return Err(Malformed),
            }
        }
    };
    Ok((action, form))
}

pub(super) fn answer(exchange: &mut Exchange<'_>) -> Option<Response> {
    let (site, broker, link) = (exchange.site, exchange.broker, exchange.link);
    if exchange.identity().is_none() {
        return Some(Response::page(404, "Not found", "<p>Not found.</p>"));
    }
    let Ok((action, form)) = read_form(exchange) else {
        return Some(Response::page(400, TITLE, "<p>The request was rejected.</p>"));
    };
    let is_choice = matches!(action, Action::Hide(_));
    // A lock takes this lock too: the vault cannot close between the check and the read.
    let _unlocks = link.lock_unlocks();
    let (Some(rp_id), Some(open)) = (link.rp_id(), broker.vault()) else {
        let text = if is_choice {
            "<p>The vault is locked, so this choice was not saved. Unlock it first, then change it on the page that \
             unlocked it.</p>"
        } else {
            "<p>The vault is locked. Unlock it first, then set up the security key on the page that unlocked it.</p>"
        };
        return Some(Response::page(409, TITLE, text));
    };
    // The choice needs the same one-time token as a setup: only the page after an unlock has it.
    let Some(salt) = link.quick.take_setup(form.text("token").unwrap_or_default(), &rp_id) else {
        let text = if is_choice {
            "<p>This page has expired, so this choice was not saved. Unlock the vault again to change it.</p>"
        } else {
            "<p>This setup link was used or has expired. Unlock the vault again to set up a security key.</p>"
        };
        return Some(Response::page(403, TITLE, text));
    };
    // A failed setup answers with the unlocked page again, which has a new token.
    let (status, note) = match apply(link, &rp_id, &open.vault, &salt, &action, &form) {
        Ok(message) => (200, Note::Done(message)),
        Err((status, message)) => (status, Note::Error(message)),
    };
    Some(unlocked_page(site, link, status, Some(&note)))
}

fn apply(
    link: &UnlockLink,
    rp_id: &str,
    vault: &Vault,
    salt: &[u8],
    action: &Action,
    form: &Form,
) -> Result<String, Refused> {
    let quick = &link.quick;
    let not_saved = |_: io::Error| {
        let what = if matches!(action, Action::Hide(_)) { "this choice" } else { "the security key setup" };
        (503, format!("Could not save {what}. Try again."))
    };
    let removed =
        |count: usize| format!("Removed {count} security key{}.", if count == 1 { "" } else { "s" });
    match action {
        Action::Hide(hidden) => {
            quick.hide_offer(*hidden).map_err(not_saved)?;
            Ok(if *hidden { setup_hidden() } else { SETUP_SHOWN.to_owned() })
        }
        Action::ForgetOne(credential) => match quick.forget(rp_id, Some(credential)).map_err(not_saved)? {
            0 => Err((409, "This security key is no longer set up for this vault here.".to_owned())),
            _ => Ok(removed(1)),
        },
        Action::Forget => quick.forget(rp_id, None).map(removed).map_err(not_saved),
        Action::ForgetAll => quick.forget_all().map(removed).map_err(not_saved),
        Action::Setup => {
            let invalid = || (400, "The security key returned an invalid response. Try again.".to_owned());
            let data = |name, limit| form.text(name).and_then(|text| unb64u(text, limit)).ok_or_else(invalid);
            let prf = Zeroizing::new(data("prf", PRF_BYTES)?);
            let setup = NewSetup {
                credential: &data("credential", MAX_CREDENTIAL_ID)?,
                prf: &prf,
                salt,
                public_key: &data("public_key", 4096)?,
                alg: algorithm(form.text("alg").ok_or_else(invalid)?),
            };
            match quick.enroll(rp_id, &setup, vault.password(), vault.keyfile()) {
                Ok(()) => Ok("Security key set up. Next time, unlock with it.".to_owned()),
                Err(EnrollError::Invalid) => Err(invalid()),
                Err(EnrollError::Full(error)) => Err((409, sentence(&error.to_string()) + ".")),
                Err(EnrollError::Io(error)) => Err(not_saved(error)),
            }
        }
    }
}
