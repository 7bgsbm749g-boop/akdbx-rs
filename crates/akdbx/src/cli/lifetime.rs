//! `--valid-minutes`: how long a private save page stays valid.

use super::receipt::Fields;
use crate::args::Matches;
use crate::json::{Object, has_only};
use crate::writes::{PAGE_LIFETIME_PROTOCOL, PAGE_MINUTES};

fn requested(args: &Matches) -> Option<i64> {
    args.int("valid_minutes")
}

/// Why the option is not sent to this broker.
pub fn refusal(args: &Matches, capabilities: &Object) -> Option<String> {
    let minutes = requested(args)?;
    if capabilities.number("save_page_lifetime_protocol") != Some(PAGE_LIFETIME_PROTOCOL)
        || capabilities.number("save_page_max_minutes").is_none_or(|most| minutes > most)
    {
        return Some(format!(
            "broker lacks save page lifetime protocol {PAGE_LIFETIME_PROTOCOL} for {minutes} minutes"
        ));
    }
    // The page stops when the vault locks; opening it does not keep the vault open.
    let timeout = capabilities.field("lock_timeout_seconds");
    if timeout.and_then(|timeout| timeout.as_i64()).is_some_and(|timeout| minutes * 60 <= timeout) {
        return None;
    }
    let timeout = timeout.map_or_else(|| "None".to_owned(), ToString::to_string);
    Some(format!(
        "--valid-minutes {minutes} is longer than the broker's vault lock timeout ({timeout} seconds of inactivity)"
    ))
}

pub fn add(args: &Matches, payload: &mut Object) {
    if let Some(minutes) = requested(args) {
        payload.insert("valid_minutes".into(), minutes.into());
    }
}

/// `2026-01-31T23:59:59Z`, by its form only.
pub fn is_time(text: &str) -> bool {
    let form = b"0000-00-00T00:00:00Z";
    let fits = |(byte, form): (u8, &u8)| if *form == b'0' { byte.is_ascii_digit() } else { byte == *form };
    text.len() == form.len() && text.bytes().zip(form).all(fits)
}

const RECEIPT: [&str; 4] = ["ok", "state", "write_handle", "private_url"];

/// An answer with only the fields of a new page.
pub fn is_plain_receipt(response: &Object) -> bool {
    has_only(response, &RECEIPT)
}

/// The fields of an answer for a new page, and the lifetime that the page got. A broker without the lifetime
/// protocol names none, and gets no requested one, so a requested lifetime must be in the answer.
pub fn is_receipt(args: &Matches, response: &Object, default_minutes: u64) -> bool {
    if is_plain_receipt(response) {
        return requested(args).is_none();
    }
    let [ok, state, handle, url] = RECEIPT;
    let seconds = response.number("expires_in");
    has_only(response, &[ok, state, handle, url, "expires_in", "expires_at"])
        && match requested(args) {
            // The vault's lock time can cut the default.
            None => seconds.is_some_and(|seconds| (1..=60 * default_minutes as i64).contains(&seconds)),
            Some(minutes) => seconds == Some(60 * minutes),
        }
        && response.string("expires_at").is_some_and(is_time)
}

/// The same for a page with the usual default lifetime.
pub fn is_page_receipt(args: &Matches, response: &Object) -> bool {
    is_receipt(args, response, PAGE_MINUTES)
}
