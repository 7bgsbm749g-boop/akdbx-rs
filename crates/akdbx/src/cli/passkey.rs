//! `pin-passkey`, `passkey-result` and `commit-passkey`: only receipts, never a key or a signature.

use super::general::metadata;
use super::output::{Step, answer, refuse, stop};
use super::receipt::{Fields, is_short_refusal};
use super::request::{Failed, Requests};
use crate::args::Matches;
use crate::json::{Object, Value, has_only, json};
use crate::relay::equals;

const PROTOCOL: i64 = 1;
const DELIVERY: &str = "extension-webauthn-v1";
/// The lifetime of a pin, in seconds.
const PIN_SECONDS: u64 = 60;
/// The longest wait for the page, in seconds.
const MAX_RESULT_WAIT: i64 = 60;

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    let command = args.word("command");
    if command == "commit-passkey" && args.flag("discard") && args.flag("replace") {
        return stop("--replace applies only with --site-accepted; request not sent");
    }
    let timeout = args.int("timeout");
    if command == "passkey-result" && !timeout.is_some_and(|time| (0..=MAX_RESULT_WAIT).contains(&time)) {
        return stop(&format!("--timeout must be 0 to {MAX_RESULT_WAIT}; request not sent"));
    }
    match exchange(command, args, broker) {
        Ok(response) => Ok(answer(&Value::Object(response))),
        Err(failed) => failed.end_or_not_running(match command {
            "pin-passkey" => {
                "Passkey pin outcome unconfirmed; response withheld. Pin again before you click the site's button."
            }
            "passkey-result" => {
                "Passkey result unconfirmed; response withheld. Run passkey-result again, then search the entry \
                 (passkey_pending, passkey_configured) before any retry."
            }
            _ => {
                "Passkey save outcome unconfirmed; response withheld. Search the entry (passkey_configured, \
                 passkey_pending) before any retry."
            }
        }),
    }
}

fn exchange(command: &str, args: &Matches, broker: &dyn Requests) -> Result<Object, Failed> {
    if !broker.ping()?.has_protocol("passkey_protocol", PROTOCOL) {
        refuse("broker lacks passkey protocol 1 (passkey_protocol); update the broker; request not sent")?;
    }
    let mut payload = json!({"action": command, "passkey_protocol": PROTOCOL});
    let mut add = |name: &str, value: Value| payload[name] = value;
    match command {
        "pin-passkey" => {
            for name in ["route", "page_id", "frame_id", "top_url", "mode", "handle"] {
                add(name, args.word(name).into());
            }
            add("metadata", metadata(args));
            if let Some(id) = args.text("rp_id") {
                add("rp_id", id.into());
            }
        }
        "passkey-result" => {
            add("target", args.word("target").into());
            add("timeout", args.int("timeout").into());
        }
        _ => {
            add("handle", args.word("handle").into());
            add("metadata", metadata(args));
            add("decision", if args.flag("site_accepted") { "site-accepted" } else { "discard" }.into());
            if args.flag("replace") {
                add("replace", true.into());
            }
        }
    }
    let response = broker.request(payload)?;
    let valid = match command {
        "pin-passkey" => is_pin(args, &response),
        "passkey-result" => is_result(&response),
        _ => is_commit(args, &response),
    };
    if valid { Ok(response) } else { Failed::unexpected() }
}

fn is_pin(args: &Matches, response: &Object) -> bool {
    if !response.succeeded() {
        // The refusal of an extension from another build names its repair, so it is longer than the others.
        return is_short_refusal(response, 600);
    }
    has_only(response, &["ok", "target", "mode", "origin", "expires_in", "passkey_delivery"])
        && response["target"].is_string()
        && response.string("mode") == args.text("mode")
        && equals(response.get("expires_in"), PIN_SECONDS)
        && response.string("passkey_delivery") == Some(DELIVERY)
}

/// What the page did with a pin.
fn is_result(response: &Object) -> bool {
    let mode = response.string("mode");
    let known_mode = matches!(mode, Some("create" | "get"));
    let delivered = response.string("passkey_delivery") == Some(DELIVERY);
    let signed = ["ok", "state", "mode", "rp_id", "origin", "metadata", "passkey_delivery"];
    match (response.succeeded(), response.string("state")) {
        (false, Some("refused" | "expired")) => {
            has_only(response, &["ok", "state", "mode", "error"])
                && known_mode
                && response.string("error").is_some_and(|error| error.chars().count() <= 600)
        }
        (false, _) => is_short_refusal(response, 300),
        (true, Some("waiting")) => {
            has_only(response, &["ok", "state", "mode", "expires_in"])
                && known_mode
                && response.number("expires_in").is_some()
        }
        (true, Some("pending")) => {
            has_only(response, &[&signed[..], &["passkey_configured"]].concat())
                && mode == Some("create")
                && response["passkey_configured"].is_boolean()
                && delivered
        }
        (true, Some("signed")) => has_only(response, &signed) && mode == Some("get") && delivered,
        (true, _) => false,
    }
}

fn is_commit(args: &Matches, response: &Object) -> bool {
    if response.succeeded() { is_saved(args, response) } else { is_short_refusal(response, 300) }
}

/// The receipt after `--site-accepted` or `--discard`, for exactly the entry that was named.
pub fn is_saved(args: &Matches, response: &Object) -> bool {
    let same_entry = response.get("metadata") == Some(&metadata(args));
    let state = response.string("state");
    if args.flag("discard") {
        return has_only(response, &["ok", "state", "metadata"]) && state == Some("discarded") && same_entry;
    }
    has_only(response, &["ok", "state", "replaced", "metadata"])
        && state == Some("saved")
        && (response.is_false("replaced") || args.flag("replace") && response.is_true("replaced"))
        && same_entry
}
