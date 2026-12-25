//! `capture-secret`, `deliver-secret`, `capture-totp` and `commit-totp`: names and receipts, never values.

use super::general::metadata;
use super::output::{Step, answer, refuse, stop};
use super::passkey::is_saved;
use super::receipt::{Fields, is_short_refusal};
use super::request::{Failed, Requests};
use crate::args::Matches;
use crate::entries::is_capture_field;
use crate::field_pin::READ_DELIVERY;
use crate::json::{Object, Value, has_only, json};
use crate::relay::equals;
use crate::{android_route, clock, native_fields, totp_capture};

const CAPTURE_PROTOCOL: i64 = 1;
const SINK_PROTOCOL: i64 = 1;
pub const EXTENSION_DELIVERY: &str = "extension-dom-read-v1";
/// The time in which the broker must start a capture, in seconds.
const CAPTURE_START: f64 = 4.0;
/// The most characters of a captured secret.
const MAX_VALUE: i64 = 4096;

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    let command = args.word("command");
    let (replaces, field) = (args.flag("replace"), is_capture_field(args.word("field")));
    match command {
        "capture-secret" if !field || args.flag("new") && replaces => {
            return stop("invalid --field, or --replace with --new; request not sent");
        }
        "deliver-secret" if !field || !is_sink_name(args.word("sink")) => {
            return stop("invalid --sink or --field; request not sent");
        }
        "commit-totp" if args.flag("discard") && replaces => {
            return stop("--replace applies only with --site-accepted; request not sent");
        }
        _ => {}
    }
    match exchange(command, args, broker) {
        Ok(response) => Ok(answer(&Value::Object(response))),
        Err(failed) => failed.end_or_not_running(match command {
            "capture-secret" => {
                "Secret capture outcome unconfirmed; response withheld. Search the entry before any retry; do not \
                 generate another secret on the website automatically."
            }
            "deliver-secret" => {
                "Secret delivery outcome unconfirmed; response withheld. Check the destination service before any \
                 retry."
            }
            "capture-totp" => {
                "Authenticator capture outcome unconfirmed; response withheld. Search the entry for totp_pending \
                 before any retry; do not restart the website enrollment automatically."
            }
            _ => {
                "Authenticator save outcome unconfirmed; response withheld. Search the entry (totp_configured, \
                 totp_pending) before any retry."
            }
        }),
    }
}

/// 1 to 64 lower-case letters, digits and hyphens, without a hyphen at an end.
fn is_sink_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.bytes().all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        && !name.starts_with('-')
        && !name.ends_with('-')
}

fn exchange(command: &str, args: &Matches, broker: &dyn Requests) -> Result<Object, Failed> {
    check_broker(command, args, &broker.ping()?)?;
    let start_deadline = clock::monotonic() + CAPTURE_START;
    let mut payload = match command {
        "capture-totp" => json!({"action": command, "totp_capture_protocol": totp_capture::PROTOCOL,
            "target": args.word("target"), "handle": args.word("handle"), "metadata": metadata(args),
            "start_deadline": start_deadline}),
        "commit-totp" => json!({"action": command, "totp_capture_protocol": totp_capture::PROTOCOL,
            "handle": args.word("handle"), "metadata": metadata(args),
            "decision": if args.flag("site_accepted") { "site-accepted" } else { "discard" }}),
        "capture-secret" => json!({"action": command, "capture_protocol": CAPTURE_PROTOCOL,
            "target": args.word("target"), "field": args.word("field"), "metadata": metadata(args),
            "start_deadline": start_deadline}),
        _ => json!({"action": command, "sink_protocol": SINK_PROTOCOL, "sink": args.word("sink"),
            "field": args.word("field"), "handle": args.word("handle")}),
    };
    if args.flag("qr") {
        payload["read_kind"] = "qr".into();
    }
    if args.flag("new") {
        payload["create"] = true.into();
    } else if command == "capture-secret" {
        payload["handle"] = args.word("handle").into();
    }
    if args.flag("replace") {
        payload["replace"] = true.into();
    }
    let response = broker.request(payload)?;
    if is_receipt(command, args, &response) { Ok(response) } else { Failed::unexpected() }
}

fn check_broker(command: &str, args: &Matches, broker: &Object) -> Step<()> {
    match command {
        "capture-secret"
            if !broker.has_protocol("secret_capture_protocol", CAPTURE_PROTOCOL)
                || broker.string("secret_capture_delivery") != Some(READ_DELIVERY) =>
        {
            refuse("broker lacks secret capture protocol 1; require broker 0.20.0 or newer; request not sent")
        }
        "capture-totp" | "commit-totp"
            if !broker.has_protocol("totp_capture_protocol", totp_capture::PROTOCOL) =>
        {
            refuse(
                "broker lacks authenticator capture protocol 1; require broker 0.35.0 or newer; request not sent",
            )
        }
        "capture-totp"
            if args.flag("qr")
                && broker.number("totp_qr_capture_protocol") != Some(totp_capture::QR_PROTOCOL) =>
        {
            refuse(
                "broker lacks authenticator QR capture protocol 1 (totp_qr_capture_protocol); update the broker; \
                 request not sent",
            )
        }
        "deliver-secret" => {
            let sinks = broker.items("secret_sinks");
            if !broker.has_protocol("secret_sink_protocol", SINK_PROTOCOL) || sinks.is_none() {
                return refuse(
                    "broker lacks secret sink protocol 1; require broker 0.20.0 or newer; request not sent",
                );
            }
            // Such a broker cannot reach the sinks without the pipe of a newer release.
            if cfg!(windows)
                && broker.is_true("broker_own_account")
                && !broker.is_true("windows_secret_sink_pipe")
            {
                return refuse(
                    "secret sinks are not yet available with a broker in its own account on Windows; request not \
                     sent",
                );
            }
            // A locked broker does not list its sinks.
            if broker.is_false("locked") && !broker.lists("secret_sinks", args.word("sink")) {
                return refuse(
                    "unknown sink; status secret_sinks lists the configured sinks; request not sent",
                );
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn is_receipt(command: &str, args: &Matches, response: &Object) -> bool {
    if !response.succeeded() {
        return is_short_refusal(response, 300);
    }
    let state = response.string("state");
    let same_entry = || response.get("metadata") == Some(&metadata(args));
    let from_page = matches!(
        response.string("capture_delivery"),
        Some(READ_DELIVERY | EXTENSION_DELIVERY | android_route::READ_DELIVERY)
    );
    match command {
        "capture-totp" => {
            has_only(response, &["ok", "state", "totp_configured", "metadata", "capture_delivery"])
                && state == Some("pending")
                && response["totp_configured"].is_boolean()
                && same_entry()
                && from_page
        }
        "commit-totp" => is_saved(args, response),
        "capture-secret" => {
            has_only(response, &["ok", "state", "created", "field", "length", "metadata", "capture_delivery"])
                && state == Some("saved")
                && response["created"] == args.flag("new")
                && response.string("field") == args.text("field")
                && response.number("length").is_some_and(|length| (1..=MAX_VALUE).contains(&length))
                && same_entry()
                && (from_page || response.string("capture_delivery") == Some(native_fields::READ_DELIVERY))
        }
        _ => {
            let restarted = response.get("restarted");
            has_only(response, &["ok", "state", "sink", "field", "restarted"])
                && state == Some("delivered")
                && response.string("sink") == args.text("sink")
                && response.string("field") == args.text("field")
                && (restarted.is_some_and(Value::is_null) || equals(restarted, 0) || equals(restarted, 1))
        }
    }
}
