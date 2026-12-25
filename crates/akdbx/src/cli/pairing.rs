//! One-shot webhooks for a browser or Android pairing.

use super::files::read_webhook_url;
use super::output::{Step, Stop, answer, refuse, say, stop};
use super::receipt::{Fields, is_known_refusal, is_subscription};
use super::request::{Failed, Requests};
use crate::args::Matches;
use crate::json::{self, Object, Value, has_only, json};
use crate::notifications::INVALID_WEBHOOK;
use crate::notifications::pairing::{BROWSERS, INVALID, is_device, valid_code};
use crate::text;

const PROTOCOL: i64 = 1;
const SUBSCRIBE: &str = "subscribe-pairing";
const ERRORS: [&str; 8] = [
    "unknown or expired pairing subscription",
    INVALID,
    "unlock notification protocol 1 required",
    INVALID_WEBHOOK,
    "subscription TTL must be 0 (until unlock/cancel) or 60\u{2013}3600 seconds",
    "pairing notifications stopped",
    "pairing subscription limit reached",
    "notification could not be saved; subscription not registered",
];

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    let code = args.text("code").map(|code| typed_device(code).unwrap_or_else(|| code.to_owned()));
    if !valid_code(code.as_deref()) {
        let refusal = "--code must be a browser or Android device code; subscription not sent";
        say(&json::spaced(&json::refused(refusal)));
        return Err(Stop(2));
    }
    match exchange(args, code.as_deref(), broker) {
        Ok(response) => Ok(answer(&Value::Object(response))),
        Err(failed) => failed.end("Pairing subscription outcome unconfirmed; response withheld."),
    }
}

/// The identifier of a device as the broker takes it, from one with spaces, hyphens or upper-case digits.
fn typed_device(code: &str) -> Option<String> {
    let code: String = code.chars().filter(|c| !text::is_space(*c) && *c != '-').collect();
    Some(code.to_ascii_lowercase()).filter(|code| is_device(code))
}

fn exchange(args: &Matches, code: Option<&str>, broker: &dyn Requests) -> Result<Object, Failed> {
    let command = args.word("command");
    let capabilities = broker.ping()?;
    if !capabilities.has_protocol("pairing_notifications_protocol", PROTOCOL)
        || !capabilities.is_true("pairing_notifications_supported")
        || !capabilities.is_true("pairing_notifications_until_paired")
    {
        refuse(
            "broker lacks pairing notification protocol 1; require broker 0.33.0 or newer; subscription request \
             not sent",
        )?;
    }
    if command != SUBSCRIBE {
        let id = args.word("subscription_id");
        let response = broker.request(json!({"action": command, "subscription_id": id}))?;
        return if is_receipt(command, &response) { Ok(response) } else { Failed::unexpected() };
    }
    if let Some(device) = code.filter(|code| is_device(code)) {
        // An older broker waits for browsers only. This check comes before the callback is read.
        let status = broker.request(json!({"action": "android-pairing-status", "device": device}))?;
        if !is_pairing_status(&status, device) {
            refuse(
                "broker did not confirm Android pairing status; update the broker and CLI; subscription not sent",
            )?;
        }
    }
    let Some(url) = args.path("webhook_url_file").and_then(read_webhook_url) else {
        return Ok(stop("could not read private webhook URL file; subscription not sent")?);
    };
    let mut payload = json!({"action": command, "notification_protocol": PROTOCOL, "webhook_url": url,
                             "ttl": args.int("ttl")});
    if let Some(code) = code {
        payload["code"] = code.into();
    }
    let response = broker.request(payload)?;
    let same_code = !response.succeeded() || response.string("code") == code;
    if is_receipt(command, &response) && same_code { Ok(response) } else { Failed::unexpected() }
}

/// The broker knows Android pairings and names this device.
fn is_pairing_status(response: &Object, device: &str) -> bool {
    let flags = ["paired", "pending", "register", "passwords"];
    response.succeeded()
        && has_only(response, &[&["ok", "device"], &flags[..]].concat())
        && response.string("device") == Some(device)
        && flags.iter().all(|flag| response[*flag].is_boolean())
}

fn is_receipt(command: &str, response: &Object) -> bool {
    if !response.succeeded() {
        return is_known_refusal(response, &ERRORS);
    }
    let mut names = vec!["ok", "subscription_id", "state", "attempts", "code", "browser"];
    if command == SUBSCRIBE {
        names.push("expires_in");
    }
    let is_null = |name: &str| response.get(name).is_none_or(Value::is_null);
    let code = response.string("code");
    has_only(response, &names)
        && is_subscription(response)
        && (is_null("code") || code.is_some())
        && valid_code(code)
        && (is_null("browser")
            // An Android pairing names no browser.
            || !code.is_some_and(is_device)
                && response.string("browser").is_some_and(|browser| BROWSERS.contains(&browser)))
        && (is_null("expires_in")
            || response.number("expires_in").is_some_and(|seconds| (0..=3600).contains(&seconds)))
}
