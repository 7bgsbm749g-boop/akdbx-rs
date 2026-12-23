//! One-shot webhooks for the result of a private save page.

use super::files::read_webhook_url;
use super::output::Stop;
use super::output::{Step, answer, refuse, say, stop};
use super::receipt::{Fields, is_hex, is_known_refusal, is_subscription};
use super::request::{Failed, Requests};
use crate::args::Matches;
use crate::json::{self, Object, Value, has_only, json};
use crate::notifications::INVALID_WEBHOOK;
use crate::notifications::write::{PROTOCOL, RESULTS};

const SUBSCRIBE: &str = "subscribe-write";
const ERRORS: [&str; 8] = [
    "unknown or expired private write",
    "unknown or expired write subscription",
    "write notification protocol 1 and exact write handle required",
    "unlock notification protocol 1 required",
    INVALID_WEBHOOK,
    "write notifications stopped",
    "write subscription limit reached",
    "notification could not be saved; subscription not registered",
];

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    let command = args.word("command");
    if command == SUBSCRIBE && !is_hex(args.word("write_handle"), 64) {
        say(&json::spaced(&json::refused("write handle must be 64 hex characters; subscription not sent")));
        return Err(Stop(2));
    }
    match exchange(command, args, broker) {
        Ok(response) => Ok(answer(&Value::Object(response))),
        Err(failed) => failed.end("Write subscription outcome unconfirmed; response withheld."),
    }
}

fn exchange(command: &str, args: &Matches, broker: &dyn Requests) -> Result<Object, Failed> {
    let capabilities = broker.ping()?;
    if !capabilities.has_protocol("write_notifications_protocol", PROTOCOL)
        || !capabilities.is_true("write_notifications_supported")
        || !capabilities.is_true("write_notifications_until_result")
    {
        refuse(
            "broker lacks write notification protocol 1; require broker 0.53.0 or newer; subscription request \
             not sent",
        )?;
    }
    let response = broker.request(if command == SUBSCRIBE {
        let Some(url) = args.path("webhook_url_file").and_then(read_webhook_url) else {
            return Ok(stop("could not read private webhook URL file; subscription not sent")?);
        };
        json!({"action": command, "write_handle": args.word("write_handle"),
               "notification_protocol": PROTOCOL, "webhook_url": url})
    } else {
        json!({"action": command, "subscription_id": args.word("subscription_id")})
    })?;
    if is_receipt(command, &response) { Ok(response) } else { Failed::unexpected() }
}

fn is_receipt(command: &str, response: &Object) -> bool {
    if !response.succeeded() {
        return is_known_refusal(response, &ERRORS);
    }
    let mut names = vec!["ok", "subscription_id", "state", "attempts", "result"];
    if command == SUBSCRIBE {
        names.push("expires_in");
    }
    let result = &response.get("result");
    has_only(response, &names)
        && is_subscription(response)
        && result.is_some_and(|result| {
            result.is_null() || result.as_str().is_some_and(|result| RESULTS.contains(&result))
        })
        // The page's own end bounds the wait.
        && response.get("expires_in").is_none_or(Value::is_null)
}
