//! The commands for verification texts: their sources, waits and fills. No answer shows a code or a webhook token,
//! except in the link of a private page.

use super::files::read_webhook_url;
use super::identity::has_page_token;
use super::output::{Step, answer, refuse, stop};
use super::pins::{self, EXTENSION_DELIVERY, is_token};
use super::receipt::{Fields, has_at_most, is_known_refusal, is_subscription, link_path};
use super::request::{Failed, Requests};
use crate::android_route::{CHROME_DELIVERY as ANDROID_CHROME_DELIVERY, DELIVERY as ANDROID_DELIVERY};
use crate::args::Matches;
use crate::browser_card::failure;
use crate::browser_code::DELIVERY;
use crate::json::{Object, Value, has_only};
use crate::native_fields::DELIVERY as NATIVE_DELIVERY;
use crate::notifications::INVALID_WEBHOOK;
use crate::relay::equals;
use crate::sms::{KINDS, MAX_WAIT, PROTOCOL, REQUEST_RESULTS, RESULTS, ROUTE_SETUP, is_message_id, is_name};
use crate::target_error::{self, DELIVERY as WINDOW_DELIVERY};
use crate::text::category;
use crate::{clock, devtools_handoff, reasons};
use icu_properties::props::GeneralCategory;

const UNCONFIRMED: &str =
    "SMS operation outcome unconfirmed; response withheld. Do not retry a fill automatically.";
const SUBSCRIBE: &str = "subscribe-sms";
const CODE: &str = "one-time-code";
const SUBSCRIPTION_ERRORS: [&str; 11] = [
    "unknown or expired sms subscription",
    "sms notification protocol 1 and a valid source name or none required",
    "unlock notification protocol 1 required",
    INVALID_WEBHOOK,
    "subscription TTL must be 0 (until unlock/cancel) or 60\u{2013}3600 seconds",
    "an any-text sms subscription needs one source and no since time",
    "sms notifications stopped",
    "sms subscription limit reached",
    "notification could not be saved; subscription not registered",
    "SMS protocol 1 required",
    "invalid SMS request",
];
/// The longest error text that is shown, in characters.
const MAX_ERROR: usize = 300;

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    match exchange(args, broker) {
        Ok(response) => Ok(answer(&Value::Object(response))),
        Err(failed) => failed.end(UNCONFIRMED),
    }
}

fn subscribes(command: &str) -> bool {
    [SUBSCRIBE, "sms-subscription-status", "unsubscribe-sms"].contains(&command)
}

/// What the check of an answer needs beside the options.
struct Sent<'a> {
    route: &'a str,
    /// The request asked why a wait found nothing.
    diagnostics: bool,
}

fn exchange(args: &Matches, broker: &dyn Requests) -> Result<Object, Failed> {
    let command = args.word("command");
    let capabilities = broker.ping()?;
    check_broker(args, &capabilities)?;
    let mut payload = Object::new();
    payload.insert("action".into(), command.into());
    payload.insert("sms_protocol".into(), PROTOCOL.into());
    let mut sent = Sent { route: "cdp", diagnostics: false };
    let response = match command {
        "pin-code-target" => {
            sent.route = add_pin(args, &capabilities, &mut payload)?;
            pins::send_pin(args, broker, &capabilities, sent.route, payload)?
        }
        "fill-sms-code" => {
            add_fill(args, &capabilities, &mut payload)?;
            pins::send_fill(broker, &capabilities, payload)?
        }
        _ => {
            match command {
                "sms-add-source" => add_source(args, &mut payload),
                "sms-wait" => sent.diagnostics = add_wait(args, &capabilities, &mut payload)?,
                SUBSCRIBE => add_subscription(args, &mut payload)?,
                _ => pins::copy(args, &["name", "subscription_id"], &mut payload),
            }
            broker.request(payload.into())?
        }
    };
    if is_receipt(args, &sent, &response) { Ok(response) } else { Failed::unexpected() }
}

fn check_broker(args: &Matches, broker: &Object) -> Step<()> {
    let command = args.word("command");
    if !broker.has_protocol("sms_protocol", PROTOCOL) {
        return refuse("broker lacks SMS protocol 1; request not sent");
    }
    if subscribes(command)
        && (!broker.is_true("sms_notifications_supported")
            || broker.number("sms_notifications_protocol") != Some(1))
    {
        return refuse(
            "broker lacks SMS notification protocol 1; require broker 0.40.0 or newer; subscription request not \
             sent",
        );
    }
    if command == SUBSCRIBE
        && args.flag("any_text")
        && !(args.is_set("source") && broker.is_true("sms_notifications_any_text"))
    {
        return refuse(
            "--any-text needs --source and broker 0.53.0 or newer (sms_notifications_any_text); subscription \
             request not sent",
        );
    }
    Ok(())
}

// ----- the requests -----

fn insert(payload: &mut Object, name: &str, value: impl Into<Value>) {
    payload.insert(name.to_owned(), value.into());
}

fn add_source(args: &Matches, payload: &mut Object) {
    pins::copy(args, &["name", "kind", "target"], payload);
    if args.flag("replace") {
        insert(payload, "replace", true);
    }
    if args.is_set("target") {
        insert(payload, "target_protocol", 1);
        insert(payload, "start_deadline", pins::start_deadline());
    }
}

/// The time after which a text counts, from `--since` or `--recent`.
fn since(args: &Matches) -> Option<f64> {
    args.float("since").or_else(|| Some(clock::wall() - args.int("recent")? as f64))
}

/// True when the broker also tells why it found nothing.
fn add_wait(args: &Matches, broker: &Object, payload: &mut Object) -> Step<bool> {
    let timeout = args.int("timeout").unwrap_or_default();
    if !(0..=i64::from(MAX_WAIT)).contains(&timeout) {
        return refuse(format!("--timeout must be 0-{MAX_WAIT}; request not sent"));
    }
    let since = since(args);
    if let Some(since) = since {
        insert(payload, "since", since);
    }
    pins::copy(args, &["source"], payload);
    let diagnostics = broker.is_true("sms_wait_diagnostics") && since.is_some() && args.is_set("source");
    if diagnostics {
        insert(payload, "diagnostics", true);
    }
    insert(payload, "timeout", timeout);
    Ok(diagnostics)
}

fn add_pin<'a>(args: &'a Matches, broker: &'a Object, payload: &mut Object) -> Step<&'a str> {
    // A broker without extension code pins takes them only over CDP and refuses a route field.
    let routed = broker.number("extension_code_protocol") == Some(1);
    let route = match args.text("route") {
        Some(route) => route,
        None if routed => pins::default_route(broker),
        None => "cdp",
    };
    if route == "extension" {
        if let Some(refusal) = extension_refusal(broker) {
            return refuse(format!("{refusal}; request not sent"));
        }
    } else if broker.is_false("locked")
        && !broker.is_true("code_browser_configured")
        && !devtools_handoff::broker_refuses_cdp(broker)
    {
        return refuse("broker has no browser profile for code fills; request not sent");
    }
    pins::copy(args, &["page_id", "frame_id", "top_url", "frame_url", "selector", "field"], payload);
    if routed {
        pins::copy(args, &["route"], payload);
    }
    pins::choose_slot(args, broker, route, payload)?;
    Ok(route)
}

/// `MAJOR.MINOR.PATCH` with at most `parts` numbers: no leading zeros, five digits each and nine for a build.
fn version(text: &str, parts: usize) -> Option<[u32; 3]> {
    let numbers: Vec<&str> = text.split('.').collect();
    let is_number = |(place, number): (usize, &&str)| {
        (1..=if place < 3 { 5 } else { 9 }).contains(&number.len())
            && number.bytes().all(|b| b.is_ascii_digit())
            && (*number == "0" || !number.starts_with('0'))
    };
    if !(3..=parts).contains(&numbers.len()) || !numbers.iter().enumerate().all(is_number) {
        return None;
    }
    let number = |place: usize| numbers[place].parse().ok();
    Some([number(0)?, number(1)?, number(2)?])
}

/// The version that an extension reports, with or without the number of its build.
fn reported_version(browser: &Object) -> Option<[u32; 3]> {
    version(browser.string("version").filter(|version| version.len() <= 23)?, 4)
}

/// Why this broker or its paired extension cannot take a code pin.
fn extension_refusal(broker: &Object) -> Option<String> {
    let minimum = broker.string("extension_code_min_version");
    let least = minimum.and_then(|minimum| version(minimum, 3));
    let supported = broker.number("extension_code_protocol") == Some(1)
        && broker.number("extension_protocol") == Some(1)
        && broker.string("extension_delivery") == Some(EXTENSION_DELIVERY);
    let Some((minimum, least)) = minimum.zip(least).filter(|_| supported) else {
        return Some("broker lacks extension code protocol 1".into());
    };
    let browsers = broker.items("extension_browsers").into_iter().flatten().filter_map(Value::as_object);
    let able: Vec<&Object> = browsers
        .filter(|browser| {
            browser.is_true("paired") && reported_version(browser).is_some_and(|version| version >= least)
        })
        .collect();
    if able.is_empty() {
        return Some(format!(
            "no paired akdbx fill extension {minimum} or newer is connected: rebuild the folder the browser loads \
             with `akdbx extension build`, reload it and pair it"
        ));
    }
    // The broker refuses such a build with a long message; this one names the fix.
    let is_other = |browser: &&Object| matches!(browser.string("version_status"), Some("stale" | "mismatch"));
    able.iter().all(is_other).then(|| {
        "the paired akdbx extension runs a stale build or another build than this broker's (version_status in \
         extension_browsers): restart the browser, or rebuild the folder it loads with `akdbx extension build` \
         (restart the broker if akdbx was updated), reload it and pair it again"
            .into()
    })
}

fn add_subscription(args: &Matches, payload: &mut Object) -> Step<()> {
    let Some(url) = args.path("webhook_url_file").and_then(read_webhook_url) else {
        return stop("could not read private webhook URL file; subscription not sent");
    };
    insert(payload, "notification_protocol", 1);
    insert(payload, "webhook_url", url);
    insert(payload, "ttl", args.int("ttl"));
    pins::copy(args, &["source"], payload);
    if let Some(since) = since(args) {
        insert(payload, "since", since);
    }
    if args.flag("any_text") {
        insert(payload, "any_text", true);
    }
    Ok(())
}

fn add_fill(args: &Matches, broker: &Object, payload: &mut Object) -> Step<()> {
    // The Android capabilities name the text pins of a device; `sms_fill_routes` does not.
    if broker.items("sms_fill_routes").is_some_and(Vec::is_empty) && !pins::fills_android(broker, "sms") {
        return refuse("broker has no SMS fill route; request not sent");
    }
    if !is_message_id(args.word("message")) {
        return refuse("message id must be 32 lowercase hex characters; request not sent");
    }
    pins::copy(args, &["message", "target", "target_url"], payload);
    insert(payload, "target_protocol", 1);
    insert(payload, "start_deadline", pins::start_deadline());
    Ok(())
}

// ----- the answers -----

fn is_failure(response: &Object) -> bool {
    let is = |answer: Value| answer.as_object() == Some(response);
    if [false, true]
        .iter()
        .any(|started| is(failure(*started, "code")) || is(target_error::failure(*started)))
        || reasons::valid_refusal(&response.clone().into(), "code fill")
    {
        return true;
    }
    let Some(error) = response.string("error") else { return false };
    let allowed: &[&str] = match error {
        "vault locked" => &["ok", "error", "unlock_url", "unlock_blocked", "unlock_origin"],
        _ => &["ok", "error"],
    };
    error.chars().count() <= MAX_ERROR && has_at_most(response, allowed)
}

/// The link of a private setup or test page.
fn has_setup_link(response: &Object) -> bool {
    link_path(response, "private_url").as_deref() == Some(ROUTE_SETUP)
        && has_page_token(response, "private_url")
}

fn is_receipt(args: &Matches, sent: &Sent<'_>, response: &Object) -> bool {
    let command = args.word("command");
    if subscribes(command) {
        return is_subscription_receipt(args, response);
    }
    let names_source = response.string("name") == Some(args.word("name"));
    if !response.succeeded() {
        if !response.is_false("ok") {
            return false;
        }
        if command == "sms-add-source" && response.contains_key("name") && response.contains_key("kind") {
            // The source is saved, but the fill of its webhook URL did not finish.
            let mut rest = response.clone();
            for name in ["name", "kind", "private_url"] {
                rest.shift_remove(name);
            }
            return names_source && has_setup_link(response) && is_failure(&rest);
        }
        return is_failure(response);
    }
    match command {
        "sms-add-source" => {
            names_source
                && response.string("kind") == args.text("kind")
                && if args.is_set("target") {
                    has_only(response, &["ok", "name", "kind", "filled", "code_delivery"])
                        && response.string("filled") == Some("webhook-url")
                        && matches!(response.string("code_delivery"), Some(DELIVERY | EXTENSION_DELIVERY))
                } else {
                    has_only(response, &["ok", "name", "kind", "private_url"]) && has_setup_link(response)
                }
        }
        "sms-test-page" => {
            has_only(response, &["ok", "name", "private_url"]) && names_source && has_setup_link(response)
        }
        "sms-remove-source" => has_only(response, &["ok", "removed"]) && response["removed"].is_boolean(),
        "sms-sources" => {
            has_only(response, &["ok", "sources"])
                && response.items("sources").is_some_and(|sources| sources.iter().all(is_source))
        }
        "sms-wait" => match response.get("last_request") {
            Some(result) => {
                sent.diagnostics
                    && has_only(response, &["ok", "messages", "last_request"])
                    && response.items("messages").is_some_and(Vec::is_empty)
                    && result.as_str().is_some_and(|result| REQUEST_RESULTS.contains(&result))
            }
            None => {
                has_only(response, &["ok", "messages"])
                    && response.items("messages").is_some_and(|messages| messages.iter().all(is_message))
            }
        },
        "pin-code-target" => {
            has_only(response, &["ok", "field", "target", "expires_in", "code_delivery"])
                && response.string("field") == args.text("field")
                && is_token(response, "target")
                && equals(response.get("expires_in"), pins::LIFETIME as u64)
                && response.string("code_delivery") == Some(pins::delivery(sent.route, DELIVERY))
        }
        _ => {
            let page = has_only(response, &["ok", "filled", "code_delivery"])
                && matches!(
                    response.string("code_delivery"),
                    Some(DELIVERY | EXTENSION_DELIVERY | NATIVE_DELIVERY)
                );
            let window = has_only(response, &["ok", "filled", "target_delivery"])
                && matches!(
                    response.string("target_delivery"),
                    Some(ANDROID_CHROME_DELIVERY | ANDROID_DELIVERY | WINDOW_DELIVERY)
                );
            response.string("filled") == Some(CODE) && (page || window)
        }
    }
}

fn is_source(source: &Value) -> bool {
    let Some(source) = source.as_object() else { return false };
    let result = source.get("last_result");
    source.contains_key("created")
        && has_at_most(source, &["name", "kind", "created", "last_received", "last_result"])
        && source.string("name").is_some_and(is_name)
        && source.string("kind").is_some_and(|kind| KINDS.contains(&kind))
        && result.is_none_or(|result| result.as_str().is_some_and(|result| RESULTS.contains(&result)))
}

/// One received text: its masked preview has no digit.
fn is_message(message: &Value) -> bool {
    const NAMES: [&str; 7] =
        ["id", "source", "sender", "preview", "code_length", "received_at", "age_seconds"];
    let Some(message) = message.as_object() else { return false };
    let is_digit = |c: char| c.is_ascii_digit() || category(c) == GeneralCategory::DecimalNumber;
    has_only(message, &NAMES)
        && message.string("id").is_some_and(is_message_id)
        && message["sender"].is_string()
        && message.string("preview").is_some_and(|preview| !preview.contains(is_digit))
        && message.number("code_length").is_some_and(|length| (4..=8).contains(&length))
        && message.string("received_at").is_some_and(super::lifetime::is_time)
        && message.number("age_seconds").is_some()
}

fn is_subscription_receipt(args: &Matches, response: &Object) -> bool {
    if !response.succeeded() {
        if response.is_false("ok") && response.string("error") == Some("vault locked") {
            // It keeps the private unlock link.
            return is_failure(response);
        }
        return is_known_refusal(response, &SUBSCRIPTION_ERRORS);
    }
    let subscribe = args.word("command") == SUBSCRIBE;
    let mut names = vec!["ok", "subscription_id", "state", "attempts", "source", "message_id"];
    if subscribe {
        names.push("expires_in");
    }
    let any_text = response.contains_key("any_text");
    if any_text {
        // A wait for any text also reports the result of the text.
        names.extend(["any_text", "result"]);
    }
    let null_or = |name: &str, valid: &dyn Fn(&Value) -> bool| {
        response.get(name).is_none_or(|value| value.is_null() || valid(value))
    };
    let text = |valid: fn(&str) -> bool| move |value: &Value| value.as_str().is_some_and(valid);
    has_only(response, &names)
        && (!any_text || response.is_true("any_text"))
        && (!subscribe || any_text == args.flag("any_text"))
        && null_or("result", &text(|result| RESULTS.contains(&result)))
        && is_subscription(response)
        && null_or("source", &text(is_name))
        && null_or("message_id", &text(is_message_id))
        && null_or("expires_in", &|value| value.as_i64().is_some_and(|time| (0..=3600).contains(&time)))
}
