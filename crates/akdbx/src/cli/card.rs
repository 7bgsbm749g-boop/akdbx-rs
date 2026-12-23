//! The payment card commands. No option takes a card number or a security code, and no answer shows one.

use super::files::read_webhook_url;
use super::lifetime;
use super::output::{Step, answer, refuse};
use super::pins::{self, EXTENSION_DELIVERY, is_token};
use super::receipt::{Fields, has_at_most, is_subscription, link_path};
use super::request::{Failed, Requests};
use crate::android_route::{CHROME_DELIVERY as ANDROID_CHROME_DELIVERY, DELIVERY as ANDROID_DELIVERY};
use crate::args::Matches;
use crate::browser_card::{CARD_PURPOSE_PROTOCOL, DELIVERY, failure};
use crate::card_processor::{self, RULE};
use crate::cards::{CARD_EDIT_PROTOCOL, EDIT_ERRORS, FAILED, REFUSED};
use crate::json::{Object, Value, has_only, json};
use crate::native_fields::DELIVERY as NATIVE_DELIVERY;
use crate::notifications::INVALID_WEBHOOK;
use crate::notifications::card::{CardSave, RESULTS, SaveKind};
use crate::{browser_slots, devtools_handoff, fill_approvals, page_url, reasons};

const UNCONFIRMED: &str =
    "Card operation outcome unconfirmed; response withheld. Do not retry a fill automatically.";
const NO_BROWSER: &str = "broker has no card browser profile (card_browser_configured is false); the operator starts \
                          it with --card-browser-profile; card request not sent";
const SUBSCRIBE: &str = "subscribe-card-save";
const ERRORS: [&str; 10] = [
    "vault locked",
    "save outcome uncertain; restart and unlock",
    "request failed",
    REFUSED,
    FAILED,
    "unknown or expired card write",
    "unknown or expired card-save subscription",
    CardSave::PROTOCOL_ERROR,
    INVALID_WEBHOOK,
    "card-save notifications stopped",
];
const SUBSCRIPTION_ERRORS: [&str; 2] =
    ["card-save subscription limit reached", "notification could not be saved; subscription not registered"];

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    match exchange(args, broker) {
        Ok(response) => Ok(answer(&Value::Object(response))),
        Err(failed) => failed.end(UNCONFIRMED),
    }
}

fn is_notification(command: &str) -> bool {
    [SUBSCRIBE, "card-save-subscription-status", "unsubscribe-card-save"].contains(&command)
}

fn exchange(args: &Matches, broker: &dyn Requests) -> Result<Object, Failed> {
    let command = args.word("command");
    let capabilities = broker.ping()?;
    let route = pins::route(args, &capabilities);
    let response = if is_notification(command) {
        notification(args, &capabilities, broker)?
    } else {
        check_broker(args, &capabilities, route)?;
        let payload = payload(args, &capabilities, route)?;
        match command {
            "pin-card-target" => pins::send_pin(args, broker, &capabilities, route, payload)?,
            "fill-card" => pins::send_fill(broker, &capabilities, payload)?,
            _ => broker.request(payload.into())?,
        }
    };
    if is_receipt(args, route, &response) { Ok(response) } else { Failed::unexpected() }
}

fn notification(args: &Matches, capabilities: &Object, broker: &dyn Requests) -> Result<Object, Failed> {
    if !capabilities.has_protocol("card_save_notifications_protocol", 1)
        || !capabilities.is_true("card_save_notifications_supported")
        || !capabilities.is_true("card_save_notifications_until_result")
    {
        refuse("broker lacks card-save notification protocol 1; subscription request not sent")?;
    }
    let command = args.word("command");
    if command != SUBSCRIBE {
        let id = args.word("subscription_id");
        return Ok(broker.request(json!({"action": command, "subscription_id": id}))?);
    }
    let Some(url) = args.path("webhook_url_file").and_then(read_webhook_url) else {
        return Failed::unexpected();
    };
    let handle = args.word("write_handle");
    let payload =
        json!({"action": command, "write_handle": handle, "notification_protocol": 1, "webhook_url": url});
    Ok(broker.request(payload)?)
}

fn check_broker(args: &Matches, broker: &Object, route: &str) -> Step<()> {
    let command = args.word("command");
    let (pins, fills) = (command == "pin-card-target", command == "fill-card");
    if !broker.has_protocol("card_protocol", 1)
        || !broker.is_true("cards_supported")
        || broker.string("card_delivery") != Some(DELIVERY)
    {
        return refuse("broker lacks card protocol 1; card request not sent");
    }
    if command == "edit-card" && broker.number("card_edit_protocol") != Some(CARD_EDIT_PROTOCOL) {
        return refuse("broker lacks card edit protocol 1 (akdbx 0.61.5+); card request not sent");
    }
    if let Some(refusal) = lifetime::refusal(args, broker) {
        return refuse(format!("{refusal}; card request not sent"));
    }
    if pins {
        if let Some(refusal) = purpose_refusal(args, broker) {
            return refuse(format!("{refusal}; pin request not sent"));
        }
        pins::check_route(args, broker, route, "pin request not sent")?;
    }
    let by_extension = if pins { route == "extension" } else { broker.is_true("extension_paired") };
    if cfg!(windows)
        && (pins || fills)
        && broker.is_false("card_browser_configured")
        && !by_extension
        && !devtools_handoff::broker_refuses_cdp(broker)
        && !(fills && (pins::fills_android(broker, "card") || pins::fills_native_fields(broker)))
    {
        return refuse(NO_BROWSER);
    }
    Ok(())
}

/// Why the options about the purpose of the field are not sent.
fn purpose_refusal(args: &Matches, broker: &Object) -> Option<&'static str> {
    let Some(purpose) = args.text("field_purpose") else {
        return args
            .flag("allow_autocomplete_off")
            .then_some("--allow-autocomplete-off needs --field-purpose");
    };
    if purpose != args.word("field") {
        return Some("--field-purpose must name the same detail as --field");
    }
    let known = broker.number("card_field_purpose_protocol") == Some(CARD_PURPOSE_PROTOCOL);
    (!known).then_some("broker lacks card field purpose protocol 1")
}

fn payload(args: &Matches, broker: &Object, route: &str) -> Step<Object> {
    let command = args.word("command");
    let mut payload = Object::new();
    payload.insert("action".into(), command.into());
    payload.insert("card_protocol".into(), 1.into());
    let metadata = || json!({"title": args.word("title"), "group": args.word("group")});
    match command {
        "create-card" | "update-card" => {
            payload.insert("metadata".into(), metadata());
            pins::copy(args, &["handle"], &mut payload);
            lifetime::add(args, &mut payload);
        }
        "edit-card" => {
            payload.insert("card_edit_protocol".into(), CARD_EDIT_PROTOCOL.into());
            pins::copy(args, &["handle", "name"], &mut payload);
            payload.insert("metadata".into(), metadata());
        }
        "search-cards" => pins::copy(args, &["query"], &mut payload),
        "pin-card-target" => {
            pins::copy(args, &["page_id", "frame_id", "top_url", "selector", "field"], &mut payload);
            let frame = args.text("frame_url").filter(|url| !url.is_empty());
            if let Some(url) = frame {
                payload.insert("frame_url".into(), url.into());
            }
            pins::add_checkout(args, &mut payload);
            pins::choose_slot(args, broker, route, &mut payload)?;
            let origin = |url: &str| card_processor::https_origin(url, page_url::LIMIT);
            if frame.is_some_and(|url| origin(url) != origin(args.word("top_url")))
                && broker.string("card_frame_rule") != Some(RULE)
            {
                // An older broker takes the frame of another origin only by the name of its processor.
                return refuse(format!(
                    "broker lacks the card frame rule {RULE} for a frame of another origin; pin request not sent"
                ));
            }
        }
        _ => {
            pins::copy(args, &["handle", "target", "field", "format"], &mut payload);
            payload.insert("start_deadline".into(), pins::start_deadline());
        }
    }
    Ok(payload)
}

fn is_refusal(command: &str, response: &Object) -> bool {
    let error = response.string("error").unwrap_or_default();
    let plain = response.is_false("ok") && has_only(response, &["ok", "error"]);
    if command == "pin-card-target"
        && (plain && browser_slots::valid_message(error)
            || reasons::valid_refusal(&response.clone().into(), "card fill"))
        || command == "fill-card" && plain && fill_approvals::REFUSALS.contains(&error)
    {
        return true;
    }
    let known = ERRORS.contains(&error)
        || SUBSCRIPTION_ERRORS.contains(&error)
        || EDIT_ERRORS.contains(&error)
        || [false, true].iter().any(|started| failure(*started, "card")["error"] == error);
    let delivery = response.get("delivery");
    response.is_false("ok")
        && known
        && has_at_most(response, &["ok", "error", "unlock_url", "unlock_blocked", "delivery"])
        && delivery.is_none_or(|delivery| matches!(delivery.as_str(), Some("not-started" | "uncertain")))
}

fn is_receipt(args: &Matches, route: &str, response: &Object) -> bool {
    let command = args.word("command");
    if !response.succeeded() {
        return is_refusal(command, response);
    }
    let same = |name: &str, option: &str| response.string(name) == Some(args.word(option));
    match command {
        "create-card" | "update-card" => {
            lifetime::is_page_receipt(args, response)
                && response.string("state") == Some("pending")
                && is_token(response, "write_handle")
                && link_path(response, "private_url").as_deref() == Some("/card")
        }
        "edit-card" => {
            has_only(response, &["ok", "state", "title", "group", "name_changed"])
                && response.string("state") == Some("saved")
                && response.is_true("name_changed")
                && same("title", "title")
                && same("group", "group")
        }
        "fill-card" => {
            const DELIVERIES: [&str; 5] =
                [DELIVERY, EXTENSION_DELIVERY, NATIVE_DELIVERY, ANDROID_DELIVERY, ANDROID_CHROME_DELIVERY];
            has_only(response, &["ok", "filled", "card_delivery"])
                && response.string("card_delivery").is_some_and(|delivery| DELIVERIES.contains(&delivery))
                && same("filled", "field")
        }
        "pin-card-target" => {
            has_only(response, &["ok", "target", "expires_in", "field", "card_delivery"])
                && is_token(response, "target")
                && response.number("expires_in") == Some(pins::LIFETIME)
                && same("field", "field")
                && response.string("card_delivery") == Some(pins::delivery(route, DELIVERY))
        }
        "search-cards" => {
            has_only(response, &["ok", "entries"])
                && response
                    .items("entries")
                    .is_some_and(|entries| entries.len() <= 20 && entries.iter().all(is_card))
        }
        _ => is_subscription_receipt(command, response),
    }
}

/// One found card: its label, brand and last four digits.
fn is_card(entry: &Value) -> bool {
    const BRANDS: [&str; 4] = ["visa", "mastercard", "amex", "other"];
    let Some(entry) = entry.as_object() else { return false };
    let short = |value: &Value| value.as_str().is_some_and(|value| value.len() <= 4096);
    has_only(entry, &["handle", "title", "group", "brand", "last_four"])
        && entry.values().all(short)
        && is_token(entry, "handle")
        && entry
            .string("last_four")
            .is_some_and(|digits| digits.len() == 4 && digits.bytes().all(|digit| digit.is_ascii_digit()))
        && entry.string("brand").is_some_and(|brand| BRANDS.contains(&brand))
}

fn is_subscription_receipt(command: &str, response: &Object) -> bool {
    let mut names = vec!["ok", "subscription_id", "state", "attempts", "result"];
    if command == SUBSCRIBE {
        names.push("expires_in");
    }
    has_only(response, &names)
        && is_subscription(response)
        && (response["result"].is_null()
            || response.string("result").is_some_and(|result| RESULTS.contains(&result)))
        // The page's own end bounds the wait.
        && response.get("expires_in").is_none_or(Value::is_null)
}
