//! The identity commands. They take labels and targets, never a personal value, and no answer shows one.

use super::lifetime;
use super::output::{Step, answer, refuse};
use super::pins::{self, EXTENSION_DELIVERY, is_token};
use super::receipt::{Fields, has_at_most, link_path};
use super::request::{Failed, Requests};
use crate::android_route::{CHROME_DELIVERY as ANDROID_CHROME_DELIVERY, DELIVERY as ANDROID_DELIVERY};
use crate::args::Matches;
use crate::browser_card::failure;
use crate::browser_identity::DELIVERY;
use crate::identities::{
    BDAY_FIELDS, FAILED, FIELD_PURPOSE_PROTOCOL, FIELDS_PROTOCOL, FILL_FIELDS, PHONE_DIGIT_BOXES,
    PHONE_DIGIT_PROTOCOL, REFUSED, UPDATE_PROTOCOL, supports_bday, supports_tel_national,
};
use crate::json::{Object, Value, has_only, json};
use crate::native_fields::{DELIVERY as NATIVE_DELIVERY, NOTIFY_PAGE_REFUSED};
use crate::text::casefold;
use crate::{browser_slots, devtools_handoff, fill_approvals, reasons, sms};
use std::collections::HashSet;

const UNCONFIRMED: &str =
    "Identity operation outcome unconfirmed; response withheld. Do not retry a fill automatically.";
const PIN: &str = "pin-identity-target";
const FILL: &str = "fill-identity";
const ERRORS: [&str; 4] = ["save outcome uncertain; restart and unlock", "request failed", REFUSED, FAILED];

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    match exchange(args, broker) {
        Ok(response) => Ok(answer(&Value::Object(response))),
        Err(failed) => failed.end(UNCONFIRMED),
    }
}

fn exchange(args: &Matches, broker: &dyn Requests) -> Result<Object, Failed> {
    let capabilities = broker.ping()?;
    let route = pins::route(args, &capabilities);
    check_broker(args, &capabilities, route)?;
    let payload = payload(args, &capabilities, route)?;
    let response = match args.word("command") {
        PIN => pins::send_pin(args, broker, &capabilities, route, payload)?,
        FILL => pins::send_fill(broker, &capabilities, payload)?,
        _ => broker.request(payload.into())?,
    };
    if is_receipt(args, route, &response) { Ok(response) } else { Failed::unexpected() }
}

fn is_birth_date(field: &str) -> bool {
    BDAY_FIELDS.contains(&field)
}

fn check_broker(args: &Matches, broker: &Object, route: &str) -> Step<()> {
    let command = args.word("command");
    let (pins, fills) = (command == PIN, command == FILL);
    if !broker.has_protocol("identity_protocol", 1) || broker.string("identity_delivery") != Some(DELIVERY) {
        return refuse("broker lacks identity protocol 1; request not sent");
    }
    if args.is_set("fields") && broker.number("identity_fields_protocol") != Some(FIELDS_PROTOCOL) {
        return refuse("broker lacks identity fields protocol 1; request not sent");
    }
    if command == "update-identity" && broker.number("identity_update_protocol") != Some(UPDATE_PROTOCOL) {
        return refuse("broker lacks identity update protocol 1; request not sent");
    }
    if let Some(refusal) = option_refusal(args, broker).or_else(|| lifetime::refusal(args, broker)) {
        return refuse(format!("{refusal}; request not sent"));
    }
    if pins {
        pins::check_route(args, broker, route, "request not sent")?;
    }
    let field = args.word("field");
    let by_extension = if pins { route == "extension" } else { broker.is_true("extension_paired") };
    let by_app = fills
        && (!is_birth_date(field) && pins::fills_android(broker, "identity")
            || FILL_FIELDS.contains(&field) && pins::fills_native_fields(broker));
    if (pins || fills)
        && broker.is_false("locked")
        && !broker.is_true("identity_browser_configured")
        && !by_extension
        && !devtools_handoff::broker_refuses_cdp(broker)
        && !by_app
    {
        return refuse("broker has no identity browser profile; request not sent");
    }
    Ok(())
}

/// Why the options of this command are not sent.
fn option_refusal(args: &Matches, broker: &Object) -> Option<String> {
    let field = args.word("field");
    if is_birth_date(field) || args.texts("fields").contains(&"bday") {
        if !supports_bday(broker) {
            return Some("broker lacks birth date identity protocol 1".into());
        }
        if args.flag("address_processor") {
            return Some("--address-processor cannot be used for a birth date".into());
        }
    }
    let command = args.word("command");
    if field == "tel-national" {
        if !supports_tel_national(broker) {
            return Some("broker lacks tel-national identity protocol 1".into());
        }
        let complete = args.text("format") == Some("national") && args.is_set("calling_code");
        if command == FILL && !complete {
            return Some("--field tel-national needs --format national and --calling-code".into());
        }
    }
    match command {
        PIN => pin_refusal(args, broker),
        FILL => fill_refusal(args, broker),
        _ => None,
    }
}

fn pin_refusal(args: &Matches, broker: &Object) -> Option<String> {
    let (field, purpose) = (args.word("field"), args.text("field_purpose"));
    let (digit, boxes) = (args.int("phone_digit"), args.int("of_last"));
    let autocomplete_off = args.flag("allow_autocomplete_off");
    let has_protocol = |name: &str, protocol| broker.number(name) == Some(protocol);
    let refusal = if args.flag("address_processor") && (args.word("frame_url").is_empty() || digit.is_some())
    {
        "--address-processor needs an exact frame URL and cannot fill a phone digit"
    } else if autocomplete_off && purpose.is_none() {
        "--allow-autocomplete-off needs --field-purpose"
    } else if purpose.is_some_and(|purpose| purpose != field) {
        "--field-purpose must name the same detail as --field"
    } else if digit.is_some() != boxes.is_some() {
        "--phone-digit and --of-last go together"
    } else if let Some((digit, boxes)) = digit.zip(boxes) {
        let (least, most) = PHONE_DIGIT_BOXES;
        if field != "tel" {
            "--phone-digit applies only to --field tel"
        } else if purpose.is_some() || autocomplete_off {
            "--phone-digit does not combine with --field-purpose"
        } else if !(least as i64..=most as i64).contains(&boxes) || !(1..=boxes).contains(&digit) {
            return Some(format!("--of-last must be {least} to {most} and --phone-digit 1 to --of-last"));
        } else if !has_protocol("identity_phone_digit_protocol", PHONE_DIGIT_PROTOCOL) {
            "broker lacks identity phone digit protocol 1"
        } else {
            return None;
        }
    } else if purpose.is_some() && !has_protocol("identity_field_purpose_protocol", FIELD_PURPOSE_PROTOCOL) {
        "broker lacks identity field purpose protocol 1"
    } else {
        return None;
    };
    Some(refusal.to_owned())
}

fn fill_refusal(args: &Matches, broker: &Object) -> Option<String> {
    let (format, code) = (args.text("format"), args.text("calling_code"));
    let is_code = |code: &str| {
        (1..=3).contains(&code.len()) && !code.starts_with('0') && code.bytes().all(|b| b.is_ascii_digit())
    };
    if args.flag("notify_page") && !broker.is_true("identity_notify_page") {
        return Some("broker lacks identity page notification support".into());
    }
    if code.is_some_and(|code| format.is_none() || !is_code(code)) {
        return Some("--calling-code needs --format and 1 to 3 digits without +".into());
    }
    let format = format?;
    if !["tel", "tel-national"].contains(&args.word("field")) {
        return Some("--format applies only to --field tel or tel-national".into());
    }
    let known = broker.lists("identity_tel_formats", format);
    (!known).then(|| format!("broker lacks the {format} tel format"))
}

fn payload(args: &Matches, broker: &Object, route: &str) -> Step<Object> {
    let command = args.word("command");
    let mut payload = Object::new();
    payload.insert("action".into(), command.into());
    payload.insert("identity_protocol".into(), 1.into());
    match command {
        "create-identity" | "update-identity" => {
            let metadata = json!({"title": args.word("title"), "group": args.word("group")});
            payload.insert("metadata".into(), metadata);
            if args.is_set("fields") {
                payload.insert("fields".into(), args.texts("fields").into());
            }
            pins::copy(args, &["handle"], &mut payload);
            lifetime::add(args, &mut payload);
        }
        "search-identities" => {
            pins::copy(args, &["query", "group"], &mut payload);
            if args.flag("exact") {
                payload.insert("exact".into(), true.into());
            }
        }
        PIN => {
            let names = ["page_id", "frame_id", "top_url", "frame_url", "selector", "field"];
            pins::copy(args, &names, &mut payload);
            pins::add_checkout(args, &mut payload);
            for name in ["phone_digit", "of_last"] {
                if let Some(number) = args.int(name) {
                    payload.insert(name.into(), number.into());
                }
            }
            pins::choose_slot(args, broker, route, &mut payload)?;
        }
        _ => {
            pins::copy(args, &["handle", "target", "field", "format", "calling_code"], &mut payload);
            payload.insert("start_deadline".into(), pins::start_deadline());
            if args.flag("notify_page") {
                payload.insert("notify_page".into(), true.into());
            }
        }
    }
    Ok(payload)
}

fn is_refusal(command: &str, response: &Object) -> bool {
    let error = response.string("error").unwrap_or_default();
    let plain = response.is_false("ok") && has_only(response, &["ok", "error"]);
    let is = |answer: Value| answer.as_object() == Some(response);
    match command {
        PIN if is(failure(false, "identity"))
            || reasons::valid_refusal(&response.clone().into(), "identity fill")
            || plain && browser_slots::valid_message(error) =>
        {
            return true;
        }
        FILL if is(failure(false, "identity"))
            || is(failure(true, "identity"))
            || is(json!({"ok": false, "delivery": "not-started", "error": NOTIFY_PAGE_REFUSED}))
            || plain && fill_approvals::REFUSALS.contains(&error) =>
        {
            return true;
        }
        _ => {}
    }
    let locked =
        error == "vault locked" && has_at_most(response, &["ok", "error", "unlock_url", "unlock_blocked"]);
    response.is_false("ok") && (locked || plain && ERRORS.contains(&error))
}

fn is_receipt(args: &Matches, route: &str, response: &Object) -> bool {
    let command = args.word("command");
    if !response.succeeded() {
        return is_refusal(command, response);
    }
    let field = args.word("field");
    match command {
        "create-identity" | "update-identity" => {
            lifetime::is_page_receipt(args, response)
                && response.string("state") == Some("pending")
                && is_token(response, "write_handle")
                && link_path(response, "private_url").as_deref() == Some("/identity")
                && has_page_token(response, "private_url")
        }
        PIN => {
            has_only(response, &["ok", "field", "target", "expires_in", "identity_delivery"])
                && response.string("field") == Some(field)
                && is_token(response, "target")
                && response.number("expires_in") == Some(pins::LIFETIME)
                && response.string("identity_delivery") == Some(pins::delivery(route, DELIVERY))
        }
        FILL => {
            has_only(response, &["ok", "filled", "identity_delivery"])
                && response.string("filled") == Some(field)
                && response.string("identity_delivery").is_some_and(|delivery| match delivery {
                    DELIVERY | EXTENSION_DELIVERY => true,
                    ANDROID_CHROME_DELIVERY => !is_birth_date(field),
                    NATIVE_DELIVERY | ANDROID_DELIVERY => !is_birth_date(field) && field != "tel-national",
                    _ => false,
                })
        }
        _ => is_search_receipt(args, response),
    }
}

/// The query of a link is only the token of a private page.
pub fn has_page_token(response: &Object, name: &str) -> bool {
    let url = response.string(name).and_then(|url| crate::site_url::UrlParts::parse(url).ok());
    url.is_some_and(|url| url.query.strip_prefix("token=").is_some_and(sms::is_token))
}

/// Every found identity matches the search, and no two have the same label or handle.
fn is_search_receipt(args: &Matches, response: &Object) -> bool {
    let (query, group) = (args.word("query"), args.text("group"));
    let folded = casefold(query);
    let matches = |title: &str| {
        if args.flag("exact") { title == query } else { casefold(title).contains(&folded) }
    };
    let (mut labels, mut handles) = (HashSet::new(), HashSet::new());
    let mut is_new = |entry: &Value| {
        let Some(entry) = entry.as_object() else { return false };
        let label = |name| entry.string(name).filter(|label| label.len() <= 4096);
        let Some((title, folder)) = label("title").zip(label("group")) else { return false };
        has_only(entry, &["handle", "title", "group"])
            && is_token(entry, "handle")
            && group.is_none_or(|group| group == folder)
            && matches(title)
            && labels.insert((title.to_owned(), folder.to_owned()))
            && handles.insert(entry.string("handle").unwrap_or_default().to_owned())
    };
    has_only(response, &["ok", "entries"])
        && response
            .items("entries")
            .is_some_and(|entries| entries.len() <= 20 && entries.iter().all(&mut is_new))
}
