//! The routes for phone verification texts.
//!
//! `POST /sms/in/<token>` takes one forwarded text: JSON, as an automation of an iPhone sends it, or a form, as
//! Twilio sends it. The token in the path is the only credential. The answer says only that the request was
//! accepted, never whether the text held a code. `GET /sms/setup` is the private setup page of a source.

use super::exchange::Exchange;
use super::form::{Malformed, Rules, parse_pairs};
use super::response::{JSON, Response};
use crate::json::{self, Object, Value, json};
use crate::page_html::escape;
use crate::sms::{ROUTE_IN, ROUTE_SETUP, ROUTE_SETUP_WAIT, Received, SETUP_TTL, webhook_url};
use crate::text::strip;
use regex::Regex;
use std::sync::LazyLock;
use zeroize::Zeroizing;

const MAX_BODY: usize = 16 * 1024;
/// Twilio sends no reply text.
const TWIML: &str = r#"<?xml version="1.0" encoding="UTF-8"?><Response></Response>"#;
const TEXT_FIELDS: [&str; 5] = ["text", "body", "Body", "message", "content"];
const SENDER_FIELDS: [&str; 3] = ["from", "From", "sender"];
/// The longest wait of the live test for the next request, in seconds.
const TEST_WAIT: f64 = 8.0;

/// The steps of each iPhone version: its name on the page, the version and one list item in each line.
const SHORTCUT_GROUPS: [(&str, &str, &str); 3] = [
    ("ios27", "iOS 27 and later", include_str!("../../assets/sms_setup/ios27.html")),
    ("ios17", "iOS 17 to iOS 26", include_str!("../../assets/sms_setup/ios17.html")),
    ("ios16", "iOS 16 and earlier", include_str!("../../assets/sms_setup/ios16.html")),
];
const TWILIO: &str = include_str!("../../assets/sms_setup/twilio.html");
const WEBHOOK: &str = include_str!("../../assets/sms_setup/webhook.html");
const SHORTCUT_TEST: &str = include_str!("../../assets/sms_setup/shortcut_test.html");
const SHORTCUT_HELP: &str = include_str!("../../assets/sms_setup/shortcut_help.html");

const COPIED: &str = concat!(
    r#"<span class="copy-done" aria-hidden="true"><span>Link copied to clipboard</span>"#,
    r#"<svg viewBox="0 0 24 24" focusable="false">"#,
    r#"<circle cx="12" cy="12" r="10.5" pathLength="1" transform="rotate(-90 12 12)"/>"#,
    r#"<path d="M7.2 12.4l3.2 3.2 6.4-6.8" pathLength="1"/></svg></span>"#
);
const DONE_MARK: &str = concat!(
    r#"<svg class="done-mark" viewBox="0 0 24 24" aria-hidden="true" focusable="false">"#,
    r#"<circle cx="12" cy="12" r="10.5" pathLength="1" transform="rotate(-90 12 12)"/>"#,
    r#"<path d="M7.2 12.4l3.2 3.2 6.4-6.8" pathLength="1"/></svg>"#
);
const WIZARD_NAV: &str = concat!(
    r#"<div class="wizard-nav" hidden>"#,
    r#"<button type="button" class="wizard-back" data-wizard-back><span>Back</span></button>"#,
    r#"<button type="button" class="wizard-skip" data-wizard-skip hidden><span>Skip test</span></button>"#,
    r#"<button type="button" class="wizard-next" data-wizard-next><span>Next</span></button></div>"#
);

pub(super) fn serves(path: &str) -> bool {
    path.starts_with(ROUTE_IN) || matches!(path, ROUTE_SETUP | ROUTE_SETUP_WAIT)
}

pub(super) fn answer(exchange: &mut Exchange<'_>) -> Option<Response> {
    let path = exchange.request.path();
    if let Some(token) = path.strip_prefix(ROUTE_IN) {
        inbound(exchange, token)
    } else if path == ROUTE_SETUP {
        Some(setup_page(exchange))
    } else {
        let status = test_status(exchange);
        Some(match status {
            None => denied(404),
            Some(status) => {
                let mut answer = Object::new();
                answer.insert("ok".to_owned(), json!(true));
                answer.extend(status);
                Response::new(200, JSON, json::spaced(&answer.into()))
            }
        })
    }
}

fn denied(status: u16) -> Response {
    Response::new(status, JSON, r#"{"ok":false}"#)
}

/// The live test of a setup page: a count, the last result and the filter names, never the content of a text.
fn test_status(exchange: &Exchange<'_>) -> Option<Object> {
    if !exchange.is_get() || exchange.identity().is_none() {
        return None;
    }
    let (sms, request, key) = (&exchange.broker.sms, exchange.request, exchange.token());
    let after = request.query_value("after");
    if after == "now" {
        // The start of a new test step, which must not count the request before it.
        let status = sms.setup_status(&key, None, 0.0, None)?;
        return Some(status.into_iter().filter(|(name, _)| name == "count").collect());
    }
    let is_number = (1..=10).contains(&after.len()) && after.bytes().all(|digit| digit.is_ascii_digit());
    let after = after.parse::<u64>().ok().filter(|after| is_number && *after < 1 << 31)?;
    let test = request.query_value("test");
    sms.setup_status(&key, Some(after), TEST_WAIT, (!test.is_empty()).then_some(test.as_str()))
}

// ----- one forwarded text -----

/// The first field with one text.
fn value(values: &Object, names: &[&str]) -> Option<Zeroizing<String>> {
    let text = |value: &Value| match value {
        Value::Array(items) => match items.as_slice() {
            [item] => item.as_str().map(str::to_owned),
            _ => None,
        },
        value => value.as_str().map(str::to_owned),
    };
    names.iter().find_map(|name| values.get(*name).and_then(text)).map(Zeroizing::new)
}

type Text = Zeroizing<String>;

/// The sender and the text of a request body.
fn read_text(kind: &str, raw: &[u8]) -> Result<(Text, Option<Text>), Malformed> {
    match kind {
        "application/json" => {
            let text = std::str::from_utf8(raw).map_err(|_| Malformed)?;
            let values: Object = serde_json::from_str(text).map_err(|_| Malformed)?;
            Ok((value(&values, &SENDER_FIELDS).unwrap_or_default(), value(&values, &TEXT_FIELDS)))
        }
        "application/x-www-form-urlencoded" => {
            let form = parse_pairs(raw, Rules { strict: false, keep_blank: true, lossy: false })?;
            let single = |name: &&str| form.all(name).len() == 1;
            let value =
                |names: &[&str]| names.iter().find(|name| single(name)).and_then(|name| form.text(name));
            let owned = |text: &str| Zeroizing::new(text.to_owned());
            Ok((value(&SENDER_FIELDS).map(owned).unwrap_or_default(), value(&TEXT_FIELDS).map(owned)))
        }
        _ => Err(Malformed),
    }
}

fn inbound(exchange: &mut Exchange<'_>, token: &str) -> Option<Response> {
    let (inbox, request) = (&exchange.broker.sms, exchange.request);
    // A page of another origin must not post texts. The senders here are servers and automations of a phone, which
    // send no `Origin`.
    if !exchange.is_post() || exchange.identity().is_none() || exchange.origin().is_some() {
        return Some(denied(404));
    }
    let Some(source) = inbox.source_for(token) else { return Some(denied(404)) };
    let length = request.content_length().and_then(|length| usize::try_from(length).ok()).unwrap_or(0);
    let mut read = Err(Malformed);
    if (1..=MAX_BODY).contains(&length)
        && let Ok(raw) = exchange.read_body(length)
    {
        if raw.len() != length || exchange.expired() {
            inbox.rejected_request(&source, false);
            return None;
        }
        read = read_text(&strip(request.content_type()).to_lowercase(), &raw);
    }
    let Ok((sender, text)) = read else {
        inbox.rejected_request(&source, false);
        return Some(denied(400));
    };
    let Some(text) = text else {
        inbox.rejected_request(&source, true);
        return Some(denied(400));
    };
    Some(match inbox.receive(token, &sender, &text) {
        Received::Unknown => denied(404),
        Received::Limited => denied(429),
        _ if source.kind == "twilio" => Response::new(200, "text/xml", TWIML),
        _ => Response::new(200, JSON, r#"{"ok":true}"#),
    })
}

// ----- the setup page -----

/// The iOS major version of a browser, or `None` when it is not an iPhone or iPad.
///
/// Safari 26 and later freezes the version of the system (`iPhone OS 18_6`), but its `Version/` follows iOS.
/// Chrome, Firefox and Edge on iOS have no `Version/` and send the real version of the system.
fn ios_major(user_agent: &str) -> Option<u64> {
    static DEVICE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\b(iPhone|iPad|iPod)\b").ok());
    static VERSION: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\bVersion/(\d+)").ok());
    static OTHER: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\b(CriOS|FxiOS|EdgiOS)/").ok());
    static SYSTEM: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\bOS (\d+)_").ok());
    let number = |regex: &LazyLock<Option<Regex>>| {
        let digits = regex.as_ref()?.captures(user_agent)?;
        digits[1].parse().ok()
    };
    let is_match =
        |regex: &LazyLock<Option<Regex>>| regex.as_ref().is_some_and(|regex| regex.is_match(user_agent));
    if !is_match(&DEVICE) {
        return None;
    }
    if !is_match(&OTHER)
        && let Some(version) = number(&VERSION)
    {
        return Some(version);
    }
    number(&SYSTEM)
}

fn shortcut_group(major: Option<u64>) -> &'static str {
    match major {
        Some(..17) => "ios16",
        Some(17..27) => "ios17",
        _ => "ios27",
    }
}

fn steps<'a>(items: impl IntoIterator<Item = &'a str>, attributes: &str) -> String {
    let items: String = items.into_iter().collect();
    format!(r#"<ol class="setup-steps"{attributes}>{items}</ol>"#)
}

/// The box copies its text with one tap and then shows that it did.
fn copy_box(label: &str, text: &str) -> String {
    let (text, label) = (escape(text), escape(label));
    format!(
        r#"<button type="button" class="copy-field" data-copy="{text}" data-wizard-url><span class="copy-label" aria-live="polite">{label}</span><span class="copy-text">{text}</span>{COPIED}</button>"#
    )
}

fn version_list(major: Option<u64>, chosen: &str) -> String {
    let detected = major.map_or_else(String::new, |major| format!("This iPhone seems to run iOS {major}. "));
    let option = |(key, label, _): &(&str, &str, &str)| {
        let selected = if *key == chosen { " selected" } else { "" };
        format!(r#"<option data-show="{key}"{selected}>{label}</option>"#)
    };
    let options: String = SHORTCUT_GROUPS.iter().map(option).collect();
    format!(
        r#"<div class="variant-field" data-wizard-first><div class="field"><label for="ios-version">iOS version</label><select id="ios-version" data-variant-select="ios-steps" aria-describedby="ios-detected">{options}</select></div><p id="ios-detected" class="field-hint">{detected}The steps match the version you choose.</p></div>"#
    )
}

/// The live status of the test step and the finished screen. The page script shows them.
fn live_test(kind: &str, token: &str, count: &Value) -> String {
    let is_shortcut = kind == "shortcut";
    let passed = if is_shortcut {
        "A code arrived from this source. Test each filter separately.".to_owned()
    } else {
        let target = if kind == "twilio" { "your Twilio number" } else { "this number" };
        format!("Your agent can now fill in codes that are texted to {target}.")
    };
    let wait = escape(&format!("{ROUTE_SETUP_WAIT}?token={token}"));
    let (shortcut, help) = if is_shortcut { (" data-shortcut", SHORTCUT_HELP.trim_end()) } else { ("", "") };
    format!(
        r#"<div class="sms-test" data-wizard-test data-wait="{wait}" data-count="{count}"{shortcut} hidden><span class="sms-test-dot" aria-hidden="true"></span><p class="sms-test-text" aria-live="polite">Waiting for your test text…</p></div>{help}<div class="wizard-done" hidden>{DONE_MARK}<h2 class="wizard-done-title" tabindex="-1"></h2><p class="wizard-done-text" data-passed="{passed}" data-skipped="Send a test text later. Your agent can check that it arrived."></p><p class="wizard-done-close" hidden>You can close this page now.</p><button type="button" class="wizard-next" data-wizard-close><span>Done</span></button></div>"#
    )
}

/// The steps one after the other: a count, the step, and the address on the steps that need it. Without the page
/// script every step shows in a list, and the address after them.
fn instructions(kind: &str, url: &str, major: Option<u64>, test: &str) -> String {
    let (lists, versions) = if kind == "shortcut" {
        let chosen = shortcut_group(major);
        let list = |(key, _, items): &(&str, &str, &str)| {
            let hidden = if *key == chosen { "" } else { " hidden" };
            let attributes = format!(r#" data-variant="{key}" data-variant-group="ios-steps"{hidden}"#);
            steps(items.lines(), &attributes)
        };
        (SHORTCUT_GROUPS.iter().map(list).collect::<String>(), version_list(major, chosen))
    } else {
        (steps(if kind == "twilio" { TWILIO } else { WEBHOOK }.lines(), ""), String::new())
    };
    format!(
        r#"<div class="wizard" data-wizard><p class="wizard-count" aria-live="polite" hidden></p>{lists}{}<p class="setup-note" data-wizard-url>Keep this URL private: anyone who has it can send texts to AKDBX. If it leaks, ask your agent for a new one. This page closes {} hour after it was made.</p>{versions}{test}{WIZARD_NAV}</div>"#,
        copy_box("Webhook URL. Tap to copy.", url),
        (SETUP_TTL / 3600.0) as i64
    )
}

/// The page of an existing source: only the live test, and no address.
fn test_page(kind: &str, test: &str) -> Response {
    let step = match kind {
        "shortcut" => SHORTCUT_TEST.lines().last(),
        "twilio" => TWILIO.lines().last(),
        _ => WEBHOOK.lines().last(),
    };
    let intro = if kind == "shortcut" {
        "Test with an incoming message. Tapping <strong>Play</strong> can send an empty request."
    } else {
        "Send a test text. This page shows when the code arrives."
    };
    let body = format!(
        r#"<div class="wizard" data-wizard><p data-wizard-first>{intro} The agent never sees the code.</p><p class="wizard-count" aria-live="polite" hidden></p>{}{test}{WIZARD_NAV}</div>"#,
        steps(step, "")
    );
    Response::page(200, "Test SMS forwarding", &body)
}

fn setup_page(exchange: &Exchange<'_>) -> Response {
    let (sms, token) = (&exchange.broker.sms, exchange.token());
    let is_allowed = exchange.is_get() && exchange.identity().is_some();
    let setup = sms.setup(&token).filter(|_| is_allowed);
    let (Some(setup), Some(origin)) = (setup, exchange.link.origin()) else {
        let text = "<p>This SMS setup link is not valid any more. Ask your agent for a new one.</p>";
        return Response::page(404, "Not found", text);
    };
    let status = sms.setup_status(&token, None, 0.0, None).unwrap_or_default();
    let test = live_test(setup.kind, &token, status.get("count").unwrap_or(&json!(0)));
    let Some(key) = &setup.token else { return test_page(setup.kind, &test) };
    let major = ios_major(exchange.request.header("User-Agent")).filter(|_| setup.kind == "shortcut");
    let sender = match setup.kind {
        "shortcut" => "Your iPhone",
        "twilio" => "Your Twilio number",
        _ => "Your SMS service",
    };
    let body = format!(
        "<p data-wizard-first>{sender} will send its verification texts to AKDBX, so your agent can fill in the \
         codes. The agent never sees the codes. Each code is deleted after ten minutes.</p>{}",
        instructions(setup.kind, &webhook_url(&origin, key), major, &test)
    );
    Response::page(200, "Set up SMS verification", &body)
}
