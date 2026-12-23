//! The SMS actions of an unlocked broker. Their answers never hold a code, a token or a message body.

use std::time::Duration;

use super::inbox::refused;
use super::{LockedInbox, Message, PROTOCOL, ROUTE_SETUP, SmsError, SmsInbox, Wait, webhook_url};
use crate::json::{self, Object, Value, json};
use crate::reasons;
use crate::site_url::{Origin, UrlParts, https_origin};

pub const COMMANDS: [&str; 10] = [
    "sms-add-source",
    "sms-remove-source",
    "sms-sources",
    "sms-wait",
    "pin-code-target",
    "fill-sms-code",
    "subscribe-sms",
    "sms-subscription-status",
    "unsubscribe-sms",
    "sms-test-page",
];
/// Seconds within which a fill must start.
pub const FILL_START_TIMEOUT: f64 = 4.0;

const EXPIRED: &str = "autofill not started: request expired";
const NO_MESSAGE: &str = "unknown or expired SMS message";

/// Something failed that has no text for the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault;

/// Why no field was pinned for a code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinError {
    /// The browser slot refused; the message is safe to return.
    Slot(String),
    /// A code of [`reasons::REASONS`].
    Reason(&'static str),
    Other,
}

/// One pinned field, spent by the request that took it. Dropping it closes it.
pub trait PinnedField {
    /// What the field takes: `one-time-code` or `webhook-url`, and `sms` for the code field of an app.
    fn purpose(&self) -> &str;

    /// The site of the field.
    fn origin(&self) -> Option<&Origin>;

    /// Type a value while `ready` holds and before `deadline` on the broker's clock; a fill receipt.
    fn fill(
        self: Box<Self>,
        value: &str,
        field: &str,
        ready: &dyn Fn() -> bool,
        deadline: f64,
    ) -> Result<Value, Fault>;
}

/// One pinned window, spent by the request that took it.
pub trait PinnedWindow {
    /// Type a value into the window. The caller holds the keyboard. `Err(Some(answer))` is a refused or
    /// interrupted delivery with its answer.
    fn deliver(self: Box<Self>, value: &str, ready: &dyn Fn() -> bool)
    -> Result<&'static str, Option<Value>>;
}

/// What the SMS actions need from the broker. A token is known to one kind of target only, and taking a
/// target spends the token also when the target is refused.
pub trait SmsBroker {
    fn inbox(&self) -> &SmsInbox;

    /// The monotonic clock of request deadlines.
    fn now(&self) -> f64;

    /// The HTTPS origin of the private pages.
    fn page_origin(&self) -> Option<String>;

    /// Pin a page's code field. The request has `code_protocol` 1.
    fn pin_code_target(&self, request: &Object) -> Result<Value, PinError>;

    /// A field of a desktop app.
    fn take_native(&self, token: &Value) -> Result<Option<Box<dyn PinnedField + '_>>, Fault>;

    /// A field on an Android device.
    fn take_android(&self, token: &Value) -> Result<Option<Box<dyn PinnedField + '_>>, Fault>;

    /// A field of a browser page.
    fn take_page_field(&self, token: &Value) -> Result<Option<Box<dyn PinnedField + '_>>, Fault>;

    /// A whole window.
    fn take_window(&self, token: &Value, protocol: &Value) -> Result<Box<dyn PinnedWindow + '_>, Fault>;

    /// Run `action` while no other request can type into a window. False when the keyboard stays busy for
    /// `wait`; the action did not run then.
    fn with_keyboard(&self, wait: Duration, action: &mut dyn FnMut()) -> bool;

    /// Register a wait for a text. The inbox is held: a text kept now is either found in it or published after
    /// the subscription exists.
    fn subscribe(&self, request: &Object, received: &mut LockedInbox<'_>) -> Result<Value, Fault>;

    fn subscription(&self, id: &Value, cancel: bool) -> Result<Value, Fault>;
}

enum Refusal {
    Sms(SmsError),
    Fault,
}

impl From<SmsError> for Refusal {
    fn from(error: SmsError) -> Self {
        Refusal::Sms(error)
    }
}

impl From<Fault> for Refusal {
    fn from(_: Fault) -> Self {
        Refusal::Fault
    }
}

/// The answer to a fill that did not start; nothing has been typed.
fn not_started() -> Value {
    json!({
        "ok": false,
        "delivery": "not-started",
        "error": "code fill not started: target unavailable, changed or unsupported; pin again",
    })
}

fn is_protocol(value: Option<&Value>, protocol: i64) -> bool {
    value.and_then(Value::as_i64) == Some(protocol)
}

fn text<'a>(request: &'a Object, name: &str) -> &'a str {
    request.get(name).and_then(Value::as_str).unwrap_or_default()
}

/// The request has no field that is not in the list.
fn only(request: &Object, fields: &[&str]) -> Result<(), SmsError> {
    if request
        .keys()
        .all(|key| matches!(key.as_str(), "action" | "sms_protocol") || fields.contains(&key.as_str()))
    {
        return Ok(());
    }
    refused("invalid SMS request")
}

/// The request has these fields and no other.
fn exactly(request: &Object, fields: &[&str]) -> Result<(), SmsError> {
    if fields.iter().any(|field| !request.contains_key(*field)) {
        return refused("invalid SMS request");
    }
    only(request, fields)
}

/// Answer one SMS action. `ready` tells whether the caller still waits for the answer.
pub fn dispatch(broker: &dyn SmsBroker, request: &Object, ready: &dyn Fn() -> bool) -> Result<Value, Fault> {
    if !is_protocol(request.get("sms_protocol"), PROTOCOL) {
        return Ok(json::refused("SMS protocol 1 required"));
    }
    match answer(broker, request, ready) {
        Err(Refusal::Sms(error)) => Ok(json::refused(error.to_string())),
        Err(Refusal::Fault) => Err(Fault),
        Ok(answer) => Ok(answer),
    }
}

fn answer(broker: &dyn SmsBroker, request: &Object, ready: &dyn Fn() -> bool) -> Result<Value, Refusal> {
    let inbox = broker.inbox();
    match text(request, "action") {
        "sms-sources" => {
            exactly(request, &[])?;
            Ok(json!({"ok": true, "sources": inbox.list_sources()}))
        }
        "sms-remove-source" => {
            exactly(request, &["name"])?;
            Ok(json!({"ok": true, "removed": inbox.remove_source(text(request, "name"))?}))
        }
        "sms-add-source" => add_source(broker, request, ready),
        "sms-wait" => {
            only(request, &["since", "source", "timeout", "diagnostics"])?;
            Ok(Value::Object(inbox.wait_receipt(&wait_for(request)?, ready)?))
        }
        "pin-code-target" => {
            let mut pin = request.clone();
            pin.shift_remove("sms_protocol");
            pin.insert("code_protocol".into(), json!(1));
            Ok(broker.pin_code_target(&pin).unwrap_or_else(|error| match error {
                PinError::Slot(message) => json::refused(message),
                PinError::Reason(reason) => reasons::refusal(reason, "code fill"),
                PinError::Other => not_started(),
            }))
        }
        "fill-sms-code" => fill(broker, request, ready),
        "subscribe-sms" => Ok(broker.subscribe(request, &mut inbox.lock())?),
        "sms-test-page" => {
            exactly(request, &["name"])?;
            let origin = page_origin(broker)?;
            let key = inbox.new_test_page(text(request, "name"))?;
            Ok(json!({"ok": true, "name": request["name"], "private_url": page(&origin, &key)}))
        }
        action @ ("sms-subscription-status" | "unsubscribe-sms") => {
            exactly(request, &["subscription_id"])?;
            Ok(broker.subscription(&request["subscription_id"], action == "unsubscribe-sms")?)
        }
        _ => Ok(json::refused("unknown action")),
    }
}

/// The options of a wait. A value of a wrong type becomes one that the inbox refuses, so all checks run in
/// one order.
fn wait_for(request: &Object) -> Result<Wait<'_>, SmsError> {
    let given = |name: &str| request.get(name).filter(|value| !value.is_null());
    let diagnostics = match request.get("diagnostics") {
        None => false,
        Some(Value::Bool(diagnostics)) => *diagnostics,
        Some(_) => return refused("SMS diagnostics require a source and start time"),
    };
    let timeout = request.get("timeout").map_or(Some(0), Value::as_u64);
    Ok(Wait {
        since: given("since").map(|since| since.as_f64().unwrap_or(f64::NAN)),
        source: given("source").map(|source| source.as_str().unwrap_or_default()),
        timeout: timeout.and_then(|timeout| timeout.try_into().ok()).unwrap_or(u32::MAX),
        diagnostics,
    })
}

fn page_origin(broker: &dyn SmsBroker) -> Result<String, SmsError> {
    match broker.page_origin().filter(|origin| origin.starts_with("https://")) {
        Some(origin) => Ok(origin),
        None => refused("this broker has no HTTPS private page origin"),
    }
}

fn page(origin: &str, key: &str) -> String {
    format!("{origin}{ROUTE_SETUP}?token={key}")
}

enum Target<'a> {
    Native(Box<dyn PinnedField + 'a>),
    Android(Box<dyn PinnedField + 'a>),
    Page(Box<dyn PinnedField + 'a>),
    Window(Box<dyn PinnedWindow + 'a>),
}

/// Spend one pin of a desktop app, an Android device, a page or a window, including refused pins.
fn take_target<'a>(broker: &'a dyn SmsBroker, request: &Object) -> Result<Target<'a>, Fault> {
    let token = request.get("target").unwrap_or(&Value::Null);
    let protocol = request.get("target_protocol").unwrap_or(&Value::Null);
    let known = is_protocol(Some(protocol), 1);
    if let Some(field) = broker.take_native(token)? {
        return if known { Ok(Target::Native(field)) } else { Err(Fault) };
    }
    if let Some(field) = broker.take_android(token)? {
        let code = field.purpose() == "sms" && known && text(request, "action") == "fill-sms-code";
        return if code { Ok(Target::Android(field)) } else { Err(Fault) };
    }
    if let Some(field) = broker.take_page_field(token)? {
        return Ok(Target::Page(field));
    }
    broker.take_window(token, protocol).map(Target::Window)
}

fn deadline(broker: &dyn SmsBroker, request: &Object) -> Result<f64, SmsError> {
    let now = broker.now();
    let start = request.get("start_deadline").and_then(Value::as_f64);
    start
        .filter(|start| now < *start && *start <= now + FILL_START_TIMEOUT)
        .ok_or_else(|| SmsError(EXPIRED.into()))
}

/// Type a value through the pinned field or window; a fill receipt.
fn deliver(
    broker: &dyn SmsBroker,
    target: Target<'_>,
    value: &str,
    field: &str,
    ready: &dyn Fn() -> bool,
    deadline: f64,
) -> Result<Value, Fault> {
    let window = match target {
        Target::Native(pin) | Target::Android(pin) | Target::Page(pin) => {
            return pin.fill(value, field, ready, deadline);
        }
        Target::Window(window) => window,
    };
    let mut window = Some(window);
    let mut answer = Ok(json::refused(EXPIRED));
    let wait = Duration::try_from_secs_f64(deadline - broker.now()).unwrap_or_default();
    if !wait.is_zero() {
        broker.with_keyboard(wait, &mut || {
            let Some(window) = window.take().filter(|_| ready()) else { return };
            answer = match window.deliver(value, ready) {
                Ok(delivery) => Ok(json!({"ok": true, "filled": field, "target_delivery": delivery})),
                Err(refusal) => refusal.ok_or(Fault),
            };
        });
    }
    answer
}

/// `receipt` with the fields of `result`.
fn merged(mut receipt: Object, result: Value) -> Object {
    if let Value::Object(result) = result {
        receipt.extend(result);
    }
    receipt
}

fn is_ok(answer: &Value) -> bool {
    answer.get("ok") == Some(&Value::Bool(true))
}

fn add_source(broker: &dyn SmsBroker, request: &Object, ready: &dyn Fn() -> bool) -> Result<Value, Refusal> {
    let has_target = request.contains_key("target");
    let fields = ["name", "kind", "replace", "target", "target_protocol", "start_deadline"];
    only(request, if has_target { &fields } else { &fields[..3] })?;
    let replace = match request.get("replace") {
        None => false,
        Some(Value::Bool(replace)) => *replace,
        Some(_) => return Ok(refused("invalid SMS request")?),
    };
    let origin = page_origin(broker)?;
    let mut target = None;
    if has_target {
        // Spend the pin first: a refused request never leaves it usable.
        match take_target(broker, request) {
            Ok(Target::Page(field)) if field.purpose() == "webhook-url" => target = Some(Target::Page(field)),
            _ => return Ok(not_started()),
        }
    }
    let (name, kind) = (text(request, "name"), text(request, "kind"));
    let token = broker.inbox().add_source(name, kind, replace)?;
    let setup = || broker.inbox().new_setup(name, &token).map(|key| json!(page(&origin, &key)));
    let mut receipt = Object::new();
    receipt.insert("ok".into(), Value::Bool(true));
    receipt.insert("name".into(), json!(name));
    receipt.insert("kind".into(), json!(kind));
    let Some(target) = target else {
        receipt.insert("private_url".into(), setup()?);
        return Ok(Value::Object(receipt));
    };
    let result = match deadline(broker, request) {
        Err(_) => {
            drop(target);
            not_started()
        }
        Ok(deadline) => {
            let ready = || ready() && broker.now() < deadline;
            deliver(broker, target, &webhook_url(&origin, &token), "webhook-url", &ready, deadline)?
        }
    };
    let filled = is_ok(&result);
    let mut receipt = merged(receipt, result);
    if !filled {
        // The source exists; its setup page is the fallback.
        receipt.insert("private_url".into(), setup()?);
    }
    Ok(Value::Object(receipt))
}

/// An HTTPS address with a host and without a user name. An address that cannot be read is a fault.
fn is_https_url(value: Option<&Value>) -> Result<bool, Fault> {
    let Some(url) = value.and_then(Value::as_str).filter(|url| url.chars().count() <= 4096) else {
        return Ok(false);
    };
    let parts = UrlParts::parse(url).map_err(|_| Fault)?;
    Ok(parts.scheme == "https"
        && parts.hostname().is_some_and(|host| !host.is_empty())
        && !parts.has_userinfo())
}

/// The field is on the site of the request's address.
fn on_site(field: &dyn PinnedField, request: &Object) -> bool {
    let site = request.get("target_url").and_then(Value::as_str).and_then(|url| https_origin(url).ok());
    site.is_some() && site.as_ref() == field.origin()
}

/// Why this target cannot take the code.
fn unfit(target: &Target<'_>, request: &Object) -> Result<Option<Value>, Fault> {
    Ok(match target {
        Target::Window(_) if !is_https_url(request.get("target_url"))? => {
            Some(json::refused("autofill not started: window code fill needs --target-url"))
        }
        Target::Android(field) if !on_site(&**field, request) => {
            Some(json::refused("autofill not started: Android SMS fill needs a matching HTTPS target URL"))
        }
        Target::Native(field) if request.contains_key("target_url") && !on_site(&**field, request) => {
            Some(not_started())
        }
        Target::Page(field) if field.purpose() != "one-time-code" => Some(not_started()),
        _ => None,
    })
}

fn fill(broker: &dyn SmsBroker, request: &Object, ready: &dyn Fn() -> bool) -> Result<Value, Refusal> {
    only(request, &["message", "target", "target_protocol", "target_url", "start_deadline"])?;
    let inbox = broker.inbox();
    // The target pin is single use, even when the message is invalid. The message returns to the inbox when no
    // key or value was sent.
    let message: Option<Message> = inbox.take(text(request, "message")).ok();
    let target = take_target(broker, request);
    let Some(message) = message else { return Ok(json::refused(NO_MESSAGE)) };
    let Ok(target) = target else {
        inbox.restore(message);
        return Ok(not_started());
    };
    let deadline = match unfit(&target, request)? {
        Some(refusal) => Err(refusal),
        None => deadline(broker, request).map_err(|error| json::refused(error.to_string())),
    };
    let deadline = match deadline {
        Ok(deadline) => deadline,
        Err(refusal) => {
            drop(target);
            inbox.restore(message);
            return Ok(refusal);
        }
    };
    let ready = || ready() && broker.now() < deadline;
    let Ok(result) = deliver(broker, target, &message.code, "one-time-code", &ready, deadline) else {
        return Ok(json::refused("code fill outcome uncertain; do not retry automatically"));
    };
    let error = result.get("error").and_then(Value::as_str).unwrap_or_default();
    if !is_ok(&result) && error.contains("not started") {
        inbox.restore(message);
    }
    Ok(result)
}
