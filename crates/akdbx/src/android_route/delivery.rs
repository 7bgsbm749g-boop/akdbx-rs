//! Deliver values to the pinned fields.
//!
//! A pin is used once. Every check comes before the first value: a failure there means that nothing was sent. After
//! a value may have reached the device the outcome is uncertain, and nothing here tries again.

use super::adb::Request;
use super::answers::{Context, Field};
use super::devtools::PageFields;
use super::pins::{DeviceLink, Target};
use super::*;
use crate::random;
use crate::target_error::{self, DeliveryError};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Letters and digits that a phone keyboard types the same in every layout and that do not look alike.
const NONCE_ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const NONCE_LETTERS: &[u8] = b"abcdefghijkmnpqrstuvwxyz";
const PROOF_ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
const DIGITS: &[u8] = b"0123456789";
/// The renderer time in which a prepared field must receive its value, in milliseconds.
const PREPARE_TIME: f64 = 10_000.0;
const MAX_READ: usize = 4096;

const PREPARE: &str = "function(deadline) { return this.prepare(deadline); }";
const PREPARE_PROOF: &str = "function() { return this.prepare(); }";
const READ: &str = "function() { return this.read(); }";
const SET: &str = "function(value) { return this.set(value); }";
const PROOF: &str = "function() { return this.proof(); }";
const CAPTURE: &str = "function(deadline) { return this.capture(deadline); }";
const WRITE: &str = "function(value, notify, deadline) { return this.write(value, notify, deadline); }";

/// What must still be true during a delivery. Each one is asked again before every step that needs it.
#[derive(Clone, Copy)]
pub struct Checks<'a> {
    /// The fill may start: the start deadline is not over and the caller is there.
    pub ready: &'a dyn Fn() -> bool,
    /// The caller is still there.
    pub connected: &'a dyn Fn() -> bool,
    /// The values are still valid, as a code is for a limited time.
    pub valid: &'a dyn Fn() -> bool,
}

impl<'a> Checks<'a> {
    pub fn ready(ready: &'a dyn Fn() -> bool) -> Self {
        Checks { ready, connected: &|| true, valid: &|| true }
    }
}

impl fmt::Debug for Checks<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Checks")
    }
}

/// A JSON text that is overwritten when it goes.
struct SecretValue(Value);

impl SecretValue {
    fn new(text: &str) -> Self {
        SecretValue(Value::String(text.to_owned()))
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        if let Value::String(text) = &mut self.0 {
            text.zeroize();
        }
    }
}

const NOT_STARTED: DeliveryError = DeliveryError { started: false };
const UNCERTAIN: DeliveryError = DeliveryError { started: true };

/// The outcome of a request with values that the helper refused. The helper checks everything before the first
/// field; only an unexpected error can come after a value was set.
pub(super) fn refused(answer: &Object) -> DeliveryError {
    let error = answer.get("error").and_then(Value::as_str);
    DeliveryError { started: error.is_none_or(|error| error.starts_with("helper failed")) }
}

pub(super) fn is_true(answer: &Object, key: &str) -> bool {
    answer.get(key) == Some(&Value::Bool(true))
}

fn random_text(size: usize, alphabet: &[u8]) -> String {
    let pick = |_| alphabet.get(random::below(alphabet.len() as u32) as usize).map(|c| char::from(*c));
    (0..size).filter_map(pick).collect()
}

/// A random text for the typed check that the field takes and that cannot pass as a code. `None` when the field is
/// too short for one.
///
/// In a code field it is five characters, fewer than any code, so a page that submits when a code is complete never
/// submits it; it has a letter where the field takes one. A number field takes digits only.
pub(super) fn check_text(mode: Mode, max_length: i64, input_type: &str) -> Option<String> {
    if mode == Mode::Totp {
        if (0..6).contains(&max_length) {
            return None;
        }
        if input_type == "number" {
            return Some(random_text(5, DIGITS));
        }
        let mut text = random_text(5, NONCE_ALPHABET);
        if text.bytes().all(|c| c.is_ascii_digit()) {
            text.replace_range(..1, &random_text(1, NONCE_LETTERS));
        }
        return Some(text);
    }
    let size = usize::try_from(max_length).map_or(16, |length| length.min(16));
    (size >= 6).then(|| random_text(size, NONCE_ALPHABET))
}

/// The helper's `type` request: keys go only to the pinned app's windows in the pinned task.
fn type_request(context: &Context, source: Source, check: &str) -> Request {
    let mut request = json!({"op": "type", "boot_id": context.boot_id, "task_id": context.fact("task_id"),
                             "value": check});
    if source == Source::WebView {
        request["app"] = json!({"package": context.package, "signers": context.fact("signers"),
                                "activity": context.activity});
    } else {
        request["address_bar"] = json!(context.address_bar);
    }
    Request::new(request)
}

/// Type a check text and compare it with what the page's object shows.
///
/// Only the pinned app received the keys, and only the focused element shows them. The broker compares: a peer that
/// is not the app cannot know the text.
fn prove(
    link: &dyn DeviceLink,
    fields: &mut PageFields,
    pin: (&Context, Source),
    index: usize,
    check: &str,
    show: &str,
) -> std::result::Result<(), TargetError> {
    let request = type_request(pin.0, pin.1, check);
    let answer = link.helper(&request, false, HELPER_TIMEOUT, None).map_err(|_| TargetError::Unavailable)?;
    if !is_true(&answer, "ok") || !is_true(&answer, "complete") {
        return Err(TargetError::Unavailable);
    }
    let shown = fields.call(index, show, &[]).map_err(|_| TargetError::Unavailable)?;
    let same = |shown: &str| bool::from(shown.as_bytes().ct_eq(check.as_bytes()));
    if shown.as_ref().and_then(Value::as_str).is_some_and(same) {
        Ok(())
    } else {
        Err(TargetError::Unavailable)
    }
}

fn structured_failure(started: bool, mode: Mode) -> Value {
    let kind = mode.name();
    let error = if started {
        format!("{kind} fill outcome uncertain; do not retry automatically")
    } else {
        format!("{kind} fill not started: target unavailable, changed or unsupported; pin again")
    };
    json!({"ok": false, "delivery": if started { "uncertain" } else { "not-started" }, "error": error})
}

/// The answer when a caller asks for the page's own events on a field that has no page.
fn notify_page_refused() -> Value {
    json!({"ok": false, "delivery": "not-started",
           "error": "identity fill not started: --notify-page needs a web page, and an app field has none; pin again \
                     and fill without --notify-page"})
}

impl AndroidTargets {
    /// Fill the pinned fields with one value each. An error says whether a value may have reached the device.
    pub fn deliver(
        &self,
        pin: AndroidPin,
        mode: Mode,
        values: &[&str],
        checks: &Checks<'_>,
    ) -> std::result::Result<(), DeliveryError> {
        if pin.mode != mode || values.len() != pin.target.len() {
            return Err(NOT_STARTED);
        }
        let link = self.link(&pin.device);
        match &pin.target {
            Target::App(fields) => self.deliver_app(&*link, &pin, fields, values, checks),
            Target::Page(_) => self.deliver_page(&*link, pin, values, checks),
        }
    }

    /// Whether the device answers, did not restart since the pin, and speaks no passwords.
    fn is_same_device(link: &dyn DeviceLink, context: &Context) -> bool {
        let probe = link.helper(&Request::new(json!({"op": "probe"})), false, HELPER_TIMEOUT, None);
        probe.is_ok_and(|probe| {
            is_true(&probe, "ok")
                && probe.get("boot_id") == Some(&json!(context.boot_id))
                && probe.get("speak_password") == Some(&json!(false))
        })
    }

    fn deliver_app(
        &self,
        link: &dyn DeviceLink,
        pin: &AndroidPin,
        fields: &[Field],
        values: &[&str],
        checks: &Checks<'_>,
    ) -> std::result::Result<(), DeliveryError> {
        let same_device = Self::is_same_device(link, &pin.context);
        if !same_device || self.clock.now() >= pin.expires_at || !(checks.ready)() {
            return Err(NOT_STARTED);
        }
        let wanted = fields.iter().zip(values).map(|(field, value)| {
            let mut wanted = Object::new();
            wanted.insert("expect".into(), Value::Object(field.facts.clone()));
            wanted.insert("value".into(), Value::String((*value).to_owned()));
            Value::Object(wanted)
        });
        let mut request = json!({"op": "fill", "boot_id": pin.context.boot_id, "context": pin.context.facts});
        request["fields"] = Value::Array(wanted.collect());
        // Without an answer, the value may have reached the device.
        let answer =
            link.helper(&Request::new(request), false, HELPER_TIMEOUT, None).map_err(|_| UNCERTAIN)?;
        if !is_true(&answer, "ok") {
            return Err(refused(&answer));
        }
        // Success needs every field to hold the value: a field may accept the write and still truncate or clear it.
        let holds = |result: &Value| result["accepted"] == true && result["confirmed"] == true;
        let results = answer.get("results").and_then(Value::as_array);
        if results.is_some_and(|results| results.len() == values.len() && results.iter().all(holds)) {
            return Ok(());
        }
        Err(DeliveryError { started: answer.get("delivered") != Some(&json!(false)) })
    }

    /// Prove that the DevTools peer is the pinned app and that the pinned field has focus, then set each value on it.
    fn deliver_page(
        &self,
        link: &dyn DeviceLink,
        mut pin: AndroidPin,
        values: &[&str],
        checks: &Checks<'_>,
    ) -> std::result::Result<(), DeliveryError> {
        if self.clock.now() >= pin.expires_at || !Self::is_same_device(link, &pin.context) {
            return Err(NOT_STARTED);
        }
        let mut started = false;
        for (index, value) in values.iter().enumerate() {
            self.set_page_field(link, &mut pin, index, value, checks, &mut started)
                .map_err(|_| DeliveryError { started })?;
        }
        Ok(())
    }

    fn set_page_field(
        &self,
        link: &dyn DeviceLink,
        pin: &mut AndroidPin,
        index: usize,
        value: &str,
        checks: &Checks<'_>,
        started: &mut bool,
    ) -> Result<()> {
        let Target::Page(fields) = &mut pin.target else { return refuse(AndroidError::Failed) };
        let proven = (&pin.context, pin.source);
        let gone = || AndroidError::from(TargetError::Unavailable);
        // The start deadline bounds only the start; later fields need the caller and the pin.
        let may_go_on = || if index == 0 { (checks.ready)() } else { (checks.connected)() };
        if !may_go_on() || self.clock.now() >= pin.expires_at + PIN_TTL {
            return Err(gone());
        }
        let until = fields.renderer_time()? + PREPARE_TIME;
        let prepared = fields.call(index, PREPARE, &[json!(until)])?;
        let prepared = prepared.as_ref().and_then(Value::as_array).map(Vec::as_slice);
        let Some([max_length, input_type]) = prepared else { return Err(gone()) };
        let (Some(max_length), Some(input_type)) = (max_length.as_i64(), input_type.as_str()) else {
            return Err(gone());
        };
        let check = check_text(pin.mode, max_length, input_type).ok_or_else(gone)?;
        // The first key event starts the fill: the start deadline bounds it.
        if !may_go_on() {
            return Err(gone());
        }
        prove(link, fields, proven, index, &check, READ)?;
        // Right before each value: the caller is still there and a code is still valid.
        if !((checks.connected)() && (checks.valid)()) {
            return Err(gone());
        }
        *started = true;
        let value = SecretValue::new(value);
        let result = fields.call(index, SET, std::slice::from_ref(&value.0))?.unwrap_or_default();
        if result == true {
            return Ok(());
        }
        // The page object refused before the write, so only an earlier field can hold a value.
        *started = result == "changed" || index > 0;
        Err(gone())
    }

    /// Prove the pinned page field without changing it. Returns the renderer time at which the pin ends.
    fn verified_field(
        &self,
        link: &dyn DeviceLink,
        pin: &mut AndroidPin,
        ready: &dyn Fn() -> bool,
        deadline: f64,
    ) -> Result<f64> {
        let Target::Page(fields) = &mut pin.target else { return refuse(AndroidError::Failed) };
        let gone = || AndroidError::from(TargetError::Unavailable);
        if !ready() || self.clock.now() >= pin.expires_at {
            return Err(gone());
        }
        fields.check_exposed()?;
        if fields.call(0, PREPARE_PROOF, &[])? != Some(json!(true)) || !ready() {
            return Err(gone());
        }
        fields.check_proof_listeners()?;
        if !ready() {
            return Err(gone());
        }
        let check = random_text(16, PROOF_ALPHABET);
        prove(link, fields, (&pin.context, pin.source), 0, &check, PROOF)?;
        if self.clock.now() >= pin.expires_at {
            return Err(gone());
        }
        fields.check_exposed()?;
        let sample = fields.renderer_time()?;
        let left = pin.expires_at.min(deadline) - self.clock.now();
        if left <= 0.0 || !ready() {
            return Err(gone());
        }
        Ok(sample + left * 1000.0)
    }

    /// Read the text of a read pin's field. The page must be one of the origins.
    pub fn read(
        &self,
        mut pin: AndroidPin,
        origins: &[Origin],
        ready: &dyn Fn() -> bool,
        deadline: f64,
    ) -> std::result::Result<Zeroizing<String>, TargetError> {
        let allowed = matches!(&pin.site, Site::Web(origin) if origins.contains(origin));
        if pin.mode != Mode::Read || !allowed || !pin.is_page() {
            return Err(TargetError::Unavailable);
        }
        let link = self.link(&pin.device);
        let gone = |_| TargetError::Unavailable;
        let cutoff = self.verified_field(&*link, &mut pin, ready, deadline).map_err(gone)?;
        let Target::Page(fields) = &mut pin.target else { return Err(TargetError::Unavailable) };
        let Some(Value::String(text)) = fields.call(0, CAPTURE, &[json!(cutoff)]).map_err(gone)? else {
            return Err(TargetError::Unavailable);
        };
        let text = Zeroizing::new(text);
        if text.is_empty() || text.chars().count() > MAX_READ {
            Err(TargetError::Unavailable)
        } else {
            Ok(text)
        }
    }

    /// Fill a card, identity or SMS code field, and return the answer for the caller.
    ///
    /// `field` is the detail that the value is; it must be the pin's own. `notify_page` also tells the page's
    /// scripts about the change.
    pub fn fill_element(
        &self,
        pin: AndroidPin,
        value: &str,
        field: &str,
        ready: &dyn Fn() -> bool,
        deadline: f64,
        notify_page: bool,
    ) -> Value {
        let mode = pin.mode;
        let wanted = match mode {
            Mode::Sms => Some("one-time-code"),
            Mode::Card | Mode::Identity => pin.purpose.as_deref(),
            _ => None,
        };
        if wanted != Some(field) {
            return structured_failure(false, mode);
        }
        if !pin.is_page() && notify_page && mode == Mode::Identity {
            return notify_page_refused();
        }
        let delivery = pin.delivery();
        let filled = if pin.is_page() {
            self.write_page_field(pin, value, ready, deadline, notify_page)
        } else {
            self.deliver(pin, mode, &[value], &Checks::ready(ready))
        };
        match filled {
            Ok(()) => {
                let key = match mode {
                    Mode::Card => "card_delivery",
                    Mode::Identity => "identity_delivery",
                    _ => "target_delivery",
                };
                json!({"ok": true, "filled": field, key: delivery})
            }
            Err(DeliveryError { started }) if mode == Mode::Sms => target_error::failure(started),
            Err(DeliveryError { started }) => structured_failure(started, mode),
        }
    }

    fn write_page_field(
        &self,
        mut pin: AndroidPin,
        value: &str,
        ready: &dyn Fn() -> bool,
        deadline: f64,
        notify_page: bool,
    ) -> std::result::Result<(), DeliveryError> {
        let link = self.link(&pin.device);
        let cutoff = self.verified_field(&*link, &mut pin, ready, deadline).map_err(|_| NOT_STARTED)?;
        let Target::Page(fields) = &mut pin.target else { return Err(NOT_STARTED) };
        let mut arguments = [Value::String(value.to_owned()), json!(notify_page), json!(cutoff)];
        let result = fields.call(0, WRITE, &arguments);
        if let [Value::String(text), ..] = &mut arguments {
            text.zeroize();
        }
        match result {
            Ok(Some(Value::String(result))) if result == "filled" => {}
            Ok(Some(Value::String(result))) if result == "refused" => return Err(NOT_STARTED),
            _ => return Err(UNCERTAIN),
        }
        fields.check_exposed().map_err(|_| UNCERTAIN)
    }
}
