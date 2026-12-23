//! One value into one pinned element, or one text out of it.
//!
//! The deadline, the caller and the frame policy are checked right before the value is sealed. After the call went
//! out, any failure is uncertain: the page can hold the value, and nothing tries again.

use super::channel::Channel;
use super::facts::{address_route, card_route, document_origin};
use super::hub::ExtensionHub;
use super::pins::{ExtensionPin, PinKind};
use super::refusals::{ExtensionError, Result};
use super::versions::{BDAY, NOTIFY_PAGE, TOTP};
use super::{DELIVERY, TTL};
use crate::card_processor::CheckoutKind;
use crate::field_rules::BDAY_FIELDS;
use crate::field_targets::Fill;
use crate::json::{Object, SecretObject, Value, has_only, json};
use crate::native_fields::fill_failure;
use crate::site_url::Origin;
use crate::target_error::{DeliveryError, TargetError};
use zeroize::Zeroizing;

/// The seconds of a fill without a deadline of its own.
const FILL_TIME: f64 = 4.0;
/// The extension answers within the time of the fill, and its answer needs a moment more.
const REPLY_TIME: f64 = 0.5;
const NOT_STARTED: DeliveryError = DeliveryError { started: false };

/// The result of the extension for one fill.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Filled,
    Refused,
    Uncertain,
}

impl ExtensionHub {
    /// The seconds that are left for a delivery, when it can still start.
    fn time_left(&self, pin: &ExtensionPin, ready: &dyn Fn() -> bool, deadline: f64) -> Option<f64> {
        let now = self.clock.now();
        let left = (deadline - now).min(TTL);
        (pin.expires > now && left > 0.0 && ready()).then_some(left)
    }

    fn deliver(
        &self,
        pin: &ExtensionPin,
        values: SecretObject,
        ready: &dyn Fn() -> bool,
        deadline: f64,
        approved: &dyn Fn() -> Vec<String>,
    ) -> Outcome {
        let Some(left) = self.time_left(pin, ready, deadline) else { return Outcome::Refused };
        // The user can remove a processor after the pin, so the frame chain is checked again.
        let allowed = if pin.is_address_processor() {
            address_route(pin.chain(), &approved())
        } else if pin.kind == PinKind::Checkout(CheckoutKind::Card) {
            card_route(pin.chain(), &approved())
        } else {
            Ok(())
        };
        if allowed.is_err() {
            return Outcome::Refused;
        }
        match call(pin, "fill", values, left, deadline) {
            Ok(result) if has_only(&result, &["state"]) => match result["state"].as_str() {
                Some("filled") => Outcome::Filled,
                Some("refused") => Outcome::Refused,
                _ => Outcome::Uncertain,
            },
            _ => Outcome::Uncertain,
        }
    }

    /// The text of a read pin. The caller saves it and never returns it.
    ///
    /// The broker seals the request, so a host cannot point it at another element. The extension seals the text
    /// under the key of the other direction, for the same pin and facts.
    pub fn read(
        &self,
        pin: &ExtensionPin,
        origins: &[Origin],
        ready: &dyn Fn() -> bool,
        deadline: f64,
    ) -> std::result::Result<Zeroizing<String>, TargetError> {
        const GONE: TargetError = TargetError::Unavailable;
        if pin.kind != PinKind::Read || pin.mode != "read" || !on_origin(pin, origins) {
            return Err(GONE);
        }
        let left = self.time_left(pin, ready, deadline).ok_or(GONE)?;
        let result = call(pin, "read", SecretObject::new(), left, deadline).map_err(|_| GONE)?;
        if !has_only(&result, &["state", "sealed"]) || result["state"] != "read" {
            return Err(GONE);
        }
        let context = format!("capture:{}", pin.pin_id());
        let mut payload = pin.channel().open(result.get("sealed"), &context).ok_or(GONE)?;
        let Some(Value::String(value)) = payload.remove("value") else { return Err(GONE) };
        let value = Zeroizing::new(value);
        let facts = json!({"tab_id": pin.tab_id(), "document_id": pin.document_id(), "chain": pin.chain().value,
                           "pin_id": pin.pin_id()});
        if payload.len() != 1 || payload.get("facts") != Some(&facts) {
            return Err(GONE);
        }
        Ok(value)
    }

    /// Fill a login or a code. The origin of the field's document must be one of the credential's.
    #[allow(clippy::too_many_arguments)]
    pub fn deliver_password(
        &self,
        pin: &ExtensionPin,
        mode: &str,
        username: &str,
        password: &str,
        origins: &[Origin],
        ready: &dyn Fn() -> bool,
        deadline: f64,
    ) -> std::result::Result<(), DeliveryError> {
        if pin.kind != PinKind::Password || pin.mode != mode || !on_origin(pin, origins) {
            return Err(NOT_STARTED);
        }
        if mode == "totp" {
            let code = matches!(password.len(), 6 | 8) && password.bytes().all(|b| b.is_ascii_digit());
            if !pin.channel().supports(TOTP) || !username.is_empty() || !code || !ready() {
                return Err(NOT_STARTED);
            }
            self.check_code_field(pin, password.len(), deadline).map_err(|_| NOT_STARTED)?;
        }
        let values = SecretObject::new()
            .text("mode", mode)
            .text("username", if matches!(mode, "login" | "username") { username } else { "" })
            .text("password", if mode == "username" { "" } else { password });
        match self.deliver(pin, values, ready, deadline, &Vec::new) {
            Outcome::Filled => Ok(()),
            outcome => Err(DeliveryError { started: outcome == Outcome::Uncertain }),
        }
    }

    /// Ask whether the field takes a code of this length. Only the public number of digits leaves the broker.
    fn check_code_field(&self, pin: &ExtensionPin, digits: usize, deadline: f64) -> Result<()> {
        let timeout = (deadline - self.clock.now()).max(0.001).min(3.0);
        let payload = json!({"tab_id": pin.tab_id(), "document_id": pin.document_id(), "pin_id": pin.pin_id(),
                             "chain": pin.chain().value, "digits": digits});
        let result = pin.channel().call("check-totp", timeout, payload)?;
        super::refusals::require(result.len() == 1 && result.get("ok") == Some(&Value::Bool(true)))
    }

    /// Fill a card, identity or code field, and return the answer for the caller.
    pub fn fill_element(&self, pin: &ExtensionPin, fill: &Fill<'_>) -> Value {
        let kind = pin.kind.name();
        let identity = pin.kind == PinKind::Checkout(CheckoutKind::Identity);
        let knows_birthday = |channel: &Channel| channel.refusal().is_none() && channel.supports(BDAY);
        if fill.field != pin.mode
            || identity && BDAY_FIELDS.contains(&fill.field) && !knows_birthday(pin.channel())
            || fill.notify_page && !(identity && pin.channel().supports(NOTIFY_PAGE))
        {
            return fill_failure(false, kind);
        }
        let deadline = fill.deadline.unwrap_or_else(|| self.clock.now() + FILL_TIME);
        let mut values = SecretObject::new().text("value", fill.value);
        if fill.notify_page {
            values = values.value("notify_page", &json!(true));
        }
        match self.deliver(pin, values, fill.ready, deadline, fill.approved) {
            Outcome::Filled => {
                let mut answer = json!({"ok": true, "filled": fill.field});
                answer[format!("{kind}_delivery")] = json!(DELIVERY);
                answer
            }
            outcome => fill_failure(outcome == Outcome::Uncertain, kind),
        }
    }
}

fn on_origin(pin: &ExtensionPin, origins: &[Origin]) -> bool {
    document_origin(pin.frame_url()).is_ok_and(|origin| origins.contains(&origin))
}

/// The milliseconds after the pin in which the extension may still act, at most the life of the pin.
fn max_age(pin: &ExtensionPin, deadline: f64) -> Value {
    let age = (deadline - pin.created) * 1000.0;
    if age >= TTL * 1000.0 {
        json!((TTL * 1000.0) as i64)
    } else if age > 0.0 {
        json!(age)
    } else {
        json!(0)
    }
}

/// Send one operation on a pinned element with its sealed authorization.
fn call(pin: &ExtensionPin, op: &str, values: SecretObject, left: f64, deadline: f64) -> Result<Object> {
    let max_age = max_age(pin, deadline);
    let chain = &pin.chain().value;
    // The broker authorizes the field and the deadline here, not the relay.
    let facts = json!({"tab_id": pin.tab_id(), "document_id": pin.document_id(), "chain": chain,
                       "kind": pin.kind.name(), "pin_id": pin.pin_id(), "spec": pin.spec, "max_age_ms": max_age});
    let sealed = pin.channel().seal(values, &facts, &format!("{op}:{}", pin.pin_id()));
    let payload = json!({"tab_id": pin.tab_id(), "document_id": pin.document_id(), "pin_id": pin.pin_id(),
                         "top_url": pin.top_url, "chain": chain, "kind": pin.kind.name(), "sealed": sealed,
                         "max_age_ms": max_age});
    pin.channel().call(op, left + REPLY_TIME, payload).map_err(|_: ExtensionError| ExtensionError::Refused)
}
