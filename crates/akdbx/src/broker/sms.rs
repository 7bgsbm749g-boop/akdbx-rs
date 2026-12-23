//! What the SMS actions need from the broker: its pins, its keyboard and its subscriptions.

use super::Broker;
use crate::android_route::{AndroidPin, Mode};
use crate::browser_card::BrowserPin;
use crate::browser_slots;
use crate::devtools_handoff::offered;
use crate::extension_route::RoutedPin;
use crate::field_targets::{FieldPin, FieldTargets, Fill, PinContext};
use crate::json::{Object, Value, json};
use crate::native_fields::NativePin;
use crate::site_url::Origin;
use crate::sms::{Fault, LockedInbox, PinError, PinnedField, PinnedWindow, SmsBroker, SmsInbox};
use crate::target::{Step, WindowPin};
use crate::target_error;
use std::time::Duration;

struct NativeField<'a>(&'a Broker, NativePin);

impl PinnedField for NativeField<'_> {
    fn purpose(&self) -> &str {
        "one-time-code"
    }

    fn origin(&self) -> Option<&Origin> {
        Some(&self.1.origin)
    }

    fn fill(
        self: Box<Self>,
        value: &str,
        field: &str,
        ready: &dyn Fn() -> bool,
        deadline: f64,
    ) -> Result<Value, Fault> {
        Ok(self.0.native.fill(&self.1, value, field, ready, Some(deadline), false))
    }
}

struct AndroidField<'a>(&'a Broker, AndroidPin);

impl PinnedField for AndroidField<'_> {
    fn purpose(&self) -> &str {
        if self.1.mode == Mode::Sms { "sms" } else { "" }
    }

    fn origin(&self) -> Option<&Origin> {
        self.1.site.origin()
    }

    fn fill(
        self: Box<Self>,
        value: &str,
        field: &str,
        ready: &dyn Fn() -> bool,
        deadline: f64,
    ) -> Result<Value, Fault> {
        Ok(self.0.android.fill_element(self.1, value, field, ready, deadline, false))
    }
}

struct PageField<'a>(&'a Broker, RoutedPin<BrowserPin>);

impl PinnedField for PageField<'_> {
    fn purpose(&self) -> &str {
        self.1.field()
    }

    /// The text commands compare only the site of a device's field.
    fn origin(&self) -> Option<&Origin> {
        None
    }

    fn fill(
        self: Box<Self>,
        value: &str,
        field: &str,
        ready: &dyn Fn() -> bool,
        deadline: f64,
    ) -> Result<Value, Fault> {
        let fill =
            Fill { value, field, ready, deadline: Some(deadline), notify_page: false, approved: &Vec::new };
        Ok(self.0.code_targets.fill(self.1, &fill))
    }
}

struct Window<'a>(Box<dyn WindowPin + 'a>);

impl PinnedWindow for Window<'_> {
    fn deliver(
        self: Box<Self>,
        value: &str,
        ready: &dyn Fn() -> bool,
    ) -> Result<&'static str, Option<Value>> {
        match self.0.deliver(&[Step::Text(value)], ready, None) {
            Ok(()) => Ok(target_error::DELIVERY),
            Err(error) => Err(Some(target_error::failure(error.started))),
        }
    }
}

impl SmsBroker for Broker {
    fn inbox(&self) -> &SmsInbox {
        &self.sms
    }

    fn now(&self) -> f64 {
        self.clock.now()
    }

    fn page_origin(&self) -> Option<String> {
        self.writes.public_base()
    }

    fn pin_code_target(&self, request: &Object) -> Result<Value, PinError> {
        let approved = || self.approved_processors();
        let context = PinContext { approved: &approved, passed: offered() };
        self.code_targets.pin(request, context).map_err(|error| match error {
            browser_slots::PinError::Slot(error) => PinError::Slot(error.0),
            browser_slots::PinError::Target(error) => {
                error.reason().map_or(PinError::Other, PinError::Reason)
            }
        })
    }

    fn take_native(&self, token: &Value) -> Result<Option<Box<dyn PinnedField + '_>>, Fault> {
        let Some(token) = token.as_str() else { return Ok(None) };
        let pin = self.native.take(token, Some("code")).map_err(|_| Fault)?;
        Ok(pin.map(|pin| Box::new(NativeField(self, pin)) as _))
    }

    fn take_android(&self, token: &Value) -> Result<Option<Box<dyn PinnedField + '_>>, Fault> {
        let Some(token) = token.as_str() else { return Ok(None) };
        let pin = self.android.take(token).map_err(|_| Fault)?;
        Ok(pin.map(|pin| Box::new(AndroidField(self, pin)) as _))
    }

    fn take_page_field(&self, token: &Value) -> Result<Option<Box<dyn PinnedField + '_>>, Fault> {
        let Some(token) = token.as_str() else { return Ok(None) };
        Ok(self.code_targets.take(token).ok().map(|pin| Box::new(PageField(self, pin)) as _))
    }

    fn take_window(&self, token: &Value, protocol: &Value) -> Result<Box<dyn PinnedWindow + '_>, Fault> {
        let request = json!({"target": token, "target_protocol": protocol});
        let pin = self.windows.take(request.as_object().expect("an object")).map_err(|_| Fault)?;
        Ok(Box::new(Window(pin)))
    }

    fn with_keyboard(&self, wait: Duration, action: &mut dyn FnMut()) -> bool {
        let keyboard = self.keyboard_lock.try_lock_for(wait);
        if keyboard.is_some() {
            action();
        }
        keyboard.is_some()
    }

    fn subscribe(&self, request: &Object, received: &mut LockedInbox<'_>) -> Result<Value, Fault> {
        let newest = |source: Option<&str>, since| received.newest(source, since);
        self.sms_notifications.subscribe_text(request, newest).map_err(|_| Fault)
    }

    fn subscription(&self, id: &Value, cancel: bool) -> Result<Value, Fault> {
        self.sms_notifications.status(id.as_str(), cancel).map_err(|_| Fault)
    }
}
