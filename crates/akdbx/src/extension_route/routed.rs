//! One manager of card, identity or code pins for every route.

use super::FillRoute;
use super::hub::ExtensionHub;
use super::pins::{ExtensionPin, PinKind};
use crate::android_route::{AndroidPin, AndroidTargets};
use crate::broker::Broker;
use crate::browser_slots::{PinError, refuse_extension};
use crate::card_processor::CheckoutKind;
use crate::cards;
use crate::devtools_handoff::offered;
use crate::field_targets::{FieldPin, FieldTargets, Fill, PinContext};
use crate::json::{Object, Value, json};
use crate::native_fields::{NativeFields, NativePin};
use crate::target_error::TargetError;
use std::sync::Arc;

const FILL_TIME: f64 = 4.0;

/// A field of a native application, an Android device, the extension or the debugging route.
pub enum RoutedPin<P> {
    Native(NativePin),
    Android(Box<AndroidPin>),
    Extension(Box<ExtensionPin>),
    Cdp(P),
}

impl<P: FieldPin> FieldPin for RoutedPin<P> {
    fn field(&self) -> &str {
        match self {
            RoutedPin::Native(pin) => pin.field.as_deref().unwrap_or_default(),
            RoutedPin::Android(pin) => pin.purpose.as_deref().unwrap_or_default(),
            RoutedPin::Extension(pin) => &pin.mode,
            RoutedPin::Cdp(pin) => pin.field(),
        }
    }

    fn digit_boxes(&self) -> Option<i64> {
        match self {
            RoutedPin::Extension(pin) => pin.digit_boxes(),
            RoutedPin::Cdp(pin) => pin.digit_boxes(),
            _ => None,
        }
    }
}

/// The fields of applications on this computer and on Android devices.
type Apps = (Arc<NativeFields>, Arc<AndroidTargets>);

/// Adds the extension route to a manager of the debugging route. Its own pins, and those of applications and
/// devices, belong to other managers, which the lock ends by itself.
pub struct RoutedTargets<C> {
    pub cdp: C,
    hub: Arc<ExtensionHub>,
    apps: Option<Apps>,
}

impl<C: FieldTargets> RoutedTargets<C> {
    pub fn new(cdp: C, hub: Arc<ExtensionHub>, apps: Option<Apps>) -> Self {
        RoutedTargets { cdp, hub, apps }
    }
}

impl<C: FieldTargets> FieldTargets for RoutedTargets<C> {
    type Pin = RoutedPin<C::Pin>;

    fn kind(&self) -> CheckoutKind {
        self.cdp.kind()
    }

    fn capabilities(&self) -> Object {
        self.cdp.capabilities()
    }

    fn pin(&self, request: &Object, context: PinContext<'_>) -> Result<Value, PinError> {
        let route = match request.get("route") {
            None => Some(self.hub.default_route),
            Some(route) => route.as_str().and_then(FillRoute::parse),
        };
        let mut request = request.clone();
        match route.ok_or(TargetError::Unavailable)? {
            FillRoute::Extension => {
                refuse_extension(&request)?;
                request.insert("route".into(), json!(FillRoute::Extension.name()));
                Ok(self.hub.pin_element(self.kind(), &request, &(context.approved)())?)
            }
            FillRoute::Cdp => {
                request.shift_remove("route");
                self.cdp.pin(&request, context)
            }
        }
    }

    fn take(&self, token: &str) -> Result<Self::Pin, TargetError> {
        let kind = self.kind();
        if let Some((native, android)) = &self.apps {
            let pin = native.take(token, Some(kind.name())).map_err(|_| TargetError::Unavailable)?;
            if let Some(pin) = pin {
                return Ok(RoutedPin::Native(pin));
            }
            if let Some(pin) = android.take(token)? {
                // A pin for another kind is used up.
                let same = pin.mode.name() == kind.name();
                return if same {
                    Ok(RoutedPin::Android(Box::new(pin)))
                } else {
                    Err(TargetError::Unavailable)
                };
            }
        }
        match self.hub.take(token, PinKind::Checkout(kind))? {
            Some(pin) => Ok(RoutedPin::Extension(Box::new(pin))),
            None => self.cdp.take(token).map(RoutedPin::Cdp),
        }
    }

    fn fill(&self, pin: Self::Pin, fill: &Fill<'_>) -> Value {
        let gone = || crate::browser_card::failure(false, self.kind().name());
        match pin {
            RoutedPin::Native(pin) => self.apps.as_ref().map_or_else(gone, |(native, _)| {
                native.fill(&pin, fill.value, fill.field, fill.ready, fill.deadline, fill.notify_page)
            }),
            RoutedPin::Android(pin) => self.apps.as_ref().map_or_else(gone, |(_, android)| {
                let deadline = fill.deadline.unwrap_or_else(|| self.hub.clock.now() + FILL_TIME);
                android.fill_element(*pin, fill.value, fill.field, fill.ready, deadline, fill.notify_page)
            }),
            RoutedPin::Extension(pin) => self.hub.fill_element(&pin, fill),
            RoutedPin::Cdp(pin) => self.cdp.fill(pin, fill),
        }
    }

    fn prune(&self) {
        self.hub.prune();
        self.cdp.prune();
    }

    fn is_holding(&self) -> bool {
        self.hub.has_pins() || self.cdp.is_holding()
    }

    fn clear(&self) {
        self.cdp.clear();
    }

    fn close(&self) {
        self.cdp.close();
    }
}

/// A pin of any route on its way through a component of the broker.
struct Taken<C: FieldTargets> {
    targets: Arc<RoutedTargets<C>>,
    pin: Option<RoutedPin<C::Pin>>,
    field: String,
    /// `phone_digit` and `of_last` when the field is one box of a split phone number.
    digits: Option<Object>,
}

/// The routes as the card and identity components use them. One manager serves its own kind.
pub struct Routes<C: FieldTargets>(pub Arc<RoutedTargets<C>>);

impl<C: FieldTargets + 'static> cards::Targets for Routes<C> {
    fn pin(&self, broker: &Broker, request: &Object) -> Result<Value, cards::PinRefusal> {
        let approved = || broker.approved_processors();
        let context = PinContext { approved: &approved, passed: offered() };
        self.0.pin(request, context).map_err(|error| match error {
            PinError::Slot(error) => cards::PinRefusal::Slot(error.0),
            PinError::Target(error) => cards::PinRefusal::Check(error.reason()),
        })
    }

    fn consume(&self, _broker: &Broker, target: Option<&Value>) -> Option<Box<dyn cards::Pin>> {
        let pin = self.0.take(target?.as_str()?).ok()?;
        let digits = pin.digit_boxes().map(|boxes| {
            Object::from_iter([("phone_digit".to_owned(), json!(1)), ("of_last".to_owned(), json!(boxes))])
        });
        let field = pin.field().to_owned();
        Some(Box::new(Taken { targets: self.0.clone(), pin: Some(pin), field, digits }))
    }

    fn prune(&self) {
        FieldTargets::prune(&*self.0);
    }

    fn is_holding(&self) -> bool {
        FieldTargets::is_holding(&*self.0)
    }

    fn close(&self) {
        FieldTargets::close(&*self.0);
    }
}

impl<C: FieldTargets> cards::Pin for Taken<C> {
    fn field(&self) -> &str {
        &self.field
    }

    fn request(&self) -> Option<&Object> {
        self.digits.as_ref()
    }

    fn fill(&mut self, broker: &Broker, delivery: cards::Delivery) -> Value {
        let Some(pin) = self.pin.take() else {
            return cards::failure(self.targets.kind().name(), false);
        };
        let approved = || broker.approved_processors();
        let fill = Fill {
            value: delivery.value,
            field: delivery.field,
            ready: delivery.ready,
            deadline: Some(delivery.deadline),
            notify_page: delivery.notify_page,
            approved: &approved,
        };
        self.targets.fill(pin, &fill)
    }
}
