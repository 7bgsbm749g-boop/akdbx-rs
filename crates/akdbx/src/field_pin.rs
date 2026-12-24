//! A pin of one exact field, whatever route holds it, taken for its only use.

use crate::android_route::{self, AndroidPin};
use crate::broker::Broker;
use crate::browser_password::{self, PasswordPin};
use crate::extension_route::{self, ExtensionPin, PinKind};
use crate::json::Value;
use crate::native_fields::{self, NativePin};
use crate::site_url::Origin;
use crate::target_error::TargetError;
use zeroize::Zeroizing;

/// The route that reads a page over the broker's own connection to the browser.
pub const READ_DELIVERY: &str = "chromium-dom-read-v1";

pub enum FieldPin {
    Native(NativePin),
    Android(Box<AndroidPin>),
    Extension(Box<ExtensionPin>),
    Page(Box<PasswordPin>),
}

impl Broker {
    /// Take the pin of a request, which is spent also when the request is then refused. `kind` is what the caller
    /// wants from it: `password`, `totp` or `read`.
    pub fn take_field(&self, token: Option<&Value>, kind: &str) -> Result<FieldPin, TargetError> {
        let token = token.and_then(Value::as_str).ok_or(TargetError::Unavailable)?;
        if let Some(pin) = self.native.take(token, Some(kind)).map_err(|_| TargetError::Unavailable)? {
            return Ok(FieldPin::Native(pin));
        }
        if let Some(pin) = self.android.take(token)? {
            return Ok(FieldPin::Android(Box::new(pin)));
        }
        let extension = if kind == "read" { PinKind::Read } else { PinKind::Password };
        if let Some(pin) = self.extension.take(token, extension)? {
            return Ok(FieldPin::Extension(Box::new(pin)));
        }
        Ok(FieldPin::Page(Box::new(self.passwords.consume(token)?)))
    }
}

impl FieldPin {
    /// Whether this pin reads a field instead of filling it.
    pub fn is_read(&self) -> bool {
        match self {
            FieldPin::Native(pin) => pin.mode == "read",
            FieldPin::Android(pin) => pin.mode == android_route::Mode::Read,
            FieldPin::Extension(pin) => pin.kind == PinKind::Read,
            FieldPin::Page(pin) => pin.mode() == browser_password::Mode::Read,
        }
    }

    /// What a read pin takes from its field: `text`, or `qr` for the code in a picture.
    pub fn read_kind(&self) -> &str {
        match self {
            FieldPin::Page(pin) => pin.read_kind(),
            FieldPin::Extension(pin) => pin.read_kind(),
            _ => "text",
        }
    }

    /// The page of a pin that the browser extension made.
    pub fn top_url(&self) -> Option<&str> {
        match self {
            FieldPin::Extension(pin) => Some(&pin.top_url),
            _ => None,
        }
    }

    /// The name of the way in which a value leaves the field.
    pub fn read_delivery(&self) -> &'static str {
        match self {
            FieldPin::Native(_) => native_fields::READ_DELIVERY,
            FieldPin::Android(_) => android_route::READ_DELIVERY,
            FieldPin::Extension(_) => extension_route::CAPTURE_DELIVERY,
            FieldPin::Page(_) => READ_DELIVERY,
        }
    }

    /// Read the field of a login with these exact origins.
    pub fn read(
        self,
        broker: &Broker,
        origins: &[Origin],
        ready: &dyn Fn() -> bool,
        deadline: f64,
    ) -> Result<Zeroizing<String>, TargetError> {
        match self {
            FieldPin::Native(pin) => {
                broker.native.read(&pin, origins, ready, deadline).map_err(|_| TargetError::Unavailable)
            }
            FieldPin::Android(pin) => broker.android.read(*pin, origins, ready, deadline),
            FieldPin::Extension(pin) => broker.extension.read(&pin, origins, ready, deadline),
            FieldPin::Page(mut pin) => broker.passwords.read(&mut pin, origins, ready, deadline),
        }
    }
}
