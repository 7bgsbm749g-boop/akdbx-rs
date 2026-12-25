//! What the card, identity and code pins of every route have in common.
//!
//! A manager keeps the pins of one kind of field. The browser transport is one manager; another one chooses
//! between routes and holds a manager of each. A pin is used once: `take` removes it from its manager, and
//! `fill` or a drop ends it.

use crate::browser_password::endpoint::LiveBrowser;
use crate::browser_slots::PinError;
use crate::card_processor::CheckoutKind;
use crate::json::{Object, Value};
use crate::target_error::TargetError;
use std::fmt;
use std::sync::Arc;

/// The user's approved processor origins; none while the vault is locked. A fill asks again, because the user can
/// remove an origin after the pin.
pub type Approved<'a> = &'a dyn Fn() -> Vec<String>;

/// What a pin needs beside its request.
#[derive(Clone)]
pub struct PinContext<'a> {
    pub approved: Approved<'a>,
    /// The browser connection that came with the request to a broker in its own account.
    pub passed: Option<Arc<dyn LiveBrowser>>,
}

/// One value for one pinned field.
#[derive(Clone, Copy)]
pub struct Fill<'a> {
    pub value: &'a str,
    /// The detail that the value is. It must be the detail of the pin.
    pub field: &'a str,
    /// The request can still run: its caller waits and its time is not over.
    pub ready: &'a dyn Fn() -> bool,
    /// The latest time to start, on the broker's clock. Without one, a fill has 4 seconds.
    pub deadline: Option<f64>,
    /// Also tell the page's scripts about an identity detail.
    pub notify_page: bool,
    pub approved: Approved<'a>,
}

impl fmt::Debug for Fill<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fill").field("field", &self.field).finish_non_exhaustive()
    }
}

/// A retained field that is out of its manager. Dropping it ends it.
pub trait FieldPin: Send {
    /// The detail that the field takes.
    fn field(&self) -> &str;

    /// The number of boxes when the field is one box of a split phone number. Its fill takes that many of the
    /// number's last digits.
    fn digit_boxes(&self) -> Option<i64> {
        None
    }
}

/// The pins of one kind of field.
pub trait FieldTargets: Send + Sync {
    type Pin: FieldPin;

    fn kind(&self) -> CheckoutKind;

    /// The fields of the broker's status for this kind.
    fn capabilities(&self) -> Object;

    /// Pin the field of a request, and return the answer for the caller. The request has no `route` when it
    /// comes to the manager of one route.
    fn pin(&self, request: &Object, context: PinContext<'_>) -> Result<Value, PinError>;

    /// Take one pin for its only use. An unknown, used or late one refuses.
    fn take(&self, token: &str) -> Result<Self::Pin, TargetError>;

    /// Write a value into a pinned field, end the pin, and return the answer for the caller. The answer never has
    /// the value, and it tells whether the page can have it.
    fn fill(&self, pin: Self::Pin, fill: &Fill<'_>) -> Value;

    /// End the pins whose time is over.
    fn prune(&self);

    /// Whether a pin is open.
    fn is_holding(&self) -> bool;

    /// End every pin, as a lock does. New ones are possible after it.
    fn clear(&self);

    /// End every pin and refuse new ones.
    fn close(&self);
}
