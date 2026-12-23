//! What the card and identity fills need of the routes that deliver a value: a pin of one checked field, which
//! takes one value.

use crate::broker::Broker;
use crate::json::{Object, Value, json};
use crate::reasons;
use parking_lot::RwLock;
use std::sync::Arc;

/// The longest time in seconds that a fill may wait for its start.
const START_WINDOW: f64 = 4.0;

/// Why a field was not pinned. No secret was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinRefusal {
    /// The request's browser slot cannot be used; the text is for the caller.
    Slot(String),
    /// A check of the page or the field, with its code in `reasons` if it has one.
    Check(Option<&'static str>),
}

/// One value on its way into a pinned field. It has no `Debug`, because the value is a secret.
pub struct Delivery<'a> {
    pub value: &'a str,
    pub field: &'a str,
    /// Whether the caller still waits and the fill may still start. A pin asks it just before the value goes out.
    pub ready: &'a dyn Fn() -> bool,
    /// The latest start, on the broker's clock.
    pub deadline: f64,
    /// Let the page's own handlers see the change, for a form that needs them.
    pub notify_page: bool,
}

/// A checked field that can take one value. A drop closes its connection.
pub trait Pin {
    /// The detail that the field takes, for example `tel`.
    fn field(&self) -> &str;

    /// The pin request, for a field on a web page. `None` for a field of an app.
    fn request(&self) -> Option<&Object>;

    /// Check the field again and write the value. The answer never holds the value. A pin refuses another
    /// field than its own, also with an answer.
    fn fill(&mut self, broker: &Broker, delivery: Delivery) -> Value;
}

/// The routes to the fields of one kind of record.
pub trait Targets: Send + Sync {
    /// Check a field, and answer with a reference to it for one fill.
    fn pin(&self, broker: &Broker, request: &Object) -> Result<Value, PinRefusal>;

    /// Take the field of a reference. This uses up the reference, also when the fill then fails.
    fn consume(&self, broker: &Broker, target: Option<&Value>) -> Option<Box<dyn Pin>>;

    /// End the references whose time is over.
    fn prune(&self) {}

    /// End every reference and make no new one, because the page server ended.
    fn close(&self) {}
}

/// The place of the routes in a component. A broker without a browser has none: every pin and fill refuses.
#[derive(Default)]
pub struct Route(RwLock<Option<Arc<dyn Targets>>>);

impl Route {
    pub fn set(&self, targets: Arc<dyn Targets>) {
        *self.0.write() = Some(targets);
    }

    fn get(&self) -> Option<Arc<dyn Targets>> {
        self.0.read().clone()
    }

    pub fn prune(&self) {
        if let Some(targets) = self.get() {
            targets.prune();
        }
    }

    pub fn close(&self) {
        if let Some(targets) = self.get() {
            targets.close();
        }
    }

    /// The answer to a pin request for a `card` or an `identity` field.
    pub(crate) fn pin(&self, broker: &Broker, request: &Object, kind: &str) -> Value {
        let pinned = match self.get() {
            Some(targets) => targets.pin(broker, request),
            None => Err(PinRefusal::Check(None)),
        };
        pinned.unwrap_or_else(|refusal| pin_failure(&refusal, kind))
    }

    pub(crate) fn consume(&self, broker: &Broker, target: Option<&Value>) -> Option<Box<dyn Pin>> {
        self.get()?.consume(broker, target)
    }
}

/// The answer for a fill of a `kind` of record that did not work. `started`: the value may have reached the
/// field, so nobody may try again without a look at it.
pub fn failure(kind: &str, started: bool) -> Value {
    let (delivery, error) = if started {
        ("uncertain", format!("{kind} fill outcome uncertain; do not retry automatically"))
    } else {
        (
            "not-started",
            format!("{kind} fill not started: target unavailable, changed or unsupported; pin again"),
        )
    };
    json!({"ok": false, "delivery": delivery, "error": error})
}

/// The answer for a refused pin: its named reason when it has one.
pub fn pin_failure(refusal: &PinRefusal, kind: &str) -> Value {
    match refusal {
        PinRefusal::Slot(message) => json!({"ok": false, "error": message}),
        PinRefusal::Check(reason) => match reason.filter(|reason| reasons::message(reason).is_some()) {
            Some(reason) => reasons::refusal(reason, &format!("{kind} fill")),
            None => failure(kind, false),
        },
    }
}

/// The latest start of a fill, if it is still ahead and not too far ahead.
pub(crate) fn start_deadline(broker: &Broker, request: &Object) -> Option<f64> {
    let deadline = request.get("start_deadline")?.as_f64()?;
    let now = broker.clock.now();
    (now < deadline && deadline <= now + START_WINDOW).then_some(deadline)
}
