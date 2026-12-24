//! Window pins, and the delivery of keys to exactly the window that was pinned.
//!
//! Nothing here uses global input, the clipboard, grabs or changes of the keyboard mapping. After the first key,
//! a failure is uncertain and nothing tries again.

#[cfg(windows)]
pub mod windows;
#[cfg(target_os = "linux")]
pub mod x11;

use crate::browser_slots::{BrowserSlots, FIELD, PinError, SlotError, valid_name};
use crate::clock::Clock;
use crate::json::{Object, Value, json};
use crate::random;
use crate::target_error::{DELIVERY, DeliveryError, TargetError};
use parking_lot::Mutex;
use std::collections::HashMap;
use zeroize::Zeroizing;

pub const PIN_TTL: f64 = 30.0;
pub const MAX_PINS: usize = 128;
pub const DELIVERY_TIMEOUT: f64 = 3.0;

const MAX_WINDOW: u64 = if cfg!(windows) { u64::MAX } else { u32::MAX as u64 };
const SLOT_INVALID: &str = "browser slot invalid: use a slot name such as slot1";
const SLOT_UNSUPPORTED: &str =
    "browser slot not supported: this broker has no --browser-profile-root; omit --browser-slot";

/// One part of a fill: a text, or the Tab key to the next field.
#[derive(Clone, Copy)]
pub enum Step<'a> {
    Text(&'a str),
    Tab,
}

/// A yes-or-no check that a delivery asks again and again, such as whether the caller still waits.
pub type Check<'a> = &'a dyn Fn() -> bool;

/// One private connection to a pinned window, for one capture or one delivery. It closes when it is dropped.
pub trait Session: Sized {
    type Identity: Clone + PartialEq;
    type Key: zeroize::Zeroize;

    /// Connect and record the identity. `display` names the X display of a slot.
    fn open(pid: u32, window: u64, display: Option<&str>) -> Result<Self, TargetError>;
    /// The window and display of an identity, to open it again.
    fn place(identity: &Self::Identity) -> (u32, u64, Option<&str>);
    fn identity(&self) -> &Self::Identity;
    /// Refuse when the identity changed, also for a moment since the last check.
    fn check(&mut self) -> Result<(), TargetError>;
    /// The keys of all steps. A character without a key refuses here, before any key is sent.
    fn prepare(&mut self, steps: &[Step<'_>]) -> Result<Zeroizing<Vec<Self::Key>>, TargetError>;
    /// Send the press and the release of one key.
    fn send_pair(&mut self, key: &Self::Key) -> Result<(), TargetError>;
}

/// How the broker captures and fills a window.
pub trait Typer: Send + Sync {
    type Identity: Send;

    fn capture(&self, pid: u32, window: u64, display: Option<&str>) -> Result<Self::Identity, TargetError>;

    /// The display where the process `pid`, the Chrome of slot `name`, is a client.
    fn locate(&self, pid: u32, name: &str) -> Result<String, SlotError>;

    /// `ready` must hold until the first key, and `guard` until after the last one.
    fn deliver(
        &self,
        identity: &Self::Identity,
        steps: &[Step<'_>],
        ready: Check<'_>,
        guard: Option<Check<'_>>,
    ) -> Result<(), DeliveryError>;
}

/// The check order of a delivery, for every kind of session. macOS has none.
#[cfg(any(not(target_os = "macos"), test))]
fn deliver<S: Session>(
    open: impl FnOnce() -> Result<S, TargetError>,
    identity: &S::Identity,
    steps: &[Step<'_>],
    ready: Check<'_>,
    guard: Option<Check<'_>>,
    clock: &Clock,
) -> Result<(), DeliveryError> {
    let mut started = false;
    let guarded = || guard.is_none_or(|guard| guard());
    let run = || -> Result<(), TargetError> {
        let mut session = open()?;
        require(session.identity() == identity)?;
        let keys = session.prepare(steps)?;
        session.check()?;
        require(ready() && guarded())?;
        let deadline = clock.now() + DELIVERY_TIMEOUT;
        for key in keys.iter() {
            require(clock.now() < deadline)?;
            session.check()?;
            // The check itself takes time, so the deadline and the caller are asked again after it.
            require(clock.now() < deadline && (started || ready()))?;
            // The validity of a one-time code must hold through the whole delivery.
            require(guarded())?;
            // Uncertain from here on, also when sending fails before it can tell whether the server got the key.
            started = true;
            session.send_pair(key)?;
            session.check()?;
            require(guarded())?;
        }
        session.check()?;
        require(guarded())
    };
    run().map_err(|_| DeliveryError { started })
}

#[cfg(any(not(target_os = "macos"), test))]
fn require(holds: bool) -> Result<(), TargetError> {
    if holds { Ok(()) } else { Err(TargetError::Unavailable) }
}

/// The armed window pins. Each is used once and lives for [`PIN_TTL`] seconds.
pub struct TargetPins<I> {
    clock: Clock,
    /// The agent desktop slots of this broker.
    pub slots: Option<BrowserSlots>,
    pins: HashMap<String, (f64, I)>,
}

impl<I> TargetPins<I> {
    pub fn new(clock: Clock, slots: Option<BrowserSlots>) -> Self {
        TargetPins { clock, slots, pins: HashMap::new() }
    }

    pub fn clear(&mut self) {
        self.pins.clear();
    }

    pub fn pin(
        &mut self,
        typer: &(impl Typer<Identity = I> + ?Sized),
        request: &Object,
    ) -> Result<Value, PinError> {
        let unavailable = PinError::Target(TargetError::Unavailable);
        let slot = request.get(FIELD);
        let known =
            ["action", "pid", "window", "target_protocol"].iter().all(|key| request.contains_key(*key));
        if !known || request.len() != 4 + usize::from(slot.is_some()) || !protocol(request) {
            return Err(unavailable);
        }
        let pid = request["pid"].as_u64().and_then(|pid| u32::try_from(pid).ok()).filter(|pid| *pid > 0);
        let window = request["window"].as_u64().filter(|window| (2..=MAX_WINDOW).contains(window));
        let (Some(pid), Some(window)) = (pid, window) else { return Err(unavailable) };
        // The slot's display comes from its verified Chrome, and the window must belong to that Chrome: never to
        // another slot or another app.
        let slot = match slot {
            None => None,
            Some(name) => {
                let refused = |message: &str| Err(PinError::Slot(SlotError(message.to_owned())));
                let Some(name) = name.as_str().filter(|name| valid_name(name)) else {
                    return refused(SLOT_INVALID);
                };
                let Some(slots) = &self.slots else { return refused(SLOT_UNSUPPORTED) };
                if slots.chrome(name)? != pid {
                    return Err(unavailable);
                }
                Some((name, typer.locate(pid, name)?))
            }
        };
        let now = self.clock.now();
        self.pins.retain(|_, pin| pin.0 > now);
        if self.pins.len() >= MAX_PINS {
            return Err(unavailable);
        }
        let identity = typer.capture(pid, window, slot.as_ref().map(|(_, display)| display.as_str()))?;
        let token = random::hex(32);
        let mut answer = json!({"ok": true, "target": token, "pid": pid, "window": window,
                                "expires_in": PIN_TTL as i64, "target_delivery": DELIVERY});
        if let Some((name, _)) = slot {
            answer[FIELD] = json!(name);
        }
        self.pins.insert(token, (self.clock.now() + PIN_TTL, identity));
        Ok(answer)
    }

    /// Take the pin of a fill request. It is spent, also when the request is refused.
    pub fn consume(&mut self, request: &Object) -> Result<I, TargetError> {
        let pin = request.get("target").and_then(Value::as_str).and_then(|token| self.pins.remove(token));
        match pin {
            Some((expires, identity)) if expires > self.clock.now() && protocol(request) => Ok(identity),
            _ => Err(TargetError::Unavailable),
        }
    }
}

/// A pinned window, taken for its one fill.
pub trait WindowPin {
    /// As [`Typer::deliver`] for this window.
    fn deliver(
        &self,
        steps: &[Step<'_>],
        ready: Check<'_>,
        guard: Option<Check<'_>>,
    ) -> Result<(), DeliveryError>;
}

/// The window pins of a broker, whatever way its system has to fill a window.
pub trait WindowRoute: Send + Sync {
    fn pin(&self, request: &Object) -> Result<Value, PinError>;
    /// Take the pin of a fill request, as [`TargetPins::consume`].
    fn take(&self, request: &Object) -> Result<Box<dyn WindowPin + '_>, TargetError>;
    fn clear(&self);
}

pub struct Windows<T: Typer> {
    typer: T,
    pins: Mutex<TargetPins<T::Identity>>,
}

impl<T: Typer> Windows<T> {
    pub fn new(typer: T, clock: Clock, slots: Option<BrowserSlots>) -> Self {
        Windows { typer, pins: Mutex::new(TargetPins::new(clock, slots)) }
    }
}

struct Taken<'a, T: Typer> {
    typer: &'a T,
    identity: T::Identity,
}

impl<T: Typer> WindowPin for Taken<'_, T> {
    fn deliver(
        &self,
        steps: &[Step<'_>],
        ready: Check<'_>,
        guard: Option<Check<'_>>,
    ) -> Result<(), DeliveryError> {
        self.typer.deliver(&self.identity, steps, ready, guard)
    }
}

impl<T: Typer> WindowRoute for Windows<T> {
    fn pin(&self, request: &Object) -> Result<Value, PinError> {
        self.pins.lock().pin(&self.typer, request)
    }

    fn take(&self, request: &Object) -> Result<Box<dyn WindowPin + '_>, TargetError> {
        let identity = self.pins.lock().consume(request)?;
        Ok(Box::new(Taken { typer: &self.typer, identity }))
    }

    fn clear(&self) {
        self.pins.lock().clear();
    }
}

/// A system without keys for one window. Every pin refuses.
#[cfg(not(any(target_os = "linux", windows)))]
struct NoWindows;

#[cfg(not(any(target_os = "linux", windows)))]
impl WindowRoute for NoWindows {
    fn pin(&self, _request: &Object) -> Result<Value, PinError> {
        Err(TargetError::Unavailable.into())
    }

    fn take(&self, _request: &Object) -> Result<Box<dyn WindowPin + '_>, TargetError> {
        Err(TargetError::Unavailable)
    }

    fn clear(&self) {}
}

/// The window route of this system.
pub fn platform(clock: Clock, slots: Option<BrowserSlots>) -> Box<dyn WindowRoute> {
    #[cfg(target_os = "linux")]
    return Box::new(Windows::new(x11::X11Typer::default(), clock, slots));
    #[cfg(windows)]
    return Box::new(Windows::new(windows::WindowsTyper::default(), clock, slots));
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (clock, slots);
        Box::new(NoWindows)
    }
}

fn protocol(request: &Object) -> bool {
    request.get("target_protocol").and_then(Value::as_i64) == Some(1)
}

#[cfg(test)]
mod tests;
