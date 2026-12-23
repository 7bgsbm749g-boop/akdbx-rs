//! Single-use pins of the text fields of native applications, without global keys, Tab or the clipboard.
//!
//! An application has no browser origin. `service_url` is what the caller states about the service that this
//! application is used for, and it must match the origin of the selected login. It is never shown as a proof of
//! an address. For the same reason these fields never accept the content of a browser or an embedded web page.

use crate::clock::Clock;
use crate::json::{Object, Value, has_only, json};
use crate::random;
use crate::site_url::{Origin, https_origin};
use crate::target_error::{DeliveryError, TargetError};
use crate::text::is_other;
use parking_lot::Mutex;
use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
use zeroize::Zeroizing;

pub const PROTOCOL: i64 = 1;
pub const DELIVERY: &str = "native-field-v1";
pub const READ_DELIVERY: &str = "native-field-read-v1";
pub const TTL: f64 = 30.0;
pub const MAX_PINS: usize = 16;
pub const MAX_TEXT: usize = 65536;
pub const MODES: [&str; 8] = ["username", "password", "login", "totp", "code", "card", "identity", "read"];
/// The time for a card, address or code fill whose caller names no deadline.
const FILL_TIME: f64 = 4.0;
const MAX_WINDOWS: usize = 8;
const MAX_CONTROLS: usize = 128;

pub const ACCESSIBILITY_ERROR: &str = "macOS Accessibility permission required for the broker";
/// The answer when an identity fill of an application asks to tell the page about it.
pub const NOTIFY_PAGE_REFUSED: &str = "identity fill not started: --notify-page needs a web page, and an app field \
                                       has none; pin again and fill without --notify-page";

/// Why an application's fields cannot be listed, pinned or used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldError {
    /// The user has not let the broker use the macOS accessibility service.
    AccessibilityRequired,
    Target(TargetError),
}

impl From<TargetError> for FieldError {
    fn from(error: TargetError) -> Self {
        FieldError::Target(error)
    }
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FieldError::AccessibilityRequired => f.write_str(ACCESSIBILITY_ERROR),
            FieldError::Target(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for FieldError {}

pub type Result<T> = std::result::Result<T, FieldError>;

pub(crate) const UNAVAILABLE: FieldError = FieldError::Target(TargetError::Unavailable);

pub(crate) fn require(holds: bool) -> Result<()> {
    if holds { Ok(()) } else { Err(UNAVAILABLE) }
}

/// What a control is. A pin keeps it, and every later check must find the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    pub masked: bool,
    pub readonly: bool,
    pub multiline: bool,
    /// Further identity of the control in the form of its platform.
    pub detail: String,
}

/// The text controls of one window. Dropping it releases the application's objects.
pub trait FieldSession: Send {
    /// The number of controls. Each method takes indices below it.
    fn count(&self) -> usize;
    /// Check that the window and the control are still usable, and describe the control.
    fn describe(&self, index: usize) -> Result<Facts>;
    /// The one control of `indices` with the focus.
    fn focus(&self, indices: &[usize]) -> Result<usize>;
    /// Refuse a value that this control cannot take, before anything is written.
    fn prepare(&self, index: usize, value: &str) -> Result<()>;
    /// Replace the text of a control. `before_write` must come directly before the change; it returns the seconds
    /// that are left, for a platform that can limit a write.
    fn write(&self, index: usize, value: &str, before_write: &dyn Fn() -> Result<f64>) -> Result<()>;
    fn read(&self, index: usize) -> Result<Zeroizing<String>>;

    /// Refuse when a control or the focus is not as it was.
    fn check(&self, indices: &[usize], facts: &[Facts], focus: usize) -> Result<()> {
        for (index, facts) in indices.iter().zip(facts) {
            require(self.describe(*index)? == *facts)?;
        }
        require(self.focus(indices)? == focus)
    }
}

pub type FieldSessions = Vec<Box<dyn FieldSession>>;

/// Lists the usable windows of a process.
pub type Scan = Box<dyn Fn(u32) -> Result<FieldSessions> + Send + Sync>;

pub fn supported() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos", windows))
}

pub fn available_modes() -> &'static [&'static str] {
    if supported() { &MODES } else { &[] }
}

fn platform_scan() -> Scan {
    #[cfg(target_os = "linux")]
    return Box::new(crate::linux_fields::scan);
    #[cfg(not(target_os = "linux"))]
    return Box::new(|_| Err(UNAVAILABLE));
}

/// True for a value that a text field can take. Invisible characters are refused, except the line breaks of a
/// field with several lines and the joiners that names in some scripts need.
fn valid_text(value: &str, multiline: bool, identity: bool) -> bool {
    let allowed =
        |c| !is_other(c) || multiline && c == '\n' || identity && matches!(c, '\u{200c}' | '\u{200d}');
    value.chars().count() <= MAX_TEXT && value.chars().all(allowed)
}

/// A pinned control, or the two of a login. It is used once; dropping it closes its session.
pub struct NativePin {
    session: Box<dyn FieldSession>,
    pub mode: &'static str,
    /// The kind of value that this pin takes: `password` for every part of a login, else the mode.
    pub kind: &'static str,
    indices: Vec<usize>,
    facts: Vec<Facts>,
    focus: usize,
    pub origin: Origin,
    pub field: Option<String>,
    pub expires: f64,
}

struct View {
    expires: f64,
    session: Box<dyn FieldSession>,
    focused: usize,
}

#[derive(Default)]
struct State {
    views: HashMap<String, View>,
    pins: HashMap<String, NativePin>,
}

impl State {
    fn used(&self) -> usize {
        self.views.len() + self.pins.len()
    }
}

/// The card and identity fields that a pin can name.
#[derive(Debug, Clone, Copy)]
pub struct FillFields {
    pub card: &'static [&'static str],
    pub identity: &'static [&'static str],
}

/// The listed windows and armed pins of native applications.
pub struct NativeFields {
    scan: Scan,
    clock: Clock,
    fields: FillFields,
    state: Mutex<State>,
}

impl NativeFields {
    pub fn new(clock: Clock, fields: FillFields) -> Self {
        Self::with_scan(platform_scan(), clock, fields)
    }

    pub fn with_scan(scan: Scan, clock: Clock, fields: FillFields) -> Self {
        NativeFields { scan, clock, fields, state: Mutex::default() }
    }

    pub fn capabilities(&self) -> Value {
        let mut value = json!({});
        if cfg!(target_os = "macos") {
            value["native_field_accessibility_granted"] = json!(false);
        }
        value["native_field_protocol"] = json!(PROTOCOL);
        value["native_field_supported"] = json!(supported());
        value["native_field_windows_uia"] = json!(cfg!(windows));
        value["native_field_delivery"] = json!(DELIVERY);
        value["native_field_read_delivery"] = json!(READ_DELIVERY);
        value["native_field_modes"] = json!(available_modes());
        value
    }

    /// Close every view and pin whose time is over.
    pub fn prune(&self) {
        let now = self.clock.now();
        let mut state = self.state.lock();
        let views: Vec<_> = state.views.extract_if(|_, view| view.expires <= now).collect();
        let pins: Vec<_> = state.pins.extract_if(|_, pin| pin.expires <= now).collect();
        // Closing a session talks to its application, so it happens without the lock.
        drop(state);
        drop((views, pins));
    }

    /// Close every view and pin.
    pub fn close(&self) {
        let state = std::mem::take(&mut *self.state.lock());
        drop(state);
    }

    /// List the text controls of a process: no names, labels, titles or values.
    pub fn discover(&self, request: &Object) -> Result<Value> {
        let pid = request.get("pid").and_then(Value::as_u64).and_then(|pid| u32::try_from(pid).ok());
        let pid = pid.filter(|pid| *pid > 0).ok_or(UNAVAILABLE)?;
        require(has_only(request, &["action", "native_protocol", "pid"]) && protocol(request))?;
        self.prune();
        let sessions = (self.scan)(pid)?;
        let count = sessions.len();
        require((1..=MAX_WINDOWS).contains(&count) && self.state.lock().used() + count <= MAX_PINS)?;
        // Only this request holds these sessions. The application answers without the lock, so a slow one cannot
        // delay other pins or fills.
        let mut found = Vec::with_capacity(count);
        for session in sessions {
            require((1..=MAX_CONTROLS).contains(&session.count()))?;
            let all: Vec<usize> = (0..session.count()).collect();
            let focused = session.focus(&all)?;
            let mut controls = Vec::with_capacity(all.len());
            for index in all {
                let facts = session.describe(index)?;
                controls.push(json!({"control": index, "password": facts.masked, "readonly": facts.readonly,
                                     "focused": index == focused}));
            }
            found.push((session, focused, controls));
        }
        let mut windows = Vec::with_capacity(count);
        let mut state = self.state.lock();
        if state.used() + count > MAX_PINS {
            drop(state);
            return Err(UNAVAILABLE);
        }
        for (session, focused, controls) in found {
            let token = random::hex(32);
            windows.push(json!({"window": token, "controls": controls}));
            state.views.insert(token, View { expires: self.clock.now() + TTL, session, focused });
        }
        Ok(json!({"ok": true, "pid": pid, "windows": windows, "expires_in": TTL as i64}))
    }

    /// Arm a pin on a listed window. The window's listing is spent, also when the request is refused.
    pub fn pin(&self, request: &Object) -> Result<Value> {
        self.prune();
        let token = request.get("window").and_then(Value::as_str).ok_or(UNAVAILABLE)?;
        let view = self.state.lock().views.remove(token).ok_or(UNAVAILABLE)?;
        let mode = request.get("mode").and_then(Value::as_str);
        let mode = available_modes().iter().find(|known| Some(**known) == mode).ok_or(UNAVAILABLE)?;
        let mut keys = vec!["action", "native_protocol", "window", "control", "mode", "service_url"];
        match *mode {
            "login" => keys.push("username_control"),
            "card" | "identity" => keys.push("field"),
            _ => {}
        }
        require(has_only(request, &keys) && protocol(request) && view.expires > self.clock.now())?;
        let url = request["service_url"].as_str().ok_or(UNAVAILABLE)?;
        let origin = https_origin(url).map_err(|_| UNAVAILABLE)?;

        let session = view.session;
        let control = |key: &str| {
            let index = request[key].as_u64().and_then(|index| usize::try_from(index).ok());
            index.filter(|index| *index < session.count()).ok_or(UNAVAILABLE)
        };
        let target = control("control")?;
        let indices =
            if *mode == "login" { vec![control("username_control")?, target] } else { vec![target] };
        // The user or agent chose the first field by its focus when the window was listed.
        require(indices[0] == view.focused && (indices.len() == 1 || indices[0] != indices[1]))?;
        let field = match *mode {
            "code" => Some("one-time-code"),
            "card" | "identity" => {
                let known = if *mode == "card" { self.fields.card } else { self.fields.identity };
                let field = request["field"].as_str().filter(|field| known.contains(field));
                Some(field.ok_or(UNAVAILABLE)?)
            }
            _ => None,
        };
        let facts = indices.iter().map(|index| session.describe(*index)).collect::<Result<Vec<_>>>()?;
        for (place, facts) in facts.iter().enumerate() {
            let password = *mode == "password" || *mode == "login" && place == 1;
            // A masked field takes a password only, except that applications also mask card details.
            require(match *mode {
                "read" => facts.readonly && !facts.masked,
                "card" => !facts.readonly,
                _ => !facts.readonly && facts.masked == password,
            })?;
        }
        let focus = session.focus(&indices)?;
        require(focus == target)?;
        let kind = if matches!(*mode, "username" | "password" | "login") { "password" } else { mode };
        let field = field.map(str::to_owned);
        let expires = self.clock.now() + TTL;
        let pin = NativePin { session, mode, kind, indices, facts, focus, origin, field, expires };
        self.check(&pin, &|| true, expires)?;
        let mut state = self.state.lock();
        if state.used() >= MAX_PINS {
            drop(state);
            return Err(UNAVAILABLE);
        }
        let target = random::hex(32);
        state.pins.insert(target.clone(), pin);
        Ok(json!({"ok": true, "target": target, "expires_in": TTL as i64, "target_delivery": DELIVERY}))
    }

    /// Take a pin. `None` means that the token is not of a native field. A pin of another kind is spent and
    /// refused.
    pub fn take(&self, token: &str, kind: Option<&str>) -> Result<Option<NativePin>> {
        self.prune();
        let Some(pin) = self.state.lock().pins.remove(token) else { return Ok(None) };
        require(kind.is_none_or(|kind| kind == pin.kind) && pin.expires > self.clock.now())?;
        Ok(Some(pin))
    }

    /// The seconds that are left for a pin.
    fn left(&self, pin: &NativePin, deadline: f64) -> f64 {
        pin.expires.min(deadline) - self.clock.now()
    }

    /// Check a pin, and the time and the caller both before and after the application answers.
    fn check(&self, pin: &NativePin, ready: &dyn Fn() -> bool, deadline: f64) -> Result<()> {
        require(self.left(pin, deadline) > 0.0 && ready())?;
        pin.session.check(&pin.indices, &pin.facts, pin.focus)?;
        require(self.left(pin, deadline) > 0.0 && ready())
    }

    fn write(
        &self,
        pin: &NativePin,
        values: &[&str],
        ready: &dyn Fn() -> bool,
        deadline: f64,
    ) -> std::result::Result<(), DeliveryError> {
        let started = Cell::new(false);
        let run = || -> Result<()> {
            require(values.len() == pin.indices.len())?;
            let identity = pin.kind == "identity";
            let address = identity && pin.field.as_deref() == Some("street-address");
            for (value, facts) in values.iter().zip(&pin.facts) {
                require(valid_text(value, address && facts.multiline, identity))?;
            }
            self.check(pin, ready, deadline)?;
            // Both fields of a login must be able to take their value before either is changed.
            for (index, value) in pin.indices.iter().zip(values) {
                pin.session.prepare(*index, value)?;
            }
            let before_write = || {
                self.check(pin, ready, deadline)?;
                started.set(true);
                Ok(self.left(pin, deadline))
            };
            for (index, value) in pin.indices.iter().zip(values) {
                pin.session.write(*index, value, &before_write)?;
                self.check(pin, ready, deadline)?;
            }
            Ok(())
        };
        run().map_err(|_| DeliveryError { started: started.get() })
    }

    /// Fill a username, a password, both, or a one-time code (as the username) of an entry with these origins.
    #[allow(clippy::too_many_arguments)]
    pub fn deliver_password(
        &self,
        pin: &NativePin,
        mode: &str,
        username: &str,
        password: &str,
        origins: &[Origin],
        ready: &dyn Fn() -> bool,
        deadline: f64,
    ) -> std::result::Result<(), DeliveryError> {
        if pin.mode != mode || !origins.contains(&pin.origin) {
            return Err(DeliveryError { started: false });
        }
        let values: &[&str] = match mode {
            "login" => &[username, password],
            "password" => &[password],
            _ => &[username],
        };
        self.write(pin, values, ready, deadline)
    }

    /// Fill one card detail, address detail or one-time code, and return the answer for the client.
    pub fn fill(
        &self,
        pin: &NativePin,
        value: &str,
        field: &str,
        ready: &dyn Fn() -> bool,
        deadline: Option<f64>,
        notify_page: bool,
    ) -> Value {
        let named = pin.field.as_deref() == Some(field);
        if notify_page && pin.kind == "identity" && named {
            return json!({"ok": false, "delivery": "not-started", "error": NOTIFY_PAGE_REFUSED});
        }
        let result = if matches!(pin.kind, "card" | "identity" | "code") && named && !notify_page {
            let deadline = deadline.unwrap_or_else(|| self.clock.now() + FILL_TIME);
            self.write(pin, &[value], ready, deadline)
        } else {
            Err(DeliveryError { started: false })
        };
        match result {
            Ok(()) => {
                let mut answer = json!({"ok": true, "filled": field});
                answer[format!("{}_delivery", pin.kind)] = json!(DELIVERY);
                answer
            }
            Err(error) => fill_failure(error.started, pin.kind),
        }
    }

    /// Read a control that shows a value and cannot be edited, such as a new key.
    pub fn read(
        &self,
        pin: &NativePin,
        origins: &[Origin],
        ready: &dyn Fn() -> bool,
        deadline: f64,
    ) -> Result<Zeroizing<String>> {
        require(pin.mode == "read" && origins.contains(&pin.origin))?;
        self.check(pin, ready, deadline)?;
        let value = pin.session.read(pin.indices[0])?;
        self.check(pin, ready, deadline)?;
        require(value.chars().count() <= MAX_TEXT)?;
        Ok(value)
    }
}

fn protocol(request: &Object) -> bool {
    request.get("native_protocol").and_then(Value::as_i64) == Some(PROTOCOL)
}

/// The answer for a fill of a card detail, an address detail or a code that did not succeed.
pub(crate) fn fill_failure(started: bool, kind: &str) -> Value {
    let (error, delivery) = if started {
        ("fill outcome uncertain; do not retry automatically", "uncertain")
    } else {
        ("fill not started: target unavailable, changed or unsupported; pin again", "not-started")
    };
    json!({"ok": false, "delivery": delivery, "error": format!("{kind} {error}")})
}

#[cfg(test)]
mod tests;
