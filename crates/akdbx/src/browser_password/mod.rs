//! Password delivery to retained elements of a Chromium page, never with keyboard input.
//!
//! The browser's debugging port is a privileged local interface. The operator selects the profile, or a root of
//! agent desktop slots, when the broker starts; a request names at most a slot, never a path. A hostile system
//! and other local debugging clients are outside this boundary. Frames and controls that are not supported
//! refuse. A child frame needs the same-site proof of `password_frames`.

pub mod cdp;
pub mod endpoint;
#[cfg(all(test, unix))]
pub(crate) mod fake;
pub mod pins;
#[cfg(all(test, unix))]
mod tests;

use crate::browser_slots::{self, BrowserSlots, PinError};
use crate::clock::Clock;
use crate::field_rules::FIELD_RULES;
use crate::json::{self, Object, Value, json};
use crate::password_frames::{self, Guard, Route};
use crate::reasons;
use crate::site_url::{self, Origin};
use crate::target_error::{DeliveryError, TargetError};
use cdp::{Cdp, PASSWORD_LIMITS, Result};
use endpoint::{Connector, LiveBrowser, Profile, endpoint};
use pins::{Pins, Place, TTL};
use regex::Regex;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use zeroize::Zeroizing;

pub const DELIVERY: &str = "chromium-password-dom-v1";
pub const PROTOCOL: i64 = 1;
pub const CAPTURE_PROTOCOL: i64 = 1;
/// Read pins read a text, or decode a QR code (`read_kind: "qr"`).
pub const READ_KINDS: [&str; 2] = ["text", "qr"];
/// The QR pin decodes in the page's process, so it takes longer than another call.
const QR_PIN_TIMEOUT: Duration = Duration::from_secs(8);
pub const MAX_READ_SELECTOR: usize = 512;
const MAX_TEXT: usize = 4096;

/// The selectors of read pins: type, `#id`, `.class` and `:nth-of-type(n)`/`:nth-child(n)`, joined by descendant
/// or child combinators. An attribute selector or another pseudo-class could test the secret (for example
/// `input[value^="a"]`), and the pin's success would then tell about it.
pub static READ_SELECTOR: LazyLock<String> = LazyLock::new(|| {
    let suffix = r"(?:[#.][A-Za-z_-][A-Za-z0-9_-]*|:nth-(?:of-type|child)\([1-9][0-9]{0,3}\))";
    let compound = format!(r"(?:(?:[A-Za-z][A-Za-z0-9-]*|\*){suffix}*|{suffix}+)");
    format!("{compound}(?:(?:[ ]*>[ ]*|[ ]+){compound})*")
});

/// The rule for a code field, as a script expression.
pub const TOTP_FIELD: &str = include_str!("../../assets/page_scripts/totp_field.js");
/// The boxes of a code that a page takes one digit at a time, in reading order, or null, as a script expression.
///
/// The element must be the first box. The nearest ancestor with 6 or 8 single-character inputs is the group, and a page
/// may nest them ("123-456" in two halves). Each box must pass the rule for a code field and be visible and editable.
/// The boxes must stand in one row in document order, so that the digits show in the order of the code.
const TOTP_BOXES: &str = include_str!("../../assets/page_scripts/totp_boxes.js");
/// The fill pin. Each script runs in a new isolated world, and keeps the real elements, setters, getters and
/// document: the fill never finds a replacement by its selector.
pub static CAPTURE: LazyLock<String> = LazyLock::new(|| {
    include_str!("../../assets/page_scripts/password_pin.js")
        .replace("__TOTP_FIELD__", TOTP_FIELD)
        .replace("__TOTP_BOXES__", TOTP_BOXES)
        .replace("__FIELD_RULES__", &FIELD_RULES)
});
/// The read pin. The value stays in the page's process until the broker's own read; the pin's answer never has it.
pub const READ_CAPTURE: &str = include_str!("../../assets/page_scripts/read_pin.js");
pub const QR_CAPTURE: &str = include_str!("../../assets/page_scripts/qr_pin.js");
/// Focus and visibility of the top document; null when it is not the pinned page any more.
pub const FOCUS_STATE: &str = include_str!("../../assets/page_scripts/focus_state.js");
pub const READ: &str = include_str!("../../assets/page_scripts/read.js");
pub const FILL: &str = include_str!("../../assets/page_scripts/password_fill.js");
const ACCEPTS_TOTP: &str = include_str!("../../assets/page_scripts/accepts_totp.js");
const RENDERER_TIME: &str = include_str!("../../assets/page_scripts/renderer_time.js");
const DISPOSE: &str = include_str!("../../assets/page_scripts/dispose.js");
/// The QR decoder as an expression for its decode function; it defines no global.
const QR_DECODER: &str = concat!(
    "(function() { const module = {exports: {}}; const exports = module.exports; const define = undefined;\n",
    include_str!("../../assets/import_assets/jsQR.js"),
    "\nreturn module.exports; })()"
);

const REFUSED: TargetError = TargetError::Unavailable;
const PAGE_CHANGED: TargetError = TargetError::Refused("page-changed");
const FRAME_CHANGED: TargetError = TargetError::Refused("frame-changed");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Username,
    Password,
    Login,
    Totp,
    Read,
}

impl Mode {
    pub fn parse(name: &str) -> Option<Mode> {
        [Mode::Username, Mode::Password, Mode::Login, Mode::Totp, Mode::Read]
            .into_iter()
            .find(|mode| mode.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            Mode::Username => "username",
            Mode::Password => "password",
            Mode::Login => "login",
            Mode::Totp => "totp",
            Mode::Read => "read",
        }
    }
}

/// A checked pin request.
struct PinRequest {
    page: String,
    frame: String,
    top_url: String,
    selector: String,
    username_selector: Option<String>,
    mode: Mode,
    purpose: Option<String>,
    allow_autocomplete_off: bool,
    frame_origin: Option<Origin>,
    qr: bool,
    explain: bool,
}

fn is_version(request: &Object, key: &str, version: i64) -> bool {
    request.get(key).and_then(Value::as_i64) == Some(version)
}

/// A field of 1 to `limit` characters.
fn bounded(request: &Object, key: &str, limit: usize) -> Result<String> {
    let text = cdp::text(request, key)?;
    if text.is_empty() || text.chars().count() > limit { Err(REFUSED) } else { Ok(text.to_owned()) }
}

fn https_origin(url: &str) -> Result<Origin> {
    site_url::https_origin(url).map_err(|_| REFUSED)
}

impl PinRequest {
    fn parse(request: &Object) -> Result<PinRequest> {
        let mode = request.get("mode").and_then(Value::as_str).and_then(Mode::parse).ok_or(REFUSED)?;
        let mut required =
            vec!["action", "password_protocol", "page_id", "frame_id", "top_url", "selector", "mode"];
        // Any other field refuses.
        let mut optional = vec!["frame_protocol", "frame_origin"];
        match mode {
            Mode::Login => required.push("username_selector"),
            // A fill pin never has the capture protocol.
            Mode::Read => required.push("capture_protocol"),
            Mode::Password => optional.push("password_purpose"),
            Mode::Username | Mode::Totp => {}
        }
        // A read pin's own checks read its value, so it has nothing to explain.
        optional.push(if mode == Mode::Read { "read_kind" } else { "explain" });
        if request.contains_key("password_purpose") {
            optional.push("allow_autocomplete_off");
        }
        let has = |key: &str| request.contains_key(key);
        let only_true = |key: &str| request.get(key).is_none_or(|value| *value == true);
        let purpose = request.get("password_purpose").map(|purpose| purpose.as_str().unwrap_or_default());
        if !required.iter().all(|key| has(key))
            || !request.keys().all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str()))
            || !is_version(request, "password_protocol", PROTOCOL)
            || mode == Mode::Read && !is_version(request, "capture_protocol", CAPTURE_PROTOCOL)
            // Only an explicit QR read: a text read has no kind, so an older broker refuses the field.
            || request.get("read_kind").is_some_and(|kind| kind != "qr")
            || !only_true("explain")
            || !only_true("allow_autocomplete_off")
            || purpose.is_some_and(|purpose| !["current-password", "new-password"].contains(&purpose))
            || has("frame_protocol") != has("frame_origin")
            || has("frame_protocol") && !is_version(request, "frame_protocol", password_frames::PROTOCOL)
        {
            return Err(REFUSED);
        }
        let frame_origin = match request.get("frame_origin") {
            Some(origin) => {
                Some(site_url::canonical_origin(origin.as_str().ok_or(REFUSED)?).map_err(|_| REFUSED)?)
            }
            None => None,
        };
        let parsed = PinRequest {
            page: bounded(request, "page_id", MAX_TEXT)?,
            frame: bounded(request, "frame_id", MAX_TEXT)?,
            top_url: bounded(request, "top_url", MAX_TEXT)?,
            selector: bounded(request, "selector", MAX_TEXT)?,
            username_selector: match mode {
                Mode::Login => Some(bounded(request, "username_selector", MAX_TEXT)?),
                _ => None,
            },
            mode,
            purpose: purpose.map(str::to_owned),
            allow_autocomplete_off: has("allow_autocomplete_off"),
            frame_origin,
            qr: has("read_kind"),
            explain: has("explain"),
        };
        https_origin(&parsed.top_url)?;
        if mode == Mode::Read && !valid_read_selector(&parsed.selector) {
            return Err(REFUSED);
        }
        Ok(parsed)
    }
}

/// True for a selector that cannot test the secret.
pub fn valid_read_selector(selector: &str) -> bool {
    static WHOLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(&format!(r"\A(?:{})\z", *READ_SELECTOR)).expect("a fixed pattern"));
    selector.len() <= MAX_READ_SELECTOR && WHOLE.is_match(selector)
}

/// The verified route of a pin in a child frame.
struct Child {
    top_url: String,
    origin: Origin,
    route: Route,
}

/// One retained field, with the browser connection that holds it. Dropping it removes its listeners from the
/// page and closes the connection.
pub struct PasswordPin {
    connection: Box<dyn Cdp>,
    session: String,
    object: String,
    page: String,
    frame: String,
    url: String,
    mode: Mode,
    child: Option<Child>,
    guards: Vec<Guard>,
    slot: Option<String>,
    qr: bool,
}

impl PasswordPin {
    /// The exact URL of the document that holds the field.
    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The agent desktop slot whose Chrome holds this pin.
    pub fn slot(&self) -> Option<&str> {
        self.slot.as_deref()
    }

    /// One of `READ_KINDS`; only a read pin decodes a QR code.
    pub fn read_kind(&self) -> &'static str {
        READ_KINDS[usize::from(self.qr)]
    }
}

impl std::fmt::Debug for PasswordPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordPin")
            .field("mode", &self.mode)
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

impl Drop for PasswordPin {
    fn drop(&mut self) {
        let limit = Duration::from_millis(200);
        password_frames::release_guards(&mut *self.connection, &self.guards);
        let dispose = json!({"objectId": self.object, "functionDeclaration": DISPOSE});
        let session = Some(self.session.as_str());
        if self.connection.call_within("Runtime.callFunctionOn", dispose, session, limit).is_ok() {
            let release = json!({"objectId": self.object});
            let _ = self.connection.call_within("Runtime.releaseObject", release, session, limit);
        }
    }
}

/// A field that the pin script accepted, or the reasons that an explain request found.
enum Captured {
    Field(Box<PasswordPin>),
    Reasons(Vec<Value>),
}

/// The password route of one browser, or of the browsers below a slot root.
pub struct BrowserPasswords {
    pub profile: Option<Profile>,
    pub slots: Option<BrowserSlots>,
    clock: Clock,
    connector: Connector,
    pins: Pins<PasswordPin>,
}

impl BrowserPasswords {
    pub fn new(profile: Option<Profile>, slots: Option<BrowserSlots>, clock: Clock) -> Self {
        let connector: Connector = Box::new(|profile| endpoint::open(profile, endpoint, PASSWORD_LIMITS));
        Self::with_connector(profile, slots, clock, connector)
    }

    pub fn with_connector(
        profile: Option<Profile>,
        slots: Option<BrowserSlots>,
        clock: Clock,
        connector: Connector,
    ) -> Self {
        let pins = Pins::new(clock.clone());
        BrowserPasswords { profile, slots, clock, connector, pins }
    }

    pub fn configured(&self) -> bool {
        self.profile.is_some() || self.slots.is_some()
    }

    /// End the pins whose time is over.
    pub fn prune(&self) {
        self.pins.prune();
    }

    pub fn clear(&self) {
        self.pins.clear();
    }

    /// End every pin and refuse new ones.
    pub fn close(&self) {
        self.pins.close();
    }

    /// Take one pin for its only use.
    pub fn consume(&self, token: &str) -> Result<PasswordPin> {
        self.pins.consume(token)
    }

    /// Pin the field of a request, or with `explain` list why a pin would refuse.
    ///
    /// `passed` is the browser connection that came with the request to a broker in its own account.
    pub fn pin(
        &self,
        request: &Object,
        passed: Option<Arc<dyn LiveBrowser>>,
    ) -> std::result::Result<Value, PinError> {
        self.prune();
        let selected = browser_slots::select(request, self.profile.as_ref(), self.slots.as_ref(), passed)?;
        let request = PinRequest::parse(&selected.request)?;
        let place = self.pins.reserve()?;
        let connection = (self.connector)(selected.profile.as_ref().ok_or(REFUSED)?)?;
        let mut noted = Vec::new();
        match self.capture(connection, &request, selected.slot, &mut noted) {
            Ok(Captured::Field(pin)) => Ok(self.keep(&place, *pin)?),
            Ok(Captured::Reasons(found)) => {
                Ok(reasons::explained(noted.into_iter().chain(found.iter().filter_map(Value::as_str))))
            }
            // The other checks cannot run after this one.
            Err(TargetError::Refused(reason)) if request.explain => {
                noted.push(reason);
                Ok(reasons::explained(noted))
            }
            Err(error) => Err(error.into()),
        }
    }

    fn keep(&self, place: &Place<'_, PasswordPin>, pin: PasswordPin) -> Result<Value> {
        let token = place.keep(self.clock.now() + TTL, pin)?;
        Ok(json!({"ok": true, "target": token, "expires_in": TTL as i64, "target_delivery": DELIVERY}))
    }

    /// Run the pin script. The browser's work happens here, without any lock.
    fn capture(
        &self,
        mut connection: Box<dyn Cdp>,
        request: &PinRequest,
        slot: Option<String>,
        noted: &mut Vec<&'static str>,
    ) -> Result<Captured> {
        // A failure must remove the owner listeners that exist by then.
        let mut guards = Vec::new();
        let found = capture_field(&mut *connection, request, &mut guards, noted);
        let field = match found {
            Ok(Ok(field)) => field,
            other => {
                password_frames::release_guards(&mut *connection, &guards);
                return other.map(|found| Captured::Reasons(found.err().unwrap_or_default()));
            }
        };
        let mut pin = PasswordPin {
            connection,
            session: field.session,
            object: field.object,
            page: field.page,
            frame: field.frame,
            url: field.url,
            mode: request.mode,
            child: field.child,
            guards,
            slot,
            qr: request.qr,
        };
        if !pin.route_holds()? {
            return Err(REFUSED);
        }
        Ok(Captured::Field(Box::new(pin)))
    }

    /// The frames of one exact top-level page, without a pin or a value.
    ///
    /// Without a page ID, exactly one page must have the exact top URL.
    pub fn frames(
        &self,
        request: &Object,
        passed: Option<Arc<dyn LiveBrowser>>,
    ) -> std::result::Result<Value, PinError> {
        let selected = browser_slots::select(request, self.profile.as_ref(), self.slots.as_ref(), passed)?;
        let request = &selected.request;
        let required = ["action", "password_protocol", "frame_protocol", "top_url"];
        let known = |key: &String| key == "page_id" || required.contains(&key.as_str());
        if !required.iter().all(|key| request.contains_key(*key))
            || !request.keys().all(known)
            || !is_version(request, "password_protocol", PROTOCOL)
            || !is_version(request, "frame_protocol", password_frames::PROTOCOL)
        {
            return Err(REFUSED.into());
        }
        let top_url = bounded(request, "top_url", MAX_TEXT)?;
        let page =
            if request.contains_key("page_id") { Some(bounded(request, "page_id", 128)?) } else { None };
        https_origin(&top_url)?;
        let _place = self.pins.reserve()?;
        let mut connection = (self.connector)(selected.profile.as_ref().ok_or(REFUSED)?)?;
        // A named reason belongs to a pin only.
        list(&mut *connection, page.as_deref(), &top_url).map_err(|_| REFUSED.into())
    }

    /// Check the page, the frame route and the origin again, and return the page's own deadline.
    fn recheck(
        &self,
        pin: &mut PasswordPin,
        origins: &[Origin],
        ready: &dyn Fn() -> bool,
        start_deadline: f64,
    ) -> Result<f64> {
        // The field document's origin must be one of the login's exact origins: no suffix, site or port rule.
        if !origins.contains(&https_origin(&pin.url)?) {
            return Err(REFUSED);
        }
        let page = cdp::target_info(&mut *pin.connection, &pin.page)?;
        let page_url = cdp::text(&page, "url")?;
        match &pin.child {
            None => {
                let frame = cdp::main_frame(&mut *pin.connection, &pin.session)?;
                if page_url != pin.url
                    || password_frames::document_url(&frame)? != pin.url
                    || cdp::text(&frame, "id")? != pin.frame
                    || !ready()
                {
                    return Err(REFUSED);
                }
            }
            Some(child) => {
                if page_url != child.top_url || !ready() || !pin.route_holds()? {
                    return Err(REFUSED);
                }
            }
        }
        // Read the page's clock before the secret goes. This older sample plus the time that is left gives an
        // early deadline, also when the next call waits in the page's queue.
        let sample = cdp::call_on(&mut *pin.connection, &pin.object, RENDERER_TIME, vec![], &pin.session)?;
        let time = cdp::value(&sample).and_then(Value::as_f64).ok_or(REFUSED)?;
        let left = (start_deadline - self.clock.now()).min(TTL);
        if left <= 0.0 || !ready() {
            return Err(REFUSED);
        }
        Ok(time + left * 1000.0)
    }

    /// The checked value of a read pin. The caller never sends it to a client.
    ///
    /// `origins` are the login's exact origins, and `ready` says whether the request can still run.
    pub fn read(
        &self,
        pin: &mut PasswordPin,
        origins: &[Origin],
        ready: &dyn Fn() -> bool,
        start_deadline: f64,
    ) -> Result<Zeroizing<String>> {
        if pin.mode != Mode::Read {
            return Err(REFUSED);
        }
        let deadline = self.recheck(pin, origins, ready, start_deadline)?;
        let mut result =
            cdp::call_on(&mut *pin.connection, &pin.object, READ, vec![json!(deadline)], &pin.session)?;
        let threw = result.contains_key("exceptionDetails");
        match result.get_mut("result").and_then(|result| result.get_mut("value")).map(Value::take) {
            Some(Value::String(value)) if !threw => Ok(Zeroizing::new(value)),
            _ => Err(REFUSED),
        }
    }

    /// Write a login into the pinned fields. The error says whether the page may have got it; nothing tries again.
    #[allow(clippy::too_many_arguments)]
    pub fn deliver(
        &self,
        pin: &mut PasswordPin,
        mode: Mode,
        username: &str,
        password: &str,
        origins: &[Origin],
        ready: &dyn Fn() -> bool,
        start_deadline: f64,
    ) -> std::result::Result<(), DeliveryError> {
        let deadline = self
            .prepare(pin, mode, username, password, origins, ready, start_deadline)
            .map_err(|_| DeliveryError { started: false })?;
        let arguments = vec![json!(mode.name()), json!(username), json!(password), json!(deadline)];
        let uncertain = DeliveryError { started: true };
        let result = cdp::call_on(&mut *pin.connection, &pin.object, FILL, arguments, &pin.session)
            .map_err(|_| uncertain)?;
        if result.contains_key("exceptionDetails") || !result.get("result").is_some_and(Value::is_object) {
            return Err(uncertain);
        }
        // The script answers anything else before it writes.
        if cdp::value(&result) == Some(&json!(true)) { Ok(()) } else { Err(DeliveryError { started: false }) }
    }

    /// Every check before the page gets a value.
    #[allow(clippy::too_many_arguments)]
    fn prepare(
        &self,
        pin: &mut PasswordPin,
        mode: Mode,
        username: &str,
        password: &str,
        origins: &[Origin],
        ready: &dyn Fn() -> bool,
        start_deadline: f64,
    ) -> Result<f64> {
        let code = matches!(password.len(), 6 | 8) && password.bytes().all(|c| c.is_ascii_digit());
        if mode != pin.mode || mode == Mode::Read || mode == Mode::Totp && (!username.is_empty() || !code) {
            return Err(REFUSED);
        }
        let deadline = self.recheck(pin, origins, ready, start_deadline)?;
        if mode == Mode::Totp {
            let digits = vec![json!(password.len())];
            let accepts =
                cdp::call_on(&mut *pin.connection, &pin.object, ACCEPTS_TOTP, digits, &pin.session)?;
            if cdp::value(&accepts) != Some(&json!(true)) || !ready() {
                return Err(REFUSED);
            }
        }
        Ok(deadline)
    }
}

impl PasswordPin {
    /// True while the frame route and its owners are the ones of the pin.
    fn route_holds(&mut self) -> Result<bool> {
        let Some(child) = &self.child else { return Ok(true) };
        let connection = &mut *self.connection;
        password_frames::verify(connection, &child.route, &child.top_url, &child.origin, &self.guards)
    }
}

/// A field that the pin script retained.
struct Field {
    session: String,
    object: String,
    page: String,
    frame: String,
    url: String,
    child: Option<Child>,
}

/// Find the document and run the pin script in it: the retained field, or with `explain` the reasons.
fn capture_field(
    connection: &mut dyn Cdp,
    request: &PinRequest,
    guards: &mut Vec<Guard>,
    noted: &mut Vec<&'static str>,
) -> Result<std::result::Result<Field, Vec<Value>>> {
    let page = cdp::target_info(connection, &request.page)?;
    if cdp::text(&page, "type")? != "page" {
        return Err(REFUSED);
    }
    if cdp::text(&page, "url")? != request.top_url {
        return Err(PAGE_CHANGED);
    }
    let session = cdp::attach(connection, &request.page)?;
    if has_focus(connection, &session, &request.top_url) == Some(false) {
        if !request.explain {
            return Err(TargetError::PAGE_FOCUS);
        }
        // The checks of the field do not need the focus.
        noted.push("page-focus");
    }
    let (frame, url, session, child) = match &request.frame_origin {
        None => {
            let frame = cdp::main_frame(connection, &session)?;
            // A child frame needs the explicit frame route.
            if cdp::text(&frame, "id")? != request.frame
                || password_frames::document_url(&frame)? != request.top_url
            {
                return Err(FRAME_CHANGED);
            }
            (request.frame.clone(), request.top_url.clone(), session, None)
        }
        Some(origin) => {
            let route = password_frames::resolve(
                connection,
                &session,
                &request.page,
                &request.top_url,
                &request.frame,
                origin,
            )?;
            password_frames::owner_guards(connection, &route.path, true, guards)?;
            let field = route.field()?;
            let url = password_frames::document_url(&field.frame)?;
            let session = field.session.clone();
            let child = Child { top_url: request.top_url.clone(), origin: origin.clone(), route };
            (request.frame.clone(), url, session, Some(child))
        }
    };
    let context = cdp::isolated_world(connection, &frame, "akdbx-password-v1", &session)?;
    let result = connection.call_within(
        "Runtime.evaluate",
        pin_script(request, &url, context),
        Some(&session),
        if request.qr { QR_PIN_TIMEOUT } else { connection.timeout() },
    )?;
    if let Some(details) = result.get("exceptionDetails") {
        // A pin script throws only a code of its own table; anything else stays generic.
        let thrown = details.get("exception").and_then(|exception| exception.get("value"));
        return Err(thrown.and_then(reasons::code).map_or(REFUSED, TargetError::Refused));
    }
    if request.explain {
        let found = cdp::value(&result).and_then(|value| value.get("explain")).and_then(Value::as_array);
        return Ok(Err(found.ok_or(REFUSED)?.clone()));
    }
    let object = cdp::object_id(&result).filter(|_| result["result"]["type"] == "object").ok_or(REFUSED)?;
    let page = cdp::text(&page, "targetId")?.to_owned();
    Ok(Ok(Field { session, object: object.to_owned(), page, frame, url, child }))
}

/// The call of the pin script for a request.
fn pin_script(request: &PinRequest, url: &str, context: i64) -> Value {
    let origin = request.frame_origin.as_ref().map(Origin::to_string);
    let mut evaluation = json!({"contextId": context});
    let (script, values) = if request.mode == Mode::Read {
        let script = if request.qr { QR_CAPTURE } else { READ_CAPTURE };
        (script, vec![json!(request.selector), json!(url), json!(origin)])
    } else {
        let values = vec![
            json!(request.selector),
            json!(request.username_selector),
            json!(request.mode.name()),
            json!(url),
            json!(request.purpose),
            json!(request.allow_autocomplete_off),
            json!(origin),
            json!(request.explain),
        ];
        (CAPTURE.as_str(), values)
    };
    let mut arguments: Vec<String> = values.iter().map(json::spaced).collect();
    if request.explain {
        evaluation["returnByValue"] = json!(true);
    }
    if request.qr {
        // The decoder goes to the pin's own isolated world with the call, and the pin waits for its drawing.
        arguments.insert(0, QR_DECODER.to_owned());
        evaluation["awaitPromise"] = json!(true);
    }
    evaluation["expression"] = json!(format!("{script}({})", arguments.join(",")));
    evaluation
}

/// Whether the page's top document has the focus and shows, before any frame or selector.
///
/// The top document has the focus while the focus is anywhere in the page, also in a child frame, so this tells
/// nothing about the target. `None` when the check could not run: the pin's own checks then refuse. Its limits
/// are short, because a page that does not answer must not use up the time of the request.
fn has_focus(connection: &mut dyn Cdp, session: &str, top_url: &str) -> Option<bool> {
    let limit = Duration::from_secs(1);
    let session = Some(session);
    let tree = connection.call_within("Page.getFrameTree", json!({}), session, limit).ok()?;
    let top = tree.get("frameTree")?.get("frame")?.get("id")?.clone();
    let world = json!({"frameId": top, "worldName": "akdbx-focus-v1"});
    let world = connection.call_within("Page.createIsolatedWorld", world, session, limit).ok()?;
    let expression = format!("{FOCUS_STATE}({})", json::spaced(&json!(top_url)));
    let evaluation = json!({"contextId": world.get("executionContextId")?, "expression": expression,
                            "returnByValue": true});
    let result = connection.call_within("Runtime.evaluate", evaluation, session, limit).ok()?;
    cdp::value(&result)?.as_bool()
}

fn list(connection: &mut dyn Cdp, page: Option<&str>, top_url: &str) -> Result<Value> {
    let is_page =
        |info: &Object| info.get("type") == Some(&json!("page")) && info.get("url") == Some(&json!(top_url));
    let info = match page {
        Some(page) => cdp::target_info(connection, page)?,
        None => {
            let mut pages: Vec<Object> = cdp::targets(connection)?.into_iter().filter(is_page).collect();
            let info = pages.pop().ok_or(REFUSED)?;
            // With several pages the caller must name one.
            if !pages.is_empty() {
                return Err(REFUSED);
            }
            info
        }
    };
    if !is_page(&info) {
        return Err(REFUSED);
    }
    let page = cdp::text(&info, "targetId")?;
    let session = cdp::attach(connection, page)?;
    password_frames::listing(connection, &session, page, top_url)
}
