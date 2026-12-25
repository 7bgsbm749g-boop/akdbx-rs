//! Elements that the extension retains for one fill or one read.

use super::channel::Channel;
use super::facts::{
    Chain, Place, address_route, card_route, document_id, document_origin, facts, identity_route, is_pin_id,
    login_origin, owner_on_site, route_reason, secure, text,
};
use super::hub::ExtensionHub;
use super::refusals::{ExtensionError, REFUSED, Result, extension_reason, require};
use super::versions::{
    BDAY, CARD_FRAME, CARD_PURPOSE, CHECKOUT_FRAME, CODE, EXPLAIN, FIELD_PURPOSE, NAMECHEAP, NAMECHEAP_IP,
    PHONE_DIGIT, TEL_NATIONAL, TOTP, Version,
};
use super::{CAPTURE_PROTOCOL, DELIVERY, MAX_PINS, TTL, qr_version};
use crate::browser_code;
use crate::browser_password::valid_read_selector;
use crate::card_processor::{self, CheckoutKind, checkout_keys, digit_spec, secure_url};
use crate::field_rules::{BDAY_FIELDS, CARD_FIELDS, IDENTITY_FIELDS};
use crate::json::{Object, SecretObject, Value, has_only, json, refused};
use crate::namecheap;
use crate::page_url::LIMIT;
use crate::password_frames;
use crate::random;
use crate::reasons;
use crate::site_url::{Origin, canonical_origin};
use crate::target_error::TargetError;
use std::fmt;
use std::sync::Arc;

const NATIONAL: &str = "tel-national";
const EXPLAIN_UNSUPPORTED: &str = "--explain on the extension route needs fill extension 0.28.0 or newer; update \
                                   the extension, or use --route cdp";

/// What a pin is for. A pin of one kind never serves another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinKind {
    Password,
    Read,
    Checkout(CheckoutKind),
    Passkey,
}

impl PinKind {
    pub fn name(self) -> &'static str {
        match self {
            PinKind::Password => "password",
            PinKind::Read => "read",
            PinKind::Checkout(kind) => kind.name(),
            PinKind::Passkey => "passkey",
        }
    }

    /// The kinds whose refusal the extension names with the codes of the debugging route.
    fn is_checkout(self) -> bool {
        matches!(self, PinKind::Checkout(_))
    }

    /// The kinds whose fields can be in a frame that another element of the merchant's page owns.
    fn may_have_owner(self) -> bool {
        matches!(self, PinKind::Checkout(CheckoutKind::Card | CheckoutKind::Identity))
    }
}

/// An element that the browser holds. The end of this value tells the browser to let it go.
struct Held {
    channel: Arc<Channel>,
    tab_id: i64,
    document_id: String,
    pin_id: String,
    chain: Value,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.channel.notify(
            "release",
            json!({"tab_id": self.tab_id, "document_id": self.document_id, "pin_id": self.pin_id,
                   "chain": self.chain}),
        );
    }
}

/// One element for one use. It ends when it is dropped.
pub struct ExtensionPin {
    held: Held,
    pub kind: PinKind,
    /// The mode of a password, read or passkey pin, or the detail that the field takes.
    pub mode: String,
    pub top_url: String,
    chain: Chain,
    pub created: f64,
    pub expires: f64,
    pub(super) spec: Value,
}

impl fmt::Debug for ExtensionPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtensionPin")
            .field("kind", &self.kind)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl ExtensionPin {
    pub(crate) fn channel(&self) -> &Arc<Channel> {
        &self.held.channel
    }

    pub(crate) fn tab_id(&self) -> i64 {
        self.held.tab_id
    }

    pub(crate) fn document_id(&self) -> &str {
        &self.held.document_id
    }

    pub(crate) fn pin_id(&self) -> &str {
        &self.held.pin_id
    }

    pub(crate) fn chain(&self) -> &Chain {
        &self.chain
    }

    /// The address of the field's document.
    pub fn frame_url(&self) -> &str {
        &self.chain.field().url
    }

    /// For read pins: `text`, or `qr` for a decoded QR code.
    pub fn read_kind(&self) -> &str {
        self.spec["read_kind"].as_str().unwrap_or("text")
    }

    /// The number of boxes when the field is one box of a split phone number.
    pub fn digit_boxes(&self) -> Option<i64> {
        self.spec["of_last"].as_i64()
    }

    pub(super) fn is_address_processor(&self) -> bool {
        self.spec["address_processor"] == true
    }
}

/// The lowest version of the extension that knows a pin request.
#[derive(Clone, Copy)]
pub(crate) enum Needs {
    Any,
    Version(Version),
    /// The version differs between the browsers.
    Qr,
}

impl Needs {
    fn met_by(self, channel: &Channel) -> bool {
        match self {
            Needs::Any => true,
            Needs::Version(version) => channel.supports(version),
            Needs::Qr => qr_version(channel.browser).is_some_and(|version| channel.supports(version)),
        }
    }

    fn at_least(self, version: Version) -> Needs {
        match self {
            Needs::Version(known) if known > version => self,
            _ => Needs::Version(version),
        }
    }
}

/// One request to retain an element.
pub(crate) struct PinCall<'a> {
    pub kind: PinKind,
    pub mode: &'a str,
    pub spec: Value,
    pub frame_url: Option<&'a str>,
    /// The pin needs the version that reads secrets and holds the owners of child frames. An older one would pin a
    /// login of a child frame without the owner check.
    pub hardened: bool,
    pub needs: Needs,
    /// The seconds that the browser has for its answer.
    pub timeout: f64,
    pub ttl: f64,
}

impl ExtensionHub {
    /// Ask the browser to retain one element. The pin is not in the table yet.
    pub(crate) fn arm(&self, request: &Object, call: PinCall) -> Result<ExtensionPin> {
        let PinCall { kind, mode, spec, frame_url, hardened, needs, timeout, ttl } = call;
        self.prune();
        let (channel, tab_id) = self.one_channel(request)?;
        let document = document_id(request.get("frame_id")).ok_or(ExtensionError::Reason("frame-id"))?;
        let top_url = text(request.get("top_url"), LIMIT).ok_or(ExtensionError::Reason("frame-id"))?;
        if hardened && !channel.supports_capture() || !needs.met_by(&channel) {
            return Err(ExtensionError::Reason("old-extension"));
        }
        {
            let state = self.state.lock();
            if state.closed || state.pins.len() >= MAX_PINS {
                return Err(ExtensionError::Reason("pins-full"));
            }
        }
        let payload = json!({"tab_id": tab_id, "document_id": document, "top_url": top_url, "frame_url": frame_url,
                             "kind": kind.name(), "spec": spec});
        let result = channel.checked_call("pin", timeout, payload)?;
        let failed = result.get("ok") == Some(&Value::Bool(false));
        if failed && has_only(&result, &["ok", "reason"]) {
            return Err(refusal(kind, &result["reason"]));
        }
        let created = self.clock.now();
        // From here an error lets the element go when the browser named one.
        let held = result.get("pin_id").and_then(Value::as_str).filter(|id| is_pin_id(id)).map(|id| Held {
            channel,
            tab_id,
            document_id: document.to_owned(),
            pin_id: id.to_owned(),
            chain: result.get("chain").cloned().unwrap_or(Value::Null),
        });
        if failed && result.len() == 1 {
            // An older extension, or a kind that gives no reason.
            return Err(ExtensionError::Reason("refused"));
        }
        // The owner of a card frame, as the extension's probe found it.
        let owned = kind.may_have_owner() && has_only(&result, &["ok", "pin_id", "chain", "owner_origin"]);
        let known = owned || has_only(&result, &["ok", "pin_id", "chain"]);
        let held = held.filter(|_| known && result["ok"] == true).ok_or(ExtensionError::Reason("reply"))?;
        let place = Place {
            tab_id: Some(&json!(tab_id)),
            document_id: request.get("frame_id"),
            top_url: request.get("top_url"),
            chain: result.get("chain"),
        };
        let discover = frame_url.is_none() && kind.may_have_owner() && spec["address_processor"] != true;
        let chain = facts(&place, discover).map_err(|_| ExtensionError::Reason("reply-chain"))?.chain;
        if frame_url.is_some_and(|url| chain.field().url != url) {
            return Err(if kind.is_checkout() { ExtensionError::Page("frame-changed") } else { REFUSED });
        }
        if owned {
            let owner = result["owner_origin"].as_str().unwrap_or_default();
            if chain.depth() < 2 || !owner_on_site(owner, &chain.field().url) {
                return Err(ExtensionError::Page("frame-owner"));
            }
        }
        Ok(ExtensionPin {
            held,
            kind,
            mode: mode.to_owned(),
            top_url: top_url.to_owned(),
            chain,
            created,
            expires: created + ttl,
            spec,
        })
    }

    /// The one browser and tab that a request names.
    fn one_channel(&self, request: &Object) -> Result<(Arc<Channel>, i64)> {
        let (mut channels, tab_id) = self.channels_for(request)?;
        match (channels.pop(), channels.is_empty(), tab_id) {
            (Some(channel), true, Some(tab_id)) => Ok((channel, tab_id)),
            _ => Err(ExtensionError::Reason("no-browser")),
        }
    }

    /// Put a pin in the table and return its token. A pin that finds no room ends.
    pub(crate) fn publish(&self, pin: ExtensionPin) -> Result<String> {
        let mut state = self.state.lock();
        if state.closed || state.pins.len() >= MAX_PINS {
            drop(state);
            return Err(REFUSED);
        }
        let token = random::hex(32);
        state.pins.insert(token.clone(), pin);
        Ok(token)
    }

    /// Take a pin of this kind for its only use. `None` for a token that is not of this route.
    ///
    /// A token for another kind is used up and refused: a wrong command never leaves it usable.
    pub fn take(&self, token: &str, kind: PinKind) -> std::result::Result<Option<ExtensionPin>, TargetError> {
        let pin = self.state.lock().pins.shift_remove(token);
        match pin {
            Some(pin) if pin.kind != kind => Err(TargetError::Unavailable),
            pin => Ok(pin),
        }
    }

    /// Take the passkey pin that this connection holds under the browser's own number, with its token.
    pub(crate) fn take_passkey(&self, channel: &Channel, pin_id: &str) -> Option<(String, ExtensionPin)> {
        let mut state = self.state.lock();
        let place = state.pins.values().position(|pin| {
            pin.kind == PinKind::Passkey && pin.pin_id() == pin_id && pin.channel().id == channel.id
        })?;
        state.pins.shift_remove_index(place)
    }

    pub(crate) fn has_pin(&self, token: &str) -> bool {
        self.state.lock().pins.contains_key(token)
    }

    pub(crate) fn has_pins(&self) -> bool {
        !self.state.lock().pins.is_empty()
    }

    /// End the pins whose time is over.
    pub fn prune(&self) {
        let now = self.clock.now();
        let expired: Vec<_> = self.state.lock().pins.extract_if(.., |_, pin| pin.expires <= now).collect();
        drop(expired);
    }

    // ----- passwords and reads -----

    /// Pin the fields of a login, or with `explain` only run the checks.
    pub fn pin_password(&self, request: &Object) -> Result<Value> {
        let mode = request.get("mode").and_then(Value::as_str).ok_or(REFUSED)?;
        let mut keys =
            vec!["action", "password_protocol", "page_id", "frame_id", "top_url", "selector", "mode"];
        keys.push("route");
        for key in ["password_purpose", "allow_autocomplete_off", "frame_protocol", "frame_origin", "explain"]
        {
            if request.contains_key(key) {
                keys.push(key);
            }
        }
        if mode == "login" {
            keys.push("username_selector");
        }
        let purpose = request.get("password_purpose");
        let allow_off = request.get("allow_autocomplete_off");
        let frame_protocol = request.get("frame_protocol");
        require(
            has_only(request, &keys)
                && on_extension(request, "password_protocol")
                && ["username", "password", "login", "totp"].contains(&mode)
                && purpose.is_none_or(|purpose| {
                    mode == "password" && (purpose == "current-password" || purpose == "new-password")
                })
                && allow_off.is_none_or(|allow| *allow == true && mode == "password" && purpose.is_some())
                && request.get("explain").is_none_or(|explain| *explain == true)
                && frame_protocol.is_some() == request.contains_key("frame_origin")
                && frame_protocol.is_none_or(|protocol| protocol.as_i64() == Some(password_frames::PROTOCOL)),
        )?;
        let selector = text(request.get("selector"), LIMIT).ok_or(REFUSED)?;
        let username_selector = match request.get("username_selector") {
            None => None,
            selector => Some(text(selector, LIMIT).ok_or(REFUSED)?),
        };
        top_origin(request)?;
        let frame_origin = match request.get("frame_origin") {
            None => None,
            Some(origin) => {
                let origin = origin.as_str().and_then(|origin| canonical_origin(origin).ok());
                Some(origin.ok_or(REFUSED)?)
            }
        };
        let spec = json!({
            "selector": selector, "username_selector": username_selector, "mode": mode,
            "password_purpose": purpose, "allow_autocomplete_off": allow_off.is_some(),
            "frame_origin": frame_origin.as_ref().map(Origin::to_string),
        });
        if request.contains_key("explain") {
            return self.explain(request, spec, frame_origin.as_ref());
        }
        let needs = if mode == "totp" { Needs::Version(TOTP) } else { Needs::Any };
        self.pin_in_frame(PinKind::Password, mode, request, spec, frame_origin.as_ref(), needs)
    }

    /// Run the checks of a password pin in the browser and name every failed one. Nothing is armed.
    fn explain(&self, request: &Object, spec: Value, frame_origin: Option<&Origin>) -> Result<Value> {
        self.prune();
        let (channel, tab_id) = self.one_channel(request)?;
        let document = document_id(request.get("frame_id")).ok_or(ExtensionError::Reason("frame-id"))?;
        if !channel.supports(EXPLAIN) {
            return Ok(refused(EXPLAIN_UNSUPPORTED));
        }
        let payload = json!({"tab_id": tab_id, "document_id": document, "top_url": request["top_url"],
                             "kind": "password", "spec": spec});
        let result = channel.checked_call("explain", 8.0, payload)?;
        let reply = ExtensionError::Reason("reply");
        if !has_only(&result, &["ok", "reasons", "chain"]) || result["ok"] != true {
            return Err(reply);
        }
        let found = result["reasons"].as_array().filter(|found| found.len() <= reasons::REASONS.len());
        let found: Option<Vec<_>> = found.and_then(|found| found.iter().map(reasons::code).collect());
        let found = found.ok_or(reply)?;
        let place = Place {
            tab_id: Some(&json!(tab_id)),
            document_id: request.get("frame_id"),
            top_url: request.get("top_url"),
            chain: result.get("chain"),
        };
        let chain = facts(&place, false).map_err(|_| ExtensionError::Reason("reply-chain"))?.chain;
        // The frame policy of the pin, with the reasons of the debugging route.
        let extra = match frame_origin {
            None => (chain.depth() != 1).then_some("frame-changed"),
            Some(_) if chain.depth() < 2 => return Err(REFUSED),
            Some(wanted) => match login_origin(&chain) {
                Ok(origin) => (origin != *wanted).then_some("frame-changed"),
                Err(_) => Some("frame-cross-site"),
            },
        };
        Ok(reasons::explained(extra.into_iter().chain(found)))
    }

    /// Pin in the top document, or in a child frame of exactly this origin.
    fn pin_in_frame(
        &self,
        kind: PinKind,
        mode: &str,
        request: &Object,
        spec: Value,
        frame_origin: Option<&Origin>,
        needs: Needs,
    ) -> Result<Value> {
        // A pin in a child frame needs the extension that holds the frame owners.
        let hardened = kind == PinKind::Read || frame_origin.is_some();
        let call = PinCall { kind, mode, spec, frame_url: None, hardened, needs, timeout: 8.0, ttl: TTL };
        let pin = self.arm(request, call)?;
        match frame_origin {
            None => require(pin.chain.depth() == 1)?,
            Some(origin) => require(pin.chain.depth() > 1 && login_origin(&pin.chain)? == *origin)?,
        }
        require(self.clock.now() < pin.expires)?;
        let token = self.publish(pin)?;
        Ok(json!({"ok": true, "target": token, "expires_in": TTL as i64, "target_delivery": DELIVERY}))
    }

    /// Pin an element whose text a capture reads.
    ///
    /// The extension reads only in the top document. The text of a child frame would need its position checked
    /// through every parent document, which the extension cannot do for every frame. `read_kind` `qr` decodes a QR
    /// code in the pinned image, canvas or SVG.
    pub fn pin_read(&self, request: &Object) -> Result<Value> {
        let mut keys =
            vec!["action", "password_protocol", "page_id", "frame_id", "top_url", "selector", "mode"];
        keys.extend(["capture_protocol", "route"]);
        let read_kind = request.get("read_kind");
        if read_kind.is_some() {
            keys.push("read_kind");
        }
        require(
            has_only(request, &keys)
                && read_kind.is_none_or(|kind| kind == "qr")
                && on_extension(request, "password_protocol")
                && request["mode"] == "read"
                && request["capture_protocol"].as_i64() == Some(CAPTURE_PROTOCOL),
        )?;
        // No selector can ask about the content: the success of a pin must not test the secret.
        let selector = request["selector"].as_str().filter(|selector| valid_read_selector(selector));
        let selector = selector.ok_or(REFUSED)?;
        top_origin(request)?;
        let mut spec = json!({"selector": selector, "frame_origin": null});
        let mut needs = Needs::Any;
        if read_kind.is_some() {
            // The spec of a text pin stays as older extensions know it.
            spec["read_kind"] = json!("qr");
            needs = Needs::Qr;
        }
        self.pin_in_frame(PinKind::Read, "read", request, spec, None, needs)
    }

    /// Pin the API key on the API page of Namecheap.
    pub fn pin_namecheap(&self, request: &Object) -> Result<Value> {
        let spec = json!({"read_kind": "namecheap", "frame_origin": null});
        self.pin_in_frame(PinKind::Read, "read", request, spec, None, Needs::Version(NAMECHEAP))
    }

    /// The controls of the API page of Namecheap, sealed by the extension.
    pub fn namecheap_controls(&self, request: &Object) -> Result<Value> {
        let (channel, tab_id) = self.one_channel(request).map_err(|_| REFUSED)?;
        let document = document_id(request.get("frame_id")).ok_or(REFUSED)?;
        // Without an address this only explains a failed pin of the key.
        let needs = if request.contains_key("client_ip") { NAMECHEAP_IP } else { NAMECHEAP };
        require(channel.supports(needs))?;
        let facts = json!({"tab_id": tab_id, "document_id": document, "top_url": request.get("top_url"),
                           "client_ip": request.get("client_ip"), "nonce": random::hex(16)});
        let sealed = channel.seal(SecretObject::new(), &facts, "namecheap-page");
        let result = channel.checked_call("namecheap-page", 8.0, json!({"sealed": sealed}))?;
        let payload = channel.open(result.get("sealed"), "namecheap-controls");
        let mut payload = payload.filter(|payload| payload.get("facts") == Some(&facts)).ok_or(REFUSED)?;
        payload.remove("value").ok_or(ExtensionError::Failed)
    }

    // ----- cards, identities and codes -----

    /// Pin the field of a card, an identity or a verification code.
    ///
    /// `approved` are the user's own processor origins. A code pin needs the exact address of its frame.
    pub fn pin_element(&self, kind: CheckoutKind, request: &Object, approved: &[String]) -> Result<Value> {
        let ElementRequest { field, frame_url, spec, needs } = ElementRequest::parse(kind, request)?;
        let call = PinCall {
            kind: PinKind::Checkout(kind),
            mode: field,
            spec,
            frame_url,
            hardened: false,
            needs,
            timeout: 8.0,
            ttl: TTL,
        };
        let pin = self.arm(request, call)?;
        let allowed = match kind {
            CheckoutKind::Card => card_route(&pin.chain, approved),
            _ if pin.is_address_processor() => address_route(&pin.chain, approved),
            _ => identity_route(&pin.chain),
        };
        if allowed.is_err() {
            return Err(route_reason(kind, &pin.chain, approved).map_or(REFUSED, ExtensionError::Page));
        }
        // Without a frame address the broker learns only now that the frame has another origin. An older extension
        // pinned it under other rules.
        if kind == CheckoutKind::Card && secure(pin.frame_url())? != secure(&pin.chain.top().url)? {
            require(pin.channel().supports(CARD_FRAME))?;
        }
        require(self.clock.now() < pin.expires)?;
        let token = self.publish(pin)?;
        let mut answer = json!({"ok": true, "target": token, "expires_in": TTL as i64, "field": field});
        answer[format!("{}_delivery", kind.name())] = json!(DELIVERY);
        Ok(answer)
    }
}

impl namecheap::Extension for ExtensionHub {
    fn pin_namecheap(&self, request: &Object) -> std::result::Result<Value, namecheap::PinError> {
        ExtensionHub::pin_namecheap(self, request).map_err(|error| match error {
            ExtensionError::Page("page-focus") => namecheap::PinError::PageInactive,
            ExtensionError::Reason("refused") => namecheap::PinError::Refused,
            _ => namecheap::PinError::Other,
        })
    }

    fn namecheap_controls(&self, request: &Object) -> Option<Value> {
        ExtensionHub::namecheap_controls(self, request).ok()
    }
}

/// The refusal that the extension gave, reduced to a known code. It comes through the relay.
fn refusal(kind: PinKind, reason: &Value) -> ExtensionError {
    if reason == "no-focus" && matches!(kind, PinKind::Password | PinKind::Read) {
        // Only about the focus of the top document, before any selector ran.
        return ExtensionError::Page("page-focus");
    }
    if kind.is_checkout()
        && let Some(code) = reasons::code(reason)
    {
        return ExtensionError::Page(code);
    }
    ExtensionError::Reason(reason.as_str().and_then(extension_reason).unwrap_or("reply"))
}

fn on_extension(request: &Object, protocol: &str) -> bool {
    request["route"] == "extension" && request[protocol].as_i64() == Some(1)
}

fn top_origin(request: &Object) -> Result<Origin> {
    document_origin(request.get("top_url").and_then(Value::as_str).ok_or(REFUSED)?)
}

/// The purpose that the agent named for the field, and whether it allows `autocomplete=off`.
fn field_purpose(kind: CheckoutKind, request: &Object) -> Result<Option<(&str, bool)>> {
    let (purpose, allow_off) = (request.get("field_purpose"), request.get("allow_autocomplete_off"));
    if purpose.is_none() && allow_off.is_none() {
        return Ok(None);
    }
    let field = request.get("field");
    let purpose =
        purpose.and_then(Value::as_str).filter(|purpose| Some(*purpose) == field.and_then(Value::as_str));
    let purpose = purpose.ok_or(REFUSED)?;
    require(match kind {
        CheckoutKind::Identity => purpose != NATIONAL,
        CheckoutKind::Card => CARD_FIELDS.contains(&purpose),
        CheckoutKind::Code => false,
    })?;
    require(allow_off.is_none_or(|allow| *allow == true))?;
    Ok(Some((purpose, allow_off.is_some())))
}

/// A checked request for a card, identity or code pin.
struct ElementRequest<'a> {
    field: &'a str,
    frame_url: Option<&'a str>,
    spec: Value,
    needs: Needs,
}

impl<'a> ElementRequest<'a> {
    fn parse(kind: CheckoutKind, request: &'a Object) -> Result<Self> {
        let protocol = format!("{}_protocol", kind.name());
        let checkout = checkout_keys(kind.name(), request).map_err(|_| REFUSED)?;
        let purpose = field_purpose(kind, request)?;
        let digit = match kind {
            CheckoutKind::Identity => digit_spec(request).map_err(|_| REFUSED)?,
            _ => None,
        };
        let mut keys =
            vec!["action", &protocol, "page_id", "frame_id", "top_url", "selector", "field", "route"];
        for key in ["frame_url", "field_purpose", "allow_autocomplete_off"] {
            if request.contains_key(key) {
                keys.push(key);
            }
        }
        keys.extend(&checkout);
        if digit.is_some() {
            keys.extend(["phone_digit", "of_last"]);
        }
        require(has_only(request, &keys) && on_extension(request, &protocol))?;
        let field = request["field"].as_str().filter(|field| known_field(kind, field)).ok_or(REFUSED)?;
        let selector = text(request.get("selector"), LIMIT).ok_or(REFUSED)?;
        let frame_url = match request.get("frame_url") {
            None => None,
            url => Some(text(url, LIMIT).ok_or(REFUSED)?),
        };
        require(kind != CheckoutKind::Code || frame_url.is_some())?;
        let top_url = request["top_url"].as_str().ok_or(REFUSED)?;
        secure_url(top_url).map_err(|error| error.reason().map_or(REFUSED, ExtensionError::Page))?;

        let mut spec = json!({"selector": selector, "field": field});
        if let Some((purpose, allow_off)) = purpose {
            spec["field_purpose"] = json!(purpose);
            spec["allow_autocomplete_off"] = json!(allow_off);
        }
        let origin = |url| card_processor::https_origin(url, LIMIT);
        let cross = kind == CheckoutKind::Card && frame_url.is_some_and(|url| origin(url) != origin(top_url));
        // An extension that does not know a request would ignore a part of it, so it is never asked.
        let mut needs = match kind {
            CheckoutKind::Code => Needs::Version(CODE),
            _ if cross => Needs::Version(CARD_FRAME),
            _ if purpose.is_none() => Needs::Any,
            CheckoutKind::Card => Needs::Version(CARD_PURPOSE),
            CheckoutKind::Identity => Needs::Version(FIELD_PURPOSE),
        };
        if digit.is_some() {
            for key in ["phone_digit", "of_last"] {
                spec[key] = request[key].clone();
            }
            needs = Needs::Version(PHONE_DIGIT);
        }
        if !checkout.is_empty() {
            // The sealed fill has these options too, with the digest of the full address.
            for key in checkout {
                spec[key] = request[key].clone();
            }
            needs = Needs::Version(CHECKOUT_FRAME);
        }
        if kind == CheckoutKind::Identity && field == NATIONAL {
            needs = needs.at_least(TEL_NATIONAL);
        }
        if kind == CheckoutKind::Identity && BDAY_FIELDS.contains(&field) {
            needs = needs.at_least(BDAY);
        }
        Ok(ElementRequest { field, frame_url, spec, needs })
    }
}

fn known_field(kind: CheckoutKind, field: &str) -> bool {
    match kind {
        CheckoutKind::Card => CARD_FIELDS.contains(&field),
        CheckoutKind::Code => browser_code::FIELDS.contains(&field),
        // Only a pin in a page can check these last ones. The popup never offers them.
        CheckoutKind::Identity => {
            IDENTITY_FIELDS.contains(&field) || field == NATIONAL || BDAY_FIELDS.contains(&field)
        }
    }
}
