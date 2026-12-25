//! Delivery of card details, identity details and codes to retained elements of a page.
//!
//! This transport has no keyboard and no clipboard. Every page script runs in an isolated world that the page's
//! scripts cannot reach. The pin keeps the actual element, and the last checks and the write run in one task of
//! the page. A pin is in the top page's own origin, or for a card also in another origin of the merchant's site
//! or in a listed or approved payment processor (`card_processor`).

mod endpoint;
#[cfg(all(test, unix))]
mod tests;

pub use endpoint::{CARD_LIMITS, browser_endpoint, connect, parse_port_file};

use crate::browser_password::cdp::{self, Cdp, Result};
use crate::browser_password::endpoint::{Connector, Profile};
use crate::browser_password::pins::{Pins, TTL};
use crate::browser_slots::{self, BrowserSlots, PinError};
use crate::card_hit_test;
use crate::card_processor::{
    self, CheckoutKind, FramePin, FrameTarget, Held, PIN_SCRIPT, PinOptions, TabFrames, secure_url,
};
use crate::clock::Clock;
use crate::field_rules::{CARD_FIELDS, DIAGNOSE};
use crate::field_targets::{Approved, FieldPin, FieldTargets, Fill, PinContext};
use crate::json::{Object, Value, json};
use crate::page_shape::ShapeSource;
use crate::reasons;
use crate::target_error::{DeliveryError, TargetError};
use std::fmt;
use std::marker::PhantomData;

pub const DELIVERY: &str = "cdp-card-element-v1";
pub const CARD_PURPOSE_PROTOCOL: i64 = 1;
/// Write a value with the pin object. The answer is `filled`, `refused` before any change, or `uncertain`. A choice
/// in a custom dropdown takes several tasks and gives a promise.
pub const FILL: &str = "function(value, maxAgeMs, notify) { return this.fill(value, maxAgeMs, notify); }";

const REFUSED: TargetError = TargetError::Unavailable;
const MAX_TEXT: usize = 4096;
/// The time to start a fill without a deadline, in seconds.
const FILL_TIME: f64 = 4.0;

// ----- the answers

/// The answer for a pin or a fill that did not succeed. After `started`, the page may have the value.
pub fn failure(started: bool, kind: &str) -> Value {
    let (error, delivery) = if started {
        ("fill outcome uncertain; do not retry automatically", "uncertain")
    } else {
        ("fill not started: target unavailable, changed or unsupported; pin again", "not-started")
    };
    json!({"ok": false, "delivery": delivery, "error": format!("{kind} {error}")})
}

/// The answer for a refused pin: its named reason when it has one.
pub fn pin_failure(error: TargetError, kind: CheckoutKind) -> Value {
    match error.reason() {
        Some(reason) => reasons::refusal(reason, &format!("{} fill", kind.name())),
        None => failure(false, kind.name()),
    }
}

// ----- the kinds of fields

/// What differs between the pins of cards, identities and codes.
pub trait FieldKind: Send + Sync + 'static {
    const KIND: CheckoutKind;
    const DELIVERY: &'static str;

    fn takes(field: &str) -> bool;

    /// The pin script for a field in the top page's own origin, and its arguments after the four texts.
    fn script(request: &PinRequest) -> (&'static str, Vec<Value>);

    fn capabilities(configured: bool) -> Object;
}

/// The details of a payment card.
#[derive(Debug)]
pub struct CardFields;

impl FieldKind for CardFields {
    const KIND: CheckoutKind = CheckoutKind::Card;
    const DELIVERY: &'static str = DELIVERY;

    fn takes(field: &str) -> bool {
        CARD_FIELDS.contains(&field)
    }

    fn script(request: &PinRequest) -> (&'static str, Vec<Value>) {
        let arguments = match &request.purpose {
            Some(purpose) => {
                vec![json!(false), json!(false), json!(purpose), json!(request.allow_autocomplete_off)]
            }
            None => Vec::new(),
        };
        (&PIN_SCRIPT, arguments)
    }

    fn capabilities(configured: bool) -> Object {
        Object::from_iter([
            ("cards_supported".to_owned(), json!(true)),
            ("card_protocol".to_owned(), json!(1)),
            ("card_delivery".to_owned(), json!(DELIVERY)),
            ("card_browser_configured".to_owned(), json!(configured)),
            ("card_frame_protocol".to_owned(), json!(card_processor::PROTOCOL)),
            ("card_frame_rule".to_owned(), json!(card_processor::RULE)),
            ("card_processor_origins".to_owned(), json!(*card_processor::PROCESSOR_ORIGINS)),
            ("card_field_purpose_protocol".to_owned(), json!(CARD_PURPOSE_PROTOCOL)),
        ])
    }
}

// ----- the request

/// A checked pin request.
#[derive(Debug)]
pub struct PinRequest {
    kind: CheckoutKind,
    target: FrameTarget,
    address_processor: bool,
    /// The purpose that the agent named after it looked at the page. It is the pinned detail itself.
    pub purpose: Option<String>,
    pub allow_autocomplete_off: bool,
    /// The box of a split phone number: its place from 0, and the number of boxes.
    pub digit: Option<(i64, i64)>,
}

/// The purpose that a request names. Every identity detail except `tel-national` takes one, and every card
/// detail; codes take none.
fn field_purpose(kind: CheckoutKind, request: &Object) -> Result<Option<String>> {
    let (purpose, off) = (request.get("field_purpose"), request.get("allow_autocomplete_off"));
    if purpose.is_none() && off.is_none() {
        return Ok(None);
    }
    let named = purpose.and_then(Value::as_str).ok_or(REFUSED)?;
    let takes = match kind {
        CheckoutKind::Card => CARD_FIELDS.contains(&named),
        CheckoutKind::Identity => named != "tel-national",
        CheckoutKind::Code => false,
    };
    let same = request.get("field").and_then(Value::as_str) == Some(named);
    if takes && same && off.is_none_or(|off| *off == true) {
        Ok(Some(named.to_owned()))
    } else {
        Err(REFUSED)
    }
}

impl PinRequest {
    fn parse<K: FieldKind>(request: &Object) -> Result<PinRequest> {
        let kind = K::KIND;
        let protocol = format!("{}_protocol", kind.name());
        let required =
            ["action", &protocol, "page_id", "frame_id", "top_url", "frame_url", "selector", "field"];
        let mut optional = card_processor::checkout_keys(kind.name(), request)?;
        let purpose = field_purpose(kind, request)?;
        optional.extend(["field_purpose", "allow_autocomplete_off"]);
        let digit = match kind {
            CheckoutKind::Identity => card_processor::digit_spec(request)?,
            _ => None,
        };
        if digit.is_some() {
            optional.extend(["phone_digit", "of_last"]);
        }
        let known = |key: &String| required.contains(&key.as_str()) || optional.contains(&key.as_str());
        if !required.iter().all(|key| request.contains_key(*key))
            || !request.keys().all(known)
            || request[&protocol].as_i64() != Some(1)
        {
            return Err(REFUSED);
        }
        let bounded = |key: &str| match cdp::text(request, key)? {
            text if text.is_empty() || text.chars().count() > MAX_TEXT => Err(REFUSED),
            text => Ok(text.to_owned()),
        };
        // `secure_url` refuses an address that is no text, like an empty one.
        let url = |key: &str| request[key].as_str().unwrap_or_default().to_owned();
        let target = FrameTarget {
            page_id: bounded("page_id")?,
            frame_id: bounded("frame_id")?,
            top_url: url("top_url"),
            frame_url: url("frame_url"),
            frame_url_sha256: request.get("frame_url_sha256").and_then(Value::as_str).map(str::to_owned),
            selector: bounded("selector")?,
            field: cdp::text(request, "field")?.to_owned(),
        };
        if !K::takes(&target.field) {
            return Err(REFUSED);
        }
        Ok(PinRequest {
            kind,
            target,
            address_processor: request.contains_key("address_processor"),
            purpose,
            allow_autocomplete_off: request.contains_key("allow_autocomplete_off"),
            digit,
        })
    }

    /// The field is in a document of another origin. A frame that this kind of field may not be in refuses.
    fn is_cross_origin(&self, approved: Approved<'_>) -> Result<bool> {
        secure_url(&self.target.top_url)?;
        secure_url(&self.target.frame_url)?;
        let relation = self.relation(approved);
        match card_processor::relation_reason(self.kind, relation) {
            Some(reason) => Err(TargetError::Refused(reason)),
            None => Ok(relation.is_some_and(card_processor::Relation::is_cross_origin)),
        }
    }

    fn relation(&self, approved: Approved<'_>) -> Option<card_processor::Relation> {
        let FrameTarget { top_url, frame_url, .. } = &self.target;
        card_processor::checkout_relation(self.kind, self.address_processor, top_url, frame_url, &approved())
    }

    /// Why the pin script refused, from the shared field rules on the same page. It runs before any entry is read.
    fn named_refusal(
        &self,
        cdp: &mut dyn Cdp,
        session: &str,
        context: i64,
        cross_origin: bool,
    ) -> Option<&'static str> {
        let digit = self.digit.map_or(json!(false), |(index, count)| json!({"index": index, "count": count}));
        let arguments = [
            json!(self.target.selector),
            json!(self.kind.name()),
            json!(self.target.field),
            json!(self.target.frame_url),
            json!(self.target.top_url),
            json!(cross_origin),
            json!(self.purpose.is_some()),
            json!(self.allow_autocomplete_off),
            digit,
        ];
        let evaluation = json!({"expression": cdp::invocation(&DIAGNOSE, &arguments), "contextId": context,
                                "silent": true, "returnByValue": true, "timeout": 1000});
        let result = cdp.call("Runtime.evaluate", evaluation, Some(session)).ok()?;
        cdp::value(&result)?.as_array()?.iter().find_map(reasons::code)
    }
}

// ----- the pins

/// Where the retained field is.
enum Place {
    /// In a document of the top page's own origin.
    Page { session: String, object: String, input_node: i64, context: i64, created: f64 },
    /// In a frame of another origin, with a guard on the merchant's side.
    Frame(FramePin),
}

/// One retained field, with the browser connection that holds it. Dropping it closes the connection.
pub struct BrowserPin {
    connection: Box<dyn Cdp>,
    request: PinRequest,
    place: Place,
    expires: f64,
    slot: Option<String>,
}

impl BrowserPin {
    /// The agent desktop slot whose Chrome holds this pin.
    pub fn slot(&self) -> Option<&str> {
        self.slot.as_deref()
    }

    /// The session and object of the pin, and the time of its start.
    fn retained(&self) -> (&str, &str, f64) {
        match &self.place {
            Place::Page { session, object, created, .. } => (session, object, *created),
            Place::Frame(pin) => (&pin.session, &pin.object, pin.created),
        }
    }

    /// The document of the pin is still the one of the request. A frame of another origin has this check in
    /// `is_exposed`.
    fn has_document(&mut self) -> Result<()> {
        match &self.place {
            Place::Page { session, .. } => check_frames(&mut *self.connection, session, &self.request.target),
            Place::Frame(_) => Ok(()),
        }
    }

    /// The field still shows and takes a click.
    fn is_exposed(&mut self) -> Result<bool> {
        let (cdp, target) = (&mut *self.connection, &self.request.target);
        match &self.place {
            Place::Page { session, object, input_node, context, .. } => {
                let frame = &target.frame_id;
                let point =
                    card_hit_test::input_point(cdp, session, object, *input_node, frame, Some(*context))?;
                Ok(point.is_some())
            }
            Place::Frame(pin) => Ok(card_processor::check(cdp, pin, target)? == Held::Yes),
        }
    }
}

impl FieldPin for BrowserPin {
    fn field(&self) -> &str {
        &self.request.target.field
    }

    fn digit_boxes(&self) -> Option<i64> {
        self.request.digit.map(|(_, count)| count)
    }
}

impl fmt::Debug for BrowserPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserPin")
            .field("kind", &self.request.kind)
            .field("field", &self.field())
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

/// The tab must show the exact page, and the frame the exact address.
fn check_frames(cdp: &mut dyn Cdp, session: &str, target: &FrameTarget) -> Result<()> {
    let changed = TargetError::Refused("frame-changed");
    let frames = TabFrames::read(cdp, session)?;
    frames.check_top(&target.top_url)?;
    let frame = frames.find(&target.frame_id).ok_or(changed)?;
    if card_processor::document_url(frame)? == target.frame_url { Ok(()) } else { Err(changed) }
}

/// The browser pins of one kind of field: one browser, or the browsers below a slot root.
pub struct BrowserFields<K> {
    pub profile: Option<Profile>,
    pub slots: Option<BrowserSlots>,
    clock: Clock,
    connector: Connector,
    pins: Pins<BrowserPin>,
    kind: PhantomData<K>,
}

pub type BrowserCards = BrowserFields<CardFields>;

impl<K: FieldKind> BrowserFields<K> {
    pub fn new(profile: Option<Profile>, slots: Option<BrowserSlots>, clock: Clock) -> Self {
        Self::with_connector(profile, slots, clock, Box::new(connect))
    }

    pub fn with_connector(
        profile: Option<Profile>,
        slots: Option<BrowserSlots>,
        clock: Clock,
        connector: Connector,
    ) -> Self {
        let pins = Pins::new(clock.clone());
        BrowserFields { profile, slots, clock, connector, pins, kind: PhantomData }
    }

    pub fn configured(&self) -> bool {
        self.profile.is_some() || self.slots.is_some()
    }

    /// The number of pins that wait for their fill.
    pub fn pinned(&self) -> usize {
        self.pins.len()
    }

    /// The same browser for a snapshot of a page.
    pub fn shape_source<'a>(&'a self, approved: Approved<'a>) -> ShapeSource<'a> {
        ShapeSource {
            profile: self.profile.as_ref(),
            slots: self.slots.as_ref(),
            connector: &self.connector,
            approved,
        }
    }

    fn receipt(&self) -> (String, Value) {
        (format!("{}_delivery", K::KIND.name()), json!(K::DELIVERY))
    }

    /// Find the field and retain it. No lock is held while the browser works.
    fn retain(&self, cdp: &mut dyn Cdp, request: &mut PinRequest, cross_origin: bool) -> Result<Place> {
        let info = cdp::target_info(cdp, &request.target.page_id)?;
        if cdp::text(&info, "type")? != "page" {
            return Err(REFUSED);
        }
        if cdp::text(&info, "url")? != request.target.top_url {
            return Err(TargetError::Refused("page-changed"));
        }
        let session = cdp::attach(cdp, &request.target.page_id)?;
        card_processor::resolve_frame(cdp, &session, &mut request.target)?;
        if !cross_origin {
            return self.retain_in_page(cdp, session, request);
        }
        let options = PinOptions {
            identity: request.kind == CheckoutKind::Identity,
            purpose: request.purpose.clone(),
            allow_autocomplete_off: request.allow_autocomplete_off,
        };
        let diagnose = |cdp: &mut dyn Cdp, session: &str, context: i64| {
            request.named_refusal(cdp, session, context, true)
        };
        let (target, script) = (&request.target, &*PIN_SCRIPT);
        card_processor::pin(cdp, &session, target, script, &options, &self.clock, Some(&diagnose))
            .map(Place::Frame)
    }

    fn retain_in_page(&self, cdp: &mut dyn Cdp, session: String, request: &PinRequest) -> Result<Place> {
        let target = &request.target;
        check_frames(cdp, &session, target)?;
        let world = format!("akdbx-{}-v1", K::KIND.name());
        let context = cdp::isolated_world(cdp, &target.frame_id, &world, &session)?;
        let (script, extra) = K::script(request);
        let mut arguments =
            vec![json!(target.selector), json!(target.field), json!(target.frame_url), json!(target.top_url)];
        arguments.extend(extra);
        let evaluation = json!({"expression": cdp::invocation(script, &arguments), "contextId": context,
                                "silent": true, "timeout": 1000});
        let result = cdp.call("Runtime.evaluate", evaluation, Some(&session))?;
        // The script's own clock for this pin starts before the reply, so this time is never too early.
        let created = self.clock.now();
        let refused = result.get("result").is_some_and(|object| object["subtype"] == "null");
        if refused && !result.contains_key("exceptionDetails") {
            return Err(TargetError::named(request.named_refusal(cdp, &session, context, false)));
        }
        let object = cdp::object_id(&result).ok_or(REFUSED)?.to_owned();
        let input_node = card_hit_test::retained_node(cdp, &session, &object)?;
        let frame = &target.frame_id;
        if card_hit_test::input_point(cdp, &session, &object, input_node, frame, Some(context))?.is_none() {
            // Only a closed shadow root that draws the field has a name here.
            let shadow = card_hit_test::closed_root(cdp, &session, &object)? == Some(true);
            return Err(if shadow { TargetError::Refused("field-shadow") } else { REFUSED });
        }
        Ok(Place::Page { session, object, input_node, context, created })
    }

    /// Check the pin again and write the value. The error says whether the page may have it.
    fn write(&self, pin: &mut BrowserPin, fill: &Fill<'_>) -> std::result::Result<(), DeliveryError> {
        const NOT_STARTED: DeliveryError = DeliveryError { started: false };
        const UNCERTAIN: DeliveryError = DeliveryError { started: true };

        let expires = pin.expires;
        let in_time = || (fill.ready)() && expires > self.clock.now();
        if fill.field != pin.field() || !in_time() {
            return Err(NOT_STARTED);
        }
        // The user may have removed the processor from the list since the pin.
        if matches!(pin.place, Place::Frame(_))
            && !pin.request.relation(fill.approved).is_some_and(card_processor::Relation::is_cross_origin)
        {
            return Err(NOT_STARTED);
        }
        let holds = pin.has_document().and_then(|()| pin.is_exposed());
        if holds != Ok(true) || !in_time() {
            return Err(NOT_STARTED);
        }
        let deadline = fill.deadline.unwrap_or_else(|| self.clock.now() + FILL_TIME);
        let (session, object, created) = pin.retained();
        let max_age = ((deadline - created) * 1000.0).clamp(0.0, TTL * 1000.0);
        let arguments = json!([{"value": fill.value}, {"value": max_age}, {"value": fill.notify_page}]);
        let call = json!({"objectId": object, "functionDeclaration": FILL, "arguments": arguments,
                          "returnByValue": true, "awaitPromise": true, "silent": true});
        let session = session.to_owned();
        // Without an answer, the field can have changed already.
        let result =
            pin.connection.call("Runtime.callFunctionOn", call, Some(&session)).map_err(|_| UNCERTAIN)?;
        match cdp::value(&result).and_then(Value::as_str) {
            Some("filled") if pin.is_exposed() == Ok(true) => Ok(()),
            Some("refused") => Err(NOT_STARTED),
            _ => Err(UNCERTAIN),
        }
    }
}

impl<K: FieldKind> FieldTargets for BrowserFields<K> {
    type Pin = BrowserPin;

    fn kind(&self) -> CheckoutKind {
        K::KIND
    }

    fn capabilities(&self) -> Object {
        K::capabilities(self.configured())
    }

    fn pin(&self, request: &Object, context: PinContext<'_>) -> std::result::Result<Value, PinError> {
        let selected =
            browser_slots::select(request, self.profile.as_ref(), self.slots.as_ref(), context.passed)?;
        let mut request = PinRequest::parse::<K>(&selected.request)?;
        self.prune();
        let profile = selected.profile.ok_or(REFUSED)?;
        let place = self.pins.reserve()?;
        let cross_origin = request.is_cross_origin(context.approved)?;
        let mut connection = (self.connector)(&profile)?;
        let found = self.retain(&mut *connection, &mut request, cross_origin)?;
        let field = request.target.field.clone();
        let mut pin = BrowserPin { connection, request, place: found, expires: 0.0, slot: selected.slot };
        pin.expires = pin.retained().2 + TTL;
        if self.clock.now() >= pin.expires {
            return Err(REFUSED.into());
        }
        let token = place.keep(pin.expires, pin)?;
        let mut answer = json!({"ok": true, "target": token, "expires_in": TTL as i64, "field": field});
        let (key, delivery) = self.receipt();
        answer[key] = delivery;
        Ok(answer)
    }

    fn take(&self, token: &str) -> Result<BrowserPin> {
        self.pins.consume(token)
    }

    fn fill(&self, mut pin: BrowserPin, fill: &Fill<'_>) -> Value {
        match self.write(&mut pin, fill) {
            Ok(()) => {
                let mut answer = json!({"ok": true, "filled": fill.field});
                let (key, delivery) = self.receipt();
                answer[key] = delivery;
                answer
            }
            Err(error) => failure(error.started, K::KIND.name()),
        }
    }

    fn prune(&self) {
        self.pins.prune();
    }

    fn is_holding(&self) -> bool {
        !self.pins.is_empty()
    }

    fn clear(&self) {
        self.pins.clear();
    }

    fn close(&self) {
        self.pins.close();
    }
}

impl<K: FieldKind> fmt::Debug for BrowserFields<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserFields")
            .field("kind", &K::KIND)
            .field("profile", &self.profile)
            .field("pins", &self.pins.len())
            .finish_non_exhaustive()
    }
}
