//! A sanitized structural snapshot of one pin target, for test fixtures.
//!
//! It records what the field rules and guards read about one field: its tag, an allowlist of attributes, the
//! computed styles that the guards read, its place, its ancestors, the other controls of its form, the hit test
//! at its centre, and the reasons that a pin would give. It never reads a value, and the only page text that it
//! keeps is a label attribute. Free text with an email address or a number is redacted. It returns origins and
//! never a full URL, because an address can hold a private token. A page or frame that no longer shows the
//! requested URL gives its reason and no shape. It reads no vault data and works while the vault is locked.

use crate::browser_password::cdp::{self, Cdp, Result};
use crate::browser_password::endpoint::{Connector, LiveBrowser, Profile};
use crate::browser_slots::{self, BrowserSlots, PinError};
use crate::card_hit_test;
use crate::card_processor::{self, CheckoutKind, FramePin, FrameTarget, Held, Relation, TabFrames};
use crate::field_rules::{BDAY_FIELDS, DIAGNOSE, IDENTITY_FIELDS};
use crate::json::{self, Object, Value, json};
use crate::site_url::UrlParts;
use crate::target_error::TargetError;
use icu_properties::props::GeneralCategory;
use std::sync::{Arc, LazyLock};

pub const PROTOCOL: i64 = 1;
pub const KINDS: [&str; 5] = ["username", "password", "card", "identity", "code"];
/// Structural ARIA only: a value attribute such as `aria-valuenow` holds what a field shows.
pub const ATTRIBUTES: &[&str] = &[
    "id",
    "name",
    "type",
    "autocomplete",
    "role",
    "data-testid",
    "maxlength",
    "pattern",
    "inputmode",
    "hidden",
    "disabled",
    "readonly",
    "inert",
    "tabindex",
    "aria-label",
    "aria-labelledby",
    "aria-describedby",
    "aria-hidden",
    "aria-disabled",
    "aria-readonly",
    "aria-required",
    "aria-invalid",
    "aria-haspopup",
    "aria-expanded",
    "aria-controls",
    "aria-owns",
    "aria-autocomplete",
    "aria-modal",
];
pub const STYLES: &[&str] = &[
    "display",
    "visibility",
    "opacity",
    "position",
    "transform",
    "clip-path",
    "filter",
    "mask-image",
    "overflow",
    "pointer-events",
    "z-index",
    "content-visibility",
    "width",
    "height",
];

pub static SCRIPT: LazyLock<String> = LazyLock::new(|| {
    include_str!("../assets/page_scripts/page_shape.js")
        .replace("__ATTRIBUTES__", &json::spaced(&json!(ATTRIBUTES)))
        .replace("__STYLES__", &json::spaced(&json!(STYLES)))
});
/// The card pin's point of the field inside its frame, for the check on the merchant's side.
const PROBE: &str = include_str!("../assets/page_scripts/shape_probe.js");

const REDACTED: &str = "[redacted]";
const REFUSED: TargetError = TargetError::Unavailable;
const PAGE_CHANGED: TargetError = TargetError::Refused("page-changed");
const FRAME_CHANGED: TargetError = TargetError::Refused("frame-changed");

/// The document is not the one that was read: no shape of it, and no further check.
const CHANGED: [&str; 2] = ["page-changed", "frame-changed"];
/// There is no one field to check.
const NO_FIELD: [&str; 2] = ["selector-none", "selector-many"];
/// The field has no point for the merchant page's hit test. A style reason keeps the point, because the hit test
/// still finds the field there.
const NO_POINT: [&str; 7] = [
    "page-focus",
    "selector-none",
    "selector-many",
    "field-disabled",
    "field-hidden",
    "field-offscreen",
    "field-covered",
];

fn has_digit(text: &str) -> bool {
    text.chars().any(|c| crate::text::category(c) == GeneralCategory::DecimalNumber)
}

fn small_number(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    (1..=5).contains(&digits.len()) && digits.bytes().all(|c| c.is_ascii_digit())
}

/// An attribute that can stay. A date widget can repeat a single day in the attributes of a control beside it, so
/// only structural numbers and fixed field tokens stay.
fn attribute(name: &str, value: &str) -> String {
    if value.contains('@') {
        return REDACTED.to_owned();
    }
    if !has_digit(value) || ["maxlength", "tabindex"].contains(&name) && small_number(value) {
        return value.to_owned();
    }
    if name == "autocomplete" {
        let spaces = ['\t', '\n', '\u{c}', '\r', ' '];
        let mut tokens: Vec<&str> = value.split(spaces).filter(|token| !token.is_empty()).collect();
        if let Some(first) = tokens.first_mut()
            && first.to_lowercase().starts_with("section-")
            && has_digit(first)
        {
            *first = "section-redacted";
        }
        let fixed = |token: &&str| IDENTITY_FIELDS.contains(&token.to_lowercase().as_str());
        if tokens.iter().all(|token| !has_digit(token) || fixed(token)) {
            return tokens.join(" ");
        }
    }
    REDACTED.to_owned()
}

fn sanitize_node(node: &mut Value) -> bool {
    if node.is_null() || node == "target" {
        return true;
    }
    let Some(node) = node.as_object_mut() else { return false };
    let Some(Value::Object(attributes)) = node.get_mut("attributes") else { return false };
    attributes.retain(|name, value| match value {
        Value::String(text) if ATTRIBUTES.contains(&name.as_str()) => {
            *text = attribute(name, text);
            true
        }
        _ => false,
    });
    let Some(style) = node.get_mut("style") else { return true };
    let Some(style) = style.as_object_mut() else { return false };
    style.retain(|name, value| match value {
        Value::String(text) if STYLES.contains(&name.as_str()) => {
            // The URL of a filter, clip or mask can hold a private query.
            if text.to_lowercase().contains("url(") {
                *text = REDACTED.to_owned();
            }
            true
        }
        _ => false,
    });
    true
}

/// Filter every node of a shape: before the broker returns it, and before the CLI prints an older broker's reply.
/// False for a shape that does not have the form of one.
pub fn sanitize(shape: &mut Value) -> bool {
    if shape.is_null() {
        return true;
    }
    let Some(shape) = shape.as_object_mut() else { return false };
    if ["ancestors", "form"].iter().any(|key| shape.get(*key).is_some_and(|nodes| !nodes.is_array())) {
        return false;
    }
    ["target", "hit", "ancestors", "form"].iter().all(|key| match shape.get_mut(*key) {
        None => true,
        Some(Value::Array(nodes)) if ["ancestors", "form"].contains(key) => {
            nodes.iter_mut().all(sanitize_node)
        }
        Some(node) => sanitize_node(node),
    })
}

/// The scheme, host and port only: a path or query can hold a private token.
fn origin(url: &str) -> Result<String> {
    let parts = UrlParts::parse(url).map_err(|_| REFUSED)?;
    let host = parts.netloc.rsplit_once('@').map_or(parts.netloc.as_str(), |(_, host)| host);
    Ok(format!("{}://{host}", parts.scheme))
}

/// The browser of the checkout transport.
pub struct ShapeSource<'a> {
    pub profile: Option<&'a Profile>,
    pub slots: Option<&'a BrowserSlots>,
    pub connector: &'a Connector,
    /// The user's approved processor origins; none while the vault is locked.
    pub approved: &'a dyn Fn() -> Vec<String>,
}

/// A checked capture request.
struct ShapeRequest {
    target: FrameTarget,
    kind: String,
    checkout: Option<CheckoutKind>,
    address_processor: bool,
    /// The agent named the purpose of the field.
    attested: bool,
    allow_autocomplete_off: bool,
    digit: Option<(i64, i64)>,
}

impl ShapeRequest {
    fn parse(request: &Object) -> Result<ShapeRequest> {
        let kind = request.get("kind").and_then(Value::as_str).unwrap_or_default();
        let checkout_keys = card_processor::checkout_keys(kind, request)?;
        let required = [
            "action",
            "shape_protocol",
            "page_id",
            "frame_id",
            "top_url",
            "frame_url",
            "selector",
            "kind",
            "field",
        ];
        let optional = ["field_purpose", "allow_autocomplete_off", "phone_digit", "of_last"];
        let known = |key: &String| {
            let key = key.as_str();
            required.contains(&key) || optional.contains(&key) || checkout_keys.contains(&key)
        };
        let purpose = request.get("field_purpose");
        let allow = request.get("allow_autocomplete_off");
        if !required.iter().all(|key| request.contains_key(*key))
            || !request.keys().all(known)
            || request["shape_protocol"].as_i64() != Some(PROTOCOL)
            || !KINDS.contains(&kind)
            || purpose.is_some_and(|purpose| *purpose != request["field"])
            || purpose.is_some_and(|purpose| kind == "identity" && purpose == "tel-national")
            || allow.is_some_and(|allow| *allow != true || purpose.is_none())
        {
            return Err(REFUSED);
        }
        let text = |key: &str| {
            let text = cdp::text(request, key)?;
            if text.is_empty() || text.chars().count() > 4096 { Err(REFUSED) } else { Ok(text.to_owned()) }
        };
        let digit = card_processor::digit_spec(request)?;
        if digit.is_some() && kind != "identity" {
            return Err(REFUSED);
        }
        Ok(ShapeRequest {
            target: FrameTarget {
                page_id: text("page_id")?,
                frame_id: text("frame_id")?,
                top_url: text("top_url")?,
                frame_url: text("frame_url")?,
                frame_url_sha256: request.get("frame_url_sha256").and_then(Value::as_str).map(str::to_owned),
                selector: text("selector")?,
                field: text("field")?,
            },
            kind: kind.to_owned(),
            checkout: CheckoutKind::parse(kind),
            address_processor: request.contains_key("address_processor"),
            attested: purpose.is_some(),
            allow_autocomplete_off: allow.is_some(),
            digit,
        })
    }
}

/// The session that reaches the requested frame of this tab, as the card pin finds it.
///
/// A frame in the tab's own process is in its frame tree; a frame of another site is a child target of the tab.
/// Another tab's frame, or one that is gone, is not captured.
fn frame_session(cdp: &mut dyn Cdp, top: &str, target: &FrameTarget) -> Result<String> {
    let frames = TabFrames::read(cdp, top)?;
    frames.check_top(&target.top_url)?;
    if let Some(frame) = frames.find(&target.frame_id) {
        let same = card_processor::document_url(frame)? == target.frame_url;
        return if same { Ok(top.to_owned()) } else { Err(FRAME_CHANGED) };
    }
    let info = cdp::target_info(cdp, &target.frame_id)?;
    let is_frame = |info: &Object| info.get("type").is_some_and(|kind| kind == "iframe");
    if !is_frame(&info) {
        return Err(REFUSED);
    }
    let parent = cdp::text(&info, "parentId")?;
    if parent != target.page_id {
        // Another out-of-process frame draws it: a frame of another site is between it and the page.
        let between = is_frame(&cdp::target_info(cdp, parent)?);
        return Err(if between { TargetError::Refused("frame-cross-site") } else { REFUSED });
    }
    let session = cdp::attach(cdp, &target.frame_id)?;
    let frame = cdp::main_frame(cdp, &session)?;
    if cdp::text(&frame, "id")? != target.frame_id {
        return Err(REFUSED);
    }
    if card_processor::document_url(&frame)? != target.frame_url {
        return Err(FRAME_CHANGED);
    }
    Ok(session)
}

/// The retained field of the probe script, in its frame.
fn probe(cdp: &mut dyn Cdp, session: &str, context: i64, selector: &str) -> Result<Option<String>> {
    let evaluation = json!({"expression": cdp::invocation(PROBE, &[json!(selector)]), "contextId": context,
                            "silent": true});
    let result = cdp.call("Runtime.evaluate", evaluation, Some(session))?;
    Ok(cdp::object_id(&result).map(str::to_owned))
}

/// Whether a closed shadow root draws the field. The page cannot see one; the pins see it as this does.
fn in_closed_root(cdp: &mut dyn Cdp, session: &str, context: i64, selector: &str) -> Result<bool> {
    match probe(cdp, session, context, selector)? {
        Some(object) => Ok(card_hit_test::closed_root(cdp, session, &object)? == Some(true)),
        None => Ok(false),
    }
}

/// Run the card pin's checks on the merchant's side of a card frame. The error can have a reason.
///
/// The hit test at the field's mapped point needs `point`.
fn check_merchant(
    cdp: &mut dyn Cdp,
    top: &str,
    session: &str,
    context: i64,
    target: &FrameTarget,
    point: bool,
) -> Result<()> {
    let owner_refusal = TargetError::Refused("frame-owner");
    let proof = card_processor::prove(cdp, top, target)?;
    let (guard, owner_node) = card_processor::merchant_guard(cdp, top, target, &proof, owner_refusal)?;
    if !point {
        return Ok(());
    }
    let Some(object) = probe(cdp, session, context, &target.selector)? else { return Ok(()) };
    let input_node = card_hit_test::retained_node(cdp, session, &object)?;
    let pin = FramePin {
        session: session.to_owned(),
        object,
        top_session: top.to_owned(),
        guard,
        proof,
        created: 0.0,
        input_node,
        owner_node,
    };
    // A cause in the field's own frame has no name here.
    match card_processor::check(cdp, &pin, target)? {
        Held::MerchantRefused => Err(owner_refusal),
        Held::Yes | Held::FieldRefused => Ok(()),
    }
}

/// Call a function in the frame with a time limit, and return its value.
fn run(cdp: &mut dyn Cdp, session: &str, context: i64, script: &str, arguments: &[Value]) -> Result<Value> {
    let evaluation = json!({"expression": cdp::invocation(script, arguments), "contextId": context,
                            "silent": true, "returnByValue": true, "timeout": 2000});
    let result = cdp.call("Runtime.evaluate", evaluation, Some(session))?;
    cdp::value(&result).cloned().ok_or(REFUSED)
}

/// Read the shape, and add the reasons to `found`. A named error is a page or frame that is not the requested one.
fn read(
    cdp: &mut dyn Cdp,
    request: &mut ShapeRequest,
    relation: Option<Relation>,
    found: &mut Vec<String>,
) -> Result<Value> {
    let info = cdp::target_info(cdp, &request.target.page_id)?;
    if cdp::text(&info, "type")? != "page" {
        return Err(REFUSED);
    }
    if cdp::text(&info, "url")? != request.target.top_url {
        return Err(PAGE_CHANGED);
    }
    let top = cdp::attach(cdp, &request.target.page_id)?;
    card_processor::resolve_frame(cdp, &top, &mut request.target)?;
    let target = &request.target;
    let session = frame_session(cdp, &top, target)?;
    let context = cdp::isolated_world(cdp, &target.frame_id, "akdbx-shape-v1", &session)?;
    let birthday = BDAY_FIELDS.contains(&target.field.as_str());
    let arguments = [json!(target.selector), json!(target.frame_url), json!(birthday)];
    let shape = run(cdp, &session, context, &SCRIPT, &arguments)?;
    if !shape.is_object() {
        return Err(REFUSED);
    }
    if shape["changed"] == true {
        return Err(if shape["top"] == true { PAGE_CHANGED } else { FRAME_CHANGED });
    }
    let arguments = [
        json!(target.selector),
        json!(request.kind),
        json!(target.field),
        json!(target.frame_url),
        json!(target.top_url),
        json!(origin(&target.frame_url)? != origin(&target.top_url)?),
        if request.attested { json!(target.field) } else { json!(false) },
        json!(request.allow_autocomplete_off),
        request.digit.map_or(json!(false), |(index, count)| json!({"index": index, "count": count})),
    ];
    let diagnosed = run(cdp, &session, context, &DIAGNOSE, &arguments)?;
    let diagnosed = diagnosed.as_array().ok_or(REFUSED)?;
    let start = found.len();
    found.extend(diagnosed.iter().filter_map(Value::as_str).map(str::to_owned));
    let has = |found: &[String], reasons: &[&str]| {
        found[start..].iter().any(|reason| reasons.contains(&reason.as_str()))
    };
    if has(found, &CHANGED) {
        return Ok(Value::Null);
    }
    if request.checkout.is_some()
        && !has(found, &NO_FIELD)
        && in_closed_root(cdp, &session, context, &target.selector)?
    {
        found.push("field-shadow".to_owned());
    }
    // A capture lists every reason, so the frame's owner is checked also after a reason of the field.
    if relation.is_some_and(Relation::is_cross_origin) {
        let point = !has(found, &NO_POINT);
        let refusal = check_merchant(cdp, &top, &session, context, target, point).err();
        found.extend(refusal.and_then(TargetError::reason).map(str::to_owned));
    }
    Ok(if has(found, &CHANGED) { Value::Null } else { shape })
}

/// The shape of one target and the reasons that a pin would give, without a pin or a value.
///
/// `passed` is the browser connection that came with the request to a broker in its own account.
pub fn capture(
    source: &ShapeSource<'_>,
    request: &Object,
    passed: Option<Arc<dyn LiveBrowser>>,
) -> std::result::Result<Value, PinError> {
    let selected = browser_slots::select(request, source.profile, source.slots, passed)?;
    let mut request = ShapeRequest::parse(&selected.request)?;
    let profile = selected.profile.ok_or(REFUSED)?;
    let (mut found, mut relation) = (Vec::new(), None);
    let target = &request.target;
    let secure = |url| card_processor::secure_url(url).map(drop);
    match secure(&target.top_url).and_then(|()| secure(&target.frame_url)) {
        Err(TargetError::Refused(reason)) => found.push(reason.to_owned()),
        Err(error) => return Err(error.into()),
        // The frame rule of the checkout pins; password frames have their own.
        Ok(()) => {
            if let Some(kind) = request.checkout {
                relation = card_processor::checkout_relation(
                    kind,
                    request.address_processor,
                    &target.top_url,
                    &target.frame_url,
                    &(source.approved)(),
                );
                found.extend(card_processor::relation_reason(kind, relation).map(str::to_owned));
            }
        }
    }
    let mut connection = (source.connector)(&profile)?;
    let shape = match read(&mut *connection, &mut request, relation, &mut found) {
        Err(TargetError::Refused(reason)) => {
            found.push(reason.to_owned());
            Ok(Value::Null)
        }
        result => result,
    };
    drop(connection);
    let mut shape = shape?;
    if !sanitize(&mut shape) {
        return Err(REFUSED.into());
    }
    let mut reasons: Vec<String> = Vec::new();
    for reason in found {
        if reasons.len() < 32 && !reasons.contains(&reason) {
            reasons.push(reason);
        }
    }
    Ok(json!({"ok": true, "shape": shape, "reasons": reasons,
              "frame_origin": origin(&request.target.frame_url)?, "top_origin": origin(&request.target.top_url)?}))
}

pub fn capabilities() -> Object {
    Object::from_iter([("page_shape_protocol".to_owned(), json!(PROTOCOL))])
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::browser_password::fake::{TOP, connector, tab};

    fn node() -> Value {
        json!({"tag": "input", "attributes": {"id": "field", "value": "synthetic"}, "style": {"display": "block"}})
    }

    fn capture_with(
        changes: Value,
        answer: fn(&str) -> Option<Value>,
    ) -> std::result::Result<Value, PinError> {
        let tab = tab(move |method, params| {
            let script = params["expression"].as_str().unwrap_or_default();
            if method == "Target.getTargetInfo" {
                return answer("page");
            }
            if script.starts_with(&format!("({})", *SCRIPT)) {
                return Some(json!({"result": {"value": answer("shape").unwrap_or_else(|| {
                    json!({"matches": 1, "target": node(), "hit": "target", "ancestors": [node()], "form": []})
                })}}));
            }
            if script.starts_with(&format!("({})", *DIAGNOSE)) {
                return Some(json!({"result": {"value": answer("reasons").unwrap_or(json!([]))}}));
            }
            match method {
                "Runtime.callFunctionOn" => Some(json!({"result": {"type": "object", "objectId": "list"}})),
                "Runtime.getProperties" => answer("roots").or(Some(json!({"result": []}))),
                "DOM.describeNode" => Some(json!({"node": {"shadowRoots": [{"shadowRootType": "closed"}]}})),
                _ => None,
            }
        });
        let mut request = json!({"action": "capture-page-shape", "shape_protocol": 1, "page_id": "page",
                                 "frame_id": "frame", "top_url": TOP, "frame_url": TOP, "selector": "#field",
                                 "kind": "card", "field": "cc-number"});
        request.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
        let profile = Profile::Folder("/synthetic".into());
        let source = ShapeSource {
            profile: Some(&profile),
            slots: None,
            connector: &connector(&tab),
            approved: &Vec::new,
        };
        capture(&source, request.as_object().unwrap(), None)
    }

    #[test]
    fn a_shape_has_reasons_origins_and_no_value() {
        let found = capture_with(json!({}), |part| {
            (part == "reasons").then(|| json!(["token-missing", "token-missing", 1]))
        });
        let found = found.unwrap();
        assert_eq!(found["reasons"], json!(["token-missing"]));
        assert_eq!(found["shape"]["target"]["attributes"], json!({"id": "field"}));
        assert_eq!(
            (&found["frame_origin"], &found["top_origin"]),
            (&json!("https://example.com"), &json!("https://example.com"))
        );
        assert!(!found.to_string().contains("synthetic") && !found.to_string().contains("/login"));
    }

    #[test]
    fn a_closed_root_adds_its_reason() {
        let roots = |part: &str| {
            (part == "roots").then(|| json!({"result": [{"name": "0", "value": {"objectId": "e"}}]}))
        };
        assert_eq!(capture_with(json!({}), roots).unwrap()["reasons"], json!(["field-shadow"]));
        let password = json!({"kind": "password", "field": "password"});
        assert_eq!(capture_with(password, roots).unwrap()["reasons"], json!([]));
    }

    #[test]
    fn a_changed_document_gives_its_reason_and_no_shape() {
        let changed = |answer, reason: &str| {
            let found = capture_with(json!({}), answer).unwrap();
            assert_eq!((&found["shape"], &found["reasons"]), (&Value::Null, &json!([reason])));
        };
        changed(
            |part| {
                (part == "page")
                    .then(|| json!({"targetInfo": {"type": "page", "url": "https://example.com/"}}))
            },
            "page-changed",
        );
        changed(|part| (part == "shape").then(|| json!({"changed": true, "top": true})), "page-changed");
        changed(|part| (part == "shape").then(|| json!({"changed": true, "top": false})), "frame-changed");
        changed(|part| (part == "reasons").then(|| json!(["frame-changed"])), "frame-changed");
        let other = capture_with(json!({"frame_url": "https://example.com/other"}), |_| None).unwrap();
        assert_eq!(other["reasons"], json!(["frame-changed"]));
    }

    #[test]
    fn a_broken_answer_or_request_refuses() {
        let refused = Err(PinError::Target(REFUSED));
        assert_eq!(capture_with(json!({}), |part| (part == "shape").then(|| json!(1))), refused);
        assert_eq!(capture_with(json!({}), |part| (part == "reasons").then(|| json!({}))), refused);
        assert_eq!(capture_with(json!({}), |part| (part == "shape").then(|| json!({"form": 1}))), refused);
        assert_eq!(capture_with(json!({"extra": 1}), |_| None), refused);
        assert_eq!(capture_with(json!({"kind": "code", "phone_digit": 1, "of_last": 4}), |_| None), refused);
        let insecure = capture_with(json!({"top_url": "http://example.com/login"}), |_| None).unwrap();
        assert_eq!(insecure["reasons"], json!(["page-insecure", "page-changed"]));
    }
}
