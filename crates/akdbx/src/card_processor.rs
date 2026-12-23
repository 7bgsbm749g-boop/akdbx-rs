//! One frame rule for card fields: the merchant's site, or a listed processor origin.
//!
//! A card field may be in a document of:
//!
//! * the top page's own origin;
//! * another HTTPS origin of the top page's own site: the same registrable domain, as logins use;
//! * an exact HTTPS origin of a payment processor that hosts card inputs in its own frame. It is on the built-in
//!   list, or on the user's own list in the vault, where only the user's approval adds an origin.
//!
//! Every frame between the top page and the card frame must have the top page's own origin, because the
//! merchant-side owner guard reads each of them. Inside the frame, fields bind by their standard autocomplete
//! token or the purpose that the agent named, as in the merchant's own page. No card value comes here.

use crate::browser_password::cdp::{self, Cdp, Result};
use crate::card_hit_test;
use crate::clock::Clock;
use crate::field_rules::{BDAY_FIELDS, inject};
use crate::json::{Object, Value, has_only, json};
use crate::page_url::{FRAME_LIMIT, LIMIT, sha256};
use crate::public_suffix::registrable_domain;
use crate::site_url::{UrlParts, canonical_origin};
use crate::target_error::TargetError;
use regex::Regex;
use std::fmt;
use std::sync::LazyLock;

pub const PROTOCOL: i64 = 1;
pub const RULE: &str = "merchant-site-or-processor-origin-v1";

/// Shared by the merchant iframe guard and the checks in the field's own world. Rectangles and hit tests cannot
/// prove that a field shows through masks, filters or blending, so this checks the styles.
pub const STYLE_GUARD: &str = include_str!("../assets/page_scripts/style_guard.js");
/// Runs on the iframe element in its merchant parent's isolated world, and keeps the owner, parent, document and
/// same-origin ancestors. Only coordinates and booleans leave it.
pub static GUARD: LazyLock<String> = LazyLock::new(|| {
    include_str!("../assets/page_scripts/merchant_guard.js").replace("__STYLE_GUARD__", STYLE_GUARD)
});
/// The pin script of card and identity fields.
pub static PIN_SCRIPT: LazyLock<String> = LazyLock::new(|| {
    inject(&include_str!("../assets/page_scripts/card_pin.js").replace("__STYLE_GUARD__", STYLE_GUARD))
});
const MERCHANT_CHECK: &str = include_str!("../assets/page_scripts/merchant_check.js");

const REFUSED: TargetError = TargetError::Unavailable;
const PAGE_CHANGED: TargetError = TargetError::Refused("page-changed");
const FRAME_CHANGED: TargetError = TargetError::Refused("frame-changed");
const CROSS_SITE: TargetError = TargetError::Refused("frame-cross-site");
const BAD_OWNER: TargetError = TargetError::Refused("frame-owner");

/// The most frames of one tab that a check reads.
const MAX_FRAMES: usize = 256;
const MAX_PARENTS: usize = 16;

// ----- the processor lists

/// The text when it is an exact HTTPS origin on a registrable domain: a lower-case DNS host that is no IP address
/// and no public suffix, without a path, a user name or the default port. Every processor list uses this rule.
pub fn processor_origin(value: &str) -> Option<&str> {
    static HOST: LazyLock<Regex> = LazyLock::new(|| {
        let label = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
        Regex::new(&format!(r"\A{label}(\.{label})+\z")).expect("a fixed pattern")
    });
    let origin = canonical_origin(value).ok()?;
    (HOST.is_match(&origin.host) && registrable_domain(&origin.host).is_some()).then_some(value)
}

/// A list document that breaks a rule. It never names the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordError;

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed card processor list")
    }
}

impl std::error::Error for RecordError {}

/// One record of the built-in list. A record of a signed submission keeps its time and OpenSSH signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessorRecord {
    pub origin: String,
    /// The time and the signature.
    pub signed: Option<(String, String)>,
}

/// The listed origins and the removals of a list document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessorList {
    pub origins: Vec<ProcessorRecord>,
    pub removed: Vec<ProcessorRecord>,
}

const MAX_RECORDS: usize = 256;

fn parse_record(record: &Value, stamp: &str) -> Option<ProcessorRecord> {
    static TIME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z").expect("a fixed pattern")
    });
    static SIGNATURE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"\A-----BEGIN SSH SIGNATURE-----\n[A-Za-z0-9+/=\n]{40,4000}\n-----END SSH SIGNATURE-----\z",
        )
        .expect("a fixed pattern")
    });
    let record = record.as_object()?;
    let origin = processor_origin(record.get("origin")?.as_str()?)?.to_owned();
    if record.len() == 1 {
        return Some(ProcessorRecord { origin, signed: None });
    }
    let time = record.get(stamp)?.as_str().filter(|time| TIME.is_match(time))?;
    let signature = record.get("signature")?.as_str().filter(|signature| SIGNATURE.is_match(signature))?;
    let signed = Some((time.to_owned(), signature.to_owned()));
    has_only(record, &["origin", stamp, "signature"]).then_some(ProcessorRecord { origin, signed })
}

/// Read a list document. Anything malformed refuses the whole list.
pub fn parse_list(text: &str) -> std::result::Result<ProcessorList, RecordError> {
    let read = || {
        let document: Value = serde_json::from_str(text).ok()?;
        let document = document.as_object().filter(|document| {
            has_only(document, &["version", "origins", "removed"])
                && document["version"].as_f64() == Some(1.0)
        })?;
        let records = |key: &str| document[key].as_array().filter(|records| records.len() <= MAX_RECORDS);
        let mut list = ProcessorList { origins: Vec::new(), removed: Vec::new() };
        for record in records("origins")? {
            let record = parse_record(record, "added")?;
            if list.origins.iter().any(|other| other.origin == record.origin) {
                return None;
            }
            list.origins.push(record);
        }
        for record in records("removed")? {
            let record = parse_record(record, "removed")?;
            let (removed, _) = record.signed.as_ref()?;
            let listed = list.origins.iter().find(|other| other.origin == record.origin);
            // A listed origin must be added after its removal.
            let added = listed.map(|other| other.signed.as_ref().map_or("", |(added, _)| added.as_str()));
            if added.is_some_and(|added| removed.as_str() >= added)
                || list.removed.iter().any(|other| other.origin == record.origin)
            {
                return None;
            }
            list.removed.push(record);
        }
        Some(list)
    };
    read().ok_or(RecordError)
}

/// The exact processor origins of this program. The origin receives the card number, so the decision is about the
/// origin only: no path or input name narrows it.
pub static PROCESSOR_ORIGINS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let list =
        parse_list(include_str!("../assets/card_processors.json")).expect("the embedded list is valid");
    list.origins.into_iter().map(|record| record.origin).collect()
});

// ----- the frame rule

/// The exact URL of a browser frame. A frame has its fragment apart from its URL, but some give both.
pub fn document_url(frame: &Object) -> Result<String> {
    let url = cdp::text(frame, "url")?;
    let fragment = match frame.get("urlFragment") {
        Some(fragment) => fragment.as_str().ok_or(REFUSED)?,
        None => "",
    };
    match url.find('#') {
        _ if fragment.is_empty() => Ok(url.to_owned()),
        _ if !fragment.starts_with('#') => Err(REFUSED),
        Some(start) if url[start..] == *fragment => Ok(url.to_owned()),
        Some(_) => Err(REFUSED),
        None => Ok(format!("{url}{fragment}")),
    }
}

fn plain(url: &str, limit: usize) -> bool {
    url.len() <= limit && url.bytes().all(|c| (33..127).contains(&c) && c != b'\\')
}

fn origin_text(host: &str, port: Option<u16>) -> String {
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_owned() };
    match port {
        None | Some(443) => format!("https://{host}"),
        Some(port) => format!("https://{host}:{port}"),
    }
}

/// The exact HTTPS origin of a URL without a user name, else `None`. The host keeps the spelling of the URL.
pub fn https_origin(url: &str, limit: usize) -> Option<String> {
    let parts = UrlParts::parse(url).ok().filter(|_| plain(url, limit))?;
    let (host, port) = (parts.hostname()?, parts.port().ok()?);
    let usable = parts.scheme == "https" && !parts.has_userinfo() && port != Some(0);
    usable.then(|| origin_text(&host, port))
}

/// The host and port of an HTTPS URL. A plain web page without HTTPS has its own reason.
pub fn secure_url(url: &str) -> Result<(String, u16)> {
    if !plain(url, LIMIT) {
        return Err(REFUSED);
    }
    let parts = UrlParts::parse(url).map_err(|_| REFUSED)?;
    let port = parts.port().map_err(|_| REFUSED)?;
    let host = parts.hostname().ok_or(REFUSED)?;
    if parts.scheme != "https" && !parts.scheme.is_empty() {
        return Err(TargetError::Refused("page-insecure"));
    }
    if parts.scheme != "https" || parts.has_userinfo() || port == Some(0) {
        return Err(REFUSED);
    }
    Ok((host, port.unwrap_or(443)))
}

/// The host of an exact origin, and its port when it is not the default one.
fn host_of(origin: &str) -> Option<(String, Option<u16>)> {
    let parts = UrlParts::parse(origin).ok()?;
    Some((parts.hostname()?, parts.port().ok()?))
}

/// The registrable domain of an exact origin.
fn site_of(origin: &str) -> Option<String> {
    registrable_domain(&host_of(origin)?.0)
}

/// Whether the user's approved list covers an exact HTTPS origin.
///
/// One approval is for the processor's whole site: an approved origin covers every HTTPS origin of its registrable
/// domain on the default port. An approved origin with a port covers only itself. The built-in list stays exact.
pub fn approved_covers(origin: &str, approved: &[String]) -> bool {
    if approved.iter().any(|line| line == origin) {
        return true;
    }
    let default_site = |origin: &str| match host_of(origin) {
        Some((host, None)) => registrable_domain(&host),
        _ => None,
    };
    let site = default_site(origin);
    site.is_some() && approved.iter().any(|line| default_site(line) == site)
}

fn is_processor(origin: &str, approved: &[String]) -> bool {
    PROCESSOR_ORIGINS.iter().any(|listed| listed == origin) || approved_covers(origin, approved)
}

/// The separate opt-in for an address in a trusted processor's frame. The top page's sibling sites get no grant.
pub fn address_allowed(top_url: &str, frame_url: &str, approved: &[String]) -> bool {
    https_origin(frame_url, FRAME_LIMIT).is_some_and(|origin| {
        Some(&origin) != https_origin(top_url, LIMIT).as_ref() && is_processor(&origin, approved)
    })
}

/// How the frame of a field relates to the top page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// The top page's own origin.
    Merchant,
    /// Another origin of the top page's registrable domain.
    Site,
    /// A processor origin of the built-in list or the user's list.
    Processor,
    /// A processor origin, for an address that the user asked for there.
    Address,
}

impl Relation {
    pub fn name(self) -> &'static str {
        match self {
            Relation::Merchant => "merchant",
            Relation::Site => "site",
            Relation::Processor => "processor",
            Relation::Address => "address",
        }
    }

    /// The field is in a document of another origin, so the merchant side needs its own guard.
    pub fn is_cross_origin(self) -> bool {
        self != Relation::Merchant
    }
}

/// `None` refuses: not HTTPS, another site, or a host without a registrable domain that is not the top origin.
pub fn frame_kind(top_url: &str, frame_url: &str, approved: &[String]) -> Option<Relation> {
    let (top, frame) = (https_origin(top_url, LIMIT)?, https_origin(frame_url, LIMIT)?);
    if frame == top {
        return Some(Relation::Merchant);
    }
    let site = site_of(&frame);
    if site.is_some() && site == site_of(&top) {
        return Some(Relation::Site);
    }
    is_processor(&frame, approved).then_some(Relation::Processor)
}

/// The kinds of fields that the checkout transport pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckoutKind {
    Card,
    Identity,
    Code,
}

impl CheckoutKind {
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Card, Self::Identity, Self::Code].into_iter().find(|kind| kind.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Card => "card",
            Self::Identity => "identity",
            Self::Code => "code",
        }
    }
}

pub fn checkout_relation(
    kind: CheckoutKind,
    address_processor: bool,
    top_url: &str,
    frame_url: &str,
    approved: &[String],
) -> Option<Relation> {
    if kind == CheckoutKind::Identity && address_processor {
        return address_allowed(top_url, frame_url, approved).then_some(Relation::Address);
    }
    frame_kind(top_url, &https_origin(frame_url, FRAME_LIMIT)?, approved)
}

/// Why a field may not be pinned in a frame of this relation, or `None`. Identities need their opt-in for a
/// processor, and codes stay on the top origin.
pub fn relation_reason(kind: CheckoutKind, relation: Option<Relation>) -> Option<&'static str> {
    match (kind, relation) {
        (_, Some(Relation::Merchant)) | (CheckoutKind::Identity, Some(Relation::Address)) => None,
        (CheckoutKind::Card, Some(Relation::Site | Relation::Processor)) => None,
        (CheckoutKind::Card, _) => Some("frame-not-processor"),
        _ => Some("frame-cross-site"),
    }
}

// ----- the pin request

/// The optional checkout fields that a request has, checked before any contact with a browser.
pub fn checkout_keys(kind: &str, request: &Object) -> Result<Vec<&'static str>> {
    let mut keys = Vec::new();
    let frame_url = request.get("frame_url").and_then(Value::as_str).filter(|url| !url.is_empty());
    if let Some(chosen) = request.get("address_processor") {
        let birthday = request.get("field").and_then(Value::as_str).is_some_and(|f| BDAY_FIELDS.contains(&f));
        if kind != "identity"
            || *chosen != true
            || frame_url.is_none()
            || request.contains_key("phone_digit")
            || request.contains_key("of_last")
            || birthday
        {
            return Err(REFUSED);
        }
        keys.push("address_processor");
    }
    if let Some(digest) = request.get("frame_url_sha256") {
        let digest = digest.as_str().unwrap_or_default();
        let hex = digest.len() == 64 && digest.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
        let is_origin = frame_url.is_some_and(|url| https_origin(url, LIMIT).as_deref() == Some(url));
        if !["identity", "card"].contains(&kind) || !hex || !is_origin {
            return Err(REFUSED);
        }
        keys.push("frame_url_sha256");
    }
    Ok(keys)
}

/// The numbers of boxes that a split phone number can have.
pub const PHONE_DIGIT_BOXES: std::ops::RangeInclusive<i64> = 2..=8;

/// The box of a phone-digit pin: its place from 0, and the number of boxes. `None` for an ordinary pin.
///
/// `phone_digit` counts from 1. A field purpose does not combine with a box, because the box rules replace the
/// autocomplete rules.
pub fn digit_spec(request: &Object) -> Result<Option<(i64, i64)>> {
    if !request.contains_key("phone_digit") && !request.contains_key("of_last") {
        return Ok(None);
    }
    let number = |key: &str| cdp::number(request, key);
    let (digit, count) = (number("phone_digit")?, number("of_last")?);
    let named = request.contains_key("field_purpose") || request.contains_key("allow_autocomplete_off");
    if !PHONE_DIGIT_BOXES.contains(&count)
        || !(1..=count).contains(&digit)
        || request.get("field").and_then(Value::as_str) != Some("tel")
        || named
    {
        return Err(REFUSED);
    }
    Ok(Some((digit - 1, count)))
}

/// The page, frame and field of a checkout pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameTarget {
    pub page_id: String,
    pub frame_id: String,
    pub top_url: String,
    /// The exact frame URL, or with `frame_url_sha256` only its origin until `resolve_frame`.
    pub frame_url: String,
    pub frame_url_sha256: Option<String>,
    pub selector: String,
    pub field: String,
}

// ----- the frames of a tab

/// The frames that one session of a tab reaches, each with the place of its parent.
pub(crate) struct TabFrames {
    frames: Vec<(Object, Option<usize>)>,
    /// False when the tab has more frames than a check reads.
    complete: bool,
}

impl TabFrames {
    pub(crate) fn read(cdp: &mut dyn Cdp, session: &str) -> Result<TabFrames> {
        let mut pending = vec![(Value::Object(cdp::frame_tree(cdp, session)?), None)];
        let mut frames = Vec::new();
        while frames.len() < MAX_FRAMES {
            let Some((node, parent)) = pending.pop() else { break };
            let Value::Object(mut node) = node else { return Err(REFUSED) };
            let Some(Value::Object(frame)) = node.remove("frame") else { return Err(REFUSED) };
            cdp::text(&frame, "id")?;
            match node.remove("childFrames") {
                None | Some(Value::Null) => {}
                Some(Value::Array(children)) => {
                    pending.extend(children.into_iter().map(|child| (child, Some(frames.len()))));
                }
                Some(_) => return Err(REFUSED),
            }
            frames.push((frame, parent));
        }
        Ok(TabFrames { frames, complete: pending.is_empty() })
    }

    /// The top document must have exactly this URL.
    pub(crate) fn check_top(&self, top_url: &str) -> Result<()> {
        if document_url(&self.frames[0].0)? == top_url { Ok(()) } else { Err(PAGE_CHANGED) }
    }

    fn position(&self, id: &str) -> Option<usize> {
        self.frames.iter().position(|(frame, _)| frame["id"] == id)
    }

    pub(crate) fn find(&self, id: &str) -> Option<&Object> {
        self.position(id).map(|place| &self.frames[place].0)
    }

    /// The frames above one, from the top document down.
    fn parents(&self, place: usize) -> Vec<&Object> {
        let mut parents = Vec::new();
        let mut next = self.frames[place].1;
        while let Some(place) = next {
            parents.push(&self.frames[place].0);
            next = self.frames[place].1;
        }
        parents.reverse();
        parents
    }
}

/// Get a long frame URL back from the browser, whose digest the request has. The exact checks then use it.
pub fn resolve_frame(cdp: &mut dyn Cdp, session: &str, target: &mut FrameTarget) -> Result<()> {
    let Some(digest) = target.frame_url_sha256.clone() else { return Ok(()) };
    let frames = TabFrames::read(cdp, session)?;
    let url = match frames.find(&target.frame_id) {
        Some(frame) => document_url(frame)?,
        None if !frames.complete => return Err(FRAME_CHANGED),
        None => {
            let info = cdp::target_info(cdp, &target.frame_id)?;
            let is = |key: &str, value: &str| info.get(key).is_some_and(|found| found == value);
            if !is("type", "iframe") || !is("parentId", &target.page_id) {
                return Err(FRAME_CHANGED);
            }
            cdp::text(&info, "url").map_err(|_| FRAME_CHANGED)?.to_owned()
        }
    };
    let same = https_origin(&url, FRAME_LIMIT).as_deref() == Some(target.frame_url.as_str());
    if !same || url.len() <= LIMIT || sha256(&url) != digest {
        return Err(FRAME_CHANGED);
    }
    target.frame_url = url;
    Ok(())
}

// ----- the proof of a cross-origin card frame

/// Where a card frame is, and the merchant documents above it. A later check must find the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub parent_id: String,
    /// The ID and URL of each document from the top page to the frame's parent.
    pub chain: Vec<(String, String)>,
    /// The browser draws the frame in the tab's own process.
    pub in_process: bool,
}

impl Proof {
    /// Every document from the top page to the card frame's parent must have the top page's origin.
    fn new(parents: &[&Object], target: &FrameTarget, in_process: bool) -> Result<Proof> {
        let parent = parents.last().filter(|_| parents.len() <= MAX_PARENTS).ok_or(CROSS_SITE)?;
        let mut chain = Vec::new();
        for frame in parents {
            let url = document_url(frame)?;
            if secure_url(&url)? != secure_url(&target.top_url)? {
                return Err(CROSS_SITE);
            }
            chain.push((cdp::text(frame, "id")?.to_owned(), url));
        }
        Ok(Proof { parent_id: cdp::text(parent, "id")?.to_owned(), chain, in_process })
    }
}

/// Prove the card frame and its merchant parents, wherever the browser draws it.
///
/// A same-site frame is usually drawn in the merchant's own process: it is then in the tab's frame tree, and the
/// tab's own session reaches it. A frame of another site is a target of its own.
pub fn prove(cdp: &mut dyn Cdp, top_session: &str, target: &FrameTarget) -> Result<Proof> {
    let frames = TabFrames::read(cdp, top_session)?;
    frames.check_top(&target.top_url)?;
    // An unfinished list proves nothing, and one ID must name one frame.
    if !frames.complete
        || frames.frames.iter().filter(|(frame, _)| frame["id"] == target.frame_id).count() > 1
    {
        return Err(REFUSED);
    }
    let Some(place) = frames.position(&target.frame_id) else {
        return prove_target(cdp, top_session, target);
    };
    let frame = &frames.frames[place].0;
    let parents = frames.parents(place);
    let parent = parents.last().ok_or(REFUSED)?;
    if document_url(frame)? != target.frame_url || frame.get("parentId") != parent.get("id") {
        return Err(FRAME_CHANGED);
    }
    Proof::new(&parents, target, true)
}

/// Prove that a card frame with its own target belongs to this tab through merchant parents.
fn prove_target(cdp: &mut dyn Cdp, top_session: &str, target: &FrameTarget) -> Result<Proof> {
    let info = cdp::target_info(cdp, &target.frame_id)?;
    let field = |key: &str| info.get(key).and_then(Value::as_str).filter(|value| !value.is_empty());
    let Some(parent_frame) = field("parentFrameId") else { return Err(FRAME_CHANGED) };
    if field("type") != Some("iframe") || field("url") != Some(&target.frame_url) {
        return Err(FRAME_CHANGED);
    }
    if field("parentId") != Some(&target.page_id) {
        // Another out-of-process frame draws it: a frame of another site is between it and the page.
        let parent = cdp::target_info(cdp, field("parentId").ok_or(REFUSED)?)?;
        let iframe = parent.get("type").is_some_and(|kind| kind == "iframe");
        return Err(if iframe { CROSS_SITE } else { FRAME_CHANGED });
    }
    let frames = TabFrames::read(cdp, top_session)?;
    frames.check_top(&target.top_url)?;
    let place = frames.position(parent_frame).ok_or(FRAME_CHANGED)?;
    let mut chain = frames.parents(place);
    chain.push(&frames.frames[place].0);
    Proof::new(&chain, target, false)
}

/// The merchant-side guard on the card frame's iframe element: the guard object, and the element's node.
///
/// `refusal` is the error when the owner is not the frame element that it must be.
pub fn merchant_guard(
    cdp: &mut dyn Cdp,
    top_session: &str,
    target: &FrameTarget,
    proof: &Proof,
    refusal: TargetError,
) -> Result<(String, i64)> {
    let context = cdp::isolated_world(cdp, &proof.parent_id, "akdbx-card-parent-v1", top_session)?;
    let owner = cdp::frame_owner(cdp, &target.frame_id, top_session)?;
    let node = cdp::resolve_node(cdp, owner, context, top_session)?;
    let call = json!({"objectId": node, "functionDeclaration": *GUARD,
                      "arguments": [{"value": target.frame_url}, {"value": target.top_url}], "silent": true});
    let result = cdp.call("Runtime.callFunctionOn", call, Some(top_session))?;
    Ok((cdp::object_id(&result).ok_or(refusal)?.to_owned(), owner))
}

/// A retained card field in a cross-origin frame, with the guard on the merchant's side.
#[derive(Debug, Clone, PartialEq)]
pub struct FramePin {
    pub session: String,
    pub object: String,
    pub top_session: String,
    pub guard: String,
    pub proof: Proof,
    /// The broker's time just after the pin script answered.
    pub created: f64,
    pub input_node: i64,
    pub owner_node: i64,
}

/// What the pin script checks besides its target.
#[derive(Debug, Clone, PartialEq)]
pub struct PinOptions {
    pub identity: bool,
    /// The purpose that the agent named.
    pub purpose: Option<String>,
    pub allow_autocomplete_off: bool,
}

/// Names the reason of a refusal by the pin script, from its session and execution context.
pub type Diagnose<'a> = &'a dyn Fn(&mut dyn Cdp, &str, i64) -> Option<&'static str>;

/// Pin a field in a cross-origin frame. Without `diagnose`, a refusal of the field or its frame element stays
/// generic.
pub fn pin(
    cdp: &mut dyn Cdp,
    top_session: &str,
    target: &FrameTarget,
    script: &str,
    options: &PinOptions,
    clock: &Clock,
    diagnose: Option<Diagnose<'_>>,
) -> Result<FramePin> {
    let proof = prove(cdp, top_session, target)?;
    // The frame passed its own checks; its owner on the merchant page did not.
    let owner_refusal = if diagnose.is_some() { BAD_OWNER } else { REFUSED };
    let session = if proof.in_process {
        top_session.to_owned()
    } else {
        let session = cdp::attach(cdp, &target.frame_id)?;
        check_frame(cdp, &session, target, &proof)?;
        session
    };
    let (guard, owner_node) = merchant_guard(cdp, top_session, target, &proof, owner_refusal)?;
    let context = cdp::isolated_world(cdp, &target.frame_id, "akdbx-card-frame-v1", &session)?;
    let purpose = options.purpose.as_ref().map_or(json!(false), |purpose| json!(purpose));
    // The first flag is the script's cross-origin mode: the merchant guard checks the ancestors.
    let arguments = [
        json!(target.selector),
        json!(target.field),
        json!(target.frame_url),
        json!(target.top_url),
        json!(true),
        json!(options.identity),
        purpose,
        json!(options.allow_autocomplete_off),
    ];
    let evaluation = json!({"expression": cdp::invocation(script, &arguments), "contextId": context,
                            "silent": true, "timeout": 1000});
    let result = cdp.call("Runtime.evaluate", evaluation, Some(&session))?;
    // The browser's own clock for this pin starts just before the reply, so this time is never too early.
    let created = clock.now();
    let refused = result.get("result").is_some_and(|object| object["subtype"] == "null");
    if let Some(diagnose) = diagnose
        && refused
        && !result.contains_key("exceptionDetails")
    {
        return Err(TargetError::named(diagnose(cdp, &session, context)));
    }
    let object = cdp::object_id(&result).ok_or(REFUSED)?.to_owned();
    let input_node = card_hit_test::retained_node(cdp, &session, &object)?;
    let top_session = top_session.to_owned();
    let pin = FramePin { session, object, top_session, guard, proof, created, input_node, owner_node };
    match check(cdp, &pin, target)? {
        Held::Yes => Ok(pin),
        Held::MerchantRefused => Err(owner_refusal),
        Held::FieldRefused => {
            // Only a closed shadow root that draws the field has a name here.
            let shadow = diagnose.is_some()
                && card_hit_test::closed_root(cdp, &pin.session, &pin.object)? == Some(true);
            Err(if shadow { TargetError::Refused("field-shadow") } else { REFUSED })
        }
    }
}

/// The frame of an attached target must still be the one of the proof.
fn check_frame(cdp: &mut dyn Cdp, session: &str, target: &FrameTarget, proof: &Proof) -> Result<()> {
    let frame = cdp::main_frame(cdp, session)?;
    let same = cdp::text(&frame, "id")? == target.frame_id
        && document_url(&frame)? == target.frame_url
        && frame.get("parentId").is_some_and(|parent| *parent == proof.parent_id);
    if same { Ok(()) } else { Err(REFUSED) }
}

/// Whether a pinned field still holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    Yes,
    /// The merchant's side refuses.
    MerchantRefused,
    /// The cause is in the field's own frame.
    FieldRefused,
}

pub fn check(cdp: &mut dyn Cdp, pin: &FramePin, target: &FrameTarget) -> Result<Held> {
    if prove(cdp, &pin.top_session, target)? != pin.proof {
        return Err(REFUSED);
    }
    let point = if pin.proof.in_process {
        if card_hit_test::closed_shadow(cdp, &pin.session, &pin.object)? {
            return Ok(Held::FieldRefused);
        }
        None
    } else {
        check_frame(cdp, &pin.session, target, &pin.proof)?;
        let point = card_hit_test::input_point(
            cdp,
            &pin.session,
            &pin.object,
            pin.input_node,
            &target.frame_id,
            None,
        )?;
        if point.is_none() {
            return Ok(Held::FieldRefused);
        }
        point
    };
    // The card frame cannot see the merchant page, so its owner's ancestors are checked there.
    if card_hit_test::closed_shadow(cdp, &pin.top_session, &pin.guard)? {
        return Ok(Held::MerchantRefused);
    }
    let point = match point {
        Some(point) => point,
        None => match card_hit_test::point(cdp, &pin.session, &pin.object)? {
            Some(point) => point,
            None => return Ok(Held::FieldRefused),
        },
    };
    // The guard maps the frame's own point through the iframe element to the top document.
    let mapped = cdp::call_on(cdp, &pin.guard, MERCHANT_CHECK, vec![point], &pin.top_session)?;
    // In the tab's own process the hit test must land on the field itself; else on the iframe element.
    let (node, frame) = if pin.proof.in_process {
        (pin.input_node, &target.frame_id)
    } else {
        (pin.owner_node, &pin.proof.parent_id)
    };
    let hit = card_hit_test::hit(cdp, &pin.top_session, cdp::value(&mapped), node, frame, None)?;
    Ok(if hit { Held::Yes } else { Held::MerchantRefused })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::browser_password::fake::{Direct, SharedTab, tab};

    const MERCHANT: &str = "https://www.merchant.test/checkout";
    const PROCESSOR: &str = "https://pay.processor.test";
    const CARD: &str = "https://js.stripe.com/v3/card.html";

    #[test]
    fn the_embedded_list_has_exact_origins() {
        assert!(!PROCESSOR_ORIGINS.is_empty());
        for origin in PROCESSOR_ORIGINS.iter() {
            assert_eq!(https_origin(&format!("{origin}/any/path?q#f"), LIMIT).as_ref(), Some(origin));
        }
        for value in [
            "http://pay.processor.test",
            "https://pay.processor.test/",
            "https://PAY.processor.test",
            "https://192.0.2.10",
            "https://[2001:db8::1]",
            "https://github.io",
            "https://user@pay.processor.test",
            "https://pay.processor.test:443",
            "https://*.processor.test",
            "",
        ] {
            assert_eq!(processor_origin(value), None, "{value}");
        }
        assert_eq!(processor_origin(PROCESSOR), Some(PROCESSOR));
    }

    #[test]
    fn one_rule_takes_the_merchant_site_or_a_processor() {
        let approved = [PROCESSOR.to_owned()];
        for (top, frame, relation) in [
            (MERCHANT, "https://www.merchant.test/other", Some(Relation::Merchant)),
            (MERCHANT, "https://pay.merchant.test/card", Some(Relation::Site)),
            (MERCHANT, "https://JS.Stripe.com:443/v3/x.html", Some(Relation::Processor)),
            (MERCHANT, "https://other.processor.test/card", Some(Relation::Processor)),
            (MERCHANT, "https://other.processor.test:8443/card", None),
            (MERCHANT, "https://js.stripe.com.evil.test/x", None),
            (MERCHANT, "https://m.stripe.com/x", None),
            (MERCHANT, "http://js.stripe.com/x", None),
            (MERCHANT, "https://user@js.stripe.com/x", None),
            (MERCHANT, "blob:https://js.stripe.com/0f0f", None),
            ("http://www.merchant.test/", CARD, None),
            ("https://127.0.0.1/pay", "https://10.0.0.1/pay", None),
            ("https://a.github.io/pay", "https://b.github.io/pay", None),
        ] {
            assert_eq!(frame_kind(top, frame, &approved), relation, "{frame}");
        }
        assert!(address_allowed(MERCHANT, CARD, &[]));
        assert!(!address_allowed(MERCHANT, "https://pay.merchant.test/", &approved));
        assert!(!address_allowed(CARD, CARD, &approved));
    }

    #[test]
    fn a_url_and_its_fragment_must_agree() {
        for (url, fragment, whole) in [
            ("https://a.test/x", "#card", Some("https://a.test/x#card")),
            ("https://a.test/x#card", "#card", Some("https://a.test/x#card")),
            ("https://a.test/x#card", "", Some("https://a.test/x#card")),
            ("https://a.test/x#card", "#other", None),
            ("https://a.test/x", "card", None),
        ] {
            let frame = json!({"url": url, "urlFragment": fragment});
            assert_eq!(document_url(frame.as_object().unwrap()).ok().as_deref(), whole);
        }
    }

    fn target() -> FrameTarget {
        FrameTarget {
            page_id: "page".into(),
            frame_id: "card".into(),
            top_url: MERCHANT.into(),
            frame_url: CARD.into(),
            frame_url_sha256: None,
            selector: "#number".into(),
            field: "cc-number".into(),
        }
    }

    /// A shop page with a card frame in the tab's process, or as a target of its own.
    fn shop(
        own_target: bool,
        mut change: impl FnMut(&str, &Value) -> Option<Value> + Send + 'static,
    ) -> SharedTab {
        let mut attached = false;
        tab(move |method, params| {
            if let Some(reply) = change(method, params) {
                return Some(reply);
            }
            let function = params["functionDeclaration"].as_str().unwrap_or_default();
            let card = json!({"id": "card", "url": CARD, "parentId": "top"});
            let top = json!({"id": "top", "url": MERCHANT});
            Some(match method {
                "Target.attachToTarget" => {
                    attached = true;
                    json!({"sessionId": "card-session"})
                }
                "Page.getFrameTree" if std::mem::take(&mut attached) => json!({"frameTree": {"frame": card}}),
                "Page.getFrameTree" if own_target => {
                    // The check after the pin reads the shop's tree, and then the card's.
                    attached = false;
                    json!({"frameTree": {"frame": top}})
                }
                "Page.getFrameTree" => json!({"frameTree": {"frame": top, "childFrames": [{"frame": card}]}}),
                "Target.getTargetInfo" => {
                    json!({"targetInfo": {"type": "iframe", "url": CARD, "parentId": "page",
                                                                "parentFrameId": "top"}})
                }
                "DOM.getFrameOwner" => json!({"backendNodeId": 7}),
                "DOM.resolveNode" => json!({"object": {"objectId": "owner"}}),
                "DOM.describeNode" => json!({"node": {"backendNodeId": 9}}),
                "DOM.getNodeForLocation" => json!({"backendNodeId": 9, "frameId": "card"}),
                "Runtime.getProperties" => json!({"result": [{"name": "length", "value": {"value": 0}}]}),
                "Runtime.callFunctionOn" if function == MERCHANT_CHECK => {
                    json!({"result": {"value": {"x": 1.5, "y": 2.5}}})
                }
                "Runtime.callFunctionOn" if params["returnByValue"] == true => {
                    json!({"result": {"value": {"x": 1, "y": 2}}})
                }
                "Runtime.callFunctionOn" => json!({"result": {"type": "object", "objectId": "object"}}),
                "Runtime.evaluate" => json!({"result": {"type": "object", "objectId": "field"}}),
                _ => return None,
            })
        })
    }

    fn pin_in(tab: &SharedTab, diagnose: Option<Diagnose<'_>>) -> Result<FramePin> {
        let options = PinOptions { identity: false, purpose: None, allow_autocomplete_off: false };
        let mut browser = Direct(tab.clone());
        pin(&mut browser, "session", &target(), &PIN_SCRIPT, &options, &Clock::monotonic(), diagnose)
    }

    #[test]
    fn a_frame_in_the_tabs_process_is_pinned_and_hit_tested_there() {
        let hits = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let seen = hits.clone();
        let tab = shop(false, move |method, params| {
            if method == "DOM.getNodeForLocation" {
                seen.lock().push((params["x"].clone(), params["y"].clone()));
            }
            None
        });
        let found = pin_in(&tab, None).unwrap();
        assert!(found.proof.in_process && found.session == "session" && found.owner_node == 7);
        assert_eq!(found.proof.chain, [("top".to_owned(), MERCHANT.to_owned())]);
        // Half pixels go to the even one.
        assert_eq!(*hits.lock(), [(json!(2), json!(2))]);
        assert_eq!(check(&mut Direct(tab), &found, &target()), Ok(Held::Yes));
    }

    #[test]
    fn each_refusal_of_a_card_frame_has_its_reason_or_none() {
        let reason = |reply: fn(&str, &Value) -> Option<Value>| {
            pin_in(&shop(false, reply), Some(&|_, _, _| Some("token-missing"))).unwrap_err().reason()
        };
        assert_eq!(
            reason(|method, _| (method == "Page.getFrameTree").then(
                || json!({"frameTree": {"frame": {"id": "top", "url": "https://www.merchant.test/"}}})
            )),
            Some("page-changed")
        );
        assert_eq!(
            reason(|method, _| (method == "Page.getFrameTree").then(|| {
                json!({"frameTree": {"frame": {"id": "top", "url": MERCHANT}, "childFrames": [{
                    "frame": {"id": "ad", "url": "https://ads.test/", "parentId": "top"},
                    "childFrames": [{"frame": {"id": "card", "url": CARD, "parentId": "ad"}}]}]}})
            })),
            Some("frame-cross-site")
        );
        let refused = |method: &str| {
            (method == "Runtime.evaluate").then(|| json!({"result": {"type": "object", "subtype": "null"}}))
        };
        assert_eq!(pin_in(&shop(false, move |method, _| refused(method)), None).unwrap_err(), REFUSED);
        assert_eq!(
            reason(|method, _| (method == "Runtime.evaluate")
                .then(|| json!({"result": {"type": "object", "subtype": "null"}}))),
            Some("token-missing")
        );
        // Another node takes the click.
        let covered = |method: &str, _: &Value| {
            (method == "DOM.getNodeForLocation").then(|| json!({"backendNodeId": 1, "frameId": "card"}))
        };
        assert_eq!(reason(covered), Some("frame-owner"));
        assert_eq!(pin_in(&shop(false, covered), None).unwrap_err(), REFUSED);
        assert_eq!(reason(|method, _| (method == "DOM.resolveNode").then(|| json!("error"))), None);
    }

    #[test]
    fn a_frame_with_its_own_target_must_hang_below_the_shop() {
        let info = |changes: Value| {
            shop(true, move |method, params| {
                if method != "Target.getTargetInfo" {
                    return None;
                }
                if params["targetId"] == "ad" {
                    return Some(json!({"targetInfo": {"type": "iframe"}}));
                }
                let mut info =
                    json!({"type": "iframe", "url": CARD, "parentId": "page", "parentFrameId": "top"});
                info.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
                Some(json!({ "targetInfo": info }))
            })
        };
        let prove = |changes| prove(&mut Direct(info(changes)), "session", &target());
        assert!(!prove(json!({})).unwrap().in_process);
        assert_eq!(prove(json!({"parentId": "ad"})), Err(CROSS_SITE));
        for changes in [
            json!({"type": "page"}),
            json!({"url": "https://js.stripe.com/x"}),
            json!({"parentFrameId": "gone"}),
        ] {
            assert_eq!(prove(changes), Err(FRAME_CHANGED));
        }
    }

    #[test]
    fn a_long_frame_url_comes_back_only_with_its_digest() {
        let long = format!("{CARD}?{}", "x".repeat(LIMIT));
        let tree = json!({"frameTree": {"frame": {"id": "card", "url": long}}});
        let resolve = |digest: String, origin: &str| {
            let tree = tree.clone();
            let tab = tab(move |method, _| (method == "Page.getFrameTree").then(|| tree.clone()));
            let mut target =
                FrameTarget { frame_url: origin.into(), frame_url_sha256: Some(digest), ..target() };
            resolve_frame(&mut Direct(tab), "session", &mut target).map(|()| target.frame_url)
        };
        assert_eq!(resolve(sha256(&long), "https://js.stripe.com").unwrap(), long);
        assert_eq!(resolve(sha256("other"), "https://js.stripe.com"), Err(FRAME_CHANGED));
        assert_eq!(resolve(sha256(&long), "https://other.test"), Err(FRAME_CHANGED));
    }
}
