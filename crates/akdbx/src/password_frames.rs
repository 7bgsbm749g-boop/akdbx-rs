//! Child-frame routes for password delivery, and the read-only list of a page's frames.
//!
//! A child-frame pin names the page target, the exact top-level URL, the frame ID and the frame's exact HTTPS
//! origin. The broker resolves the frame chain itself from the browser: in-process frames from the page's frame
//! tree, out-of-process ones from their own targets. It accepts the chain only when:
//!
//! * the top document has the exact URL that the caller verified;
//! * every document in the chain is an HTTPS secure context with a non-opaque origin, and all share one
//!   registrable domain as Chrome computes it (`domainAndRegistry`). Hosts without one, such as IP literals, must
//!   share one exact origin;
//! * the field frame's origin is exactly the one that the caller named. The saved login must have that origin
//!   later;
//! * each frame owner is a connected, visible `<iframe>` in its parent document: not in a shadow root, no
//!   `srcdoc`, and a `sandbox` only when it keeps both `allow-scripts` and `allow-same-origin`.
//!
//! The exact frame URLs, IDs, parents and targets are a proof that the fill compares again. A navigation of any
//! frame ends its isolated world and the retained owner guards, and both refuse delivery. The list has origins
//! and counts only: never a frame URL, a field value or a name that a page chose.

use crate::browser_password::cdp::{self, Cdp, Result};
use crate::json::{Object, Value, json};
use crate::site_url::{self, Origin};
use crate::target_error::TargetError;
use indexmap::IndexMap;
use std::collections::HashSet;
use std::time::Duration;

pub const PROTOCOL: i64 = 1;
pub const POLICY: &str = "same-site-chain-v1";
const MAX_DEPTH: usize = 8;
const MAX_FRAMES: usize = 256;
const MAX_OOPIFS: usize = 32;
const MAX_LISTED: usize = 64;

/// How the browser protocol and the web write an opaque origin.
const OPAQUE_ORIGINS: [&str; 2] = ["://", "null"];

/// Runs on the iframe element in its parent's isolated world, and keeps the owner, parent, document and
/// attributes. With `track`, any navigation of the parent, change of an owner attribute or removal of the owner
/// ends the guard for good, also when the page restores the state. No secret comes here.
pub const OWNER_GUARD: &str = include_str!("../assets/page_scripts/frame_owner_guard.js");
const OWNER_CHECK: &str = include_str!("../assets/page_scripts/frame_owner_check.js");
const DISPOSE: &str = include_str!("../assets/page_scripts/dispose.js");
/// Counts the visible fields of a frame, without their values.
pub const FIELD_COUNT: &str = include_str!("../assets/page_scripts/frame_field_count.js");

const REFUSED: TargetError = TargetError::Unavailable;
const FRAME_CHANGED: TargetError = TargetError::Refused("frame-changed");
const CROSS_SITE: TargetError = TargetError::Refused("frame-cross-site");
const BAD_OWNER: TargetError = TargetError::Refused("frame-owner");

/// A frame, and the session and target that reach it.
#[derive(Debug, Clone)]
pub struct FrameRecord {
    pub frame: Object,
    pub session: String,
    pub target: String,
}

pub type Frames = IndexMap<String, FrameRecord>;
/// The session of each target.
pub type Sessions = IndexMap<String, String>;

impl FrameRecord {
    fn id(&self) -> Result<&str> {
        cdp::text(&self.frame, "id")
    }

    fn parent(&self) -> Option<&str> {
        self.frame.get("parentId")?.as_str().filter(|id| !id.is_empty())
    }
}

/// One document of a proved chain. Any difference at the fill refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub frame: String,
    pub url: String,
    pub parent: Option<String>,
    pub target: String,
}

/// A verified chain from the top document to the field's frame.
#[derive(Debug, Clone)]
pub struct Route {
    pub proof: Vec<Hop>,
    pub path: Vec<FrameRecord>,
    pub sessions: Sessions,
}

impl Route {
    /// The record of the field's frame.
    pub fn field(&self) -> Result<&FrameRecord> {
        self.path.last().ok_or(REFUSED)
    }
}

/// A retained owner guard: its session and object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guard {
    pub session: String,
    pub object: String,
}

/// The exact URL of a frame. The browser gives the fragment on its own, with its `#`; nothing is decoded.
pub fn document_url(frame: &Object) -> Result<String> {
    let url = cdp::text(frame, "url")?;
    let fragment = match frame.get("urlFragment") {
        Some(fragment) => fragment.as_str().ok_or(REFUSED)?,
        None => "",
    };
    if url.contains('#') || !fragment.is_empty() && !fragment.starts_with('#') {
        return Err(REFUSED);
    }
    Ok(format!("{url}{fragment}"))
}

/// The frame's own HTTPS security origin, which must match its URL.
fn origin_of(frame: &Object) -> Result<Origin> {
    let expected = site_url::https_origin(&document_url(frame)?).map_err(|_| REFUSED)?;
    let origin = site_url::canonical_origin(cdp::text(frame, "securityOrigin")?).map_err(|_| REFUSED)?;
    let secure = frame.get("secureContextType").is_none_or(|kind| kind.is_null() || kind == "Secure");
    if origin == expected && secure { Ok(origin) } else { Err(REFUSED) }
}

fn site(frame: &Object) -> Result<&str> {
    match frame.get("domainAndRegistry") {
        None => Ok(""),
        Some(site) => site.as_str().filter(|site| site.chars().count() <= 255).ok_or(REFUSED),
    }
}

fn add_tree(frames: &mut Frames, tree: Object, session: &str, target: &str) -> Result<()> {
    let mut pending = vec![Value::Object(tree)];
    while let Some(node) = pending.pop() {
        let Value::Object(mut node) = node else { return Err(REFUSED) };
        let Some(Value::Object(frame)) = node.remove("frame") else { return Err(REFUSED) };
        let id = cdp::text(&frame, "id")?.to_owned();
        // One ID must name one document.
        if frames.len() >= MAX_FRAMES || frames.contains_key(&id) {
            return Err(REFUSED);
        }
        frames.insert(id, FrameRecord { frame, session: session.to_owned(), target: target.to_owned() });
        match node.remove("childFrames") {
            None => {}
            Some(Value::Array(children)) => pending.extend(children),
            Some(_) => return Err(REFUSED),
        }
    }
    Ok(())
}

/// Every frame of one tab that can be reached, with a bounded number of out-of-process targets. Only iframe
/// targets below this page are attached; the caller detaches the sessions that it does not keep.
fn forest(cdp: &mut dyn Cdp, top_session: &str, page: &str) -> Result<(Frames, Sessions)> {
    let mut frames = Frames::new();
    let mut sessions = Sessions::from([(page.to_owned(), top_session.to_owned())]);
    add_tree(&mut frames, cdp::frame_tree(cdp, top_session)?, top_session, page)?;
    let infos: Vec<Object> = cdp::targets(cdp)?
        .into_iter()
        .filter(|info| info.get("type").is_some_and(|t| t == "iframe"))
        .collect();
    let mut progress = true;
    while progress {
        progress = false;
        for info in &infos {
            let id = |key| info.get(key).and_then(Value::as_str);
            let (Some(target), Some(parent), Some(parent_frame)) =
                (id("targetId"), id("parentId"), id("parentFrameId"))
            else {
                continue;
            };
            if sessions.contains_key(target)
                || !sessions.contains_key(parent)
                || !frames.contains_key(parent_frame)
            {
                continue;
            }
            if sessions.len() > MAX_OOPIFS {
                return Ok((frames, sessions));
            }
            // An unrelated iframe can go away; its frames then stay unknown.
            let Ok(session) = cdp::attach(cdp, target) else { continue };
            sessions.insert(target.to_owned(), session.clone());
            let tree = cdp::frame_tree(cdp, &session)?;
            let root = tree.get("frame").and_then(Value::as_object).ok_or(REFUSED)?;
            if cdp::text(root, "id")? != target || cdp::text(root, "parentId")? != parent_frame {
                return Err(REFUSED);
            }
            add_tree(&mut frames, tree, &session, target)?;
            progress = true;
        }
    }
    Ok((frames, sessions))
}

/// The records from the top document to a frame. An unknown or detached frame refuses.
fn chain(frames: &Frames, frame: &str) -> Result<Vec<FrameRecord>> {
    let mut path = vec![frames.get(frame).ok_or(FRAME_CHANGED)?];
    while let Some(parent) = path[path.len() - 1].parent() {
        if path.len() > MAX_DEPTH {
            return Err(REFUSED);
        }
        path.push(frames.get(parent).ok_or(REFUSED)?);
    }
    Ok(path.into_iter().rev().cloned().collect())
}

/// Apply the same-site rule to a chain, and return the proof that the fill compares.
fn check_chain(path: &[FrameRecord], top_url: &str, frame_origin: Option<&Origin>) -> Result<Vec<Hop>> {
    if path.len() < 2 || path.len() > MAX_DEPTH + 1 {
        return Err(REFUSED);
    }
    if document_url(&path[0].frame)? != top_url {
        return Err(TargetError::Refused("page-changed"));
    }
    let (mut origins, mut sites) = (Vec::new(), HashSet::new());
    for (depth, hop) in path.iter().enumerate() {
        // A sandbox without allow-same-origin: newer browsers report the opaque origin here, older ones leave it
        // to the owner check.
        let origin = hop.frame.get("securityOrigin").and_then(Value::as_str);
        if depth > 0 && origin.is_some_and(|origin| OPAQUE_ORIGINS.contains(&origin)) {
            return Err(BAD_OWNER);
        }
        origins.push(origin_of(&hop.frame)?);
        sites.insert(site(&hop.frame)?);
    }
    // Another site embeds a legitimate frame, or the reverse. Without a registrable domain, one exact origin.
    if sites.len() != 1 || sites.contains("") && origins.iter().any(|origin| *origin != origins[0]) {
        return Err(CROSS_SITE);
    }
    if origins.last() != frame_origin {
        return Err(FRAME_CHANGED);
    }
    path.iter()
        .map(|hop| {
            Ok(Hop {
                frame: hop.id()?.to_owned(),
                url: document_url(&hop.frame)?,
                parent: hop.frame.get("parentId").and_then(Value::as_str).map(str::to_owned),
                target: hop.target.clone(),
            })
        })
        .collect()
}

/// Retain one owner guard for each child document, in its parent. Each guard joins `guards` as soon as it
/// exists, so the caller can release it after a later failure.
pub fn owner_guards(
    cdp: &mut dyn Cdp,
    path: &[FrameRecord],
    track: bool,
    guards: &mut Vec<Guard>,
) -> Result<()> {
    for pair in path.windows(2) {
        let [parent, child] = pair else { continue };
        let session = &parent.session;
        let owner = cdp::frame_owner(cdp, child.id()?, session)?;
        let context = cdp::isolated_world(cdp, parent.id()?, "akdbx-password-owner-v1", session)?;
        let node = cdp::resolve_node(cdp, owner, context, session)?;
        let call = json!({"objectId": node, "functionDeclaration": OWNER_GUARD,
                          "arguments": [{"value": track}], "silent": true});
        let result = cdp.call("Runtime.callFunctionOn", call, Some(session))?;
        let object = cdp::object_id(&result).filter(|_| result["result"]["type"] == "object");
        guards.push(Guard { session: session.clone(), object: object.ok_or(BAD_OWNER)?.to_owned() });
    }
    Ok(())
}

/// Remove the listeners of owner guards. A failure changes nothing, because the connection ends after it.
pub fn release_guards(cdp: &mut dyn Cdp, guards: &[Guard]) {
    for guard in guards {
        let call = json!({"objectId": guard.object, "functionDeclaration": DISPOSE, "silent": true});
        let limit = Duration::from_millis(200);
        let _ = cdp.call_within("Runtime.callFunctionOn", call, Some(&guard.session), limit);
    }
}

fn guards_hold(cdp: &mut dyn Cdp, guards: &[Guard]) -> Result<bool> {
    for guard in guards {
        let result = cdp::call_on(cdp, &guard.object, OWNER_CHECK, vec![], &guard.session)?;
        if cdp::value(&result) != Some(&Value::Bool(true)) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Resolve and verify the route to a child frame. Only the sessions of its chain stay attached.
pub fn resolve(
    cdp: &mut dyn Cdp,
    top_session: &str,
    page: &str,
    top_url: &str,
    frame: &str,
    frame_origin: &Origin,
) -> Result<Route> {
    let (frames, mut sessions) = forest(cdp, top_session, page)?;
    let path = chain(&frames, frame)?;
    let proof = check_chain(&path, top_url, Some(frame_origin))?;
    sessions.retain(|target, session| {
        let used = path.iter().any(|hop| hop.target == *target);
        if !used {
            let _ = cdp.call("Target.detachFromTarget", json!({"sessionId": session}), None);
        }
        used
    });
    Ok(Route { proof, path, sessions })
}

/// Read the chain again from the retained sessions, and compare its proof and its owners.
pub fn verify(
    cdp: &mut dyn Cdp,
    route: &Route,
    top_url: &str,
    frame_origin: &Origin,
    guards: &[Guard],
) -> Result<bool> {
    let (Some(first), Some(last)) = (route.proof.first(), route.proof.last()) else { return Err(REFUSED) };
    let mut frames = Frames::new();
    for (target, session) in &route.sessions {
        if *target != first.target && cdp::target_info(cdp, target)?.get("type") != Some(&json!("iframe")) {
            return Ok(false);
        }
        add_tree(&mut frames, cdp::frame_tree(cdp, session)?, session, target)?;
    }
    let path = chain(&frames, &last.frame)?;
    Ok(check_chain(&path, top_url, Some(frame_origin))? == route.proof && guards_hold(cdp, guards)?)
}

/// The visible password and text fields of a frame that a pin accepts.
fn count_fields(cdp: &mut dyn Cdp, frame: &str, session: &str) -> Option<Value> {
    let context = cdp::isolated_world(cdp, frame, "akdbx-password-list-v1", session).ok()?;
    let evaluation = json!({"expression": FIELD_COUNT, "contextId": context, "returnByValue": true,
                            "silent": true, "timeout": 500});
    let result = cdp.call("Runtime.evaluate", evaluation, Some(session)).ok()?;
    let counts = cdp::value(&result)?;
    let count = |key: &str| counts.get(key)?.as_u64().filter(|count| *count <= 512);
    Some(json!({"password": count("password")?, "text": count("text")?}))
}

/// The frames of one tab with their origins, whether a pin can use them, and their visible field counts.
pub fn listing(cdp: &mut dyn Cdp, top_session: &str, page: &str, top_url: &str) -> Result<Value> {
    let (frames, _) = forest(cdp, top_session, page)?;
    let top = frames.values().find(|record| record.parent().is_none()).ok_or(REFUSED)?;
    if top.target != page || document_url(&top.frame)? != top_url {
        return Err(REFUSED);
    }
    let mut entries = Vec::new();
    for (id, record) in frames.iter().take(MAX_LISTED) {
        let Ok(path) = chain(&frames, id) else { continue };
        let origin = origin_of(&record.frame).ok();
        let eligible = if path.len() == 1 {
            origin.is_some()
        } else {
            // The same owner rules as a pin. The guards track nothing, so nothing needs a release.
            check_chain(&path, top_url, origin.as_ref()).is_ok()
                && owner_guards(cdp, &path, false, &mut Vec::new()).is_ok()
        };
        let fields = if eligible { count_fields(cdp, id, &record.session) } else { None };
        entries.push(json!({
            "frame_id": id, "parent_frame_id": record.frame.get("parentId"), "depth": path.len() - 1,
            "origin": origin.map_or("opaque-or-insecure".to_owned(), |origin| origin.to_string()),
            "out_of_process": record.target != page, "eligible": eligible, "visible_fields": fields,
        }));
    }
    Ok(json!({"ok": true, "page_id": page, "main_frame_id": top.id()?, "frame_policy": POLICY,
              "frames": entries, "truncated": frames.len() > MAX_LISTED}))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::browser_password::fake::{Direct, SharedTab, tab};

    const TOP: &str = "https://login.example.com/signin?step=1";

    fn frame(id: &str, url: &str, parent: Option<&str>) -> Object {
        let (path, fragment) = url.split_once('#').unwrap_or((url, ""));
        let origin: String = url.splitn(4, '/').take(3).collect::<Vec<_>>().join("/");
        let mut frame = json!({"id": id, "url": path, "securityOrigin": origin, "domainAndRegistry": "example.com",
                               "secureContextType": "Secure"});
        if !fragment.is_empty() {
            frame["urlFragment"] = json!(format!("#{fragment}"));
        }
        if let Some(parent) = parent {
            frame["parentId"] = json!(parent);
        }
        frame.as_object().unwrap().clone()
    }

    fn record(frame: Object) -> FrameRecord {
        FrameRecord { frame, session: "s".into(), target: "page".into() }
    }

    fn good_chain() -> Vec<FrameRecord> {
        vec![
            record(frame("top", TOP, None)),
            record(frame("mid", "https://sso.example.com/mid", Some("top"))),
            record(frame("leaf", "https://auth.example.com/form#x", Some("mid"))),
        ]
    }

    fn origin(text: &str) -> Origin {
        site_url::canonical_origin(text).unwrap()
    }

    fn check(path: &[FrameRecord], top: &str, own: &str) -> Result<Vec<Hop>> {
        check_chain(path, top, Some(&origin(own)))
    }

    #[test]
    fn the_proof_has_the_exact_urls_parents_and_targets() {
        let proof = check(&good_chain(), TOP, "https://auth.example.com").unwrap();
        let hop = |frame: &str, url: &str, parent: Option<&str>| Hop {
            frame: frame.into(),
            url: url.into(),
            parent: parent.map(str::to_owned),
            target: "page".into(),
        };
        let expected = [
            hop("top", TOP, None),
            hop("mid", "https://sso.example.com/mid", Some("top")),
            hop("leaf", "https://auth.example.com/form#x", Some("mid")),
        ];
        assert_eq!(proof, expected);
    }

    #[test]
    fn a_chain_that_breaks_a_rule_refuses() {
        for (hop, changes, reason) in [
            (0, json!({"domainAndRegistry": "example.net"}), Some("frame-cross-site")),
            (1, json!({"domainAndRegistry": "example.net"}), Some("frame-cross-site")),
            (2, json!({"domainAndRegistry": "example.net"}), Some("frame-cross-site")),
            (1, json!({"securityOrigin": "null"}), Some("frame-owner")),
            (2, json!({"securityOrigin": "null"}), Some("frame-owner")),
            (2, json!({"securityOrigin": "://"}), Some("frame-owner")),
            (0, json!({"securityOrigin": "null"}), None),
            (0, json!({"securityOrigin": "://"}), None),
            (2, json!({"securityOrigin": "https://sso.example.com"}), None),
            (
                2,
                json!({"url": "http://auth.example.com/form", "securityOrigin": "http://auth.example.com"}),
                None,
            ),
            (2, json!({"secureContextType": "InsecureAncestor"}), None),
            (2, json!({"url": "about:blank"}), None),
            (2, json!({"domainAndRegistry": 1}), None),
            (0, json!({"url": "https://login.example.com/other"}), Some("page-changed")),
        ] {
            let mut path = good_chain();
            path[hop].frame.extend(changes.as_object().unwrap().clone());
            let error = check(&path, TOP, "https://auth.example.com").unwrap_err();
            assert_eq!(error.reason(), reason, "{hop} {changes}");
        }
        assert!(check(&good_chain()[..1], TOP, "https://login.example.com").is_err());
        assert_eq!(check(&good_chain(), TOP, "https://sso.example.com"), Err(FRAME_CHANGED));
    }

    #[test]
    fn hosts_without_a_site_need_one_exact_origin() {
        let top = "https://127.0.0.1:8443/a";
        for (child, own, works) in [
            ("https://127.0.0.1:8443/b", "https://127.0.0.1:8443", true),
            ("https://127.0.0.2:8443/b", "https://127.0.0.2:8443", false),
        ] {
            let mut path = vec![record(frame("t", top, None)), record(frame("c", child, Some("t")))];
            path.iter_mut().for_each(|hop| drop(hop.frame.insert("domainAndRegistry".into(), json!(""))));
            assert_eq!(check(&path, top, own).is_ok(), works);
        }
    }

    #[test]
    fn a_chain_has_a_limit_and_no_gap() {
        let mut frames = Frames::from([("f0".to_owned(), record(frame("f0", TOP, None)))]);
        for index in 1..=10 {
            let id = format!("f{index}");
            let parent = format!("f{}", index - 1);
            frames.insert(id.clone(), record(frame(&id, "https://a.example.com/x", Some(&parent))));
        }
        assert_eq!(chain(&frames, "f8").unwrap().len(), 9);
        assert!(chain(&frames, "f10").is_err());
        assert_eq!(chain(&frames, "missing").unwrap_err(), FRAME_CHANGED);
        frames.shift_remove("f3");
        assert_eq!(chain(&frames, "f5").unwrap_err(), REFUSED);
    }

    /// A tab whose child `child` has a target of its own; `changes` change that target's frame.
    fn split_tab(changes: Value) -> SharedTab {
        tab(move |method, params| {
            Some(match method {
                "Target.getTargets" => json!({"targetInfos": [
                    {"type": "page", "targetId": "page", "url": TOP},
                    {"type": "iframe", "targetId": "other", "parentId": "elsewhere", "parentFrameId": "x"},
                    {"type": "iframe", "targetId": "child", "parentId": "page", "parentFrameId": "top"}]}),
                "Target.getTargetInfo" => json!({"targetInfo": {"type": "iframe"}}),
                "Target.attachToTarget" => json!({"sessionId": params["targetId"]}),
                "Page.getFrameTree" => return None,
                "DOM.getFrameOwner" => json!({"backendNodeId": 7}),
                "DOM.resolveNode" => json!({"object": {"objectId": "owner"}}),
                "Runtime.callFunctionOn" if params["functionDeclaration"] == OWNER_GUARD => {
                    json!({"result": changes.get("guard").cloned()
                           .unwrap_or(json!({"type": "object", "objectId": "guard"}))})
                }
                "Runtime.callFunctionOn" => json!({"result": {"value": true}}),
                _ => return None,
            })
        })
    }

    /// Gives each session its own frame tree.
    struct Split {
        direct: Direct,
        child: Object,
    }

    impl Cdp for Split {
        fn call_within(
            &mut self,
            method: &str,
            params: Value,
            session: Option<&str>,
            limit: Duration,
        ) -> Result<Object> {
            if method != "Page.getFrameTree" {
                return self.direct.call_within(method, params, session, limit);
            }
            let frame = if session == Some("child") { self.child.clone() } else { frame("top", TOP, None) };
            Ok(json!({"frameTree": {"frame": frame}}).as_object().unwrap().clone())
        }
    }

    fn split(changes: Value) -> Split {
        let mut child = frame("child", "https://auth.example.com/form", Some("top"));
        child.extend(changes["frame"].as_object().cloned().unwrap_or_default());
        Split { direct: Direct(split_tab(changes)), child }
    }

    #[test]
    fn a_child_with_its_own_target_is_resolved_and_checked_again() {
        let mut browser = split(json!({}));
        let own = origin("https://auth.example.com");
        let route = resolve(&mut browser, "session", "page", TOP, "child", &own).unwrap();
        assert_eq!(route.sessions.keys().collect::<Vec<_>>(), ["page", "child"]);
        assert_eq!(route.field().unwrap().session, "child");
        let mut guards = Vec::new();
        owner_guards(&mut browser, &route.path, true, &mut guards).unwrap();
        // The guard is in the parent's session.
        assert_eq!(guards, [Guard { session: "session".into(), object: "guard".into() }]);
        assert!(verify(&mut browser, &route, TOP, &own, &guards).unwrap());
        // Another document in the same frame is another proof.
        browser.child.insert("url".into(), json!("https://auth.example.com/next"));
        assert!(!verify(&mut browser, &route, TOP, &own, &guards).unwrap());
        browser.child.insert("id".into(), json!("new"));
        assert_eq!(verify(&mut browser, &route, TOP, &own, &guards), Err(FRAME_CHANGED));
    }

    #[test]
    fn a_target_that_is_not_the_named_child_refuses() {
        for changes in [json!({"id": "top"}), json!({"parentId": "other"}), json!({"parentId": null})] {
            let mut browser = split(json!({"frame": changes}));
            assert!(
                resolve(&mut browser, "session", "page", TOP, "child", &origin("https://auth.example.com"))
                    .is_err()
            );
        }
        for guard in [json!({"type": "object", "subtype": "null"}), json!({"type": "undefined"})] {
            let mut browser = split(json!({"guard": guard}));
            let own = origin("https://auth.example.com");
            let route = resolve(&mut browser, "session", "page", TOP, "child", &own).unwrap();
            assert_eq!(owner_guards(&mut browser, &route.path, true, &mut Vec::new()), Err(BAD_OWNER));
        }
    }

    #[test]
    fn a_listing_has_origins_and_no_url() {
        let mut browser = split(json!({"frame": {"domainAndRegistry": "example.net"}}));
        let list = listing(&mut browser, "session", "page", TOP).unwrap();
        assert!(!list.to_string().contains("signin") && !list.to_string().contains("/form"));
        assert_eq!(list["truncated"], false);
        let child = &list["frames"][1];
        assert_eq!((&child["eligible"], &child["visible_fields"]), (&json!(false), &Value::Null));
        assert_eq!((&child["origin"], &child["depth"]), (&json!("https://auth.example.com"), &json!(1)));
        assert_eq!(child["out_of_process"], true);
        assert_eq!(list["frames"][0]["parent_frame_id"], Value::Null);
    }
}
