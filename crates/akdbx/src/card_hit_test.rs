//! The browser's own hit tests. They need no mouse, skip click-through layers and never read a value.

use crate::browser_password::cdp::{self, Cdp, Result};
use crate::json::{Object, Value, json};
use crate::target_error::TargetError;

const NODE: &str = include_str!("../assets/page_scripts/pinned_node.js");
const GEOMETRY: &str = include_str!("../assets/page_scripts/pinned_point.js");
const PART: &str = include_str!("../assets/page_scripts/pinned_part.js");
/// Every element that draws the retained node, and each same-origin frame element above it. Null when the chain is
/// too long to check.
const ANCESTORS: &str = include_str!("../assets/page_scripts/drawing_ancestors.js");
const SHADOW_GROUP: &str = "akdbx-shadow-hosts";

/// Call a function on a retained object; the result stays an object.
fn call_for_object(
    cdp: &mut dyn Cdp,
    object: &str,
    function: &str,
    group: Option<&str>,
    session: &str,
) -> Result<Object> {
    let mut call = json!({"objectId": object, "functionDeclaration": function, "silent": true});
    if let Some(group) = group {
        call["objectGroup"] = json!(group);
    }
    cdp.call("Runtime.callFunctionOn", call, Some(session))
}

fn release(cdp: &mut dyn Cdp, object: &str, session: &str) -> Result<()> {
    cdp.call("Runtime.releaseObject", json!({"objectId": object}), Some(session)).map(drop)
}

/// The DOM node that a pin object retains.
pub fn retained_node(cdp: &mut dyn Cdp, session: &str, object: &str) -> Result<i64> {
    let result = call_for_object(cdp, object, NODE, None, session)?;
    let node = cdp::object_id(&result).ok_or(TargetError::Unavailable)?;
    let described = cdp.call("DOM.describeNode", json!({"objectId": node}), Some(session));
    release(cdp, node, session)?;
    let backend = cdp::number(&cdp::take_object(described?, "node")?, "backendNodeId")?;
    if backend > 0 { Ok(backend) } else { Err(TargetError::Unavailable) }
}

/// Where the pin's field is; `None` when its own check refuses.
pub fn point(cdp: &mut dyn Cdp, session: &str, object: &str) -> Result<Option<Value>> {
    let result = cdp::call_on(cdp, object, GEOMETRY, vec![], session)?;
    Ok(cdp::value(&result).filter(|point| point.is_object()).cloned())
}

/// A finite page coordinate as the whole pixel that the browser tests.
fn pixel(point: &Object, root: &str, local: &str) -> Option<i64> {
    let value = point.get(root).or_else(|| point.get(local))?.as_f64()?;
    (value.is_finite() && value.abs() < 1_073_741_824.0).then(|| value.round_ties_even() as i64)
}

/// Tells whether another node of the page, named by its backend ID, belongs to the field.
pub type OwnPart<'a> = &'a dyn Fn(&mut dyn Cdp, i64) -> Result<bool>;

/// Whether a click at a point reaches the node, in this frame.
///
/// The browser takes the root document's coordinates. Like `elementFromPoint`, the test skips click-through
/// layers: they take no click, and a cover cannot keep a value from the page that holds the field. An opaque
/// cover that takes clicks refuses. `part` accepts another node that belongs to the field.
pub fn hit(
    cdp: &mut dyn Cdp,
    session: &str,
    point: Option<&Value>,
    node: i64,
    frame: &str,
    part: Option<OwnPart<'_>>,
) -> Result<bool> {
    let Some(point) = point.and_then(Value::as_object) else { return Ok(false) };
    let (Some(x), Some(y)) = (pixel(point, "rootX", "x"), pixel(point, "rootY", "y")) else {
        return Ok(false);
    };
    let place = json!({"x": x, "y": y, "includeUserAgentShadowDOM": false, "ignorePointerEventsNone": false});
    let found = cdp.call("DOM.getNodeForLocation", place, Some(session))?;
    let Ok(backend) = cdp::number(&found, "backendNodeId") else { return Ok(false) };
    if found.get("frameId").and_then(Value::as_str) != Some(frame) {
        return Ok(false);
    }
    match part {
        _ if backend == node => Ok(true),
        Some(part) => part(cdp, backend),
        None => Ok(false),
    }
}

/// Whether the pin claims the node that was hit: a dropdown button's own text or icon.
pub fn own_part(cdp: &mut dyn Cdp, session: &str, object: &str, context: i64, backend: i64) -> Result<bool> {
    let node = cdp::resolve_node(cdp, backend, context, session)?;
    let call = json!({"objectId": object, "functionDeclaration": PART, "arguments": [{"objectId": node}],
                      "returnByValue": true, "silent": true});
    let result = cdp.call("Runtime.callFunctionOn", call, Some(session));
    release(cdp, &node, session)?;
    Ok(cdp::value(&result?) == Some(&json!(true)))
}

/// Whether a closed shadow root may draw the retained node, so that the page cannot check it.
///
/// The pin script checks the style of every element that draws the field. A field in a slot of a closed shadow
/// root is drawn through wrappers that neither the page nor an isolated world can reach; only the browser
/// protocol sees that the root exists. True also when the check cannot finish.
pub fn closed_shadow(cdp: &mut dyn Cdp, session: &str, object: &str) -> Result<bool> {
    Ok(closed_root(cdp, session, object)? != Some(false))
}

/// `Some(true)` for a closed root that was found, `None` when the check cannot finish.
pub fn closed_root(cdp: &mut dyn Cdp, session: &str, object: &str) -> Result<Option<bool>> {
    let found = find_closed_root(cdp, session, object);
    cdp.call("Runtime.releaseObjectGroup", json!({"objectGroup": SHADOW_GROUP}), Some(session))?;
    found
}

fn find_closed_root(cdp: &mut dyn Cdp, session: &str, object: &str) -> Result<Option<bool>> {
    let result = call_for_object(cdp, object, ANCESTORS, Some(SHADOW_GROUP), session)?;
    let Some(array) = cdp::object_id(&result) else { return Ok(None) };
    let listing = json!({"objectId": array, "ownProperties": true});
    let listed = cdp.call("Runtime.getProperties", listing, Some(session))?;
    let properties = listed.get("result").and_then(Value::as_array);
    let Some(properties) = properties.filter(|_| !listed.contains_key("exceptionDetails")) else {
        return Ok(None);
    };
    for property in properties {
        let name = property["name"].as_str().unwrap_or_default();
        if name.is_empty() || !name.bytes().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Some(element) = property["value"]["objectId"].as_str().filter(|id| !id.is_empty()) else {
            return Ok(None);
        };
        let described =
            cdp.call("DOM.describeNode", json!({"objectId": element, "depth": 0}), Some(session))?;
        let node = cdp::take_object(described, "node")?;
        let roots = node.get("shadowRoots").and_then(Value::as_array);
        if roots.into_iter().flatten().any(|root| root["shadowRootType"] == "closed") {
            return Ok(Some(true));
        }
    }
    Ok(Some(false))
}

/// The point of a field that shows and takes a click there, else `None`. With `context`, a part of the field
/// counts too.
pub fn input_point(
    cdp: &mut dyn Cdp,
    session: &str,
    object: &str,
    node: i64,
    frame: &str,
    context: Option<i64>,
) -> Result<Option<Value>> {
    if closed_shadow(cdp, session, object)? {
        return Ok(None);
    }
    let place = point(cdp, session, object)?;
    let part = |cdp: &mut dyn Cdp, backend| match context {
        Some(context) => own_part(cdp, session, object, context, backend),
        None => Ok(false),
    };
    Ok(if hit(cdp, session, place.as_ref(), node, frame, Some(&part))? { place } else { None })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::browser_password::fake::{Direct, tab};

    #[test]
    fn a_hit_is_the_exact_node_in_its_frame() {
        let test = |point: Value, reply: Value| {
            let tab = tab(move |method, _| (method == "DOM.getNodeForLocation").then(|| reply.clone()));
            hit(&mut Direct(tab), "s", Some(&point), 9, "f", None).unwrap()
        };
        let own = json!({"backendNodeId": 9, "frameId": "f"});
        assert!(test(json!({"x": 1.2, "y": 3}), own.clone()));
        assert!(test(json!({"x": null, "y": 3, "rootX": 1, "rootY": 2}), own.clone()));
        for point in [json!(null), json!({}), json!({"x": true, "y": 1}), json!({"x": 1, "y": 1_073_741_824})]
        {
            assert!(!test(point, own.clone()));
        }
        for reply in [
            json!({"backendNodeId": 8, "frameId": "f"}),
            json!({"backendNodeId": 9, "frameId": "g"}),
            json!({}),
        ] {
            assert!(!test(json!({"x": 1, "y": 1}), reply));
        }
    }

    #[test]
    fn only_a_finished_check_finds_no_closed_root() {
        let test = |properties: Value, roots: Value| {
            let tab = tab(move |method, _| {
                Some(match method {
                    "Runtime.callFunctionOn" => json!({"result": {"type": "object", "objectId": "list"}}),
                    "Runtime.getProperties" => properties.clone(),
                    "DOM.describeNode" => json!({"node": {"shadowRoots": roots}}),
                    _ => return None,
                })
            });
            let found = closed_root(&mut Direct(tab.clone()), "s", "o").unwrap();
            assert_eq!(tab.lock().methods.last().unwrap(), "Runtime.releaseObjectGroup");
            assert_eq!(closed_shadow(&mut Direct(tab), "s", "o").unwrap(), found != Some(false));
            found
        };
        let one =
            json!({"result": [{"name": "0", "value": {"objectId": "e"}}, {"name": "length", "value": {}}]});
        assert_eq!(test(one.clone(), json!([{"shadowRootType": "open"}])), Some(false));
        assert_eq!(test(one.clone(), json!(null)), Some(false));
        assert_eq!(test(one, json!([{"shadowRootType": "open"}, {"shadowRootType": "closed"}])), Some(true));
        assert_eq!(test(json!({"result": [{"name": "0", "value": {}}]}), json!([])), None);
        assert_eq!(test(json!({}), json!([])), None);
        assert_eq!(test(json!({"result": [], "exceptionDetails": {}}), json!([])), None);
    }
}
