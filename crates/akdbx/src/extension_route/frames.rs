//! The frames of one tab, as the browser reports them, without an address or a value.

use super::channel::{Channel, is_stale};
use super::facts::{MAX_CHAIN, document_id, document_origin, has_other_keys, same_site_origin, text};
use super::hub::ExtensionHub;
use super::refusals::{ExtensionError, REFUSED, Result, require};
use super::{MAX_FRAMES, MAX_TABS};
use crate::json::{Object, Value, has_only, json};
use crate::page_url::LIMIT;
use crate::password_frames;
use indexmap::IndexMap;
use std::sync::Arc;

const MAX_FRAME_URL: usize = 8192;
const MAX_FIELDS: i64 = 512;

struct Frame<'a> {
    parent: Option<&'a str>,
    url: &'a str,
    visible_fields: &'a Value,
}

type Frames<'a> = IndexMap<&'a str, Frame<'a>>;

/// The connection and the tab of a page ID, such as `0a1b2c3d.17`.
pub(super) fn page_id(page: &str) -> Option<(&str, i64)> {
    let (channel, tab) = page.split_once('.')?;
    let hex = channel.len() == 8 && channel.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let number = (1..=10).contains(&tab.len()) && tab.bytes().all(|b| b.is_ascii_digit());
    (hex && number).then(|| Some((channel, tab.parse().ok()?)))?
}

impl ExtensionHub {
    /// The paired connections that a request means, and its tab when it names one.
    pub(super) fn channels_for(&self, request: &Object) -> Result<(Vec<Arc<Channel>>, Option<i64>)> {
        let page = match request.get("page_id") {
            None | Some(Value::Null) => None,
            Some(page) => Some(page.as_str().and_then(page_id).ok_or(REFUSED)?),
        };
        let state = self.state.lock();
        let named = |channel: &&Arc<Channel>| page.is_none_or(|(id, _)| channel.id == id);
        Ok((state.paired_channels().filter(named).cloned().collect(), page.map(|(_, tab)| tab)))
    }

    /// List the frames of the one tab that shows a URL, in the shape of the debugging route's list.
    pub fn frames(&self, request: &Object) -> Result<Value> {
        let mut keys = vec!["action", "password_protocol", "frame_protocol", "top_url", "route"];
        if request.contains_key("page_id") {
            keys.push("page_id");
        }
        require(
            has_only(request, &keys)
                && request["route"] == "extension"
                && request["password_protocol"].as_i64() == Some(1)
                && request["frame_protocol"].as_i64() == Some(password_frames::PROTOCOL),
        )?;
        let top_url = text(request.get("top_url"), LIMIT).ok_or(REFUSED)?;
        document_origin(top_url)?;
        let (channel, tab) = self.find_tab(request, top_url)?;
        let tab = tab.as_object().ok_or(REFUSED)?;
        let tab_id = tab.get("tab_id").and_then(Value::as_i64).ok_or(REFUSED)?;
        let frames = tab.get("frames").and_then(Value::as_array).ok_or(REFUSED)?;
        require((1..=MAX_FRAMES + 1).contains(&frames.len()))?;
        let frames = read(frames)?;
        let mut tops = frames.iter().filter(|(_, frame)| frame.parent.is_none());
        let (Some((main, top)), None) = (tops.next(), tops.next()) else { return Err(REFUSED) };
        require(top.url == top_url)?;
        let listed: Vec<Value> = frames.keys().take(MAX_FRAMES).map(|id| describe(&frames, id)).collect();
        Ok(json!({
            "ok": true, "page_id": format!("{}.{tab_id}", channel.id), "main_frame_id": main,
            "frame_policy": password_frames::POLICY, "route": "extension", "frames": listed,
            "truncated": frames.len() > MAX_FRAMES,
        }))
    }

    /// Ask the browsers for the tab. It must be the only one with this URL among all paired browsers.
    fn find_tab(&self, request: &Object, top_url: &str) -> Result<(Arc<Channel>, Value)> {
        let (channels, tab_id) = self.channels_for(request)?;
        let mut found = Vec::new();
        // The refusal of a browser that has the URL open names the fix that applies.
        let (mut refused, mut hidden) = (None, false);
        for channel in channels {
            let mut refusal = channel.refusal();
            if let Some(refusal) = refusal.take_if(|_| tab_id.is_some()) {
                // The page ID names this browser.
                return Err(ExtensionError::Build(refusal));
            }
            // A refused browser still answers: its open tabs count when an exact URL must be unique.
            let mut result = channel.call("frames", 10.0, json!({"top_url": top_url, "tab_id": tab_id}))?;
            let matching = if is_stale(&result) {
                channel.set_stale();
                refusal = channel.refusal();
                require(has_only(&result, &["ok", "error", "tabs"]))?;
                result["tabs"].as_u64().ok_or(REFUSED)? > 0
            } else {
                require(result.get("ok") == Some(&Value::Bool(true)))?;
                let Some(Value::Array(tabs)) = result.remove("tabs") else { return Err(REFUSED) };
                require(tabs.len() <= MAX_TABS)?;
                let matching = !tabs.is_empty();
                if refusal.is_none() {
                    found.extend(tabs.into_iter().map(|tab| (channel.clone(), tab)));
                }
                matching
            };
            if let Some(refusal) = refusal {
                if matching && !hidden {
                    (refused, hidden) = (Some(refusal), true);
                } else {
                    refused = refused.or(Some(refusal));
                }
            }
        }
        // A URL that is also open in a refused browser does not name one tab.
        if let Some(refused) = refused.filter(|_| hidden || found.is_empty()) {
            return Err(ExtensionError::Build(refused));
        }
        // Without one tab the caller must name the page.
        require(found.len() == 1)?;
        let (channel, tab) = found.pop().ok_or(REFUSED)?;
        require(tab_id.is_none_or(|id| tab["tab_id"].as_i64() == Some(id)))?;
        Ok((channel, tab))
    }
}

fn read(frames: &[Value]) -> Result<Frames<'_>> {
    let mut records = Frames::new();
    for frame in frames {
        let frame = frame.as_object().ok_or(REFUSED)?;
        require(has_only(frame, &["document_id", "parent_document_id", "url", "visible_fields"]))?;
        let id = document_id(frame.get("document_id")).ok_or(REFUSED)?;
        let parent = match &frame["parent_document_id"] {
            Value::Null => None,
            parent => Some(document_id(Some(parent)).ok_or(REFUSED)?),
        };
        let url = text(frame.get("url"), MAX_FRAME_URL).ok_or(REFUSED)?;
        let frame = Frame { parent, url, visible_fields: &frame["visible_fields"] };
        require(records.insert(id, frame).is_none())?;
    }
    Ok(records)
}

/// The counts of the fields that a frame shows, only in the expected form.
fn visible_fields(fields: &Value) -> Option<&Value> {
    let counts = fields.as_object().filter(|counts| !has_other_keys(counts, &["password", "text"]))?;
    let valid = |count: &Value| count.as_i64().is_some_and(|count| (0..=MAX_FIELDS).contains(&count));
    (counts.len() == 2 && counts.values().all(valid)).then_some(fields)
}

fn describe(frames: &Frames, id: &str) -> Value {
    let frame = &frames[id];
    let mut path = vec![frame];
    let mut above = frame.parent;
    while let Some(parent) = above.filter(|_| path.len() <= MAX_CHAIN).and_then(|parent| frames.get(parent)) {
        path.push(parent);
        above = parent.parent;
    }
    let complete = above.is_none() && path.len() <= MAX_CHAIN;
    let origin = document_origin(frame.url).ok();
    let eligible = complete && same_site_origin(path.iter().rev().map(|frame| frame.url)).is_ok();
    let shown = origin.map_or("opaque-or-insecure".to_owned(), |origin| origin.to_string());
    json!({
        "frame_id": id, "parent_frame_id": frame.parent, "depth": path.len() - 1, "origin": shown,
        "eligible": eligible, "visible_fields": visible_fields(frame.visible_fields).filter(|_| eligible),
    })
}
