//! An application whose elements, answers and faults come from JSON.
//!
//! `nodes[0]` is the application. A node has `attributes`, `settable`, `parameterized`, `children`, `pid` and, for a
//! write, `text` and `limit`. A missing attribute is unsupported, and `{"error": CODE}` stands for a status.

use super::{Answer, Attribute, Identity, Status, System, Value};
use parking_lot::Mutex;
use std::sync::Arc;

#[derive(Clone)]
pub struct Fake(pub Arc<Mutex<Value>>);

fn failure(value: &Value) -> Option<Status> {
    value.get("error").and_then(Value::as_i64).map(|code| Status::from_code(code as i32))
}

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

impl Fake {
    pub fn new(value: Value) -> Self {
        Fake(Arc::new(Mutex::new(value)))
    }

    fn part(&self, node: usize, part: &str, name: &str) -> Answer<Value> {
        let value = self.0.lock()["nodes"][node][part].get(name).cloned();
        let value = value.ok_or(Status::AttributeUnsupported)?;
        failure(&value).map_or(Ok(value), Err)
    }

    fn children_of(&self, node: usize) -> Answer<Vec<usize>> {
        let value = self.0.lock()["nodes"][node]["children"].clone();
        if let Some(status) = failure(&value) {
            return Err(status);
        }
        let children = value.as_array().ok_or(Status::AttributeUnsupported)?;
        Ok(children.iter().filter_map(Value::as_u64).map(|child| child as usize).collect())
    }
}

fn attribute(value: &Value) -> Attribute<usize> {
    let pair = |name: &str| Some((value.get(name)?.get(0)?.as_f64()?, value.get(name)?.get(1)?.as_f64()?));
    match value {
        Value::Bool(value) => Attribute::Bool(*value),
        Value::String(text) => Attribute::Text(units(text).into()),
        Value::Number(number) => number.as_i64().map_or(Attribute::Other, Attribute::Integer),
        value => match (value.get("node").and_then(Value::as_u64), pair("point"), pair("size")) {
            (Some(node), ..) => Attribute::Node(node as usize),
            (_, Some((x, y)), _) => Attribute::Point(x, y),
            (_, _, Some((width, height))) => Attribute::Size(width, height),
            _ => Attribute::Other,
        },
    }
}

impl System for Fake {
    type Node = usize;

    fn trusted(&self) -> bool {
        self.0.lock()["trusted"] == true
    }

    fn identity(&self, _pid: i32) -> Option<Identity> {
        let value = self.0.lock()["identity"].clone();
        let started = (value.get(1)?.as_u64()?, value.get(2)?.as_u64()?);
        Some(Identity { executable: value[0].as_str()?.into(), started })
    }

    fn application(&self, _pid: i32) -> Answer<usize> {
        Ok(0)
    }

    fn attribute(&self, node: &usize, name: &'static str) -> Answer<Attribute<usize>> {
        self.part(*node, "attributes", name).map(|value| attribute(&value))
    }

    fn is_settable(&self, node: &usize, name: &'static str) -> Answer<bool> {
        self.part(*node, "settable", name).map(|value| value == true)
    }

    fn has_parameterized(&self, node: &usize, name: &'static str) -> Answer<bool> {
        let value = self.0.lock()["nodes"][*node]["parameterized"].clone();
        if let Some(status) = failure(&value) {
            return Err(status);
        }
        let names = value.as_array().ok_or(Status::ParameterizedUnsupported)?;
        Ok(names.iter().any(|value| value == name))
    }

    fn child_count(&self, node: &usize) -> Answer<i64> {
        self.children_of(*node).map(|children| children.len() as i64)
    }

    fn children(&self, node: &usize, count: usize) -> Answer<Vec<usize>> {
        let mut children = self.children_of(*node)?;
        children.truncate(count);
        Ok(children)
    }

    fn pid(&self, node: &usize) -> Answer<i32> {
        self.0.lock()["nodes"][*node]["pid"].as_i64().map(|pid| pid as i32).ok_or(Status::Other)
    }

    fn element_at(&self, x: f64, y: f64) -> Answer<usize> {
        let state = self.0.lock();
        let hit = state["screen"].as_array().and_then(|screen| {
            screen
                .iter()
                .find(|place| place["at"][0].as_f64() == Some(x) && place["at"][1].as_f64() == Some(y))
        });
        let hit = hit.ok_or(Status::NoValue)?;
        failure(hit).map_or_else(|| hit["node"].as_u64().map(|node| node as usize).ok_or(Status::Other), Err)
    }

    fn set_text(&self, node: &usize, value: &str) -> Answer<()> {
        let mut state = self.0.lock();
        let node = &mut state["nodes"][*node];
        if let Some(status) = failure(&node["write"]) {
            return Err(status);
        }
        let limit = node["limit"].as_u64().map_or(usize::MAX, |limit| limit as usize);
        let count = units(value).len().min(limit);
        node["text"] = value.into();
        if let Some(mask) = node["mask"].as_str().map(str::to_owned) {
            node["attributes"]["AXValue"] = mask.repeat(count).into();
        } else {
            node["attributes"]["AXNumberOfCharacters"] = count.into();
        }
        Ok(())
    }

    fn text(&self, node: &usize, length: usize) -> Answer<Attribute<usize>> {
        let text = self.0.lock()["nodes"][*node]["text"].clone();
        if let Some(status) = failure(&text) {
            return Err(status);
        }
        let mut text = units(text.as_str().ok_or(Status::NoValue)?);
        text.truncate(length);
        Ok(Attribute::Text(text.into()))
    }
}
