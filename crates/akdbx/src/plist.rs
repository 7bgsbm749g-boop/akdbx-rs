//! Property lists of launchd jobs in Apple's XML form.

use crate::json::{Object, Value, json};
use akdbx_kdbx::{Document, NodeId};

const HEADER: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
                      \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n";
const CONTROL: &str = "strings can't contain control characters; use bytes instead";

/// The bytes of a property list: sorted keys, one element on each line, and a tab for each level below the first.
pub fn dump(value: &Value) -> Result<Vec<u8>, &'static str> {
    let mut text = format!("{HEADER}<plist version=\"1.0\">\n");
    write(&mut text, 0, value)?;
    text.push_str("</plist>\n");
    Ok(text.into_bytes())
}

fn escaped(text: &str) -> Result<String, &'static str> {
    if text.contains(|c: char| c < ' ' && !matches!(c, '\t' | '\n' | '\r')) {
        return Err(CONTROL);
    }
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    Ok(text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;"))
}

fn write(text: &mut String, level: usize, value: &Value) -> Result<(), &'static str> {
    let mut line = |level: usize, content: &str| {
        text.extend(std::iter::repeat_n('\t', level));
        text.push_str(content);
        text.push('\n');
    };
    match value {
        Value::Bool(value) => line(level, if *value { "<true/>" } else { "<false/>" }),
        Value::Number(number) if !number.is_f64() => line(level, &format!("<integer>{number}</integer>")),
        Value::String(value) => line(level, &format!("<string>{}</string>", escaped(value)?)),
        Value::Array(items) if items.is_empty() => line(level, "<array/>"),
        Value::Array(items) => {
            line(level, "<array>");
            for item in items {
                write(text, level + 1, item)?;
            }
            text.extend(std::iter::repeat_n('\t', level));
            text.push_str("</array>\n");
        }
        Value::Object(items) if items.is_empty() => line(level, "<dict/>"),
        Value::Object(items) => {
            line(level, "<dict>");
            let mut items: Vec<_> = items.iter().collect();
            items.sort_by_key(|(key, _)| *key);
            for (key, value) in items {
                text.extend(std::iter::repeat_n('\t', level + 1));
                text.push_str(&format!("<key>{}</key>\n", escaped(key)?));
                write(text, level + 1, value)?;
            }
            text.extend(std::iter::repeat_n('\t', level));
            text.push_str("</dict>\n");
        }
        Value::Null | Value::Number(_) => return Err("a property list has no form for this value"),
    }
    Ok(())
}

/// Read a property list in the XML form. Dates and data are given as their text. `None` for anything else, also for
/// Apple's binary form.
pub fn parse(data: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(data).ok()?;
    // The XML reader takes no document type. Without a part in brackets it declares nothing, so it can go.
    let plain = match text.split_once("<!DOCTYPE") {
        None => text.to_owned(),
        Some((before, rest)) => {
            let (kind, after) = rest.split_once('>')?;
            if kind.contains('[') {
                return None;
            }
            format!("{before}{after}")
        }
    };
    let document = Document::parse_exact(&plain).ok()?;
    let root = document.root();
    match (document.tag(root), elements(&document, root).as_slice()) {
        ("plist", [value]) => read(&document, *value),
        _ => None,
    }
}

fn elements(document: &Document, parent: NodeId) -> Vec<NodeId> {
    document.children(parent).iter().copied().filter(|id| document.is_element(*id)).collect()
}

fn read(document: &Document, id: NodeId) -> Option<Value> {
    let children = elements(document, id);
    let text = document.text(id).unwrap_or_default();
    match document.tag(id) {
        "dict" => {
            let (pairs, rest) = children.as_chunks::<2>();
            let mut items = Object::new();
            for [key, value] in pairs {
                if document.tag(*key) != "key" {
                    return None;
                }
                let key = document.text(*key).unwrap_or_default().to_owned();
                items.insert(key, read(document, *value)?);
            }
            rest.is_empty().then_some(Value::Object(items))
        }
        "array" => {
            children.iter().map(|child| read(document, *child)).collect::<Option<_>>().map(Value::Array)
        }
        "true" => Some(json!(true)),
        "false" => Some(json!(false)),
        "string" | "date" | "data" => Some(json!(text)),
        "integer" => {
            let text = text.trim();
            match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                Some(digits) => u64::from_str_radix(digits, 16).ok().map(|number| json!(number)),
                None => text
                    .parse::<i64>()
                    .map(|number| json!(number))
                    .ok()
                    .or_else(|| text.parse::<u64>().map(|number| json!(number)).ok()),
            }
        }
        "real" => text.trim().parse::<f64>().ok().map(|number| json!(number)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_property_list_is_written_in_apples_form_and_read_again() {
        let value = json!({"b": [1, true, {"z": {}, "k": []}], "a": "<é & \">\n", "c": false});
        let text = "<plist version=\"1.0\">\n<dict>\n\t<key>a</key>\n\t<string>&lt;é &amp; \"&gt;\n</string>\n\t\
                    <key>b</key>\n\t<array>\n\t\t<integer>1</integer>\n\t\t<true/>\n\t\t<dict>\n\t\t\t<key>k</key>\n\
                    \t\t\t<array/>\n\t\t\t<key>z</key>\n\t\t\t<dict/>\n\t\t</dict>\n\t</array>\n\t<key>c</key>\n\t\
                    <false/>\n</dict>\n</plist>\n";
        let data = dump(&value).unwrap();
        assert_eq!(String::from_utf8(data.clone()).unwrap(), format!("{HEADER}{text}"));
        assert_eq!(parse(&data), Some(value));
        assert_eq!(dump(&json!(["\u{1}"])), Err(CONTROL));
        assert!(dump(&json!(null)).is_err() && dump(&json!(1.5)).is_err());
    }

    #[test]
    fn other_data_is_no_property_list() {
        for data in [
            "",
            "bplist00",
            "{}",
            "<plist/>",
            "<plist><dict><key>a</key></dict></plist>",
            "<plist><dict><string>a</string><true/></dict></plist>",
            "<plist><array/><array/></plist>",
            "<plist><other/></plist>",
            "<!DOCTYPE plist [<!ENTITY a \"b\">]><plist><string>&a;</string></plist>",
            "<plist><integer>x</integer></plist>",
        ] {
            assert_eq!(parse(data.as_bytes()), None, "{data}");
        }
        assert_eq!(parse(b"<plist><integer>0x3f</integer></plist>"), Some(json!(63)));
    }
}
