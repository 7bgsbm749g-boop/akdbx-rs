//! KeeAgent settings: the XML attachment that says which key an entry holds and whether an agent may use it.

use super::{SshKeyError, refused};
use crate::text;
use akdbx_kdbx::{Document, NodeId};

pub const MAX_SETTINGS_BYTES: usize = 16 * 1024;
const INVALID: SshKeyError = SshKeyError::Refused("KeeAgent settings are invalid");

/// The settings that decide whether and how a key is offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub allow: bool,
    pub confirm: bool,
    pub destination: bool,
    pub lifetime: bool,
    pub at_open: bool,
    /// Where the key is; only `attachment` is used.
    pub location: String,
    pub attachment: String,
}

/// The text of a document. KeePassXC writes UTF-16 with a byte order mark; other tools write UTF-8. The first
/// bytes decide, and only without a sign there the declaration's encoding counts.
fn decode(data: &[u8]) -> Option<String> {
    let utf16 = |data: &[u8], unit: fn([u8; 2]) -> u16| {
        let (pairs, rest) = data.as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().map(|pair| unit(*pair)).collect();
        if rest.is_empty() { String::from_utf16(&units).ok() } else { None }
    };
    match data {
        [0xff, 0xfe, rest @ ..] => return utf16(rest, u16::from_le_bytes),
        [0xfe, 0xff, rest @ ..] => return utf16(rest, u16::from_be_bytes),
        [0xef, 0xbb, 0xbf, rest @ ..] => return String::from_utf8(rest.to_vec()).ok(),
        [b'<', 0, b'?', 0, ..] => return utf16(data, u16::from_le_bytes),
        [0, b'<', 0, b'?', ..] => return utf16(data, u16::from_be_bytes),
        _ => {}
    }
    let end = data.windows(2).position(|pair| pair == b"?>").unwrap_or(0);
    let head = std::str::from_utf8(&data[..end]).unwrap_or("");
    let named = split_declaration(head).and_then(|head| declared(head, "encoding"));
    match named.map(str::to_ascii_lowercase).as_deref() {
        None | Some("utf-8" | "utf8") => String::from_utf8(data.to_vec()).ok(),
        Some("us-ascii" | "ascii") => data.is_ascii().then(|| data.iter().copied().map(char::from).collect()),
        Some("iso-8859-1" | "latin1" | "iso-latin-1") => Some(data.iter().copied().map(char::from).collect()),
        _ => None,
    }
}

/// What follows `<?xml` of an XML declaration.
fn split_declaration(text: &str) -> Option<&str> {
    text.strip_prefix("<?xml").filter(|rest| rest.starts_with([' ', '\t', '\r', '\n']))
}

/// A quoted value of an XML declaration.
fn declared<'a>(declaration: &'a str, name: &str) -> Option<&'a str> {
    let blanks = [' ', '\t', '\r', '\n'];
    let rest = declaration.split_once(name)?.1.trim_start_matches(blanks);
    let rest = rest.strip_prefix('=')?.trim_start_matches(blanks);
    let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    Some(rest[1..].split_once(quote)?.0)
}

/// Check an XML declaration and return the document after it.
fn body(text: &str) -> Option<&str> {
    let Some(rest) = split_declaration(text) else { return Some(text) };
    let (declaration, rest) = rest.split_once("?>")?;
    let version = declared(declaration, "version")?.strip_prefix("1.")?;
    let standalone = !declaration.contains("standalone")
        || matches!(declared(declaration, "standalone"), Some("yes" | "no"));
    let numeric = !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit());
    (numeric && standalone).then_some(rest)
}

/// Check the namespace prefixes below an element. `scope` holds the declared prefixes with their names.
fn check_names(doc: &Document, node: NodeId, scope: &mut Vec<(String, String)>) -> bool {
    let depth = scope.len();
    let mut valid = true;
    for (name, value) in doc.attributes(node) {
        if let Some(prefix) = name.strip_prefix("xmlns:") {
            valid &= !value.is_empty() && !matches!(prefix, "xml" | "xmlns" | "") && !prefix.contains(':');
            scope.push((prefix.to_owned(), value.clone()));
        }
    }
    let resolve = |name: &str| -> Option<(String, String)> {
        let Some((prefix, local)) = name.split_once(':') else {
            return Some((String::new(), name.to_owned()));
        };
        if local.is_empty() || local.contains(':') {
            return None;
        }
        if prefix == "xml" {
            return Some((prefix.to_owned(), local.to_owned()));
        }
        let (_, space) = scope.iter().rev().find(|(known, _)| known == prefix)?;
        Some((space.clone(), local.to_owned()))
    };
    let mut seen = Vec::new();
    for (name, _) in doc.attributes(node).iter().filter(|(name, _)| !name.starts_with("xmlns")) {
        match resolve(name) {
            Some(found) if !seen.contains(&found) => seen.push(found),
            _ => valid = false,
        }
    }
    let valid = valid
        && (!doc.is_element(node) || resolve(doc.tag(node)).is_some())
        && doc.children(node).iter().all(|child| check_names(doc, *child, scope));
    scope.truncate(depth);
    valid
}

/// The first child element with this name in no namespace.
fn find(doc: &Document, node: NodeId, name: &str) -> Option<NodeId> {
    doc.children_named(node, name).find(|child| doc.attribute(*child, "xmlns").is_none_or(str::is_empty))
}

/// The text before the first child element, without the blanks around it. A comment does not end the text.
fn leading_text(doc: &Document, node: NodeId) -> String {
    let mut found = doc.text(node).unwrap_or("").to_owned();
    for child in doc.children(node) {
        if !matches!(doc.kind(*child), akdbx_kdbx::xml::Kind::Comment) {
            break;
        }
        found.push_str(doc.tail(*child).unwrap_or(""));
    }
    text::strip(&found).to_owned()
}

/// Read the settings. No entity is resolved and no other document is loaded: a document type is refused.
pub fn parse(data: &[u8]) -> Result<Settings, SshKeyError> {
    if data.is_empty() || data.len() > MAX_SETTINGS_BYTES {
        return refused("KeeAgent settings are missing or too large");
    }
    let decoded = decode(data).ok_or(INVALID)?;
    let doc = Document::parse_with_namespaces(body(&decoded).ok_or(INVALID)?).map_err(|_| INVALID)?;
    let root = doc.root();
    let plain = doc.attribute(root, "xmlns").is_none_or(str::is_empty);
    if doc.tag(root) != "EntrySettings" || !plain || !check_names(&doc, root, &mut Vec::new()) {
        return Err(INVALID);
    }
    let value = |parent: NodeId, name: &str| {
        find(&doc, parent, name).map(|node| leading_text(&doc, node)).unwrap_or_default()
    };
    let flag = |name: &str, default: bool| match text::casefold(&value(root, name)).as_str() {
        "" => Ok(default),
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(INVALID),
    };
    let location = find(&doc, root, "Location");
    let placed = |name: &str| location.map(|node| value(node, name)).unwrap_or_default();
    let kind = placed("SelectedType");
    Ok(Settings {
        allow: flag("AllowUseOfSshKey", false)?,
        confirm: flag("UseConfirmConstraintWhenAdding", false)?,
        destination: flag("UseDestinationConstraintWhenAdding", false)?,
        lifetime: flag("UseLifetimeConstraintWhenAdding", false)?,
        // KeeAgent's default is on; KeePassXC writes the value explicitly.
        at_open: flag("AddAtDatabaseOpen", true)?,
        location: if kind.is_empty() { "attachment".to_owned() } else { kind },
        attachment: placed("AttachmentName"),
    })
}

/// The settings of a generated key: agent use on, no constraints.
pub fn write(attachment: &str) -> Vec<u8> {
    let attachment = attachment.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let text = include_str!("../../assets/keeagent_settings.xml").replace("__ATTACHMENT__", &attachment);
    // The platform's UTF-16 with its byte order mark, as KeePassXC writes it.
    let mut data = vec![0xff, 0xfe];
    data.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    data
}
