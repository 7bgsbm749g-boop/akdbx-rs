//! Immutable version capsules inside the encrypted vault, never as plain files.
//!
//! KeePassXC indexes an entry's history by time. A capsule is an opaque attachment on a separate entry with
//! an identifier made from the content, so records of equal time and history limits cannot erase it.

use crate::json::{self, Object, Value, json};
use akdbx_kdbx::xml::{Kind, XML_SPACE};
use akdbx_kdbx::{
    Document, Entry, Group, NewEntry, NodeId, Vault, decode64, decode64_lenient, encode64, gunzip, gzip, time,
};
use chrono::DateTime;
use indexmap::IndexMap;
pub use iso::Stamp;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::io::Read;
use std::sync::Arc;
use uuid::{Uuid, uuid};

mod iso;

pub const POLICY: &str = "capsule-v1";
pub const ARCHIVE_UUID: Uuid = uuid!("f889158f-848d-5932-9887-364d8b37cb83");
const NAMESPACE: Uuid = uuid!("f5ba0e04-3220-5403-88af-8780ec6da434");
const MARKER: &str = "akdbx.version-capsules";
const CHECKSUM: &str = "akdbx.capsule-sha256";
const FILENAME: &str = "original-record.akdbx";
const SPACE_NAME: &str = "{http://www.w3.org/XML/1998/namespace}space";

/// A refusal with a fixed message that has no content of the vault.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PreservationError(pub Cow<'static, str>);

impl PreservationError {
    /// False for damage that this module did not expect. A caller answers it with its general error.
    pub fn expected(&self) -> bool {
        ![BROKEN_RECORD, BROKEN_TABLE].contains(&&*self.0)
    }
}

impl fmt::Display for PreservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PreservationError {}

fn refuse(message: &'static str) -> PreservationError {
    PreservationError(Cow::Borrowed(message))
}

const BROKEN_RECORD: &str = "a record has an invalid form; merge refused";
const BROKEN_TABLE: &str = "invalid binary table";

/// Capsule data by content identity, in the order found.
pub type Ledger = IndexMap<String, Arc<[u8]>>;

/// The attachments of a vault by number.
pub type Pool<'a> = BTreeMap<usize, Cow<'a, [u8]>>;

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The bytes of a text with two hexadecimal digits for each.
pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u32> = text.chars().map(|c| c.to_digit(16)).collect::<Option<_>>()?;
    let (pairs, rest) = digits.as_chunks();
    rest.is_empty().then(|| pairs.iter().map(|[high, low]| (high * 16 + low) as u8).collect())
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn packed_name(name: &str) -> &str {
    if name == XML_SPACE { SPACE_NAME } else { name }
}

fn packed_attributes(doc: &Document, node: NodeId) -> Object {
    doc.attributes(node).iter().map(|(name, value)| (packed_name(name).to_owned(), json!(value))).collect()
}

/// An element as `[tag, attributes, text, children, tail]`.
pub fn packed(doc: &Document, node: NodeId) -> Value {
    packed_with(doc, node, |_| true)
}

fn packed_with(doc: &Document, node: NodeId, keep: impl Fn(&str) -> bool) -> Value {
    let (tag, attributes) = match doc.kind(node) {
        Kind::Element(tag) => (tag.as_str(), packed_attributes(doc, node)),
        Kind::Comment => ("#comment", Object::new()),
        Kind::Instruction(target) => ("#pi", Object::from_iter([("target".to_owned(), json!(target))])),
    };
    let children: Vec<Value> = doc
        .children(node)
        .iter()
        .filter(|child| keep(doc.tag(**child)))
        .map(|child| packed(doc, *child))
        .collect();
    json!([tag, attributes, doc.text(node), children, doc.tail(node)])
}

fn text_or_none(value: &Value) -> Option<Option<&str>> {
    match value {
        Value::Null => Some(None),
        Value::String(text) if akdbx_kdbx::xml::valid_text(text) => Some(Some(text)),
        _ => None,
    }
}

fn valid_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn unpack_into(doc: &mut Document, value: &Value, depth: usize) -> Option<NodeId> {
    let items = value.as_array().filter(|items| matches!(items.len(), 4 | 5) && depth < 256)?;
    let (tag, attributes, children) = (items[0].as_str()?, items[1].as_object()?, items[3].as_array()?);
    let text = text_or_none(&items[2])?;
    let node = match tag {
        "#comment" => doc.create_comment(text.unwrap_or("")),
        "#pi" => doc.create_instruction(attributes.get("target")?.as_str()?, text.unwrap_or("")),
        tag => {
            if !valid_name(tag) {
                return None;
            }
            let node = doc.create(tag);
            for (name, value) in attributes {
                let name = if name == SPACE_NAME { XML_SPACE } else { name.as_str() };
                if name != XML_SPACE && !valid_name(name) {
                    return None;
                }
                doc.set_attribute(node, name, text_or_none(value)??);
            }
            node
        }
    };
    doc.set_text(node, text);
    if let Some(tail) = items.get(4) {
        doc.set_tail(node, text_or_none(tail)?);
    }
    for child in children {
        let child = unpack_into(doc, child, depth + 1)?;
        doc.append(node, child);
    }
    Some(node)
}

/// The element of a packed record, as a document of its own.
pub fn unpacked(value: &Value) -> Option<Document> {
    let mut doc = Document::new("unpacked");
    let node = unpack_into(&mut doc, value, 0)?;
    doc.is_element(node).then(|| doc.extract(node))
}

/// A time of a vault. KDBX 4 also accepts the text form of older vaults.
pub fn stamp(text: &str, major: u16) -> Option<Stamp> {
    if major >= 4
        && let Some(seconds) = decode64(text).and_then(|data| <[u8; 8]>::try_from(data).ok())
    {
        return time::after_origin(u64::from_le_bytes(seconds)).map(|time| Stamp::utc(time.naive_utc()));
    }
    iso::parse(&text.replace('Z', "+00:00"))
}

/// A time in ISO 8601 form, for a comparison between formats.
pub fn time_text(text: &str, major: u16) -> Option<String> {
    stamp(text, major).map(|stamp| stamp.text())
}

/// One spelling for each XML boolean; other text stays.
pub fn boolean(text: &str) -> &str {
    match text.to_lowercase().as_str() {
        "true" | "1" => "True",
        "false" | "0" => "False",
        _ => text,
    }
}

const STANDARD: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];
const ENTRY_FIELDS: [&str; 15] = [
    "IconID",
    "CustomIconUUID",
    "ForegroundColor",
    "BackgroundColor",
    "OverrideURL",
    "Tags",
    "Times",
    "String",
    "Binary",
    "AutoType",
    "CustomData",
    "QualityCheck",
    "PreviousParentGroup",
    "LastModificationTime",
    "EntryUUID",
];

/// The children whose order has no meaning, for each element that has such children.
fn unordered(tag: &str) -> Option<&'static [&'static str]> {
    Some(match tag {
        "Entry" => &ENTRY_FIELDS,
        "Times" => &[
            "LastModificationTime",
            "CreationTime",
            "LastAccessTime",
            "ExpiryTime",
            "Expires",
            "UsageCount",
            "LocationChanged",
        ],
        "String" | "Binary" => &["Key", "Value"],
        "Item" => &["Key", "Value", "LastModificationTime"],
        "CustomData" => &["Item"],
        "Association" => &["Window", "KeystrokeSequence"],
        "Icon" => &["Data", "Name", "LastModificationTime"],
        _ => return None,
    })
}

struct Canonical<'a> {
    doc: Document,
    pool: &'a Pool<'a>,
    major: u16,
}

impl Canonical<'_> {
    fn empty(&self, node: NodeId) -> bool {
        self.doc.attributes(node).is_empty() && self.doc.children(node).is_empty()
    }

    fn no_text(&self, node: NodeId) -> bool {
        self.doc.text(node).is_none_or(str::is_empty)
    }

    /// An explicit empty standard field means the same as no field.
    fn empty_standard_string(&self, node: NodeId) -> bool {
        let doc = &self.doc;
        let (Some(key), Some(value)) = (doc.child(node, "Key"), doc.child(node, "Value")) else {
            return false;
        };
        STANDARD.contains(&doc.text(key).unwrap_or(""))
            && self.no_text(value)
            && doc.attributes(node).is_empty()
            && doc.children(node).len() == 2
            && self.empty(key)
            && doc.attributes(value).iter().all(|(name, _)| name == "Protected")
            && boolean(doc.attribute(value, "Protected").unwrap_or("False")) == "False"
            && doc.children(value).is_empty()
    }

    fn drop_defaults(&mut self, times: bool) {
        let root = self.doc.root();
        for child in self.doc.children(root).to_vec() {
            let redundant = match self.doc.tag(child) {
                "UUID" | "History" => true,
                "Times" => !times,
                "ForegroundColor" | "BackgroundColor" | "OverrideURL" | "Tags" => {
                    self.no_text(child) && self.empty(child)
                }
                "IconID" => self.doc.text(child) == Some("0") && self.empty(child),
                "String" => self.empty_standard_string(child),
                _ => false,
            };
            if redundant {
                self.doc.discard(child);
            }
        }
        let Some(auto) = self.doc.child(root, "AutoType") else { return };
        for child in self.doc.children(auto).to_vec() {
            let text = self.doc.text(child).unwrap_or("");
            let missing = |tag| self.doc.find_text(child, tag).is_none_or(str::is_empty);
            let redundant = self.doc.attributes(child).is_empty()
                && match self.doc.tag(child) {
                    "Enabled" => boolean(text) == "True",
                    "DataTransferObfuscation" => text == "0",
                    "DefaultSequence" => text.is_empty(),
                    "Association" => {
                        missing("Window")
                            && missing("KeystrokeSequence")
                            && self.doc.children(child).iter().all(|part| {
                                matches!(self.doc.tag(*part), "Window" | "KeystrokeSequence")
                                    && self.empty(*part)
                            })
                    }
                    _ => false,
                };
            if redundant {
                self.doc.discard(child);
            }
        }
        if self.empty(auto) && self.doc.text(auto).unwrap_or("").trim().is_empty() {
            self.doc.discard(auto);
        }
    }

    fn visit(&self, node: NodeId, parent: &str, inherited_space: bool) -> Option<Value> {
        let doc = &self.doc;
        let tag = doc.tag(node);
        let space = doc.attribute(node, XML_SPACE).map_or(inherited_space, |value| value == "preserve");
        let mut attributes: Vec<(String, String)> = doc
            .attributes(node)
            .iter()
            .map(|(name, value)| (packed_name(name).to_owned(), value.clone()))
            .filter_map(|(name, value)| match name.as_str() {
                "Protected" if boolean(&value) == "False" => None,
                "Protected" => Some((name, boolean(&value).to_owned())),
                _ => Some((name, value)),
            })
            .collect();
        let mut text = doc.text(node).unwrap_or("").to_owned();
        if !doc.children(node).is_empty() && text.trim().is_empty() && !space {
            text.clear();
        }
        if matches!(tag, "Expires" | "Enabled") {
            text = boolean(&text).to_owned();
        }
        if parent == "Times" && (tag.ends_with("Time") || tag == "LocationChanged") {
            text = time_text(&text, self.major)?;
        }
        if tag == "Value" && parent == "Binary" && doc.child(doc.parent(node)?, "Value") == Some(node) {
            // The number of an attachment differs between vaults: name its content instead.
            let number = crate::selection::reference(doc, node)?;
            let content = format!("sha256:{}", sha256_hex(self.pool.get(&number)?));
            attributes.iter_mut().find(|(name, _)| name == "Ref")?.1 = content;
        }
        attributes.sort();
        let mut children = Vec::new();
        for child in doc.children(node) {
            if doc.is_element(*child) {
                children.push(self.visit(*child, tag, space)?);
            } else if let Some(tail) =
                doc.tail(*child).filter(|tail| !tail.trim().is_empty() || space && !tail.is_empty())
            {
                children.push(json!(["#text", [], tail, [], ""]));
            }
        }
        if tag == "Binary" {
            doc.child(node, "Value")?;
        }
        let known = |fields: &[&str]| {
            children.iter().all(|child| child[0].as_str().is_some_and(|tag| fields.contains(&tag)))
        };
        if unordered(tag).is_some_and(known) {
            children.sort_by_cached_key(json::canonical);
        } else if tag == "AutoType" {
            let (associations, mut others): (Vec<_>, Vec<_>) =
                children.into_iter().partition(|child| child[0] == "Association");
            others.sort_by_cached_key(json::canonical);
            others.extend(associations);
            children = others;
        }
        let tail = doc.tail(node).unwrap_or("");
        let tail = if parent.is_empty() || !inherited_space && tail.trim().is_empty() { "" } else { tail };
        Some(json!([tag, attributes, text, children, tail]))
    }
}

/// One form for records that mean the same, without a change to secrets or unknown metadata.
///
/// Whitespace between elements, the order of record fields, explicit empty standard fields, the spelling of
/// booleans and empty default auto-type settings do not matter. Whitespace in a value, empty custom fields,
/// attachment data and other metadata stay significant. `None` for a record with an invalid form.
pub fn canonical(node: Document, pool: &Pool<'_>, major: u16, times: bool) -> Option<Value> {
    let mut canonical = Canonical { doc: node, pool, major };
    canonical.drop_defaults(times);
    canonical.visit(canonical.doc.root(), "", false)
}

/// The attachment elements of a KDBX 3 vault. Its numbers are explicit: order and gaps have no meaning.
pub fn legacy_binary_table(vault: &Vault) -> Option<BTreeMap<usize, NodeId>> {
    let mut table = BTreeMap::new();
    let Some(container) = vault.meta("Binaries") else { return Some(table) };
    for node in vault.doc().children_named(container, "Binary") {
        let raw = vault.doc().attribute(node, "ID").unwrap_or("");
        if raw.is_empty()
            || !raw.bytes().all(|b| b.is_ascii_digit())
            || table.insert(raw.parse().ok()?, node).is_some()
        {
            return None;
        }
    }
    Some(table)
}

fn inflate(data: &[u8]) -> Option<Vec<u8>> {
    if data.starts_with(&[0x1f, 0x8b]) {
        return gunzip(data).ok().map(|data| data.to_vec());
    }
    let mut output = Vec::new();
    flate2::read::ZlibDecoder::new(data).read_to_end(&mut output).ok()?;
    Some(output)
}

pub fn binary_pool(vault: &Vault) -> Result<Pool<'_>, PreservationError> {
    if vault.version().0 >= 4 {
        return Ok(vault.inner_binaries().map(Cow::Borrowed).enumerate().collect());
    }
    let read = |node| {
        let doc = vault.doc();
        let data = decode64_lenient(doc.text(node).unwrap_or(""))?;
        if !data.is_empty() && doc.attribute(node, "Compressed") == Some("True") {
            inflate(&data)
        } else {
            Some(data)
        }
    };
    legacy_binary_table(vault)
        .and_then(|table| table.into_iter().map(|(id, node)| Some((id, Cow::Owned(read(node)?)))).collect())
        .ok_or(refuse(BROKEN_TABLE))
}

/// The meaning of a record with its times, without the counters that a read changes.
pub fn entry_signature(
    vault: &Vault,
    entry: Entry,
    pool: &Pool<'_>,
    ignore_location: bool,
) -> Result<Vec<u8>, PreservationError> {
    let mut doc = record(vault, entry);
    let root = doc.root();
    if ignore_location {
        for node in doc.find_all(root, "PreviousParentGroup") {
            doc.discard(node);
        }
    }
    if let Some(times) = doc.child(root, "Times") {
        for child in doc.children(times).to_vec() {
            let tag = doc.tag(child);
            if matches!(tag, "LastAccessTime" | "UsageCount") || ignore_location && tag == "LocationChanged" {
                doc.discard(child);
            }
        }
    }
    let value = canonical(doc, pool, vault.version().0, true).ok_or(refuse(BROKEN_RECORD))?;
    Ok(json::canonical(&value).into_bytes())
}

/// A copy of one record without its history.
pub(crate) fn record(vault: &Vault, entry: Entry) -> Document {
    let doc = vault.doc();
    let mut copy = Document::new("Entry");
    let root = copy.root();
    for (name, value) in doc.attributes(entry.0) {
        copy.set_attribute(root, name, value);
    }
    copy.set_text(root, doc.text(entry.0));
    copy.set_tail(root, doc.tail(entry.0));
    for child in doc.children(entry.0) {
        if doc.tag(*child) != "History" {
            let child = copy.copy_from(doc, *child);
            copy.append(root, child);
        }
    }
    copy
}

fn marker(vault: &Vault, group: Group) -> Option<&str> {
    let doc = vault.doc();
    doc.find_all(group.0, "CustomData/Item")
        .into_iter()
        .find(|item| doc.find_text(*item, "Key") == Some(MARKER))
        .and_then(|item| doc.find_text(item, "Value"))
}

pub fn is_archive_group(vault: &Vault, group: Group) -> bool {
    group.uuid(vault) == Some(ARCHIVE_UUID)
}

/// True for an entry in one of these groups, at any depth.
pub fn in_groups(vault: &Vault, entry: Entry, groups: &[Uuid]) -> bool {
    let mut group = entry.parent(vault);
    while let Some(current) = group {
        if current.uuid(vault).is_some_and(|uuid| groups.contains(&uuid)) {
            return true;
        }
        group = current.parent(vault);
    }
    false
}

fn outside(vault: &Vault, excluded: &[Uuid]) -> Vec<Entry> {
    // Decide for each group once: a vault has many more entries than groups.
    let mut found = Vec::new();
    let mut stack: Vec<Group> = vault.root_group().into_iter().collect();
    let doc = vault.doc();
    let mut hidden: HashSet<NodeId> = HashSet::new();
    while let Some(group) = stack.pop() {
        if group.uuid(vault).is_some_and(|uuid| excluded.contains(&uuid)) {
            hidden.insert(group.0);
            continue;
        }
        stack.extend(group.subgroups(vault));
    }
    for entry in vault.entries() {
        let mut node = doc.parent(entry.0);
        while node.is_some_and(|node| !hidden.contains(&node)) {
            node = node.and_then(|node| doc.parent(node));
        }
        if node.is_none() {
            found.push(entry);
        }
    }
    found
}

/// Every entry outside the archive of preserved versions.
pub fn active_entries(vault: &Vault) -> Vec<Entry> {
    outside(vault, &[ARCHIVE_UUID])
}

/// The entries of `active_entries`, one by one. This refuses an entry whose place is not known, because a group
/// around it has no identifier.
pub(crate) fn placed_entries(vault: &Vault) -> impl Iterator<Item = Result<Entry, PreservationError>> {
    let archived = |entry: Entry| {
        let mut group = entry.parent(vault);
        while let Some(current) = group {
            if current.uuid(vault).ok_or(refuse(BROKEN_RECORD))? == ARCHIVE_UUID {
                return Ok(true);
            }
            group = current.parent(vault);
        }
        Ok(false)
    };
    vault.entries().into_iter().filter_map(move |entry| match archived(entry) {
        Ok(archived) => (!archived).then_some(Ok(entry)),
        Err(error) => Some(Err(error)),
    })
}

fn recycle_bin_uuid(vault: &Vault) -> Option<Uuid> {
    vault.recycle_bin().filter(|group| !group.is_root(vault)).and_then(|group| group.uuid(vault))
}

/// Entries that are neither in the archive nor in the recycle bin.
pub fn live_entries(vault: &Vault) -> Vec<Entry> {
    let excluded: Vec<Uuid> = [Some(ARCHIVE_UUID), recycle_bin_uuid(vault)].into_iter().flatten().collect();
    outside(vault, &excluded)
}

/// The destination's settings stay in force: a foreign recycle bin cannot become a live folder.
pub fn verify_recycle_bins(candidate: &Vault, originals: &[&Vault]) -> Result<(), PreservationError> {
    let readable = |vault: &&Vault| {
        let doc = vault.doc();
        vault
            .meta("RecycleBinUUID")
            .is_none_or(|node| doc.text(node).and_then(decode64_lenient).is_some_and(|uuid| uuid.len() == 16))
    };
    if !originals.iter().chain([&candidate]).all(readable) {
        return Err(refuse(BROKEN_RECORD));
    }
    let own = recycle_bin_uuid(candidate);
    let foreign: Vec<Uuid> = originals
        .iter()
        .filter_map(|vault| recycle_bin_uuid(vault))
        .filter(|uuid| Some(*uuid) != own)
        .collect();
    if !foreign.is_empty()
        && live_entries(candidate).into_iter().any(|entry| in_groups(candidate, entry, &foreign))
    {
        return Err(refuse("merge would expose entries in a different recycle bin; target not replaced"));
    }
    Ok(())
}

fn capsule(vault: &Vault, entry: Entry, group: Group, pool: &Pool<'_>) -> Option<Value> {
    let doc = record(vault, entry);
    let root = doc.root();
    let mut attachments = Vec::new();
    for node in doc.children_named(root, "Binary") {
        let number = crate::selection::reference(&doc, doc.child(node, "Value")?)?;
        attachments.push(json!({"ref": number, "data": encode64(pool.get(&number)?)}));
    }
    let full = vault.doc();
    let icon = doc.find_text(root, "CustomIconUUID").filter(|icon| !icon.is_empty());
    let icons: Vec<Value> = match (icon, vault.meta("CustomIcons")) {
        (Some(icon), Some(all)) => full
            .children_named(all, "Icon")
            .filter(|node| full.find_text(*node, "UUID") == Some(icon))
            .map(|node| packed(full, node))
            .collect(),
        _ => Vec::new(),
    };
    let (major, minor) = vault.version();
    Some(json!({
        "schema": POLICY,
        "uuid": entry.uuid(vault)?.to_string(),
        "group_uuid": group.uuid(vault)?.to_string(),
        "group_path": group.path(vault),
        // Only the group's own metadata: not the records in it.
        "group_record": packed_with(full, group.0, |tag| tag != "Entry" && tag != "Group"),
        "format": [major, minor],
        "custom_icons": icons,
        "record": packed(&doc, root),
        "attachments": attachments,
    }))
}

/// The hash that names a capsule: the meaning of the record, its group and its icon.
pub fn capsule_identity(payload: &Value) -> Option<String> {
    let doc = unpacked(&payload["record"])?;
    if payload["schema"] != POLICY || doc.tag(doc.root()) != "Entry" {
        return None;
    }
    let original = Uuid::parse_str(payload["uuid"].as_str()?).ok()?;
    if decode64(doc.find_text(doc.root(), "UUID")?)? != original.as_bytes() {
        return None;
    }
    let mut pool = Pool::new();
    for item in payload["attachments"].as_array()? {
        pool.insert(
            usize::try_from(item["ref"].as_u64()?).ok()?,
            Cow::Owned(decode64(item["data"].as_str()?)?),
        );
    }
    let major = u16::try_from(payload["format"][0].as_u64()?).ok()?;
    let record = canonical(doc, &pool, major, true)?;
    let mut icons = Vec::new();
    for icon in payload.get("custom_icons").map_or(Some(&Vec::new()), Value::as_array)? {
        let mut icon = unpacked(icon)?;
        let data = icon.child(icon.root(), "Data")?;
        let hash = sha256_hex(&decode64_lenient(icon.text(data).unwrap_or(""))?);
        icon.set_text(data, Some(&hash));
        icons.push(canonical(icon, &Pool::new(), major, true)?);
    }
    icons.sort_by_cached_key(json::canonical);
    let group = Uuid::parse_str(payload["group_uuid"].as_str()?).ok()?;
    Some(sha256_hex(
        json::canonical(&json!([original.to_string(), group.to_string(), record, icons])).as_bytes(),
    ))
}

fn alias(identity: &str) -> Uuid {
    Uuid::new_v5(&NAMESPACE, identity.as_bytes())
}

fn read_capsule(
    vault: &Vault,
    entry: Entry,
    pool: &Pool<'_>,
    trusted: &HashMap<Uuid, (&String, &Arc<[u8]>)>,
) -> Option<(String, Arc<[u8]>)> {
    let attachments = entry.attachments(vault);
    let [(Some(FILENAME), Some(number))] = attachments[..] else { return None };
    let data = pool.get(&number)?;
    if !entry.history(vault).is_empty() || entry.field(vault, CHECKSUM) != Some(&sha256_hex(data)) {
        return None;
    }
    let uuid = entry.uuid(vault)?;
    // Data equal to a capsule that was checked in full proves the same identity.
    if let Some((identity, known)) = trusted.get(&uuid).filter(|(_, known)| known[..] == data[..]) {
        return Some(((*identity).clone(), Arc::clone(known)));
    }
    let identity = capsule_identity(&serde_json::from_slice(data).ok()?)?;
    (uuid == alias(&identity)).then(|| (identity, Arc::from(&data[..])))
}

/// Check the reserved group and every capsule before an input is used.
pub fn archives(vault: &Vault, trusted: Option<&Ledger>) -> Result<Ledger, PreservationError> {
    let mut found = Ledger::new();
    if vault.groups().into_iter().any(|group| group.uuid(vault).is_none()) {
        return Err(refuse(BROKEN_RECORD));
    }
    let groups: Vec<Group> =
        vault.groups().into_iter().filter(|group| is_archive_group(vault, *group)).collect();
    let Some(group) = groups.first().copied() else { return Ok(found) };
    if groups.len() != 1
        || group.is_root(vault)
        || marker(vault, group) != Some(POLICY)
        || !group.subgroups(vault).is_empty()
    {
        return Err(refuse("invalid preservation archive; merge refused"));
    }
    let trusted: HashMap<Uuid, _> =
        trusted.into_iter().flatten().map(|(key, data)| (alias(key), (key, data))).collect();
    let pool = binary_pool(vault)?;
    for entry in group.entries(vault) {
        let (identity, data) = read_capsule(vault, entry, &pool, &trusted)
            .filter(|(identity, _)| !found.contains_key(identity))
            .ok_or(refuse("invalid preserved version capsule; merge refused"))?;
        found.insert(identity, data);
    }
    Ok(found)
}

/// The capsules of all vaults, and with `capture` a new one for each version of each active entry.
pub fn collect(vaults: &[&Vault], capture: bool) -> Result<Ledger, PreservationError> {
    let mut ledger = Ledger::new();
    for vault in vaults {
        for (identity, data) in archives(vault, None)? {
            ledger.entry(identity).or_insert(data);
        }
        if !capture {
            continue;
        }
        let pool = binary_pool(vault)?;
        for entry in active_entries(vault) {
            let group = entry.parent(vault).ok_or(refuse(BROKEN_RECORD))?;
            for version in std::iter::once(entry).chain(entry.history(vault)) {
                let payload = capsule(vault, version, group, &pool).ok_or(refuse(BROKEN_RECORD))?;
                let identity = capsule_identity(&payload).ok_or(refuse(BROKEN_RECORD))?;
                ledger.entry(identity).or_insert_with(|| Arc::from(json::canonical(&payload).into_bytes()));
            }
        }
    }
    Ok(ledger)
}

/// Add protected attachment data and return its number.
pub fn append_binary(vault: &mut Vault, data: &[u8]) -> Result<usize, PreservationError> {
    append_binary_with(vault, data, true)
}

/// Add attachment data and return its number. Only KDBX 4 stores whether it is protected.
pub fn append_binary_with(
    vault: &mut Vault,
    data: &[u8],
    protected: bool,
) -> Result<usize, PreservationError> {
    if vault.version().0 >= 4 {
        return Ok(vault.push_inner_binary_with(data, protected));
    }
    let table = legacy_binary_table(vault).ok_or(refuse(BROKEN_TABLE))?;
    let number = table.last_key_value().map_or(0, |(last, _)| last + 1);
    let container = match vault.meta("Binaries") {
        Some(node) => node,
        None => {
            let root = vault.doc().root();
            let meta = vault.doc().child(root, "Meta").ok_or(refuse(BROKEN_TABLE))?;
            vault.doc_mut().add(meta, "Binaries", None)
        }
    };
    let doc = vault.doc_mut();
    let node = doc.add(container, "Binary", Some(&encode64(&gzip(data))));
    doc.set_attribute(node, "ID", &number.to_string());
    doc.set_attribute(node, "Compressed", "True");
    Ok(number)
}

/// Put back the capsules that a merge lost or changed. Return true when the vault changed.
pub fn ensure(vault: &mut Vault, ledger: &Ledger) -> Result<bool, PreservationError> {
    const COLLISION: &str = "preserved version UUID collision; merge refused";
    if ledger.is_empty() {
        archives(vault, None)?;
        return Ok(false);
    }
    let epoch = DateTime::UNIX_EPOCH;
    const TIMES: [&str; 3] = ["CreationTime", "LastModificationTime", "LastAccessTime"];
    let mut changed = false;
    let groups: Vec<Group> =
        vault.groups().into_iter().filter(|group| is_archive_group(vault, *group)).collect();
    let group = match groups[..] {
        [group] => {
            if marker(vault, group) != Some(POLICY) || !group.subgroups(vault).is_empty() {
                return Err(refuse("invalid preservation archive; merge refused"));
            }
            group
        }
        [] => {
            let root = vault.root_group().ok_or(refuse("invalid preservation archive; merge refused"))?;
            let group = vault.add_group(root, "akdbx preserved versions");
            group.set_uuid(vault, ARCHIVE_UUID);
            for field in TIMES {
                group.set_time(vault, field, epoch);
            }
            let doc = vault.doc_mut();
            let custom = doc.add(group.0, "CustomData", None);
            let item = doc.add(custom, "Item", None);
            doc.add(item, "Key", Some(MARKER));
            doc.add(item, "Value", Some(POLICY));
            doc.add(group.0, "EnableSearching", Some("False"));
            doc.add(group.0, "EnableAutoType", Some("False"));
            changed = true;
            group
        }
        _ => return Err(refuse("duplicate preservation group UUID; merge refused")),
    };
    let existing: HashMap<Uuid, Entry> =
        vault.entries().into_iter().filter_map(|entry| Some((entry.uuid(vault)?, entry))).collect();
    let group_ids: HashSet<Uuid> = vault.groups().into_iter().filter_map(|group| group.uuid(vault)).collect();
    let missing: Vec<(Uuid, Arc<[u8]>, Option<Entry>)> = {
        let pool = binary_pool(vault)?;
        let mut missing = Vec::new();
        for (identity, data) in ledger {
            let uuid = alias(identity);
            if group_ids.contains(&uuid) {
                return Err(refuse(COLLISION));
            }
            let old = existing.get(&uuid).copied();
            if let Some(entry) = old {
                if entry.parent(vault) != Some(group) {
                    return Err(refuse(COLLISION));
                }
                let intact = entry.history(vault).is_empty()
                    && matches!(entry.attachments(vault)[..], [(_, Some(number))] if pool.get(&number).is_some_and(|held| held[..] == data[..]))
                    && entry.field(vault, CHECKSUM) == Some(&sha256_hex(data));
                if intact {
                    continue;
                }
            }
            missing.push((uuid, Arc::clone(data), old));
        }
        missing
    };
    for (uuid, data, old) in missing {
        if let Some(entry) = old {
            entry.delete(vault);
        }
        let notes = Some("Managed encrypted recovery record; do not edit.");
        let entry = vault
            .add_entry(group, NewEntry { title: "Preserved original record", notes, ..Default::default() });
        entry.set_uuid(vault, uuid);
        entry.set_field(vault, CHECKSUM, &sha256_hex(&data), Some(true));
        for field in TIMES {
            entry.set_time(vault, field, epoch);
        }
        let number = append_binary(vault, &data)?;
        entry.add_attachment(vault, number, FILENAME);
        changed = true;
    }
    verify(vault, ledger)?;
    Ok(changed)
}

/// Every capsule of the ledger is in the vault, unchanged.
pub fn verify(vault: &Vault, ledger: &Ledger) -> Result<(), PreservationError> {
    let actual = archives(vault, None)?;
    if ledger.iter().any(|(identity, data)| actual.get(identity) != Some(data)) {
        return Err(refuse("preserved version verification failed; target not replaced"));
    }
    Ok(())
}
