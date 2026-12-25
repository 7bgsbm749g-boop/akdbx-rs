//! A private check of the active records that a merge selects.
//!
//! This neither merges nor changes a record. It repeats the selection rules of KeePassXC 2.7 on the inputs
//! and compares the result with a candidate. No field name, value or identifier leaves this module: a refusal
//! has fixed categories and counts only.

use crate::json::{Object, Value, json};
use crate::persistence::SaveError;
use crate::versions::{self, Pool, PreservationError};
use akdbx_kdbx::{Document, Entry, NodeId, Vault, decode64, encode64};
use chrono::{DateTime, Timelike, Utc};
use indexmap::IndexMap;
use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use uuid::Uuid;

pub const VERIFICATION: &str = "semantic-v1";
pub const DIAGNOSTICS: &str = "categories-v1";
const STANDARD: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];
pub(crate) const TIME_FIELDS: [&str; 7] = [
    "LastModificationTime",
    "CreationTime",
    "LastAccessTime",
    "ExpiryTime",
    "Expires",
    "UsageCount",
    "LocationChanged",
];
const MAX_COUNT: u64 = i32::MAX as u64;

/// How many records have a problem of each category.
pub type Counts = BTreeMap<&'static str, u64>;

/// Why a check or merge refused. The text is fixed, so that it can leave the broker.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Refusal {
    message: Option<Cow<'static, str>>,
    diagnostics: Option<Counts>,
}

pub type Result<T, E = Refusal> = std::result::Result<T, E>;

impl Refusal {
    pub fn new(message: impl Into<Cow<'static, str>>) -> Refusal {
        Refusal { message: Some(message.into()), diagnostics: None }
    }

    /// A failure without a public reason: the caller answers with its general error.
    pub fn failed() -> Refusal {
        Refusal { message: None, diagnostics: None }
    }

    pub(crate) fn counted(message: &'static str, mut counts: Counts) -> Refusal {
        counts.retain(|_, count| *count > 0);
        for count in counts.values_mut() {
            *count = (*count).min(MAX_COUNT);
        }
        Refusal { message: Some(message.into()), diagnostics: Some(counts) }
    }

    fn selection(category: &'static str) -> Refusal {
        Refusal::counted(REFUSED, Counts::from([(category, 1)]))
    }

    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    pub fn diagnostics(&self) -> Option<&Counts> {
        self.diagnostics.as_ref()
    }

    /// The categories as they stand in a receipt.
    pub fn diagnostics_json(&self) -> Option<Value> {
        let counts = self.diagnostics.as_ref()?;
        Some(Value::Object(
            counts.iter().map(|(name, count)| ((*name).to_owned(), json!(count))).collect::<Object>(),
        ))
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message().unwrap_or("vault verification failed"))
    }
}

impl std::error::Error for Refusal {}

impl From<PreservationError> for Refusal {
    fn from(error: PreservationError) -> Refusal {
        if error.expected() { Refusal::new(error.0) } else { Refusal::failed() }
    }
}

impl From<SaveError> for Refusal {
    fn from(error: SaveError) -> Refusal {
        match error {
            SaveError::Refused(message) => Refusal::new(message),
            _ => Refusal::failed(),
        }
    }
}

impl From<std::io::Error> for Refusal {
    fn from(_: std::io::Error) -> Refusal {
        Refusal::failed()
    }
}

#[cfg(unix)]
impl From<rustix::io::Errno> for Refusal {
    fn from(_: rustix::io::Errno) -> Refusal {
        Refusal::failed()
    }
}

const REFUSED: &str = "active version verification failed; target not replaced";
const STRUCTURE: &str = "unsupported_structure";
const TIMES: &str = "unsupported_times";

pub(crate) fn unsupported_structure() -> Refusal {
    Refusal::selection(STRUCTURE)
}

fn unsupported_times() -> Refusal {
    Refusal::selection(TIMES)
}

/// A time in UTC and whole seconds, the precision of every KeePass program.
pub fn decode_time(text: Option<&str>, major: u16) -> Result<DateTime<Utc>> {
    text.and_then(|text| versions::stamp(text, major)?.instant()?.with_nanosecond(0))
        .map(|time| time.and_utc())
        .ok_or_else(unsupported_times)
}

/// A time that the record has exactly once.
pub fn time_value(vault: &Vault, item: NodeId, name: &str) -> Result<DateTime<Utc>> {
    let nodes = vault.doc().find_all(item, &format!("Times/{name}"));
    let [node] = nodes[..] else { return Err(unsupported_times()) };
    decode_time(vault.doc().text(node), vault.version().0)
}

pub fn modification_time(vault: &Vault, item: NodeId) -> Result<DateTime<Utc>> {
    time_value(vault, item, "LastModificationTime")
}

pub(crate) fn boolean(text: Option<&str>) -> Result<bool> {
    match versions::boolean(text.unwrap_or("")) {
        "True" => Ok(true),
        "False" => Ok(false),
        _ => Err(unsupported_structure()),
    }
}

/// An identifier in an element; `None` when it is missing, empty or zero.
pub(crate) fn uuid(text: Option<&str>) -> Result<Option<Uuid>> {
    let Some(text) = text.filter(|text| !text.is_empty()) else { return Ok(None) };
    let data = decode64(text).ok_or_else(unsupported_structure)?;
    let value = Uuid::from_slice(&data).map_err(|_| unsupported_structure())?;
    Ok(Some(value).filter(|value| !value.is_nil()))
}

/// The text of an element that has no child and only these attributes.
pub(crate) fn leaf<'d>(doc: &'d Document, node: NodeId, attributes: &[&str]) -> Result<&'d str> {
    let known = doc.attributes(node).iter().all(|(name, _)| attributes.contains(&name.as_str()));
    if !doc.children(node).is_empty() || !known {
        return Err(unsupported_structure());
    }
    Ok(doc.text(node).unwrap_or(""))
}

/// The zero of each set of ten decimal digits in Unicode 16. The other nine follow it.
const ZEROS: [u32; 76] = [
    0x0030, 0x0660, 0x06f0, 0x07c0, 0x0966, 0x09e6, 0x0a66, 0x0ae6, 0x0b66, 0x0be6, 0x0c66, 0x0ce6, 0x0d66,
    0x0de6, 0x0e50, 0x0ed0, 0x0f20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90, 0x1b50,
    0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0xff10, 0x104a0, 0x10d30,
    0x10d40, 0x11066, 0x110f0, 0x11136, 0x111d0, 0x112f0, 0x11450, 0x114d0, 0x11650, 0x116c0, 0x116d0,
    0x116da, 0x11730, 0x118e0, 0x11950, 0x11bf0, 0x11c50, 0x11d50, 0x11da0, 0x11f50, 0x16130, 0x16a60,
    0x16ac0, 0x16b50, 0x16d70, 0x1ccf0, 0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6, 0x1e140, 0x1e2f0,
    0x1e4f0, 0x1e5f1, 0x1e950, 0x1fbf0,
];

fn digit(c: char) -> Option<char> {
    let code = c as u32;
    let zero = ZEROS[..ZEROS.partition_point(|zero| *zero <= code)].last()?;
    char::from_digit(code - zero, 10)
}

/// A decimal number in one spelling: ASCII digits, no sign for a positive number, no leading zeros.
pub fn integer(text: &str) -> Option<String> {
    let text = text.trim();
    let (sign, digits) = match text.as_bytes().first()? {
        b'-' => ("-", &text[1..]),
        b'+' => ("", &text[1..]),
        _ => ("", text),
    };
    // One underscore may stand between two digits.
    if digits.split('_').any(str::is_empty) {
        return None;
    }
    let digits: String = digits.chars().filter(|c| *c != '_').map(digit).collect::<Option<_>>()?;
    if digits.len() > 4300 {
        return None;
    }
    let digits = digits.trim_start_matches('0');
    Some(if digits.is_empty() { "0".to_owned() } else { format!("{sign}{digits}") })
}

/// The number of an attachment.
pub(crate) fn reference(doc: &Document, value: NodeId) -> Option<usize> {
    integer(doc.attribute(value, "Ref")?)?.parse().ok()
}

/// The first `Value` of the items with this key in a `CustomData` element.
pub(crate) fn item_value(doc: &Document, container: NodeId, key: &str) -> Option<NodeId> {
    doc.children_named(container, "Item")
        .filter(|item| doc.children_named(*item, "Key").any(|node| doc.text(node).unwrap_or("") == key))
        .find_map(|item| doc.child(item, "Value"))
}

/// The value elements by key of the `String` or `Binary` elements of a record.
fn pairs<'d>(
    doc: &'d Document,
    element: NodeId,
    tag: &str,
    attributes: &[&str],
) -> Result<BTreeMap<&'d str, NodeId>> {
    let mut found = BTreeMap::new();
    for node in doc.children_named(element, tag) {
        let (Some(key), Some(value), true, 2) = (
            doc.child(node, "Key"),
            doc.child(node, "Value"),
            doc.attributes(node).is_empty(),
            doc.children(node).len(),
        ) else {
            return Err(unsupported_structure());
        };
        let key = leaf(doc, key, &[])?;
        leaf(doc, value, attributes)?;
        if found.insert(key, value).is_some() {
            return Err(unsupported_structure());
        }
    }
    Ok(found)
}

/// Each field by name: its value, and whether it is protected.
pub(crate) fn fields(vault: &Vault, entry: Entry) -> Result<BTreeMap<&str, (&str, bool)>> {
    let doc = vault.doc();
    let values = pairs(doc, entry.0, "String", &["Protected", "ProtectInMemory"])?;
    let read = |(key, node)| {
        let flag = |name| boolean(Some(doc.attribute(node, name).unwrap_or("False")));
        let (stored, memory) = (flag("Protected")?, flag("ProtectInMemory")?);
        Ok((key, (doc.text(node).unwrap_or(""), stored || memory)))
    };
    values.into_iter().map(read).collect()
}

/// A vault with its attachments, which are read once and only when a record has one.
struct Side<'a> {
    vault: &'a Vault,
    pool: OnceCell<Option<Pool<'a>>>,
}

impl<'a> Side<'a> {
    fn new(vault: &'a Vault) -> Self {
        Side { vault, pool: OnceCell::new() }
    }

    fn attachments(&self, entry: Entry) -> Result<BTreeMap<&'a str, &[u8]>> {
        let doc = self.vault.doc();
        let values = pairs(doc, entry.0, "Binary", &["Ref"])?;
        if values.is_empty() {
            return Ok(BTreeMap::new());
        }
        let pool = self.pool.get_or_init(|| versions::binary_pool(self.vault).ok());
        let pool = pool.as_ref().ok_or_else(unsupported_structure)?;
        let read = |(key, node)| Some((key, &**pool.get(&reference(doc, node)?)?));
        values.into_iter().map(read).collect::<Option<_>>().ok_or_else(unsupported_structure)
    }
}

/// The creation time and the time of the expiry, when it is in force.
fn times(vault: &Vault, entry: Entry) -> Result<(DateTime<Utc>, bool, Option<DateTime<Utc>>)> {
    let doc = vault.doc();
    let nodes: Vec<NodeId> = doc.children_named(entry.0, "Times").collect();
    let [node] = nodes[..] else { return Err(unsupported_times()) };
    if !doc.attributes(node).is_empty() {
        return Err(unsupported_times());
    }
    let mut seen = HashSet::new();
    for child in doc.children(node).iter().copied().filter(|child| doc.is_element(*child)) {
        let tag = doc.tag(child);
        if !TIME_FIELDS.contains(&tag)
            || !seen.insert(tag)
            || !doc.attributes(child).is_empty()
            || !doc.children(child).is_empty()
        {
            return Err(unsupported_times());
        }
    }
    let expires = boolean(Some(doc.find_text(node, "Expires").unwrap_or("False")))?;
    // An unused expiry time has no meaning for the active record.
    let creation = time_value(vault, entry.0, "CreationTime")?;
    let expiry = expires.then(|| time_value(vault, entry.0, "ExpiryTime")).transpose()?;
    Ok((creation, expires, expiry))
}

/// The plugin data of an entry, or of the `Meta` element.
pub(crate) fn custom_data(vault: &Vault, owner: NodeId) -> Result<BTreeMap<&str, &str>> {
    let doc = vault.doc();
    let containers: Vec<NodeId> = doc.children_named(owner, "CustomData").collect();
    if containers.len() > 1 {
        return Err(unsupported_structure());
    }
    let mut values = BTreeMap::new();
    for container in containers {
        if !doc.attributes(container).is_empty() {
            return Err(unsupported_structure());
        }
        for item in doc.children(container).iter().copied().filter(|item| doc.is_element(*item)) {
            let (key, value) = custom_item(doc, item).ok_or_else(unsupported_structure)?;
            if let Some(clock) = doc.child(item, "LastModificationTime") {
                decode_time(Some(leaf(doc, clock, &[])?), vault.version().0)?;
            }
            if values.insert(leaf(doc, key, &[])?, leaf(doc, value, &[])?).is_some() {
                return Err(unsupported_structure());
            }
        }
    }
    // Other programs write the clock of this dictionary again, and replace the old report flag.
    values.remove("_LAST_MODIFIED");
    values.remove("KnownBad");
    Ok(values)
}

/// The key and value of a plugin data item with a known form.
fn custom_item(doc: &Document, item: NodeId) -> Option<(NodeId, NodeId)> {
    let count = |tag| doc.children_named(item, tag).count();
    let known = doc.children(item).iter().all(|child| {
        !doc.is_element(*child) || matches!(doc.tag(*child), "Key" | "Value" | "LastModificationTime")
    });
    let valid = doc.tag(item) == "Item"
        && doc.attributes(item).is_empty()
        && (count("Key"), count("Value")) == (1, 1)
        && count("LastModificationTime") <= 1
        && known;
    if valid { Some((doc.child(item, "Key")?, doc.child(item, "Value")?)) } else { None }
}

/// The tags of an entry without duplicates, in the order in which KeePassXC sorts them.
pub(crate) fn tags(text: &str) -> String {
    let space = |c: char| {
        matches!(c, '\t'..='\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}')
            || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
    };
    let unique: BTreeSet<Vec<u16>> = text
        .split([',', ';', '\t'])
        .filter(|part| !part.is_empty())
        .map(|part| part.trim_matches(space).encode_utf16().collect())
        .collect();
    let tags: Vec<String> = unique.iter().map(|tag| String::from_utf16_lossy(tag)).collect();
    tags.join(";")
}

const KNOWN: [&str; 15] = [
    "UUID",
    "String",
    "Binary",
    "Times",
    "History",
    "CustomData",
    "PreviousParentGroup",
    "IconID",
    "CustomIconUUID",
    "ForegroundColor",
    "BackgroundColor",
    "OverrideURL",
    "Tags",
    "AutoType",
    "QualityCheck",
];

fn normalize_number(doc: &mut Document, node: NodeId) -> Result<()> {
    let number = integer(leaf(doc, node, &[])?).ok_or_else(unsupported_structure)?;
    doc.set_text(node, Some(&number));
    Ok(())
}

/// The other metadata of an entry in one form, and whether it has an unknown part.
fn metadata(vault: &Vault, entry: Entry) -> Result<(Value, bool)> {
    let mut doc = versions::record(vault, entry);
    let root = doc.root();
    let unknown = !doc.attributes(root).is_empty()
        || doc.children(root).iter().any(|child| doc.is_element(*child) && !KNOWN.contains(&doc.tag(*child)));
    let mut quality = true;
    for child in doc.children(root) {
        match doc.tag(*child) {
            "QualityCheck" => quality = boolean(Some(leaf(&doc, *child, &[])?))?,
            "CustomData" => {
                if let Some(legacy) = item_value(&doc, *child, "KnownBad") {
                    quality = doc.text(legacy) != Some("true");
                }
            }
            _ => {}
        }
    }
    for child in doc.children(root).to_vec() {
        match doc.tag(child) {
            "String" | "Binary" | "Times" | "CustomData" | "PreviousParentGroup" | "QualityCheck" => {
                doc.discard(child);
            }
            "Tags" => {
                let text = tags(leaf(&doc, child, &[])?);
                doc.set_text(child, Some(&text));
            }
            "IconID" => normalize_number(&mut doc, child)?,
            "AutoType" => {
                for number in doc.find_all(child, "DataTransferObfuscation") {
                    normalize_number(&mut doc, number)?;
                }
            }
            _ => {}
        }
    }
    if let Some(icon) = doc.child(root, "CustomIconUUID") {
        match uuid(Some(leaf(&doc, icon, &[])?))? {
            None => doc.discard(icon),
            Some(identity) => {
                doc.set_text(icon, Some(&encode64(identity.as_bytes())));
                // A custom icon replaces the built-in one.
                for number in doc.find_all(root, "IconID") {
                    doc.discard(number);
                }
            }
        }
    }
    if !quality {
        doc.add(root, "QualityCheck", Some("False"));
    }
    let value = versions::canonical(doc, &Pool::new(), vault.version().0, false);
    Ok((value.ok_or_else(Refusal::failed)?, unknown))
}

/// The record that has to be active, and where.
struct Expected {
    input: usize,
    entry: Entry,
    group: Uuid,
    previous: Option<Uuid>,
    location: DateTime<Utc>,
}

pub(crate) fn previous(vault: &Vault, entry: Entry) -> Result<Option<Uuid>> {
    let doc = vault.doc();
    let nodes: Vec<NodeId> = doc.children_named(entry.0, "PreviousParentGroup").collect();
    match nodes[..] {
        [] => Ok(None),
        [node] => uuid(Some(leaf(doc, node, &[])?)),
        _ => Err(unsupported_structure()),
    }
}

/// The identifier of the group around an entry.
fn group_uuid(vault: &Vault, entry: Entry) -> Result<Uuid> {
    entry.parent(vault).and_then(|group| group.uuid(vault)).ok_or_else(Refusal::failed)
}

pub(crate) fn root_uuid(vault: &Vault) -> Result<Uuid> {
    vault.root_group().and_then(|group| group.uuid(vault)).ok_or_else(Refusal::failed)
}

/// Repeat the two stages of the merge: the location is decided before, and apart from, the active record. So
/// a newer value and a newer location can come from different inputs. History never becomes active.
fn expected(originals: &[&Vault], merged: bool) -> Result<IndexMap<Uuid, Expected>> {
    let mut result: IndexMap<Uuid, Expected> = IndexMap::new();
    let first = originals.first().ok_or_else(Refusal::failed)?;
    let root = root_uuid(first)?;
    for (input, vault) in originals.iter().enumerate() {
        let own_root = root_uuid(vault)?;
        for entry in versions::placed_entries(vault) {
            let entry = entry?;
            let group = Some(group_uuid(vault, entry)?).filter(|group| *group != own_root).unwrap_or(root);
            let stamp = modification_time(vault, entry.0)?;
            let location = time_value(vault, entry.0, "LocationChanged")?;
            let identity = entry.uuid(vault).ok_or_else(Refusal::failed)?;
            let Some(current) = result.get_mut(&identity) else {
                let previous = previous(vault, entry)?;
                result.insert(identity, Expected { input, entry, group, previous, location });
                continue;
            };
            let newer = stamp > modification_time(originals[current.input], current.entry.0)?;
            if merged {
                if location > current.location {
                    current.previous = previous(vault, entry)?;
                    if current.previous.is_none() && group != current.group && !newer {
                        current.previous = Some(current.group);
                    }
                    (current.group, current.location) = (group, location);
                } else if location == current.location && group == current.group && newer {
                    current.previous = previous(vault, entry)?;
                }
            } else {
                // An image that another program merged follows the clock of the whole record.
                if location > current.location && group != current.group {
                    (current.previous, current.group) = (Some(current.group), group);
                }
                if newer {
                    (current.previous, current.location) = (previous(vault, entry)?, location);
                }
            }
            if newer {
                (current.input, current.entry) = (input, entry);
            }
        }
    }
    Ok(result)
}

/// Every deletion of a vault by the text of its identifier.
pub(crate) fn deletions(vault: &Vault) -> Result<HashMap<Option<&str>, DateTime<Utc>>> {
    let doc = vault.doc();
    let read = |node| {
        let stamp = decode_time(doc.find_text(node, "DeletionTime"), vault.version().0)?;
        Ok((doc.find_text(node, "UUID"), stamp))
    };
    doc.find_all(doc.root(), "Root/DeletedObjects/DeletedObject").into_iter().map(read).collect()
}

/// The differences between the record that has to be active and the one that is.
fn compare(
    categories: &mut BTreeSet<&'static str>,
    (side, selected): (&Side<'_>, &Expected),
    (candidate, chosen): (&Side<'_>, Entry),
    protection: Option<NodeId>,
    policy: &Document,
) -> Result<()> {
    let (vault, entry) = (side.vault, selected.entry);
    if modification_time(candidate.vault, chosen.0)? != modification_time(vault, entry.0)? {
        categories.insert("modification_time");
    }
    let (left, right) = (fields(vault, entry)?, fields(candidate.vault, chosen)?);
    let value = |fields: &BTreeMap<&str, (&str, bool)>, key: &str| {
        fields.get(key).map_or("", |field| field.0).to_owned()
    };
    if STANDARD.iter().any(|key| value(&left, key) != value(&right, key)) {
        categories.insert("standard_fields");
    }
    let custom = |fields: &BTreeMap<&str, (&str, bool)>| -> Vec<(String, String)> {
        let custom = fields.iter().filter(|(key, _)| !STANDARD.contains(key));
        custom.map(|(key, field)| ((*key).to_owned(), field.0.to_owned())).collect()
    };
    if custom(&left) != custom(&right) {
        categories.insert("custom_fields");
    }
    for key in left.keys().chain(right.keys()).collect::<BTreeSet<_>>() {
        let protected = |fields: &BTreeMap<&str, (&str, bool)>| fields.get(*key).is_some_and(|field| field.1);
        let wanted = match protection {
            Some(node) if STANDARD.contains(key) => policy.find_text(node, &format!("Protect{key}")),
            _ => None,
        };
        match (protected(&left), protected(&right)) {
            (true, false) => {
                categories.insert("field_protection");
            }
            (false, true) if !boolean(Some(wanted.unwrap_or("False")))? => {
                categories.insert("field_protection");
            }
            _ => {}
        }
    }
    if candidate.attachments(chosen)? != side.attachments(entry)? {
        categories.insert("attachments");
    }
    if times(candidate.vault, chosen)? != times(vault, entry)? {
        categories.insert("times_metadata");
    }
    if group_uuid(candidate.vault, chosen)? != selected.group
        || previous(candidate.vault, chosen)? != selected.previous
        || time_value(candidate.vault, chosen.0, "LocationChanged")? != selected.location
    {
        categories.insert("location");
    }
    if custom_data(candidate.vault, chosen.0)? != custom_data(vault, entry.0)? {
        categories.insert("custom_data");
    }
    let (before, unknown_before) = metadata(vault, entry)?;
    let (after, unknown_after) = metadata(candidate.vault, chosen)?;
    if before != after {
        let unknown = unknown_before || unknown_after;
        categories.insert(if unknown { "unsupported_metadata" } else { "entry_metadata" });
    }
    Ok(())
}

/// Check that the candidate has exactly the active records that a merge of the originals selects. `merged`
/// tells that this program made the merge; otherwise another program did.
pub fn verify(candidate: &Vault, originals: &[&Vault], merged: bool) -> Result<()> {
    let expected = expected(originals, merged)?;
    let entries = versions::placed_entries(candidate).collect::<std::result::Result<Vec<_>, _>>()?;
    let mut actual = HashMap::new();
    for entry in &entries {
        actual.insert(entry.uuid(candidate).ok_or_else(Refusal::failed)?, *entry);
    }
    let mut errors = Counts::new();
    if actual.len() != entries.len() {
        errors.insert("duplicate_entry", 1);
    }
    let unexpected = actual.keys().filter(|identity| !expected.contains_key(*identity)).count();
    errors.insert("unexpected_entry", unexpected as u64);
    let deleted = deletions(candidate)?;
    let policy = originals[0].doc();
    let protection = policy.find(policy.root(), "Meta/MemoryProtection");
    let sides: Vec<Side<'_>> = originals.iter().map(|vault| Side::new(vault)).collect();
    let own = Side::new(candidate);
    for (identity, selected) in &expected {
        let side = &sides[selected.input];
        let chosen = actual.get(identity).copied();
        let stamp = deleted.get(&side.vault.doc().find_text(selected.entry.0, "UUID"));
        if let Some(stamp) = stamp
            && modification_time(side.vault, selected.entry.0)? <= *stamp
        {
            if chosen.is_some() {
                *errors.entry("deletion").or_default() += 1;
            }
            continue;
        }
        let Some(chosen) = chosen else {
            *errors.entry("missing_entry").or_default() += 1;
            continue;
        };
        let mut categories = BTreeSet::new();
        if let Err(error) = compare(&mut categories, (side, selected), (&own, chosen), protection, policy) {
            match error.diagnostics {
                Some(counts) => categories.extend(counts.into_keys()),
                None => {
                    categories.insert(STRUCTURE);
                }
            }
        }
        for category in categories {
            *errors.entry(category).or_default() += 1;
        }
    }
    if errors.values().any(|count| *count > 0) { Err(Refusal::counted(REFUSED, errors)) } else { Ok(()) }
}
