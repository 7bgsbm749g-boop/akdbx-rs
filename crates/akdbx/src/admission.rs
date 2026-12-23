//! Conditional admission of a vault image from another program, byte for byte. It is never a merge.
//!
//! The checks are narrow on purpose: they prove that the image contains every active record that the known
//! images have. Encrypted snapshots of all inputs keep versions that the ordinary history leaves out. Every
//! preserved version must be in the image without a change.

use crate::group_selection;
use crate::group_tags;
use crate::json::{self, Value};
use crate::selection::{self, Counts, Refusal, Result, boolean, decode_time, leaf, uuid};
use crate::versions::{self, Ledger, Pool, Stamp};
use akdbx_kdbx::{Document, Group, NodeId, Vault};
use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use std::collections::{BTreeMap, HashMap, HashSet};
use uuid::Uuid;

pub const POLICY: &str = "snapshot-admission-v1";
pub const VERIFICATION: &str = "native-containment-v1";
pub const GROUP_VERIFICATION: &str = "group-semantic-v1";
pub const TAG_GROUP_VERIFICATION: &str = "group-tag-sequence-v1";
pub const NATIVE_GROUP_VERIFICATION: &str = "native-group-selection-v1";

/// How strictly the groups of the image have to match.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GroupVerifier {
    /// Every property is equal.
    Semantic,
    /// The same, but tags are compared as a sequence.
    TagSequence,
    /// The groups are the ones that a merge by KeePassXC selects.
    Native,
}

pub const GROUP_VERIFIERS: [GroupVerifier; 3] =
    [GroupVerifier::Semantic, GroupVerifier::TagSequence, GroupVerifier::Native];

impl GroupVerifier {
    pub fn name(self) -> &'static str {
        match self {
            GroupVerifier::Semantic => GROUP_VERIFICATION,
            GroupVerifier::TagSequence => TAG_GROUP_VERIFICATION,
            GroupVerifier::Native => NATIVE_GROUP_VERIFICATION,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        GROUP_VERIFIERS.into_iter().find(|verifier| verifier.name() == name)
    }
}

const META_FIELDS: [&str; 26] = [
    "Generator",
    "DatabaseName",
    "DatabaseNameChanged",
    "DatabaseDescription",
    "DatabaseDescriptionChanged",
    "DefaultUserName",
    "DefaultUserNameChanged",
    "MaintenanceHistoryDays",
    "Color",
    "MasterKeyChanged",
    "MasterKeyChangeRec",
    "MasterKeyChangeForce",
    "MasterKeyChangeForceOnce",
    "MemoryProtection",
    "CustomIcons",
    "RecycleBinEnabled",
    "RecycleBinUUID",
    "RecycleBinChanged",
    "EntryTemplatesGroup",
    "EntryTemplatesGroupChanged",
    "LastSelectedGroup",
    "LastTopVisibleGroup",
    "HistoryMaxItems",
    "HistoryMaxSize",
    "SettingsChanged",
    "CustomData",
];
pub(crate) const GROUP_FIELDS: [&str; 14] = [
    "UUID",
    "Name",
    "Notes",
    "IconID",
    "CustomIconUUID",
    "Times",
    "IsExpanded",
    "DefaultAutoTypeSequence",
    "EnableAutoType",
    "EnableSearching",
    "LastTopVisibleEntry",
    "CustomData",
    "PreviousParentGroup",
    "Tags",
];
const PROTECTION_FIELDS: [&str; 5] =
    ["ProtectTitle", "ProtectUserName", "ProtectPassword", "ProtectURL", "ProtectNotes"];

fn refused(counts: Counts) -> Refusal {
    Refusal::counted(
        "snapshot admission refused; reconcile explicitly and read the canonical file again",
        counts,
    )
}

fn unsupported() -> Refusal {
    refused(Counts::from([("unsupported_structure", 1)]))
}

/// A group's time in UTC with its fraction: groups do not use the whole seconds of entry versions. More than
/// six digits of a fraction would be lost, so they are refused.
pub(crate) fn group_stamp(text: Option<&str>, major: u16) -> Result<Stamp> {
    let precise = |text: &str| {
        text.split(['.', ',']).skip(1).all(|part| part.chars().take_while(|c| c.is_numeric()).count() < 7)
    };
    text.filter(|text| precise(text))
        .and_then(|text| Some(Stamp::utc(versions::stamp(text, major)?.instant()?)))
        .ok_or_else(unsupported)
}

fn ensure_child(doc: &mut Document, tag: &str, default: &str) -> NodeId {
    let root = doc.root();
    match doc.child(root, tag) {
        Some(node) => node,
        None => doc.add(root, tag, Some(default)),
    }
}

/// Write one form for groups that KeePassXC 2.7.10 and KeePassium read as the same.
///
/// The two programs agree on these defaults. They differ in the spelling of the three-way settings, the
/// position of the tags, and whether they write zero identifiers and empty plugin data. An inherited setting
/// stays different from an explicit one. All times, also a disabled expiry, and all plugin data stay
/// significant. This never changes the image itself.
pub(crate) fn group_defaults(doc: &mut Document, major: u16) -> Result<()> {
    let root = doc.root();
    for (tag, default) in [
        ("Name", ""),
        ("Notes", ""),
        ("IconID", "48"),
        ("DefaultAutoTypeSequence", ""),
        ("EnableAutoType", "null"),
        ("EnableSearching", "null"),
    ] {
        let node = ensure_child(doc, tag, default);
        leaf(doc, node, &[])?;
    }
    for tag in ["EnableAutoType", "EnableSearching"] {
        let node = ensure_child(doc, tag, "null");
        let value = leaf(doc, node, &[])?.to_lowercase();
        if !matches!(value.as_str(), "null" | "true" | "false") {
            return Err(unsupported());
        }
        doc.set_text(node, Some(&value));
    }
    for tag in ["CustomIconUUID", "PreviousParentGroup"] {
        if let Some(node) = doc.child(root, tag)
            && uuid(Some(leaf(doc, node, &[])?))?.is_none()
        {
            doc.discard(node);
        }
    }
    let times =
        doc.child(root, "Times").filter(|node| doc.attributes(*node).is_empty()).ok_or_else(unsupported)?;
    let mut seen = HashSet::new();
    for child in doc.children(times).to_vec() {
        let tag = doc.tag(child).to_owned();
        if !selection::TIME_FIELDS.contains(&tag.as_str()) || seen.contains(&tag) {
            return Err(unsupported());
        }
        let value = leaf(doc, child, &[])?;
        let text = match tag.as_str() {
            "Expires" => Some(if boolean(Some(value))? { "True" } else { "False" }.to_owned()),
            "UsageCount" | "LastAccessTime" => None,
            _ => Some(group_stamp(Some(value), major)?.text()),
        };
        if let Some(text) = text {
            doc.set_text(child, Some(&text));
        }
        seen.insert(tag);
    }
    let required = ["CreationTime", "LastModificationTime", "ExpiryTime", "Expires", "LocationChanged"];
    if !required.iter().all(|tag| seen.contains(*tag)) {
        return Err(unsupported());
    }
    let Some(custom) = doc.child(root, "CustomData") else { return Ok(()) };
    if !doc.attributes(custom).is_empty() || !doc.text(custom).unwrap_or("").trim().is_empty() {
        return Err(unsupported());
    }
    let mut keys = HashSet::new();
    for item in doc.children(custom).to_vec() {
        let count = |tag| doc.children_named(item, tag).count();
        let children = doc.children(item).len();
        let clocks = count("LastModificationTime");
        if doc.tag(item) != "Item"
            || !doc.attributes(item).is_empty()
            || (count("Key"), count("Value")) != (1, 1)
            || clocks > 1
            || children != 2 + clocks
        {
            return Err(unsupported());
        }
        let (Some(key), Some(value)) = (doc.child(item, "Key"), doc.child(item, "Value")) else {
            return Err(unsupported());
        };
        let key = leaf(doc, key, &[])?.to_owned();
        leaf(doc, value, &[])?;
        if !keys.insert(key) {
            return Err(unsupported());
        }
        if let Some(clock) = doc.child(item, "LastModificationTime") {
            let text = group_stamp(Some(leaf(doc, clock, &[])?), major)?.text();
            doc.set_text(clock, Some(&text));
        }
    }
    if doc.children(custom).is_empty() {
        doc.discard(custom);
    }
    Ok(())
}

/// An element without its groups and entries, as a document of its own.
pub(crate) fn without_records(doc: &Document, node: NodeId) -> Document {
    let mut copy = Document::new(doc.tag(node));
    let root = copy.root();
    for (name, value) in doc.attributes(node) {
        copy.set_attribute(root, name, value);
    }
    copy.set_text(root, doc.text(node));
    for child in doc.children(node) {
        if !matches!(doc.tag(*child), "Entry" | "Group") {
            let child = copy.copy_from(doc, *child);
            copy.append(root, child);
        }
    }
    copy
}

fn duplicate_field(doc: &Document, fields: &[&str]) -> bool {
    let mut seen = HashSet::new();
    let children = doc.children(doc.root()).iter().map(|child| doc.tag(*child));
    children.filter(|tag| fields.contains(tag)).any(|tag| !seen.insert(tag))
}

fn sort_children(value: &mut Value) {
    if let Some(children) = value[3].as_array_mut() {
        children.sort_by_cached_key(json::canonical);
    }
}

fn only_known(value: &Value, fields: &[&str]) -> bool {
    let known = |child: &Value| child[0].as_str().is_some_and(|tag| fields.contains(&tag));
    value[3].as_array().is_some_and(|children| children.iter().all(known))
}

/// A group's own properties in one form.
pub(crate) fn group_shape(mut doc: Document, major: u16, tag_equivalence: bool) -> Result<Value> {
    if duplicate_field(&doc, &GROUP_FIELDS) {
        return Err(unsupported());
    }
    group_defaults(&mut doc, major)?;
    if tag_equivalence && let Some(tags) = doc.child(doc.root(), "Tags") {
        let values = json::json!(group_tags::sequence(Some(leaf(&doc, tags, &[])?)));
        if values.as_array().is_some_and(Vec::is_empty) {
            doc.discard(tags);
        } else {
            doc.set_text(tags, Some(&json::canonical(&values)));
        }
    }
    shape(doc, major, &GROUP_FIELDS, &["IsExpanded", "LastTopVisibleEntry"], |text| {
        Ok(group_stamp(text, major)?.text())
    })
}

/// The settings of the database in one form.
fn settings_shape(vault: &Vault) -> Result<Value> {
    let doc = vault.doc();
    let meta = doc.child(doc.root(), "Meta").ok_or_else(Refusal::failed)?;
    let doc = doc.extract(meta);
    if duplicate_field(&doc, &META_FIELDS) {
        return Err(unsupported());
    }
    let major = vault.version().0;
    let ignored = ["Generator", "LastSelectedGroup", "LastTopVisibleGroup", "CustomIcons", "CustomData"];
    shape(doc, major, &META_FIELDS, &ignored, |text| {
        Ok(Stamp::utc(decode_time(text, major)?.naive_utc()).text())
    })
}

fn shape(
    mut doc: Document,
    major: u16,
    fields: &[&str],
    ignored: &[&str],
    clock: impl Fn(Option<&str>) -> Result<String>,
) -> Result<Value> {
    let root = doc.root();
    for child in doc.children(root).to_vec() {
        if ignored.contains(&doc.tag(child)) {
            doc.discard(child);
        }
    }
    for node in doc.descendants(root) {
        // A comment or instruction has no place in these settings.
        if !doc.is_element(node) {
            return Err(Refusal::failed());
        }
        let tag = doc.tag(node);
        let in_times = doc.parent(node).is_some_and(|parent| doc.tag(parent) == "Times");
        if in_times && matches!(tag, "LastAccessTime" | "UsageCount") {
            doc.discard(node);
        } else if tag.ends_with("Changed") {
            let text = clock(doc.text(node))?;
            doc.set_text(node, Some(&text));
        } else if tag.starts_with("Protect") || tag == "RecycleBinEnabled" {
            let value = if boolean(doc.text(node))? { "True" } else { "False" };
            doc.set_text(node, Some(value));
        }
    }
    let mut value = versions::canonical(doc, &Pool::new(), major, true).ok_or_else(Refusal::failed)?;
    // The known fields have no order. Keep the order of unknown metadata.
    if only_known(&value, fields) {
        sort_children(&mut value);
    }
    for child in value[3].as_array_mut().into_iter().flatten() {
        if child[0] == "MemoryProtection" && only_known(child, &PROTECTION_FIELDS) {
            let items = child[3].as_array().map_or(&[][..], Vec::as_slice);
            let names: HashSet<_> = items.iter().filter_map(|item| item[0].as_str()).collect();
            if names.len() != items.len() {
                return Err(unsupported());
            }
            sort_children(child);
        }
    }
    Ok(value)
}

/// The plugin data of the database. The old report flag has a meaning only in an entry, so it stays here.
fn custom_data(vault: &Vault) -> Result<BTreeMap<&str, &str>> {
    let doc = vault.doc();
    let meta = doc.child(doc.root(), "Meta").ok_or_else(Refusal::failed)?;
    let mut values = selection::custom_data(vault, meta)?;
    let container = doc.child(meta, "CustomData");
    if let Some(node) = container.and_then(|node| selection::item_value(doc, node, "KnownBad")) {
        values.insert("KnownBad", doc.text(node).unwrap_or(""));
    }
    Ok(values)
}

/// The deletions of a vault, each with one identifier and one time.
fn deleted(vault: &Vault) -> Result<HashMap<&str, DateTime<Utc>>> {
    let doc = vault.doc();
    let mut result = HashMap::new();
    for node in doc.find_all(doc.root(), "Root/DeletedObjects/DeletedObject") {
        let identity = doc.find_text(node, "UUID");
        let (Some(identity), Some(_)) = (identity, uuid(identity)?) else { return Err(unsupported()) };
        let children = doc.children(node);
        let plain = |child: &NodeId| doc.attributes(*child).is_empty() && doc.children(*child).is_empty();
        if result.contains_key(identity)
            || children.len() != 2
            || !doc.attributes(node).is_empty()
            || doc.child(node, "DeletionTime").is_none()
            || !children.iter().all(plain)
        {
            return Err(unsupported());
        }
        result.insert(identity, decode_time(doc.find_text(node, "DeletionTime"), vault.version().0)?);
    }
    Ok(result)
}

/// The parts that every record and the file as a whole must have.
fn check_structure(vault: &Vault) -> Result<()> {
    let doc = vault.doc();
    let root = doc.root();
    if doc.tag(root) != "KeePassFile"
        || doc.children_named(root, "Meta").count() != 1
        || doc.children_named(root, "Root").count() != 1
        || doc.find_all(root, "Root/Group").len() != 1
        || doc.find_all(root, "Root/DeletedObjects").len() > 1
    {
        return Err(unsupported());
    }
    let nodes = doc.descendants(root);
    for tag in ["Entry", "Group"] {
        for node in nodes.iter().copied().filter(|node| *node != root && doc.tag(*node) == tag) {
            let identities: Vec<NodeId> = doc.children_named(node, "UUID").collect();
            let [identity] = identities[..] else { return Err(unsupported()) };
            if !doc.attributes(identity).is_empty()
                || !doc.children(identity).is_empty()
                || uuid(doc.text(identity))?.is_none()
                || doc.children_named(node, "Times").count() != 1
                || doc.children_named(node, "History").count() > 1
            {
                return Err(unsupported());
            }
        }
    }
    if !unique_identities(vault)? {
        return Err(unsupported());
    }
    // Only KDBX 4 keeps its attachments outside of the XML.
    if vault.version().0 < 4 {
        return Err(Refusal::failed());
    }
    let size = vault.inner_binaries().len();
    for node in nodes {
        let of_binary = doc.parent(node).is_some_and(|parent| parent != root && doc.tag(parent) == "Binary");
        if doc.tag(node) == "Value"
            && of_binary
            && selection::reference(doc, node).is_none_or(|number| number >= size)
        {
            return Err(unsupported());
        }
    }
    Ok(())
}

/// True when no entry or group shares its identifier.
pub(crate) fn unique_identities(vault: &Vault) -> Result<bool> {
    let mut seen = HashSet::new();
    let entries = vault.entries().into_iter().map(|entry| entry.uuid(vault));
    let groups = vault.groups().into_iter().map(|group| group.uuid(vault));
    let identities = entries.chain(groups).collect::<Option<Vec<Uuid>>>().ok_or_else(Refusal::failed)?;
    Ok(identities.into_iter().all(|identity| seen.insert(identity)))
}

/// Every custom icon stays as it is. The image may add new ones.
fn check_icons(inputs: &[&Vault], errors: &mut Counts) -> Result<()> {
    let mut icons: BTreeMap<&str, Value> = BTreeMap::new();
    for (number, vault) in inputs.iter().enumerate() {
        let doc = vault.doc();
        let mut current = BTreeMap::new();
        for icon in doc.find_all(doc.root(), "Meta/CustomIcons/Icon") {
            let key = doc.find_text(icon, "UUID");
            let (Some(key), Some(_)) = (key, uuid(key)?) else { return Err(unsupported()) };
            if current.contains_key(key) {
                return Err(unsupported());
            }
            let value = versions::canonical(doc.extract(icon), &Pool::new(), vault.version().0, true);
            current.insert(key, value.ok_or_else(Refusal::failed)?);
        }
        if number + 1 == inputs.len() {
            if icons.iter().any(|(key, value)| current.get(key) != Some(value)) {
                count(errors, "database_settings");
            }
            continue;
        }
        for (key, value) in current {
            if icons.get(key).is_some_and(|known| *known != value) {
                count(errors, "database_settings");
            }
            icons.insert(key, value);
        }
    }
    Ok(())
}

fn count(errors: &mut Counts, category: &'static str) {
    *errors.entry(category).or_default() += 1;
}

pub(crate) fn parent_uuid(vault: &Vault, group: Group) -> Result<Option<Uuid>> {
    let parent = group.parent(vault).map(|parent| parent.uuid(vault).ok_or_else(Refusal::failed));
    parent.transpose()
}

/// What an admission kept.
#[derive(Debug)]
pub struct Admitted {
    pub retained_capsules: usize,
    pub capsules: Ledger,
}

/// Check that an image may replace the vault. `originals` has the vault on disk first, then the held one: with
/// an equal time the first keeps its value. `trusted` has the capsules of an original that were checked before.
///
/// The settings of the database and the properties of groups must agree. This refuses parallel edits of them
/// and does not guess how another program would combine them.
pub fn verify(
    incoming: &Vault,
    originals: &[&Vault],
    trusted: Option<(&Vault, &Ledger)>,
    groups: GroupVerifier,
) -> Result<Admitted> {
    let mut errors = Counts::new();
    let base = *originals.first().ok_or_else(Refusal::failed)?;
    let inputs: Vec<&Vault> = originals.iter().copied().chain([incoming]).collect();
    for vault in &inputs {
        check_structure(vault)?;
    }
    let mut policies = Vec::new();
    for vault in &inputs {
        if vault.version().0 != 4 {
            return Err(refused(Counts::from([("encryption_policy", 1)])));
        }
        policies.push(vault.encryption_policy().map_err(|_| Refusal::failed())?);
    }
    if policies.iter().any(|policy| *policy != policies[0]) {
        count(&mut errors, "encryption_policy");
    }
    if differs(&inputs, base, settings_shape)? {
        count(&mut errors, "database_settings");
    }
    // Merging the plugin data of the database depends on clocks and can lose keys. Only its clock may change.
    if differs(&inputs, base, custom_data)? {
        count(&mut errors, "database_settings");
    }
    check_icons(&inputs, &mut errors)?;
    let mut ledger = Ledger::new();
    for vault in originals {
        let capsules = match trusted {
            Some((known, capsules)) if std::ptr::eq(known, *vault) => capsules.clone(),
            _ => versions::archives(vault, None)?,
        };
        for (key, data) in capsules {
            if ledger.get(&key).is_some_and(|known| *known != data) {
                count(&mut errors, "managed_capsules");
            }
            ledger.insert(key, data);
        }
    }
    let capsules = versions::archives(incoming, Some(&ledger))?;
    if ledger.iter().any(|(key, data)| capsules.get(key) != Some(data)) {
        count(&mut errors, "managed_capsules");
    }
    let mut deletions: HashMap<&str, DateTime<Utc>> = HashMap::new();
    for vault in &inputs {
        for (key, stamp) in deleted(vault)? {
            deletions.entry(key).and_modify(|known| *known = stamp.min(*known)).or_insert(stamp);
        }
    }
    if deleted(incoming)? != deletions {
        count(&mut errors, "deletion");
    }
    check_protection(incoming, originals, &mut errors)?;
    let admitted = Admitted { retained_capsules: ledger.len(), capsules };
    if groups == GroupVerifier::Native {
        group_selection::verify(incoming, originals)?;
    } else {
        check_groups(incoming, originals, &deletions, groups == GroupVerifier::TagSequence, &mut errors)?;
    }
    if !errors.is_empty() {
        return Err(refused(errors));
    }
    selection::verify(incoming, &inputs, false)?;
    Ok(admitted)
}

fn differs<'v, T: PartialEq>(
    inputs: &[&'v Vault],
    base: &'v Vault,
    read: impl Fn(&'v Vault) -> Result<T>,
) -> Result<bool> {
    for vault in inputs {
        if read(vault)? != read(base)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A newer record must not silently end the protection of a field that it still has.
fn check_protection(incoming: &Vault, originals: &[&Vault], errors: &mut Counts) -> Result<()> {
    let mut actual = HashMap::new();
    for entry in versions::active_entries(incoming) {
        actual.insert(entry.uuid(incoming).ok_or_else(Refusal::failed)?, entry);
    }
    for vault in originals {
        for entry in versions::active_entries(vault) {
            let Some(chosen) = actual.get(&entry.uuid(vault).ok_or_else(Refusal::failed)?) else { continue };
            let (before, after) = (selection::fields(vault, entry)?, selection::fields(incoming, *chosen)?);
            if before.iter().any(|(key, field)| field.1 && after.get(key).is_some_and(|field| !field.1)) {
                count(errors, "field_protection");
            }
        }
    }
    Ok(())
}

fn check_groups(
    incoming: &Vault,
    originals: &[&Vault],
    deletions: &HashMap<&str, DateTime<Utc>>,
    tag_equivalence: bool,
    errors: &mut Counts,
) -> Result<()> {
    /// The properties of a group and the group around it.
    type Properties = (Value, Option<Uuid>);
    let read = |vault: &Vault, group: Group| -> Result<Properties> {
        let shape = group_shape(without_records(vault.doc(), group.0), vault.version().0, tag_equivalence)?;
        Ok((shape, parent_uuid(vault, group)?))
    };
    let mut groups: IndexMap<Uuid, (Properties, &Vault, Group)> = IndexMap::new();
    for vault in originals {
        for group in vault.groups() {
            let value = read(vault, group)?;
            let identity = group.uuid(vault).ok_or_else(Refusal::failed)?;
            if groups.get(&identity).is_some_and(|known| known.0 != value) {
                count(errors, "group_metadata");
            }
            groups.insert(identity, (value, vault, group));
        }
    }
    let mut chosen = HashMap::new();
    for group in incoming.groups() {
        chosen.insert(group.uuid(incoming).ok_or_else(Refusal::failed)?, group);
    }
    let root = selection::root_uuid(originals[0])?;
    for (identity, (value, vault, group)) in &groups {
        let valid = match chosen.get(identity) {
            Some(chosen) => read(incoming, *chosen)? == *value,
            None => match vault.doc().find_text(group.0, "UUID").and_then(|text| deletions.get(text)) {
                Some(stamp) => selection::modification_time(vault, group.0)? <= *stamp && *identity != root,
                None => false,
            },
        };
        if !valid {
            count(errors, "group_metadata");
        }
    }
    Ok(())
}
