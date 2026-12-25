//! A private check of the groups that a merge by KeePassXC 2.7.10 selects.
//!
//! This repeats the order of that merge: the vault on disk, then the held one, then the incoming image. It
//! neither merges nor changes a vault. A group with an unknown part is refused. Times and plugin data are
//! compared in full precision, before a writer could lose a part of them.

use crate::admission::{GROUP_FIELDS, group_defaults, group_shape, group_stamp, parent_uuid};
use crate::json::Value;
use crate::selection::{Counts, Refusal, Result, integer, leaf, root_uuid, uuid};
use crate::versions::{self, Stamp};
use akdbx_kdbx::{Document, Group, NodeId, Vault, encode64};
use chrono::NaiveDateTime;
use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use uuid::Uuid;

pub const VERIFICATION: &str = "keepassxc-2.7.10-selection-v1";

fn refused(counts: Counts) -> Refusal {
    Refusal::counted("native group selection verification failed; target not replaced", counts)
}

fn refuse(category: &'static str) -> Refusal {
    refused(Counts::from([(category, 1)]))
}

fn unsupported() -> Refusal {
    refuse("unsupported_group_metadata")
}

/// The selected properties of a group and its place.
struct State {
    doc: Document,
    major: u16,
    parent: Option<Uuid>,
}

type States = IndexMap<Uuid, State>;

impl State {
    fn read(vault: &Vault, group: Group) -> Result<State> {
        let source = vault.doc();
        if !source.attributes(group.0).is_empty() || !source.text(group.0).unwrap_or("").trim().is_empty() {
            return Err(unsupported());
        }
        let mut doc = Document::new("Group");
        let root = doc.root();
        let mut seen = HashSet::new();
        for child in source.children(group.0) {
            let tag = source.tag(*child);
            if matches!(tag, "Entry" | "Group") {
                continue;
            }
            if !GROUP_FIELDS.contains(&tag) || !seen.insert(tag) {
                return Err(unsupported());
            }
            if !matches!(tag, "Times" | "CustomData") {
                leaf(source, *child, &[])?;
            }
            let child = doc.copy_from(source, *child);
            doc.append(root, child);
        }
        let major = vault.version().0;
        group_defaults(&mut doc, major)?;
        let mut state = State { doc, major, parent: None };
        // KeePassXC cannot keep every fraction of a second. Refuse one, and never round it.
        for name in ["CreationTime", "LastModificationTime", "ExpiryTime", "LocationChanged"] {
            if state.stamp(name)?.microsecond() != 0 {
                return Err(unsupported());
            }
        }
        let icon = state.doc.find_text(root, "IconID").unwrap_or("");
        let known = integer(icon).as_deref() == Some(icon) && icon.parse::<u8>().is_ok_and(|icon| icon <= 68);
        if !known {
            return Err(unsupported());
        }
        if let Some(custom) = uuid(state.doc.find_text(root, "CustomIconUUID"))? {
            // A custom icon replaces the built-in one.
            state.put(root, "IconID", "0");
            state.put(root, "CustomIconUUID", &encode64(custom.as_bytes()));
        }
        state.parent = parent_uuid(vault, group)?;
        Ok(state)
    }

    fn put(&mut self, node: NodeId, tag: &str, text: &str) {
        match self.doc.child(node, tag) {
            Some(child) => self.doc.set_text(child, Some(text)),
            None => {
                self.doc.add(node, tag, Some(text));
            }
        }
    }

    fn text(&self, path: &str) -> Option<&str> {
        self.doc.find_text(self.doc.root(), path)
    }

    fn stamp(&self, name: &str) -> Result<Stamp> {
        group_stamp(self.text(&format!("Times/{name}")), self.major)
    }

    fn clock(&self, name: &str) -> Result<NaiveDateTime> {
        self.stamp(name)?.instant().ok_or_else(Refusal::failed)
    }

    fn put_time(&mut self, name: &str, source: &State) {
        let times = self.doc.child(self.doc.root(), "Times");
        if let (Some(times), Some(text)) = (times, source.text(&format!("Times/{name}"))) {
            self.put(times, name, text);
        }
    }

    /// Take the properties of a newer group. KeePassXC replaces only these. All other settings, the creation
    /// time, whether the group expires and its plugin data stay.
    fn replace_properties(&mut self, source: &State) {
        let root = self.doc.root();
        for tag in ["Name", "Notes"] {
            self.put(root, tag, source.text(tag).unwrap_or(""));
        }
        let icon = source.text("IconID").unwrap_or("0");
        if icon != "0" {
            self.put(root, "IconID", icon);
            for node in self.doc.find_all(root, "CustomIconUUID") {
                self.doc.discard(node);
            }
        } else if let Some(custom) = source.text("CustomIconUUID") {
            self.put(root, "IconID", "0");
            self.put(root, "CustomIconUUID", custom);
        }
        // An icon number zero without a custom icon changes nothing there.
        for tag in ["ExpiryTime", "LastModificationTime"] {
            self.put_time(tag, source);
        }
    }

    fn fields(&self) -> Result<BTreeMap<String, Value>> {
        let mut shape = group_shape(self.doc.clone(), self.major, true)?;
        let children = shape[3].as_array_mut().map(std::mem::take).unwrap_or_default();
        Ok(children.into_iter().map(|field| (field[0].as_str().unwrap_or("").to_owned(), field)).collect())
    }
}

/// Refuse a place that is unknown or inside the group itself.
fn check_parent(states: &States, identity: Uuid, parent: Option<Uuid>) -> Result<()> {
    let mut seen = HashSet::from([identity]);
    let mut current = parent;
    while let Some(group) = current {
        let state =
            states.get(&group).filter(|_| seen.insert(group)).ok_or_else(|| refuse("group_location"))?;
        current = state.parent;
    }
    Ok(())
}

/// The earliest deletion of each identifier.
fn deletions(vaults: &[&Vault]) -> Result<HashMap<Option<Uuid>, NaiveDateTime>> {
    let mut deleted: HashMap<Option<Uuid>, NaiveDateTime> = HashMap::new();
    for vault in vaults {
        let doc = vault.doc();
        for node in doc.find_all(doc.root(), "Root/DeletedObjects/DeletedObject") {
            let identity = uuid(doc.find_text(node, "UUID"))?;
            let stamp = group_stamp(doc.find_text(node, "DeletionTime"), vault.version().0)?;
            // Deletions of entries have whole seconds. Refuse a fraction, and never round it.
            if stamp.microsecond() != 0 {
                return Err(unsupported());
            }
            let stamp = stamp.instant().ok_or_else(Refusal::failed)?;
            deleted.entry(identity).and_modify(|known| *known = stamp.min(*known)).or_insert(stamp);
        }
    }
    Ok(deleted)
}

/// An identifier cannot belong to an entry in one input and to a group in another.
fn check_identities(inputs: &[&Vault]) -> Result<()> {
    let mut groups = HashSet::new();
    for vault in inputs {
        for group in vault.groups() {
            groups.insert(group.uuid(vault).ok_or_else(Refusal::failed)?);
        }
    }
    for vault in inputs {
        for entry in vault.entries() {
            if groups.contains(&entry.uuid(vault).ok_or_else(Refusal::failed)?) {
                return Err(refuse("group_membership"));
            }
        }
    }
    Ok(())
}

/// The groups after the merge of all inputs, before deletions.
fn select(inputs: &[&Vault], root: Uuid) -> Result<States> {
    let mut states = States::new();
    for vault in inputs {
        // A parent comes before its children, as in the merge. A new child has no place until it is attached.
        for group in vault.groups() {
            let source = State::read(vault, group)?;
            let identity = group.uuid(vault).ok_or_else(Refusal::failed)?;
            let Some(current) = states.get(&identity) else {
                if source.parent.is_some() {
                    check_parent(&states, identity, source.parent)?;
                }
                states.insert(identity, source);
                continue;
            };
            // The properties of the root group stay.
            if identity == root {
                continue;
            }
            let moved = source.clock("LocationChanged")? > current.clock("LocationChanged")?
                && source.parent != current.parent;
            if moved {
                check_parent(&states, identity, source.parent)?;
            }
            let current = states.get_mut(&identity).ok_or_else(Refusal::failed)?;
            if moved {
                let previous = current.parent.ok_or_else(Refusal::failed)?;
                let node = current.doc.root();
                current.put(node, "PreviousParentGroup", &encode64(previous.as_bytes()));
                current.parent = source.parent;
                current.put_time("LocationChanged", &source);
            }
            if source.clock("LastModificationTime")? > current.clock("LastModificationTime")? {
                current.replace_properties(&source);
            }
        }
    }
    for (identity, state) in &states {
        check_parent(&states, *identity, state.parent)?;
    }
    Ok(states)
}

/// Remove each deleted group that has become empty, the deepest first.
fn remove_deleted(
    states: &mut States,
    deleted: &HashMap<Option<Uuid>, NaiveDateTime>,
    incoming: &Vault,
) -> Result<()> {
    // The entries of the image are checked apart from this, so a missing entry is not excused here.
    let mut occupied = HashSet::new();
    for entry in incoming.entries() {
        let group = entry.parent(incoming).and_then(|group| group.uuid(incoming));
        occupied.insert(group.ok_or_else(Refusal::failed)?);
    }
    let mut children: HashMap<Uuid, usize> = HashMap::new();
    for parent in states.values().filter_map(|state| state.parent) {
        *children.entry(parent).or_default() += 1;
    }
    let mut pending = children.clone();
    let mut leaves: VecDeque<Uuid> =
        states.keys().copied().filter(|identity| !pending.contains_key(identity)).collect();
    let mut remaining = states.len();
    while let Some(identity) = leaves.pop_front() {
        let state = &states[&identity];
        let parent = state.parent;
        let empty = !occupied.contains(&identity) && children.get(&identity).is_none_or(|count| *count == 0);
        let expired = match deleted.get(&Some(identity)) {
            Some(stamp) => state.clock("LastModificationTime")? <= *stamp,
            None => false,
        };
        if expired && empty {
            states.shift_remove(&identity);
            if let Some(count) = parent.and_then(|parent| children.get_mut(&parent)) {
                *count -= 1;
            }
        }
        // A child that stays lets its parent be visited, but still occupies it.
        remaining -= 1;
        if let Some(parent) = parent
            && let Some(count) = pending.get_mut(&parent)
        {
            *count -= 1;
            if *count == 0 {
                leaves.push_back(parent);
            }
        }
    }
    if remaining == 0 { Ok(()) } else { Err(refuse("group_location")) }
}

/// Check that the image has exactly the groups that a merge of the originals and this image selects.
pub fn verify(incoming: &Vault, originals: &[&Vault]) -> Result<()> {
    let inputs: Vec<&Vault> = originals.iter().copied().chain([incoming]).collect();
    let root = root_uuid(inputs[0])?;
    for vault in &inputs {
        if root_uuid(vault)? != root {
            return Err(refuse("group_membership"));
        }
    }
    check_identities(&inputs)?;
    let mut states = select(&inputs, root)?;
    let deleted = deletions(&inputs)?;
    if deleted.contains_key(&Some(root)) || deleted.contains_key(&Some(versions::ARCHIVE_UUID)) {
        return Err(refuse("group_membership"));
    }
    if deletions(&[incoming])? != deleted {
        return Err(refuse("group_membership"));
    }
    if !deleted.is_empty() {
        remove_deleted(&mut states, &deleted, incoming)?;
    }
    let mut actual = States::new();
    for group in incoming.groups() {
        let identity = group.uuid(incoming).ok_or_else(Refusal::failed)?;
        actual.insert(identity, State::read(incoming, group)?);
    }
    let missing = states.keys().filter(|identity| !actual.contains_key(*identity)).count();
    let surplus = actual.keys().filter(|identity| !states.contains_key(*identity)).count();
    let mut errors = Counts::from([("group_membership", (missing + surplus) as u64)]);
    for (identity, selected) in &states {
        let Some(chosen) = actual.get(identity) else { continue };
        let mut categories = BTreeSet::new();
        if chosen.parent != selected.parent {
            categories.insert("group_location");
        }
        let (left, right) = (selected.fields()?, chosen.fields()?);
        for key in left.keys().chain(right.keys()).filter(|key| left.get(*key) != right.get(*key)) {
            categories.insert(match key.as_str() {
                "Times" => "group_times",
                "CustomData" => "group_custom_data",
                "Tags" => "group_tags",
                "PreviousParentGroup" => "group_location",
                _ => "group_properties",
            });
        }
        for category in categories {
            *errors.entry(category).or_default() += 1;
        }
    }
    if errors.values().any(|count| *count > 0) { Err(refused(errors)) } else { Ok(()) }
}
