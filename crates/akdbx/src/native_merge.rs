//! Merge two open vaults in memory. Only the target changes.
//!
//! The rules are those of KeePassXC: the location of a record and its content are selected apart, by their
//! own times, and an equal time keeps the target's value. The version that is not selected goes to the
//! history.

use crate::selection::{self, Refusal, Result, decode_time, integer, modification_time, time_value};
use crate::versions::{self, sha256_hex};
use akdbx_kdbx::{Document, Entry, NodeId, Vault, decode64, encode64};
use chrono::{DateTime, NaiveDate, Utc};
use indexmap::IndexMap;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use uuid::Uuid;

pub const ENGINE: &str = "akdbx-native-v1";
const DICTIONARY_CLOCK: &str = "_LAST_MODIFIED";
const RANDOM_SLUG: &str = "KPXC_RANDOM_SLUG";
const TIME_FIELDS: [&str; 5] =
    ["CreationTime", "LastModificationTime", "LastAccessTime", "ExpiryTime", "LocationChanged"];

fn failed() -> Refusal {
    Refusal::failed()
}

/// Every attachment value of a record and its history, in the order of the document. New attachments get
/// their numbers in this order.
fn attachment_values(doc: &Document, record: NodeId) -> Vec<NodeId> {
    let mut found = Vec::new();
    for child in doc.children(record) {
        match doc.tag(*child) {
            "Binary" => found.extend(doc.children_named(*child, "Value")),
            "History" => found.extend(doc.find_all(*child, "Entry/Binary/Value")),
            _ => {}
        }
    }
    found
}

/// Check the references inside of the file before they are compared or history is captured.
pub fn validate(vault: &Vault) -> Result<()> {
    let doc = vault.doc();
    let table = if vault.version().0 == 3 {
        let hash = doc.find_text(doc.root(), "Meta/HeaderHash").filter(|hash| !hash.is_empty());
        if hash.is_some_and(|hash| decode64(hash).is_none_or(|hash| hash != vault.header_hash())) {
            return Err(failed());
        }
        Some(versions::legacy_binary_table(vault).ok_or_else(failed)?)
    } else {
        None
    };
    let size = vault.inner_binaries().len();
    for value in doc.descendants(doc.root()) {
        let owner = doc.parent(value).filter(|node| doc.tag(*node) == "Binary");
        let in_entry = owner.and_then(|node| doc.parent(node)).is_some_and(|node| doc.tag(node) == "Entry");
        if doc.tag(value) != "Value" || !in_entry {
            continue;
        }
        let text = doc.attribute(value, "Ref").unwrap_or("");
        let number = Some(text).filter(|text| text.bytes().all(|b| b.is_ascii_digit()));
        let known = number.and_then(|text| text.parse::<usize>().ok()).is_some_and(|number| match &table {
            Some(table) => table.contains_key(&number),
            None => number < size,
        });
        if !known {
            return Err(failed());
        }
    }
    Ok(())
}

fn set(doc: &mut Document, node: NodeId, tag: &str, value: Option<&str>) {
    let child = doc.child(node, tag).unwrap_or_else(|| doc.add(node, tag, None));
    doc.set_text(child, value);
}

/// The text of an element as it stands: `None` for one that is missing, `""` for an empty one.
fn owned(doc: &Document, node: NodeId, path: &str) -> Option<String> {
    doc.find_text(node, path).map(str::to_owned)
}

/// Copy a record without its children and its history. The copy is not yet in the tree.
fn snapshot(target: &mut Document, source: Option<&Document>, node: NodeId) -> NodeId {
    let (tag, text, attributes, children) = {
        let doc = source.unwrap_or(target);
        let kept = |child: &NodeId| !matches!(doc.tag(*child), "Entry" | "Group" | "History");
        let children: Vec<NodeId> = doc.children(node).iter().copied().filter(kept).collect();
        let text = doc.text(node).map(str::to_owned);
        let attributes: Vec<_> =
            doc.attributes(node).map(|(name, value)| (name.to_owned(), value.to_owned())).collect();
        (doc.tag(node).to_owned(), text, attributes, children)
    };
    let result = target.create(&tag);
    for (name, value) in &attributes {
        target.set_attribute(result, name, value);
    }
    target.set_text(result, text.as_deref());
    for child in children {
        let copy = match source {
            Some(source) => target.copy_from(source, child),
            None => target.copy(child),
        };
        target.append(result, copy);
    }
    result
}

/// True when two elements have the same bytes in a saved vault.
fn same(left: (&Document, NodeId), right: (&Document, NodeId)) -> bool {
    left.0.extract(left.1).to_bytes() == right.0.extract(right.1).to_bytes()
}

/// Attachment data by number, shared between the steps of a merge.
type Data = HashMap<usize, Arc<[u8]>>;

fn data(vault: &Vault) -> Result<Data> {
    let pool = versions::binary_pool(vault).map_err(|_| failed())?;
    Ok(pool.into_iter().map(|(number, data)| (number, Arc::from(&data[..]))).collect())
}

/// Translates the attachment numbers and the time format of the source into those of the target.
struct Transfer<'a> {
    source: &'a Vault,
    source_data: Data,
    target_data: Data,
    /// The number of an attachment in the target by its hash, for any and for protected ones.
    target_ids: HashMap<String, usize>,
    protected_ids: HashMap<String, usize>,
    target_major: u16,
}

impl<'a> Transfer<'a> {
    fn new(target: &Vault, source: &'a Vault) -> Result<Self> {
        let target_data = data(target)?;
        let mut numbers: Vec<usize> = target_data.keys().copied().collect();
        numbers.sort_unstable();
        let ids = |keep: &dyn Fn(usize) -> bool| -> HashMap<String, usize> {
            // The last one of equal attachments is used.
            let kept = numbers.iter().filter(|number| keep(**number));
            kept.map(|number| (sha256_hex(&target_data[number]), *number)).collect()
        };
        Ok(Transfer {
            source,
            source_data: data(source)?,
            target_ids: ids(&|_| true),
            protected_ids: ids(&|number| target.is_protected_binary(number)),
            target_major: target.version().0,
            target_data,
        })
    }

    fn source_major(&self) -> u16 {
        self.source.version().0
    }

    /// Change a copied element of the source so that it is valid in the target.
    fn translate(&mut self, target: &mut Vault, node: NodeId) -> Result<()> {
        for value in attachment_values(target.doc(), node) {
            let number = selection::reference(target.doc(), value).ok_or_else(failed)?;
            let data = Arc::clone(self.source_data.get(&number).ok_or_else(failed)?);
            let hash = sha256_hex(&data);
            let protected =
                self.target_major >= 4 && self.source_major() >= 4 && self.source.is_protected_binary(number);
            let ids = if protected { &self.protected_ids } else { &self.target_ids };
            let number = match ids.get(&hash) {
                Some(number) => *number,
                None => {
                    let number = versions::append_binary(target, &data).map_err(|_| failed())?;
                    self.target_ids.insert(hash.clone(), number);
                    self.protected_ids.insert(hash, number);
                    self.target_data.insert(number, data);
                    number
                }
            };
            target.doc_mut().set_attribute(value, "Ref", &number.to_string());
        }
        if self.source_major() == self.target_major {
            return Ok(());
        }
        let doc = target.doc_mut();
        let mut clocks = Vec::new();
        for record in std::iter::once(node).chain(doc.find_all(node, "History/Entry")) {
            for times in doc.children_named(record, "Times") {
                let known = |child: &&NodeId| TIME_FIELDS.contains(&doc.tag(**child));
                clocks.extend(doc.children(times).iter().filter(known));
            }
            clocks.extend(doc.find_all(record, "CustomData/Item/LastModificationTime"));
        }
        clocks.extend(doc.children_named(node, "LastModificationTime"));
        for clock in clocks {
            let text = self.date(doc.text(clock))?;
            doc.set_text(clock, text.as_deref());
        }
        Ok(())
    }

    /// A time of the source in the format of the target.
    fn date(&self, text: Option<&str>) -> Result<Option<String>> {
        if self.source_major() == self.target_major {
            return Ok(text.map(str::to_owned));
        }
        let stamp = text.and_then(|text| versions::stamp(text, self.source_major())).ok_or_else(failed)?;
        if self.target_major < 4 {
            return Ok(Some(stamp.text()));
        }
        // KDBX 4 has whole seconds in UTC: a time that it cannot keep refuses the merge.
        if stamp.microsecond() != 0 || !stamp.has_offset() {
            return Err(failed());
        }
        let origin = NaiveDate::from_ymd_opt(1, 1, 1).and_then(|day| day.and_hms_opt(0, 0, 0));
        let seconds = (stamp.instant().ok_or_else(failed)? - origin.ok_or_else(failed)?).num_seconds();
        let seconds = u64::try_from(seconds).map_err(|_| failed())?;
        Ok(Some(encode64(&seconds.to_le_bytes())))
    }
}

fn identity(uuid: Option<Uuid>) -> Result<Uuid> {
    uuid.ok_or_else(failed)
}

/// Bring the groups together. Returns the target's element for each group identifier.
fn merge_groups(target: &mut Vault, transfer: &mut Transfer<'_>) -> Result<(HashMap<Uuid, NodeId>, bool)> {
    let source = transfer.source;
    let other = source.doc();
    let mut mapped = HashMap::new();
    for group in target.groups() {
        mapped.insert(identity(group.uuid(target))?, group.0);
    }
    let target_root = target.root_group().ok_or_else(failed)?;
    let source_root = source.root_group().ok_or_else(failed)?;
    let (target_uuid, source_uuid) =
        (identity(target_root.uuid(target))?, identity(source_root.uuid(source))?);
    let mut incoming = Vec::new();
    for group in source.groups() {
        incoming.push((group, identity(group.uuid(source))?));
    }
    let ids: HashSet<Uuid> = mapped.keys().copied().chain(incoming.iter().map(|item| item.1)).collect();
    for vault in [&*target, source] {
        for entry in vault.entries() {
            // An entry and a group cannot share an identifier.
            if ids.contains(&identity(entry.uuid(vault))?) {
                return Err(failed());
            }
        }
    }
    if source_uuid != target_uuid
        && (mapped.contains_key(&source_uuid) || incoming.iter().any(|item| item.1 == target_uuid))
    {
        return Err(failed());
    }
    mapped.insert(source_uuid, target_root.0);
    let mut changed = false;
    for (group, uuid) in incoming {
        if uuid == source_uuid {
            continue;
        }
        let parent = group.parent(source).and_then(|parent| parent.uuid(source));
        let parent = *mapped.get(&identity(parent)?).ok_or_else(failed)?;
        let Some(current) = mapped.get(&uuid).copied() else {
            let current = snapshot(target.doc_mut(), Some(other), group.0);
            transfer.translate(target, current)?;
            target.doc_mut().append(parent, current);
            mapped.insert(uuid, current);
            changed = true;
            continue;
        };
        let major = target.version().0;
        let times = target.doc().child(current, "Times");
        let clock = |target: &Vault, name: &str| {
            let times = times.ok_or_else(failed)?;
            decode_time(target.doc().find_text(times, name), major)
        };
        let place = target.doc().parent(current);
        if place != Some(parent)
            && time_value(source, group.0, "LocationChanged")? > clock(target, "LocationChanged")?
        {
            let date = transfer.date(other.find_text(group.0, "Times/LocationChanged"))?;
            let (place, times) = (place.ok_or_else(failed)?, times.ok_or_else(failed)?);
            let doc = target.doc_mut();
            if parent == current || is_inside(doc, parent, current) {
                return Err(failed());
            }
            let previous = owned(doc, place, "UUID");
            set(doc, current, "PreviousParentGroup", previous.as_deref());
            doc.append(parent, current);
            set(doc, times, "LocationChanged", date.as_deref());
            changed = true;
        }
        if modification_time(source, group.0)? > clock(target, "LastModificationTime")? {
            replace_group(target.doc_mut(), current, other, group.0)?;
            for field in ["LastModificationTime", "ExpiryTime"] {
                let date = transfer.date(other.find_text(group.0, &format!("Times/{field}")))?;
                set(target.doc_mut(), times.ok_or_else(failed)?, field, date.as_deref());
            }
            changed = true;
        }
    }
    Ok((mapped, changed))
}

fn is_inside(doc: &Document, node: NodeId, ancestor: NodeId) -> bool {
    std::iter::successors(doc.parent(node), |node| doc.parent(*node)).any(|node| node == ancestor)
}

/// Take the name, notes and icon of a newer group.
fn replace_group(doc: &mut Document, current: NodeId, other: &Document, group: NodeId) -> Result<()> {
    for field in ["Name", "Notes"] {
        set(doc, current, field, other.find_text(group, field));
    }
    let custom_icon = other.find_text(group, "CustomIconUUID");
    let icon = other.find_text(group, "IconID").unwrap_or("0");
    if selection::uuid(custom_icon)?.is_some() {
        set(doc, current, "CustomIconUUID", custom_icon);
        set(doc, current, "IconID", Some("0"));
    } else if icon != "0" {
        set(doc, current, "IconID", Some(icon));
        if let Some(old) = doc.child(current, "CustomIconUUID") {
            doc.discard(old);
        }
    }
    Ok(())
}

fn history_bytes(doc: &Document, node: NodeId, data: &Data) -> Result<usize> {
    let mut size = 0;
    for path in ["String/Key", "String/Value", "Binary/Key", "CustomData/Item/Key", "CustomData/Item/Value"] {
        size += doc
            .find_all(node, path)
            .into_iter()
            .map(|node| doc.text(node).map_or(0, str::len))
            .sum::<usize>();
    }
    for association in doc.find_all(node, "AutoType/Association") {
        let parts = doc.children(association).iter().filter(|node| doc.is_element(**node));
        size += parts.map(|node| doc.text(*node).map_or(0, str::len)).sum::<usize>();
    }
    // The limit counts each tag once and without its separator.
    let tags = selection::tags(doc.find_text(node, "Tags").unwrap_or(""));
    size += tags.split(';').map(str::len).sum::<usize>();
    for value in doc.find_all(node, "Binary/Value") {
        let number = selection::reference(doc, value).ok_or_else(failed)?;
        size += data.get(&number).ok_or_else(failed)?.len();
    }
    Ok(size)
}

/// A version of a record in the target or, when `imported`, in the source.
#[derive(Clone, Copy)]
struct Version {
    node: NodeId,
    imported: bool,
}

/// What tells two versions apart. A backup before a move can have the same modification time as the active
/// record, so the location belongs to it.
type VersionKey = (DateTime<Utc>, Option<String>, Option<String>);

fn version_key(vault: &Vault, node: NodeId) -> Result<VersionKey> {
    let doc = vault.doc();
    let location = match doc.find_text(node, "Times/LocationChanged") {
        Some(text) => Some(versions::time_text(text, vault.version().0).ok_or_else(failed)?),
        None => None,
    };
    Ok((modification_time(vault, node)?, location, owned(doc, node, "PreviousParentGroup")))
}

struct Limits {
    items: i64,
    bytes: i64,
}

impl Limits {
    fn read(vault: &Vault) -> Result<Limits> {
        let doc = vault.doc();
        let read = |tag: &str, default: &str| {
            let text = doc.find_text(doc.root(), &format!("Meta/{tag}")).unwrap_or(default);
            let number = integer(text).ok_or_else(failed)?;
            let extreme = if number.starts_with('-') { i64::MIN } else { i64::MAX };
            Ok::<_, Refusal>(number.parse().unwrap_or(extreme))
        };
        Ok(Limits { items: read("HistoryMaxItems", "10")?, bytes: read("HistoryMaxSize", "6291456")? })
    }
}

fn merge_entry(
    target: &mut Vault,
    transfer: &mut Transfer<'_>,
    (current, incoming): (Entry, Entry),
    parent: NodeId,
    limits: &Limits,
) -> Result<bool> {
    let source = transfer.source;
    let (left, right) = (current.0, incoming.0);
    let left_time = modification_time(target, left)?;
    let right_time = modification_time(source, right)?;
    let place = target.doc().parent(left);
    let same_folder = place == Some(parent);
    // Old vaults can leave out both move times. An edit in the same folder needs no order of moves. A move
    // with a missing or invalid time refuses.
    let clock = "Times/LocationChanged";
    let no_clocks = target.doc().find(left, clock).is_none() && source.doc().find(right, clock).is_none();
    let (left_location, right_location) = if same_folder && no_clocks {
        (DateTime::UNIX_EPOCH, DateTime::UNIX_EPOCH)
    } else {
        (time_value(target, left, "LocationChanged")?, time_value(source, right, "LocationChanged")?)
    };
    let moved = right_location > left_location && !same_folder;
    let imported = right_time > left_time;
    let (ours, theirs) = (Version { node: left, imported: false }, Version { node: right, imported: true });
    let (selected, other) = if imported { (theirs, ours) } else { (ours, theirs) };
    let vault_of = |target: &Vault, version: Version, node: NodeId| {
        version_key(if version.imported { source } else { target }, node)
    };

    let selected_key = vault_of(target, selected, selected.node)?;
    let location = if right_location > left_location { theirs } else { ours };
    let place_uuid =
        |target: &Vault| Ok::<_, Refusal>(owned(target.doc(), place.ok_or_else(failed)?, "UUID"));
    let mut previous = selected_key.2.clone();
    if right_location > left_location {
        previous = owned(source.doc(), right, "PreviousParentGroup");
        if moved && !imported && selection::previous(source, incoming)?.is_none() {
            previous = place_uuid(target)?;
        }
    } else if left_location > right_location || !same_folder {
        previous = owned(target.doc(), left, "PreviousParentGroup");
    }
    let active_key = (selected_key.0, vault_of(target, location, location.node)?.1, previous.clone());

    let mut history: IndexMap<VersionKey, Version> = IndexMap::new();
    for item in current.history(target) {
        history.insert(version_key(target, item.0)?, Version { node: item.0, imported: false });
    }
    let original_count = history.len();
    for item in incoming.history(source) {
        let key = version_key(source, item.0)?;
        if key != active_key {
            history.entry(key).or_insert(Version { node: item.0, imported: true });
        }
    }
    let other_key = vault_of(target, other, other.node)?;
    if other_key != active_key {
        history.entry(other_key).or_insert(other);
    }
    if selected_key != active_key {
        history.insert(selected_key.clone(), selected);
    }
    if history.len() == original_count && !moved && !imported && selected_key == active_key {
        return Ok(false);
    }

    let winner = snapshot(target.doc_mut(), imported.then(|| source.doc()), selected.node);
    if imported {
        transfer.translate(target, winner)?;
    }
    if selected_key != active_key {
        if selected_key.1 != active_key.1 {
            let text = if location.imported {
                transfer.date(source.doc().find_text(right, clock))?
            } else {
                owned(target.doc(), left, clock)
            };
            let doc = target.doc_mut();
            let times = doc.child(winner, "Times").ok_or_else(failed)?;
            set(doc, times, "LocationChanged", text.as_deref());
        }
        let doc = target.doc_mut();
        if previous.is_some() {
            set(doc, winner, "PreviousParentGroup", previous.as_deref());
        } else if let Some(old) = doc.child(winner, "PreviousParentGroup") {
            doc.discard(old);
        }
    }
    keep_history(target, transfer, winner, history, limits)?;

    let doc = target.doc_mut();
    if !moved && same((doc, winner), (doc, left)) {
        doc.discard(winner);
        return Ok(false);
    }
    let place = place.ok_or_else(failed)?;
    if moved {
        doc.detach(left);
        doc.append(parent, winner);
    } else {
        replace(doc, place, left, winner);
    }
    Ok(true)
}

/// Put the newest versions into the history of a record, up to the limits of the target.
fn keep_history(
    target: &mut Vault,
    transfer: &mut Transfer<'_>,
    winner: NodeId,
    history: IndexMap<VersionKey, Version>,
    limits: &Limits,
) -> Result<()> {
    let mut versions: Vec<(VersionKey, Version)> = history.into_iter().collect();
    versions.sort_by_key(|(key, _)| key.0);
    if let Ok(items) = usize::try_from(limits.items) {
        versions.drain(..versions.len().saturating_sub(items));
    }
    let mut kept = Vec::new();
    let mut size = 0;
    for (_, version) in versions.into_iter().rev() {
        let source = version.imported.then(|| transfer.source.doc());
        let node = snapshot(target.doc_mut(), source, version.node);
        if let Ok(limit) = usize::try_from(limits.bytes) {
            let data = if version.imported { &transfer.source_data } else { &transfer.target_data };
            size += history_bytes(target.doc(), node, data)?;
            if size > limit {
                target.doc_mut().discard(node);
                break;
            }
        }
        if version.imported {
            transfer.translate(target, node)?;
        }
        kept.push(node);
    }
    if !kept.is_empty() {
        let doc = target.doc_mut();
        let container = doc.add(winner, "History", None);
        for node in kept.into_iter().rev() {
            doc.append(container, node);
        }
    }
    Ok(())
}

fn replace(doc: &mut Document, parent: NodeId, old: NodeId, new: NodeId) {
    let index = doc.children(parent).iter().position(|child| *child == old);
    doc.insert(parent, index.unwrap_or(usize::MAX), new);
    doc.detach(old);
}

/// The items of a metadata collection by key. A missing or repeated key refuses.
fn keyed(
    doc: &Document,
    container: Option<NodeId>,
    tag: &str,
    key: &str,
) -> Result<IndexMap<String, NodeId>> {
    let mut result = IndexMap::new();
    for item in container.into_iter().flat_map(|node| doc.children_named(node, tag)) {
        let identity = owned(doc, item, key).filter(|key| !key.is_empty()).ok_or_else(failed)?;
        if result.insert(identity, item).is_some() {
            return Err(failed());
        }
    }
    Ok(result)
}

/// The time of the last change of a plugin data dictionary, for its items without a time.
fn dictionary_time(vault: &Vault, items: &IndexMap<String, NodeId>) -> Option<DateTime<Utc>> {
    let text = vault.doc().find_text(*items.get(DICTIONARY_CLOCK)?, "Value").unwrap_or("");
    decode_time(Some(text), vault.version().0).ok().or_else(|| mail_date(text))
}

/// A date as mail programs and Qt write it, such as `Sun Jan 12 03:51:58 2020 GMT`. `None` also for a date
/// without a time zone.
pub fn mail_date(text: &str) -> Option<DateTime<Utc>> {
    const DAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
    const MONTHS: [&str; 12] =
        ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    const LONG_MONTHS: [&str; 12] = [
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    let month_number = |name: &str| {
        let position = MONTHS.iter().position(|month| *month == name);
        position.or_else(|| LONG_MONTHS.iter().position(|month| *month == name)).map(|month| month as i64 + 1)
    };
    let mut parts: Vec<&str> = text.split_whitespace().collect();
    let first = *parts.first()?;
    if first.ends_with(',') || DAYS.contains(&first.to_lowercase().as_str()) {
        parts.remove(0);
    } else if let Some((_, rest)) = first.rsplit_once(',') {
        parts[0] = rest;
    }
    if parts.len() == 3 {
        let date: Vec<&str> = parts[0].split('-').collect();
        if date.len() == 3 {
            parts.splice(..1, date);
        }
    }
    if parts.len() == 4 {
        let zone = parts[3].find('+').or_else(|| parts[3].find('-')).filter(|at| *at > 0);
        let (time, zone) = parts[3].split_at(zone.unwrap_or(parts[3].len()));
        parts.splice(3.., [time, zone]);
    }
    let &[mut day, month, mut year, mut time, mut zone] = parts.get(..5)? else { return None };
    if day.is_empty() || month.is_empty() || year.is_empty() {
        return None;
    }
    let number = match month_number(&month.to_lowercase()) {
        Some(number) => number,
        None => {
            let number = month_number(&day.to_lowercase())?;
            day = month;
            number
        }
    };
    day = day.strip_suffix(',').unwrap_or(day);
    if year.find(':').is_some_and(|at| at > 0) {
        std::mem::swap(&mut year, &mut time);
    }
    year = year.strip_suffix(',').unwrap_or(year);
    if !year.chars().next()?.is_numeric() {
        std::mem::swap(&mut year, &mut zone);
    }
    time = time.strip_suffix(',').unwrap_or(time);
    let mut clock: Vec<&str> = time.split(':').collect();
    if clock.len() == 1 && time.contains('.') {
        clock = time.split('.').collect();
    }
    let (hour, minute, second) = match clock[..] {
        [hour, minute] => (hour, minute, "0"),
        [hour, minute, second] => (hour, minute, second),
        _ => return None,
    };
    let read = |text: &str| integer(text)?.parse::<i64>().ok();
    let mut year = read(year)?;
    let (day, hour, minute, second) = (read(day)?, read(hour)?, read(minute)?, read(second)?);
    // A year of two digits is from 1969 to 2068.
    if year < 100 {
        year += if year > 68 { 1900 } else { 2000 };
    }
    let zone = zone.to_uppercase();
    let offset = match zone.as_str() {
        "UT" | "UTC" | "GMT" | "Z" => 0,
        "AST" | "EDT" => -400,
        "ADT" => -300,
        "EST" | "CDT" => -500,
        "CST" | "MDT" => -600,
        "MST" | "PDT" => -700,
        "PST" => -800,
        zone => read(zone).filter(|offset| *offset != 0 || !zone.starts_with('-'))?,
    };
    let size = offset.checked_abs()?;
    let seconds =
        (size / 100).checked_mul(3600)?.checked_add(size % 100 * 60).filter(|size| *size < 86_400)?;
    let small = |value: i64| u32::try_from(value).ok();
    let date = NaiveDate::from_ymd_opt(i32::try_from(year).ok()?, small(number)?, small(day)?)
        .filter(|_| (1..=9999).contains(&year))?;
    let local = date.and_hms_opt(small(hour)?, small(minute)?, small(second)?)?;
    let time = local.checked_sub_signed(chrono::TimeDelta::seconds(offset.signum() * seconds))?;
    Some(time.and_utc()).filter(|time| (1..=9999).contains(&chrono::Datelike::year(time)))
}

/// Add the custom icons and the plugin data of the source. A newer plugin item replaces an older one.
fn merge_metadata(target: &mut Vault, transfer: &mut Transfer<'_>) -> Result<bool> {
    let icons = merge_icons(target, transfer)?;
    Ok(merge_custom_data(target, transfer)? || icons)
}

fn filled_clock(doc: &Document, item: NodeId) -> Option<String> {
    owned(doc, item, "LastModificationTime").filter(|text| !text.is_empty())
}

fn collection(target: &mut Vault, container: &mut Option<NodeId>, name: &str) -> Result<NodeId> {
    if let Some(node) = container {
        return Ok(*node);
    }
    let doc = target.doc_mut();
    let meta = doc.child(doc.root(), "Meta").ok_or_else(failed)?;
    Ok(*container.insert(doc.add(meta, name, None)))
}

fn merge_icons(target: &mut Vault, transfer: &mut Transfer<'_>) -> Result<bool> {
    let source = transfer.source;
    let mut container = target.meta("CustomIcons");
    let existing = keyed(target.doc(), container, "Icon", "UUID")?;
    let mut changed = false;
    for (identity, item) in keyed(source.doc(), source.meta("CustomIcons"), "Icon", "UUID")? {
        // A damaged clock refuses the merge, also for an icon that the target has.
        if let Some(clock) = filled_clock(source.doc(), item) {
            decode_time(Some(&clock), source.version().0)?;
        }
        if existing.contains_key(&identity) {
            continue;
        }
        let container = collection(target, &mut container, "CustomIcons")?;
        let node = target.doc_mut().copy_from(source.doc(), item);
        transfer.translate(target, node)?;
        target.doc_mut().append(container, node);
        changed = true;
    }
    Ok(changed)
}

fn merge_custom_data(target: &mut Vault, transfer: &mut Transfer<'_>) -> Result<bool> {
    let source = transfer.source;
    let (doc, major) = (source.doc(), target.version().0);
    let mut container = target.meta("CustomData");
    let existing = keyed(target.doc(), container, "Item", "Key")?;
    let incoming = keyed(doc, source.meta("CustomData"), "Item", "Key")?;
    let source_clock = dictionary_time(source, &incoming);
    let mut target_clock = dictionary_time(target, &existing);
    let generated = |key: &str| key == RANDOM_SLUG || key == DICTIONARY_CLOCK;
    // An empty dictionary takes the clock of its first keys. So they need no time of their own, which
    // KDBX 3.1 cannot hold.
    let adopt = source_clock.is_some()
        && existing.keys().all(|key| generated(key))
        && incoming.iter().any(|(key, item)| !generated(key) && filled_clock(doc, *item).is_none());
    if adopt {
        target_clock = source_clock;
    }
    let mut changed = false;
    for (key, item) in &incoming {
        let is_clock = key == DICTIONARY_CLOCK;
        if key == RANDOM_SLUG || is_clock && !adopt {
            continue;
        }
        let old = existing.get(key).copied();
        let own_clock = filled_clock(doc, *item);
        let right = match &own_clock {
            Some(text) => Some(decode_time(Some(text), source.version().0)?),
            None => source_clock,
        };
        if let Some(old) = old.filter(|_| !is_clock) {
            let left = match filled_clock(target.doc(), old) {
                Some(text) => Some(decode_time(Some(&text), major)?),
                None => target_clock,
            };
            if !matches!((left, right), (Some(left), Some(right)) if right > left) {
                continue;
            }
        }
        let container = collection(target, &mut container, "CustomData")?;
        let node = target.doc_mut().copy_from(doc, *item);
        transfer.translate(target, node)?;
        if own_clock.is_none()
            && right != target_clock
            && let Some(right) = right
        {
            // The dictionary clock of the target stays for the keys that it had. A new key keeps its own age
            // for later merges.
            let text = target.encode_time(right);
            set(target.doc_mut(), node, "LastModificationTime", Some(&text));
        }
        let doc = target.doc_mut();
        match old {
            Some(old) if same((doc, old), (doc, node)) => {
                doc.discard(node);
                continue;
            }
            Some(old) => replace(doc, container, old, node),
            None => doc.append(container, node),
        }
        changed = true;
    }
    Ok(changed)
}

/// Merge the source into the target. False when nothing changed.
pub fn merge(target: &mut Vault, source: &Vault) -> Result<bool> {
    let mut transfer = Transfer::new(target, source)?;
    let (groups, mut changed) = merge_groups(target, &mut transfer)?;
    let mut entries = HashMap::new();
    for entry in target.entries() {
        entries.insert(identity(entry.uuid(target))?, entry);
    }
    let limits = Limits::read(target)?;
    for incoming in source.entries() {
        let group = incoming.parent(source).and_then(|group| group.uuid(source));
        let parent = *groups.get(&identity(group)?).ok_or_else(failed)?;
        match entries.get(&identity(incoming.uuid(source))?) {
            Some(current) => {
                changed |= merge_entry(target, &mut transfer, (*current, incoming), parent, &limits)?;
            }
            None => {
                let node = target.doc_mut().copy_from(source.doc(), incoming.0);
                transfer.translate(target, node)?;
                target.doc_mut().append(parent, node);
                changed = true;
            }
        }
    }
    changed |= merge_metadata(target, &mut transfer)?;
    let (major, minor) = target.version();
    if changed && major == 4 && source.version().0 == 4 {
        target.set_minor_version(minor.max(source.version().1));
    }
    Ok(changed)
}
