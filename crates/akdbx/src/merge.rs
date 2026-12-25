//! Merges of KDBX vaults inside of the broker. Only encrypted files and fixed texts leave it.

use crate::admission::{self, GroupVerifier};
use crate::json::{Object, Value, json};
use crate::native_merge;
use crate::persistence::{OpenError, SaveError, serialize_encrypted};
use crate::selection::{self, Refusal, Result, decode_time, modification_time};
use crate::versions;
use akdbx_kdbx::{NodeId, Vault};
use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use uuid::Uuid;

#[cfg(unix)]
#[path = "merge/folder_unix.rs"]
mod folder;
#[cfg(windows)]
#[path = "merge/folder_windows.rs"]
mod folder;
#[cfg(test)]
mod tests;
mod transaction;
pub use transaction::{MergeBroker, MergeManager};

/// The answer when another operation holds the vault.
pub const BUSY: &str = "vault busy; merge not started; check merge-status before retry";
const TAG_POLICY: &str = "keepassium-2.5.171-sequence-v1";
const GROUP_SELECTION: &str = "keepassxc-2.7.10-selection-v1";

fn refuse<T>(message: &'static str) -> Result<T> {
    Err(Refusal::new(message))
}

/// Open an image with the credentials of an open vault. The other open vaults only save key derivations.
pub(crate) fn open_image(
    encrypted: &[u8],
    credentials: &Vault,
    others: &[&Vault],
) -> std::result::Result<Vault, OpenError> {
    Ok(credentials.open_related(encrypted, others)?)
}

/// The merged vault in encrypted form, or `None` when the target needs no change. `inputs` are open vaults that can
/// save key derivations.
pub fn merge_images(
    target: &[u8],
    source: &[u8],
    credentials: &Vault,
    inputs: &[&Vault],
) -> Result<Option<Vec<u8>>> {
    const FAILED: &str = "merge engine failed; target not replaced";
    let public = |error: SaveError| match error {
        SaveError::Refused(message) => Refusal::new(message),
        _ => Refusal::new(FAILED),
    };
    let open = |image: &[u8]| {
        open_image(image, credentials, inputs).map_err(|error| match error {
            OpenError::Save(error) => public(error),
            _ => Refusal::new(FAILED),
        })
    };
    // A core dump would have the open vaults in it.
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        setrlimit(Resource::Core, Rlimit { current: Some(0), maximum: Some(0) })
            .map_err(|_| Refusal::new(FAILED))?;
    }
    let mut target = open(target)?;
    let source = open(source)?;
    if !native_merge::merge(&mut target, &source).map_err(|_| Refusal::new(FAILED))? {
        return Ok(None);
    }
    serialize_encrypted(&mut target).map(Some).map_err(public)
}

/// Refuse inputs whose records cannot be told apart. With `preserve`, every version is kept apart from the
/// merge, so records of the same second may differ.
pub fn check_ambiguity(vaults: &[&Vault], preserve: bool) -> Result<()> {
    for vault in vaults {
        native_merge::validate(vault)
            .map_err(|_| Refusal::new("invalid database header or attachment reference; merge refused"))?;
        if !admission::unique_identities(vault)? {
            return refuse("duplicate UUIDs; merge refused");
        }
    }
    let mut records: HashMap<(Uuid, DateTime<Utc>), Vec<u8>> = HashMap::new();
    for vault in vaults {
        versions::archives(vault, None)?;
        let binaries = if preserve { None } else { Some(versions::binary_pool(vault)?) };
        for entry in versions::active_entries(vault) {
            for item in std::iter::once(entry).chain(entry.history(vault)) {
                let stamp = modification_time(vault, item.0)?;
                let Some(binaries) = &binaries else { continue };
                let key = (item.uuid(vault).ok_or_else(Refusal::failed)?, stamp);
                // A move can give the active record another location than its backup of the same second.
                // The check of the whole history still needs every version with its location.
                let signature = versions::entry_signature(vault, item, binaries, true)?;
                if records.get(&key).is_some_and(|known| *known != signature) {
                    return refuse("conflicting same-second records; merge refused; originals retained");
                }
                records.insert(key, signature);
            }
        }
    }
    Ok(())
}

/// How many records a vault has, for a receipt.
pub fn counts(vault: &Vault) -> Value {
    let doc = vault.doc();
    let entries = versions::active_entries(vault);
    let (archives, groups): (Vec<_>, Vec<_>) =
        vault.groups().into_iter().partition(|group| versions::is_archive_group(vault, *group));
    let attachments = |entry: &akdbx_kdbx::Entry| {
        doc.children_named(entry.0, "Binary").filter(|node| doc.child(*node, "Key").is_some()).count()
    };
    json!({
        "entries": entries.len(),
        "groups": groups.len(),
        "history": entries.iter().map(|entry| entry.history(vault).len()).sum::<usize>(),
        "attachments": entries.iter().map(attachments).sum::<usize>(),
        "archived_versions": archives.iter().map(|group| group.entries(vault).len()).sum::<usize>(),
        "deletions": deletion_records(vault).len(),
    })
}

fn deletion_records(vault: &Vault) -> Vec<NodeId> {
    vault.doc().find_all(vault.doc().root(), "Root/DeletedObjects/DeletedObject")
}

/// Delete what an original deleted after its last change, and keep the deletion records of all originals.
///
/// This goes by identifiers and times only. An edit after the deletion survives, and its old record stays
/// too. Of several deletions the earliest counts, as in KeePassXC.
pub fn synchronize_deletions(candidate: &mut Vault, originals: &[&Vault]) -> Result<bool> {
    let major = candidate.version().0;
    let mut deleted: IndexMap<Option<&str>, (DateTime<Utc>, &Vault, NodeId)> = IndexMap::new();
    for vault in originals {
        let doc = vault.doc();
        for record in deletion_records(vault) {
            let stamp = decode_time(doc.find_text(record, "DeletionTime"), vault.version().0)?;
            let identity = doc.find_text(record, "UUID");
            if deleted.get(&identity).is_none_or(|known| stamp < known.0) {
                deleted.insert(identity, (stamp, vault, record));
            }
        }
    }
    let mut changed = false;
    for entry in versions::active_entries(candidate) {
        if let Some((stamp, ..)) = deleted.get(&candidate.doc().find_text(entry.0, "UUID"))
            && modification_time(candidate, entry.0)? <= *stamp
        {
            entry.delete(candidate);
            changed = true;
        }
    }
    let root = candidate.root_group().and_then(|group| group.uuid(candidate));
    let mut groups = candidate.groups();
    groups.sort_by_cached_key(|group| std::cmp::Reverse(group.path(candidate).len()));
    for group in groups {
        let record = deleted.get(&candidate.doc().find_text(group.0, "UUID"));
        let uuid = Some(group.uuid(candidate).ok_or_else(Refusal::failed)?);
        if let Some((stamp, ..)) = record
            && uuid != root
            && !versions::is_archive_group(candidate, group)
            && modification_time(candidate, group.0)? <= *stamp
            && group.entries(candidate).is_empty()
            && group.subgroups(candidate).is_empty()
        {
            group.delete(candidate);
            changed = true;
        }
    }
    let doc = candidate.doc_mut();
    let container = match doc.find(doc.root(), "Root/DeletedObjects") {
        Some(container) => container,
        None => {
            let parent = doc.child(doc.root(), "Root").ok_or_else(Refusal::failed)?;
            doc.add(parent, "DeletedObjects", None)
        }
    };
    let mut current = HashMap::new();
    for record in doc.children(container) {
        let stamp = decode_time(doc.find_text(*record, "DeletionTime"), major)?;
        current.insert(doc.find_text(*record, "UUID"), stamp);
    }
    let same = current.len() == deleted.len()
        && deleted.iter().all(|(identity, record)| current.get(identity) == Some(&record.0));
    if same {
        return Ok(changed);
    }
    if deleted.len() > 1 && deleted.contains_key(&None) {
        return Err(Refusal::failed());
    }
    let clocks: BTreeMap<_, _> =
        deleted.iter().map(|(identity, record)| (*identity, candidate.encode_time(record.0))).collect();
    let doc = candidate.doc_mut();
    for record in doc.children(container).to_vec() {
        doc.discard(record);
    }
    for (identity, clock) in clocks {
        let (_, vault, record) = deleted[&identity];
        let record = doc.copy_from(vault.doc(), record);
        if vault.version().0 != major {
            let node = doc.child(record, "DeletionTime").ok_or_else(Refusal::failed)?;
            doc.set_text(node, Some(&clock));
        }
        doc.append(container, record);
    }
    Ok(true)
}

/// Every version of every entry is still there. This refuses a merge that shortened a history.
pub fn verify_history(candidate: &Vault, originals: &[&Vault], allow_deletions: bool) -> Result<()> {
    type Version = (DateTime<Utc>, Vec<u8>);
    let read = |vault: &Vault, item: akdbx_kdbx::Entry, pool: &versions::Pool<'_>| -> Result<Version> {
        Ok((modification_time(vault, item.0)?, versions::entry_signature(vault, item, pool, false)?))
    };
    let records =
        |vault: &Vault, entry: akdbx_kdbx::Entry| std::iter::once(entry).chain(entry.history(vault));
    let binaries = versions::binary_pool(candidate)?;
    let mut retained: HashMap<Uuid, HashSet<Version>> = HashMap::new();
    for entry in candidate.entries() {
        let versions = records(candidate, entry).map(|item| read(candidate, item, &binaries));
        let versions = versions.collect::<Result<_>>()?;
        retained.insert(entry.uuid(candidate).ok_or_else(Refusal::failed)?, versions);
    }
    let deletions = selection::deletions(candidate)?;
    for vault in originals {
        let binaries = versions::binary_pool(vault)?;
        for entry in vault.entries() {
            let Some(kept) = retained.get(&entry.uuid(vault).ok_or_else(Refusal::failed)?) else {
                let deleted = deletions.get(&vault.doc().find_text(entry.0, "UUID"));
                if let Some(deleted) = deleted.filter(|_| allow_deletions)
                    && modification_time(vault, entry.0)? <= *deleted
                {
                    continue;
                }
                return refuse("merge would discard an entry without a valid deletion; target not replaced");
            };
            for item in records(vault, entry) {
                if !kept.contains(&read(vault, item, &binaries)?) {
                    return refuse("merge would discard entry history or fields; target not replaced");
                }
            }
        }
    }
    Ok(())
}

/// What the broker's status says about merges.
pub(crate) fn capabilities(available: bool) -> Object {
    let value = json!({
        "merge_available": available,
        "merge_engine": native_merge::ENGINE,
        "merge_same_credentials_only": true,
        "merge_protocol": 1,
        "merge_refresh_target_supported": true,
        "merge_preserve_conflicts_supported": true,
        "merge_preservation_policy": versions::POLICY,
        "merge_active_verification": selection::VERIFICATION,
        "merge_diagnostics": selection::DIAGNOSTICS,
        "admission_supported": true,
        "admission_protocol": 1,
        "admission_policy": admission::POLICY,
        "admission_verification": admission::VERIFICATION,
        "admission_group_verification": admission::GROUP_VERIFICATION,
        "admission_group_protocol": 2,
        "admission_group_verifiers": admission::GROUP_VERIFIERS.map(GroupVerifier::name),
        "admission_group_tags": TAG_POLICY,
        "admission_group_selection": GROUP_SELECTION,
        "admission_group_diagnostics": "group-categories-v1",
    });
    match value {
        Value::Object(value) => value,
        _ => Object::new(),
    }
}

/// One request after its checks. No file was touched.
#[derive(Debug)]
pub(crate) struct Plan {
    pub operation: String,
    pub source: String,
    pub check: bool,
    pub refresh_target: bool,
    pub preserve: bool,
    pub admission: Option<Admission>,
}

#[derive(Debug)]
pub(crate) struct Admission {
    pub groups: GroupVerifier,
    pub snapshots: String,
    pub if_match: Option<String>,
}

pub(crate) fn is_hex(text: &str, size: usize) -> bool {
    text.len() == size && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn operation_id(value: Option<&Value>) -> Result<&str> {
    value
        .and_then(Value::as_str)
        .filter(|text| is_hex(text, 32))
        .ok_or_else(|| Refusal::new("operation ID must be 32 lowercase hexadecimal characters"))
}

impl Admission {
    fn read(request: &Object) -> Result<Admission> {
        let text = |key: &str| request.get(key).and_then(Value::as_str);
        if text("policy") != Some(admission::POLICY) || text("verification") != Some(admission::VERIFICATION)
        {
            return refuse("unsupported admission policy or verifier; operation not started");
        }
        let groups = match request.get("group_verification") {
            None => Some(GroupVerifier::Semantic),
            Some(name) => name.as_str().and_then(GroupVerifier::from_name),
        };
        let Some(groups) = groups else {
            return refuse("unsupported admission group verifier; operation not started");
        };
        let protocol = request.get("group_protocol");
        if (protocol.is_some() || groups != GroupVerifier::Semantic)
            && protocol.and_then(Value::as_u64) != Some(2)
        {
            return refuse("extended group verification requires protocol 2; operation not started");
        }
        if ["refresh_target", "preserve_conflicts", "active_verification"]
            .iter()
            .any(|key| request.contains_key(*key))
        {
            return refuse("admission is a separate policy; merge options refused");
        }
        let Some(snapshots) = text("snapshot_directory") else {
            return refuse("admission requires an external snapshot directory");
        };
        if request.contains_key("if_match") && !text("if_match").is_some_and(|hash| is_hex(hash, 64)) {
            return refuse("invalid encrypted target SHA256 precondition");
        }
        Ok(Admission {
            groups,
            snapshots: snapshots.to_owned(),
            if_match: text("if_match").map(str::to_owned),
        })
    }
}

impl Plan {
    pub fn read(request: &Object, available: impl FnOnce() -> bool) -> Result<Plan> {
        let admitting = request.get("action").and_then(Value::as_str) == Some("admit");
        let admission = if admitting { Some(Admission::read(request)?) } else { None };
        let operation = operation_id(request.get("operation_id"))?.to_owned();
        if !available() {
            return refuse("merge unavailable; require safe writable vault");
        }
        let flag = |key: &str| match request.get(key) {
            None => Ok(false),
            Some(value) => value.as_bool().ok_or_else(|| Refusal::new("invalid merge check option")),
        };
        let check = flag("check")?;
        let refresh_target = flag("refresh_target")? || admitting;
        let preserve = flag("preserve_conflicts")?;
        if let Some(verification) = request.get("active_verification")
            && (!preserve || *verification != selection::VERIFICATION)
        {
            return refuse("unsupported active verification request; merge not started");
        }
        let source = request.get("source").and_then(Value::as_str);
        let Some(source) = source.filter(|path| Path::new(path).is_absolute() && !path.contains('\0')) else {
            return refuse("merge source must be an absolute file path");
        };
        Ok(Plan { operation, source: source.to_owned(), check, refresh_target, preserve, admission })
    }

    /// The first receipt of the operation.
    pub fn receipt(&self) -> Object {
        let mut receipt = Object::new();
        let mut put = |key: &str, value: Value| {
            receipt.insert(key.to_owned(), value);
        };
        put("ok", json!(false));
        put("operation_id", json!(self.operation));
        put("state", json!("preparing"));
        put("check", json!(self.check));
        put("refresh_target", json!(self.refresh_target));
        put("preserve_conflicts", json!(self.preserve));
        put("preservation_policy", json!(self.preserve.then_some(versions::POLICY)));
        put("active_verification", json!(self.preserve.then_some(selection::VERIFICATION)));
        let Some(admission) = &self.admission else {
            put("engine", json!(native_merge::ENGINE));
            return receipt;
        };
        let raw_tags = admission.groups == GroupVerifier::Semantic;
        let native = admission.groups == GroupVerifier::Native;
        put("engine", Value::Null);
        put("mode", json!("admission"));
        put("policy", json!(admission::POLICY));
        put("verification", json!(admission::VERIFICATION));
        put("group_protocol", json!(2));
        put("group_verification", json!(admission.groups.name()));
        put("group_tag_verification", json!(if raw_tags { "raw-v1" } else { TAG_POLICY }));
        put("group_selection", json!(if native { GROUP_SELECTION } else { "strict-v1" }));
        put("exact_bytes", json!(true));
        receipt
    }
}
