//! Whole merges and admissions of synthetic vaults in temporary folders.

mod admission;
mod files;
mod groups;
mod records;
mod recovery;
mod selection;

use super::unix::{MergeBroker, MergeManager};
use crate::json::{self, Object, Value, json};
use crate::persistence::VaultStore;
use crate::selection::Result;
use crate::testing::private_folder;
use crate::versions::Ledger;
use crate::{admission as policy, versions};
use akdbx_kdbx::{Cipher, Entry, Group, Kdf, NewEntry, NodeId, Vault, encode64};
use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use parking_lot::Mutex;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::TempDir;

const MASTER: &str = "  synthetic !%+& punctuation \u{e9} \u{1f5dd}\u{fe0f}  ";
const SECRET: &str = "synthetic-entry-secret-never-returned";
const FAST: Kdf = Kdf::Aes { rounds: 1 };

fn day(days: i64) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap() + TimeDelta::days(days)
}

fn put(vault: &mut Vault, node: NodeId, tag: &str, text: &str) -> NodeId {
    let doc = vault.doc_mut();
    let child = doc.child(node, tag).unwrap_or_else(|| doc.add(node, tag, None));
    doc.set_text(child, Some(text));
    child
}

fn set_time(vault: &mut Vault, node: NodeId, field: &str, time: DateTime<Utc>) {
    let times = vault.doc().child(node, "Times").unwrap();
    let text = vault.encode_time(time);
    put(vault, times, field, &text);
}

fn entry(vault: &Vault, title: &str) -> Entry {
    find_entry(vault, title).unwrap_or_else(|| panic!("no entry {title}"))
}

fn find_entry(vault: &Vault, title: &str) -> Option<Entry> {
    versions::active_entries(vault).into_iter().find(|entry| entry.title(vault) == Some(title))
}

fn group(vault: &Vault, name: &str) -> Group {
    find_group(vault, name).unwrap_or_else(|| panic!("no group {name}"))
}

fn find_group(vault: &Vault, name: &str) -> Option<Group> {
    vault.groups().into_iter().find(|group| group.name(vault) == Some(name))
}

fn add(vault: &mut Vault, group: Group, title: &str) -> Entry {
    vault.add_entry(group, NewEntry { title, username: "synthetic", password: SECRET, ..Default::default() })
}

fn uuid_text(vault: &Vault, node: NodeId) -> String {
    vault.doc().find_text(node, "UUID").unwrap().to_owned()
}

fn meta(vault: &Vault) -> NodeId {
    vault.doc().child(vault.doc().root(), "Meta").unwrap()
}

/// Change a password at a time, with the present record in the history.
fn revise(vault: &mut Vault, title: &str, password: &str, days: i64) {
    let entry = entry(vault, title);
    entry.save_history(vault);
    entry.set_field(vault, "Password", password, None);
    set_time(vault, entry.0, "LastModificationTime", day(days));
}

/// Record a deletion. The record itself stays.
fn record_deletion(vault: &mut Vault, node: NodeId, time: DateTime<Utc>) {
    let (uuid, time) = (uuid_text(vault, node), vault.encode_time(time));
    let doc = vault.doc_mut();
    let root = doc.child(doc.root(), "Root").unwrap();
    let container =
        doc.child(root, "DeletedObjects").unwrap_or_else(|| doc.add(root, "DeletedObjects", None));
    let record = doc.add(container, "DeletedObject", None);
    doc.add(record, "UUID", Some(&uuid));
    doc.add(record, "DeletionTime", Some(&time));
}

fn tombstone(vault: &mut Vault, node: NodeId, days: i64) {
    record_deletion(vault, node, day(days));
    vault.doc_mut().discard(node);
}

/// Move a record to another group at a time.
fn move_to(vault: &mut Vault, node: NodeId, group: Group, days: i64) {
    vault.doc_mut().append(group.0, node);
    set_time(vault, node, "LocationChanged", day(days));
}

fn attach(vault: &mut Vault, entry: Entry, name: &str, data: &[u8]) {
    let number = versions::append_binary(vault, data).unwrap();
    entry.add_attachment(vault, number, name);
}

fn attachment(vault: &Vault, entry: Entry) -> Vec<u8> {
    let number = entry.attachments(vault)[0].1.unwrap();
    versions::binary_pool(vault).unwrap()[&number].to_vec()
}

fn passwords(vault: &Vault, entry: Entry) -> Vec<&str> {
    entry.history(vault).into_iter().map(|item| item.password(vault).unwrap()).collect()
}

fn write(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

fn save(path: &Path, vault: &mut Vault) {
    write(path, &vault.save(false).unwrap());
}

fn base(major: u16) -> Vault {
    let mut vault = Vault::create(Some(MASTER), None, Cipher::Aes256, FAST, major).unwrap();
    if major == 4 {
        vault.set_minor_version(1);
    }
    let root = vault.root_group().unwrap();
    set_time(&mut vault, root.0, "LastModificationTime", day(0));
    vault.add_group(root, "Synthetic group");
    vault.add_group(root, "Delete empty group");
    let place = group(&vault, "Synthetic group");
    for title in ["Shared", "Delete me", "Edit after deletion"] {
        add(&mut vault, place, title);
    }
    let meta = meta(&vault);
    put(&mut vault, meta, "DatabaseName", "Synthetic target metadata");
    let groups = vault.groups().into_iter().map(|group| group.0);
    let records: Vec<NodeId> = groups.chain(vault.entries().into_iter().map(|entry| entry.0)).collect();
    for record in records {
        for field in
            ["CreationTime", "LastModificationTime", "LastAccessTime", "ExpiryTime", "LocationChanged"]
        {
            set_time(&mut vault, record, field, day(0));
        }
    }
    vault
}

#[derive(Default)]
struct Broker {
    lock: Mutex<()>,
    vault: Mutex<Option<Arc<Vault>>>,
    store: Mutex<Option<Arc<VaultStore>>>,
    revision: AtomicUsize,
}

impl MergeBroker for Broker {
    fn with_vault_lock(&self, operation: &mut dyn FnMut()) -> bool {
        let guard = self.lock.try_lock();
        if guard.is_some() {
            operation();
        }
        guard.is_some()
    }

    fn vault(&self) -> Option<Arc<Vault>> {
        self.vault.lock().clone()
    }

    fn store(&self) -> Option<Arc<VaultStore>> {
        self.store.lock().clone()
    }

    fn replace_vault(&self, vault: Arc<Vault>) {
        *self.vault.lock() = Some(vault);
    }

    fn invalidate_revision(&self) {
        self.revision.fetch_add(1, Ordering::SeqCst);
    }
}

/// A broker with an open vault.
struct Open {
    broker: Arc<Broker>,
    manager: MergeManager,
}

impl Open {
    fn new(target: &Path, password: &str, key: Option<&Path>) -> Open {
        let store = VaultStore::new(target).unwrap();
        let vault = store.open(Some(password), key, None).unwrap();
        let open = Open::locked();
        *open.broker.store.lock() = Some(Arc::new(store));
        open.broker.replace_vault(Arc::new(vault));
        open
    }

    fn locked() -> Open {
        let broker = Arc::new(Broker::default());
        Open { manager: MergeManager::new(broker.clone()), broker }
    }

    fn vault(&self) -> Arc<Vault> {
        self.broker.vault().unwrap()
    }

    fn store(&self) -> Arc<VaultStore> {
        self.broker.store().unwrap()
    }

    fn revision(&self) -> usize {
        self.broker.revision.load(Ordering::SeqCst)
    }

    fn begin(&self, request: Value) -> Object {
        let Value::Object(request) = request else { panic!("a request is an object") };
        self.manager.exclusive(|| self.manager.begin(&request))
    }

    fn status(&self, operation: &str) -> Object {
        self.manager.exclusive(|| self.manager.status(Some(&json!(operation))))
    }

    /// Fail at the first point for which the closure gives an error.
    fn fail_at(&self, fault: impl Fn(&str) -> Result<()> + Send + Sync + 'static) {
        *self.manager.fault.lock() = Some(Box::new(fault));
    }
}

/// An error with private text, as the system could give it.
fn failure<T>() -> Result<T> {
    Err(std::io::Error::other(format!("{MASTER}{SECRET}")).into())
}

struct Case {
    _temporary: TempDir,
    folder: PathBuf,
    target: PathBuf,
    source: PathBuf,
    snapshots: PathBuf,
    open: Open,
}

impl Case {
    /// Two copies of one vault, each with an entry of its own.
    fn pair() -> Case {
        Case::new(
            4,
            |vault| {
                let root = vault.root_group().unwrap();
                add(vault, root, "Left only");
            },
            |vault| {
                let root = vault.root_group().unwrap();
                add(vault, root, "Right only");
            },
        )
    }

    fn new(major: u16, left: impl FnOnce(&mut Vault), right: impl FnOnce(&mut Vault)) -> Case {
        let mut base = base(major);
        Case::from(&mut base.clone(), &mut base, left, right)
    }

    /// The same vault twice, with its preserved versions, as a phone reads and writes it.
    fn phone(change: impl FnOnce(&mut Vault)) -> Case {
        let mut vault = base(4);
        change(&mut vault);
        let ledger = versions::collect(&[&vault], true).unwrap();
        assert!(versions::ensure(&mut vault, &ledger).unwrap());
        let case = Case::from(&mut vault.clone(), &mut vault, |_| (), |_| ());
        fs::copy(&case.target, &case.source).unwrap();
        case
    }

    fn from(
        target: &mut Vault,
        source: &mut Vault,
        left: impl FnOnce(&mut Vault),
        right: impl FnOnce(&mut Vault),
    ) -> Case {
        let (temporary, folder) = private_folder();
        let make = |name: &str| {
            let path = folder.join(name);
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
            path
        };
        let (target_path, snapshots) = (make("vault").join("target.kdbx"), make("snapshots"));
        let source_path = folder.join("source.kdbx");
        left(target);
        right(source);
        save(&target_path, target);
        save(&source_path, source);
        let open = Open::new(&target_path, target.password().unwrap(), None);
        Case { _temporary: temporary, folder, target: target_path, source: source_path, snapshots, open }
    }

    /// Change the vault, open it again and give the source the same image.
    fn reset(&mut self, change: impl FnOnce(&mut Vault)) {
        self.change(&self.target, change);
        fs::copy(&self.target, &self.source).unwrap();
        self.reopen();
    }

    fn reopen(&mut self) {
        self.open = Open::new(&self.target, MASTER, None);
    }

    fn change(&self, path: &Path, change: impl FnOnce(&mut Vault)) {
        let mut vault = read(path);
        change(&mut vault);
        save(path, &mut vault);
    }

    fn change_source(&self, change: impl FnOnce(&mut Vault)) {
        self.change(&self.source, change);
    }

    fn merge_request(&self, options: Value) -> Value {
        let mut request =
            json!({"action": "merge", "source": self.source.to_str(), "operation_id": operation()});
        extend(&mut request, options);
        request
    }

    fn admit_request(&self, options: Value) -> Value {
        let mut request = json!({
            "action": "admit",
            "source": self.source.to_str(),
            "operation_id": operation(),
            "snapshot_directory": self.snapshots.to_str(),
            "policy": policy::POLICY,
            "verification": policy::VERIFICATION,
        });
        extend(&mut request, options);
        request
    }

    fn merge(&self, options: Value) -> Object {
        self.open.begin(self.merge_request(options))
    }

    fn admit(&self, options: Value) -> Object {
        self.open.begin(self.admit_request(options))
    }

    /// Admit with the groups that KeePassXC would select.
    fn admit_native(&self) -> Object {
        self.admit(json!({"group_protocol": 2, "group_verification": policy::NATIVE_GROUP_VERIFICATION}))
    }

    fn saved(&self) -> Vault {
        read(&self.target)
    }

    fn bytes(&self) -> (Vec<u8>, Vec<u8>) {
        (fs::read(&self.target).unwrap(), fs::read(&self.source).unwrap())
    }
}

fn extend(request: &mut Value, options: Value) {
    if let (Value::Object(request), Value::Object(options)) = (request, options) {
        request.extend(options);
    }
}

fn operation() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn read(path: &Path) -> Vault {
    Vault::open(&fs::read(path).unwrap(), Some(MASTER), None).unwrap()
}

fn ok(receipt: &Object) -> bool {
    receipt["ok"].as_bool().unwrap()
}

fn state(receipt: &Object) -> &str {
    receipt.get("state").and_then(Value::as_str).unwrap_or("none")
}

fn error(receipt: &Object) -> &str {
    receipt.get("error").and_then(Value::as_str).unwrap_or("")
}

fn bundle(receipt: &Object) -> PathBuf {
    Path::new(receipt["receipt_path"].as_str().unwrap()).parent().unwrap().to_owned()
}

/// The folder of the only operation in a folder.
fn only_bundle(folder: &Path) -> PathBuf {
    let bundles: Vec<PathBuf> = fs::read_dir(folder)
        .unwrap()
        .map(|item| item.unwrap().path())
        .filter(|path| path.is_dir() && path.to_string_lossy().contains(".akdbx-merge-"))
        .collect();
    assert_eq!(bundles.len(), 1);
    bundles[0].clone()
}

fn assert_private(receipt: &Object) {
    let text = json::compact(&Value::Object(receipt.clone()));
    for secret in [MASTER, SECRET, "Shared", "Synthetic group"] {
        assert!(!text.contains(secret), "{text}");
    }
}

/// No file waits beside the vault.
fn assert_no_staged(case: &Case) {
    for item in fs::read_dir(case.target.parent().unwrap()).unwrap() {
        assert!(!item.unwrap().file_name().to_string_lossy().ends_with(".replace"));
    }
}

/// End the operation between two steps, as a crash does. The panic prints nothing.
fn interrupt() -> ! {
    std::panic::resume_unwind(Box::new("interrupted"))
}

/// Run an operation that must be interrupted.
fn interrupted(operation: impl FnOnce() -> Object) {
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation)).is_err());
}

/// Any vault with other keys or other encryption settings, and the same content.
fn rekeyed(vault: &Vault, password: &str, key: Option<&[u8]>, cipher: Cipher, kdf: Kdf) -> Vault {
    let mut copy = Vault::create(Some(password), key, cipher, kdf, vault.version().0).unwrap();
    copy.set_minor_version(vault.version().1);
    for data in vault.inner_binaries() {
        copy.push_inner_binary(data);
    }
    *copy.doc_mut() = vault.doc().clone();
    copy
}

fn capsules(vault: &Vault) -> Ledger {
    versions::archives(vault, None).unwrap()
}

fn archive(vault: &Vault) -> Group {
    vault.groups().into_iter().find(|group| versions::is_archive_group(vault, *group)).unwrap()
}

fn signature(vault: &Vault, entry: Entry) -> Vec<u8> {
    versions::entry_signature(vault, entry, &versions::binary_pool(vault).unwrap(), false).unwrap()
}

fn add_item(vault: &mut Vault, node: NodeId, key: &str, value: &str, time: Option<&str>) {
    let doc = vault.doc_mut();
    let container = doc.child(node, "CustomData").unwrap_or_else(|| doc.add(node, "CustomData", None));
    let item = doc.add(container, "Item", None);
    doc.add(item, "Key", Some(key));
    doc.add(item, "Value", Some(value));
    if let Some(time) = time {
        doc.add(item, "LastModificationTime", Some(time));
    }
}

fn find_item(vault: &Vault, node: NodeId, key: &str) -> NodeId {
    let doc = vault.doc();
    let items = doc.find_all(node, "CustomData/Item");
    items.into_iter().find(|item| doc.find_text(*item, "Key") == Some(key)).unwrap()
}

fn times(vault: &Vault, node: NodeId) -> NodeId {
    vault.doc().child(node, "Times").unwrap()
}

/// The element with the value of a field.
fn value_node(vault: &Vault, entry: Entry, key: &str) -> NodeId {
    let doc = vault.doc();
    let field = doc.children_named(entry.0, "String").find(|field| doc.find_text(*field, "Key") == Some(key));
    doc.child(field.unwrap(), "Value").unwrap()
}

fn repeat(vault: &mut Vault, node: NodeId) {
    let doc = vault.doc_mut();
    let copy = doc.copy(node);
    let parent = doc.parent(node).unwrap();
    doc.append(parent, copy);
}

fn diagnostics(receipt: &Object) -> Value {
    receipt.get("verification_diagnostics").cloned().unwrap_or(Value::Null)
}

fn null_uuid() -> String {
    encode64(&[0; 16])
}

fn random_uuid() -> String {
    encode64(uuid::Uuid::new_v4().as_bytes())
}
