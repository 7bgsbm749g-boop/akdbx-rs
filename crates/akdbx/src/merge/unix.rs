//! Merges and admissions on Linux and macOS: one transaction with encrypted copies and a durable receipt.

use super::{
    BUSY, Plan, capabilities, check_ambiguity, counts, merge_images, open_image, operation_id, refuse,
    synchronize_deletions, verify_history,
};
use crate::json::{self, Object, Value, json};
use crate::persistence::{SaveError, Snapshot, VaultStore, read_merge_receipt, write_file};
use crate::runtime::FOLDER_FLAGS;
use crate::selection::{self, Refusal, Result};
use crate::versions::{self, Ledger, sha256_hex};
use crate::{admission, admission::GroupVerifier};
use akdbx_kdbx::Vault;
use parking_lot::Mutex;
use rustix::fs::{AtFlags, Mode, OFlags, fchmod, fstat, fsync, mkdirat, openat, renameat, unlinkat};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

const CANDIDATE: &str = "candidate.kdbx";

/// What a merge needs of the broker. Every method except the first runs while the vault lock is held.
pub trait MergeBroker: Send + Sync {
    /// Run the operation with the vault lock, or return false when another operation holds it.
    fn with_vault_lock(&self, operation: &mut dyn FnMut()) -> bool;
    /// The open vault, or `None` while it is locked.
    fn vault(&self) -> Option<Arc<Vault>>;
    /// The store of the open vault.
    fn store(&self) -> Option<Arc<VaultStore>>;
    fn replace_vault(&self, vault: Arc<Vault>);
    /// The vault changed: end every pending write that was prepared for the old one.
    fn invalidate_revision(&self);
}

#[cfg(test)]
pub(super) type Fault = Box<dyn Fn(&str) -> Result<()> + Send + Sync>;

pub struct MergeManager {
    broker: Arc<dyn MergeBroker>,
    /// The vault that a locked broker would open, for the status of an earlier operation.
    database: Mutex<Option<PathBuf>>,
    #[cfg(test)]
    pub(super) fault: Mutex<Option<Fault>>,
}

impl MergeManager {
    pub fn new(broker: Arc<dyn MergeBroker>) -> Self {
        MergeManager {
            broker,
            database: Mutex::default(),
            #[cfg(test)]
            fault: Mutex::default(),
        }
    }

    pub fn set_database(&self, database: Option<PathBuf>) {
        *self.database.lock() = database;
    }

    /// Run one merge action with the vault lock and answer each failure without its details.
    pub fn exclusive(&self, operation: impl FnOnce() -> Result<Object>) -> Object {
        let mut operation = Some(operation);
        let mut answer = None;
        let ran = self.broker.with_vault_lock(&mut || answer = operation.take().map(|operation| operation()));
        let error = match answer {
            Some(Ok(answer)) => return answer,
            Some(Err(error)) => error.message().unwrap_or("merge operation failed").to_owned(),
            None if ran => "merge operation failed".to_owned(),
            None => BUSY.to_owned(),
        };
        Object::from_iter([("ok".to_owned(), json!(false)), ("error".to_owned(), json!(error))])
    }

    pub fn capabilities(&self) -> Object {
        capabilities(self.available())
    }

    fn available(&self) -> bool {
        self.broker.store().is_some_and(|store| store.merge_writable() && !store.recovery_required())
    }

    /// The store of the open vault. For a locked broker, the real path of the vault that it would open:
    /// receipts have that name, and they can outlive the vault itself.
    fn store(&self) -> Result<Arc<VaultStore>> {
        if let Some(store) = self.broker.store() {
            return Ok(store);
        }
        let Some(database) = self.database.lock().clone() else {
            return refuse("merge database unavailable");
        };
        Ok(Arc::new(VaultStore::exact(resolve(&database)?)))
    }

    /// The receipt of an operation. One without a result is uncertain: it was interrupted or still runs.
    pub fn status(&self, operation: Option<&Value>) -> Result<Object> {
        let operation = operation_id(operation)?;
        let store = self.store()?;
        let folder = store.directory(true)?;
        read_status(&store, folder.as_fd(), operation).map_err(|error| match error {
            SaveError::Io(error) if error.kind() == io::ErrorKind::NotFound => {
                Refusal::new("merge receipt not found; do not infer success")
            }
            error => error.into(),
        })
    }

    /// Merge another vault into the open one, or admit an image of it. The answer is the receipt. An error
    /// means that the request was refused before it had one.
    pub fn begin(&self, request: &Object) -> Result<Object> {
        let started = Instant::now();
        let plan = Plan::read(request, || self.available())?;
        let store = self.store()?;
        let mut operation = Operation {
            receipt: plan.receipt(),
            source: VaultStore::exact(PathBuf::from(&plan.source)),
            manager: self,
            plan,
            store,
            folder: None,
            bundle: None,
            target: None,
            progress: Progress::default(),
        };
        match operation.run(started) {
            Ok(receipt) => Ok(receipt),
            Err(error) => Ok(operation.fail(&error)),
        }
    }

    /// A point at which a test can make an operation fail.
    #[cfg(test)]
    fn reached(&self, point: &str) -> Result<()> {
        self.fault.lock().as_ref().map_or(Ok(()), |fault| fault(point))
    }

    #[cfg(not(test))]
    #[inline]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    fn reached(&self, _point: &str) -> Result<()> {
        Ok(())
    }

    fn sync(&self, fd: BorrowedFd<'_>) -> Result<()> {
        self.reached("sync")?;
        Ok(fsync(fd)?)
    }

    fn write(&self, folder: BorrowedFd<'_>, name: &OsStr, data: &[u8], shared: bool) -> Result<()> {
        self.reached(name.to_str().unwrap_or(""))?;
        Ok(write_file(folder, &name.to_owned(), data, shared)?)
    }

    fn write_receipt(&self, bundle: BorrowedFd<'_>, receipt: &Object) -> Result<()> {
        let state = receipt.get("state").and_then(Value::as_str).unwrap_or("");
        self.reached(&format!("receipt {state}"))?;
        let data = json::spaced_sorted(&Value::Object(receipt.clone())) + "\n";
        // This never overwrites an interrupted update of the receipt.
        self.write(bundle, OsStr::new("receipt-next.json"), data.as_bytes(), false)?;
        renameat(bundle, "receipt-next.json", bundle, "receipt.json")?;
        self.sync(bundle)?;
        self.reached(&format!("receipt {state} written"))
    }
}

fn read_status(
    store: &VaultStore,
    folder: BorrowedFd<'_>,
    operation: &str,
) -> std::result::Result<Object, SaveError> {
    let name = store.write_name("merge", operation);
    let open = |folder: BorrowedFd<'_>| openat(folder, &name, FOLDER_FLAGS, Mode::empty());
    let (bundle, root) = match open(folder) {
        Ok(bundle) => (bundle, store.path.parent().unwrap_or(Path::new("/")).to_owned()),
        Err(Errno::NOENT) => {
            let external = store.snapshot_directory(folder, None)?.ok_or(Errno::NOENT)?;
            (open(external.as_fd())?, folder_path(external.as_fd())?)
        }
        Err(error) => return Err(error.into()),
    };
    let mut receipt = read_merge_receipt(bundle.as_fd(), operation)?;
    let state = receipt.get("state").ok_or(Errno::INVAL)?;
    if matches!(state.as_str(), Some("preparing" | "prepared")) {
        put(&mut receipt, "ok", json!(false));
        put(&mut receipt, "state", json!("uncertain"));
        let error = "merge interrupted or active; do not retry; inspect retained encrypted files";
        put(&mut receipt, "error", json!(error));
    }
    put(&mut receipt, "receipt_path", path_value(&root.join(&name).join("receipt.json")));
    Ok(receipt)
}

fn put(receipt: &mut Object, key: &str, value: Value) {
    receipt.insert(key.to_owned(), value);
}

fn path_value(path: &Path) -> Value {
    json!(path.to_string_lossy())
}

/// The present path of an open folder.
fn folder_path(folder: BorrowedFd<'_>) -> std::result::Result<PathBuf, SaveError> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(OsString::from_vec(rustix::fs::getpath(folder)?.into_bytes()).into())
    }
    #[cfg(not(target_os = "macos"))]
    {
        use std::os::fd::AsRawFd;
        Ok(std::fs::read_link(format!("/proc/self/fd/{}", folder.as_raw_fd()))?)
    }
}

/// The real path of a file that need not exist: links are followed as far as they lead.
fn resolve(path: &Path) -> Result<PathBuf> {
    const MAX_LINKS: usize = 40;
    let path = match (path.strip_prefix("~"), std::env::var_os("HOME")) {
        (Ok(rest), Some(home)) => Path::new(&home).join(rest),
        _ => path.to_owned(),
    };
    let path = std::path::absolute(path)?;
    let parts = |path: &Path| -> Vec<OsString> {
        let parts =
            path.components().filter(|part| matches!(part, Component::Normal(_) | Component::ParentDir));
        parts.map(|part| part.as_os_str().to_owned()).collect()
    };
    let mut pending: VecDeque<OsString> = parts(&path).into();
    let mut result = PathBuf::from("/");
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            result.pop();
            continue;
        }
        let next = result.join(&part);
        match std::fs::read_link(&next) {
            Ok(target) if links < MAX_LINKS => {
                links += 1;
                if target.is_absolute() {
                    result = PathBuf::from("/");
                }
                for part in parts(&target).into_iter().rev() {
                    pending.push_front(part);
                }
            }
            _ => result = next,
        }
    }
    Ok(result)
}

/// Run the merge on the encrypted copies in the folder of one operation.
pub fn run_engine(folder: BorrowedFd<'_>, credentials: &Vault, source: &str) -> Result<()> {
    let target = read_copy(folder, CANDIDATE)?;
    let source = read_copy(folder, source)?;
    if let Some(merged) = merge_images(&target, &source, credentials)? {
        write_file(folder, &OsString::from("candidate-native.kdbx"), &merged, false)?;
        renameat(folder, "candidate-native.kdbx", folder, CANDIDATE)?;
    }
    Ok(())
}

fn read_copy(folder: BorrowedFd<'_>, name: &str) -> Result<Vec<u8>> {
    // Only the last part of the path is used: the folder is open.
    Ok(VaultStore::exact(Path::new("/").join(name)).read(folder, true)?.0)
}

fn same_folder(left: BorrowedFd<'_>, right: BorrowedFd<'_>) -> Result<bool> {
    let (left, right) = (fstat(left)?, fstat(right)?);
    Ok((left.st_dev, left.st_ino) == (right.st_dev, right.st_ino))
}

/// The private folder with the encrypted copies and the receipt of one operation.
struct Bundle {
    fd: OwnedFd,
    path: PathBuf,
}

/// How far an operation came. This decides whether a failure left the vault as it was.
#[derive(Default)]
struct Progress {
    /// The verified candidate is on the disk.
    candidate_ready: bool,
    replacement_attempted: bool,
    replaced: bool,
    adopted: bool,
}

struct Operation<'a> {
    manager: &'a MergeManager,
    plan: Plan,
    store: Arc<VaultStore>,
    source: VaultStore,
    receipt: Object,
    folder: Option<Arc<OwnedFd>>,
    bundle: Option<Arc<Bundle>>,
    /// The vault on disk, as it was read at the start.
    target: Option<Snapshot>,
    progress: Progress,
}

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        // The operation ended between two steps, so its receipt has no result.
        if std::thread::panicking() && self.bundle.is_some() {
            self.store.require_recovery();
        }
    }
}

/// Removes the file that waits beside the vault, however the replacement ends.
struct Staged<'a> {
    folder: BorrowedFd<'a>,
    name: OsString,
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        let _ = unlinkat(self.folder, &self.name, AtFlags::empty());
    }
}

/// The files that must stay the same until the end.
struct Inputs {
    folder: Arc<OwnedFd>,
    source_folder: OwnedFd,
    snapshots: OwnedFd,
    target_snapshot: Snapshot,
    source_snapshot: Snapshot,
    /// The vault on disk, and whether it differs from the one that the broker opened.
    previous: Vec<u8>,
    stale: bool,
    incoming: Vec<u8>,
    /// The bytes that the broker opened, for a merge that also reads the vault again.
    held: Option<Arc<Vec<u8>>>,
}

/// The vaults behind those files.
struct Opened {
    active: Arc<Vault>,
    disk: Arc<Vault>,
    held: Arc<Vault>,
    other: Arc<Vault>,
}

/// The verified result.
struct Outcome {
    encrypted: Vec<u8>,
    vault: Arc<Vault>,
    capsules: Option<Ledger>,
}

impl Operation<'_> {
    fn put(&mut self, key: &str, value: Value) {
        put(&mut self.receipt, key, value);
    }

    fn write_receipt(&self, bundle: &Bundle) -> Result<()> {
        self.manager.write_receipt(bundle.fd.as_fd(), &self.receipt)
    }

    fn run(&mut self, started: Instant) -> Result<Object> {
        let folder = Arc::new(self.store.directory(true)?);
        self.folder = Some(Arc::clone(&folder));
        // Released at the end of this function, before a failure is written to the receipt.
        let _lock = self.store.advisory_lock(folder.as_fd())?;
        let snapshots = self.prepare_folder(folder.as_fd())?;
        let name = self.store.write_name("merge", &self.plan.operation);
        let path = folder_path(snapshots.as_fd())?.join(&name);
        match mkdirat(&snapshots, &name, Mode::from_raw_mode(0o700)) {
            Err(Errno::EXIST) => return self.manager.status(Some(&json!(self.plan.operation))),
            result => result?,
        }
        let fd = openat(&snapshots, &name, FOLDER_FLAGS, Mode::empty())?;
        let bundle = Arc::new(Bundle { fd, path });
        self.bundle = Some(Arc::clone(&bundle));
        self.write_receipt(&bundle)?;
        self.manager.sync(snapshots.as_fd())?;

        let inputs = self.read_inputs(folder, snapshots, &bundle)?;
        let decrypting = Instant::now();
        let opened = self.open_inputs(&inputs, decrypting)?;
        let outcome = if self.plan.admission.is_some() {
            self.admit(&inputs, &opened)?
        } else {
            self.merge(&inputs, &opened, &bundle)?
        };
        let validated = Instant::now();
        self.finish_candidate(&inputs, &outcome, &bundle)?;
        self.unchanged_inputs(&inputs)?;
        let changed = outcome.encrypted != inputs.previous;
        self.put("state", json!("prepared"));
        self.put("candidate_sha256", json!(sha256_hex(&outcome.encrypted)));
        self.put("before", counts(&opened.active));
        self.put("after", counts(&outcome.vault));
        self.put("changed", json!(changed));
        if self.plan.refresh_target {
            self.put("disk_before", counts(&opened.disk));
        }
        if self.plan.preserve {
            self.put("preserved_versions", json!(outcome.capsules.as_ref().map_or(0, Ledger::len)));
        }
        self.write_receipt(&bundle)?;
        if self.plan.check || !changed {
            if self.plan.admission.is_some() && !self.plan.check {
                self.settle_target(&inputs)?;
            }
            self.put("ok", json!(true));
            self.put("state", json!(if self.plan.check { "checked" } else { "unchanged" }));
        } else {
            self.replace_target(&inputs, &outcome)?;
        }
        if self.plan.refresh_target && inputs.stale && !self.plan.check && !self.progress.adopted {
            // Also an unchanged vault on disk can be a new one for the broker.
            self.settle_target(&inputs)?;
            self.adopt(inputs.target_snapshot, outcome)?;
        }
        if self.plan.admission.is_some()
            && let Some(Value::Object(timings)) = self.receipt.get_mut("timings")
        {
            put(timings, "total_s", seconds(started, Instant::now()));
            put(timings, "durability_s", seconds(validated, Instant::now()));
        }
        self.write_receipt(&bundle)?;
        Ok(self.answer(&bundle))
    }

    fn answer(&self, bundle: &Bundle) -> Object {
        let mut answer = self.receipt.clone();
        put(&mut answer, "receipt_path", path_value(&bundle.path.join("receipt.json")));
        answer
    }

    /// Check the folder of the vault and return the folder for the encrypted copies. An earlier operation
    /// without a result refuses every new one.
    fn prepare_folder(&self, folder: BorrowedFd<'_>) -> Result<OwnedFd> {
        self.store.check_merge_names(folder, true)?;
        self.store.check_merge_recovery(folder)?;
        if self.store.recovery_required() {
            return refuse("incomplete merge receipt; recovery required; refresh refused");
        }
        let snapshots = match &self.plan.admission {
            Some(admission) => self.snapshot_folder(folder, &admission.snapshots)?,
            None => rustix::io::fcntl_dupfd_cloexec(folder, 0)?,
        };
        self.store.check_merge_names(snapshots.as_fd(), false)?;
        // The external folder is known now, so look there too.
        self.store.check_merge_recovery(folder)?;
        if self.store.recovery_required() {
            return refuse("incomplete receipt; recovery required; operation refused");
        }
        Ok(snapshots)
    }

    fn snapshot_folder(&self, folder: BorrowedFd<'_>, path: &str) -> Result<OwnedFd> {
        self.store.snapshot_directory(folder, Some(path))?.ok_or_else(Refusal::failed)
    }

    /// Read both files and keep encrypted copies of them.
    fn read_inputs(&mut self, folder: Arc<OwnedFd>, snapshots: OwnedFd, bundle: &Bundle) -> Result<Inputs> {
        self.store.check_keyfile()?;
        let (previous, target_snapshot) = self.store.read(folder.as_fd(), true)?;
        self.target = Some(target_snapshot);
        let (expected, verified) = {
            let state = self.store.state();
            (state.expected, state.verified_encrypted.clone())
        };
        let stale = Some(target_snapshot) != expected;
        let previous_hash = sha256_hex(&previous);
        let if_match = self.plan.admission.as_ref().and_then(|admission| admission.if_match.as_ref());
        if if_match.is_some_and(|hash| *hash != previous_hash) {
            return refuse("encrypted target precondition failed; admission refused");
        }
        if stale && !self.plan.refresh_target {
            return refuse("target changed on disk; use explicit --refresh-target reconciliation");
        }
        let source_folder = self.source.directory(true)?;
        let (incoming, source_snapshot) = self.source.read(source_folder.as_fd(), true)?;
        let place = |snapshot: &Snapshot| (snapshot.file.0, snapshot.file.1);
        if place(&target_snapshot) == place(&source_snapshot) {
            return refuse("source and target must be different files");
        }
        let admitting = self.plan.admission.is_some();
        let candidate = if admitting { &incoming } else { &previous };
        let mut copies: Vec<(&str, &[u8])> =
            vec![("target.kdbx", &previous), ("source.kdbx", &incoming), (CANDIDATE, candidate)];
        let held = if self.plan.refresh_target {
            let proven = |image: &Arc<Vec<u8>>| {
                expected.is_some_and(|expected| <[u8; 32]>::from(Sha256::digest(&**image)) == expected.sha256)
            };
            let Some(image) = verified.filter(proven) else {
                return refuse("verified broker image unavailable; refresh refused");
            };
            Some(image)
        } else {
            None
        };
        if let Some(image) = &held {
            copies.push(("broker.kdbx", image));
        }
        for (name, data) in &copies {
            self.manager.write(bundle.fd.as_fd(), OsStr::new(name), data, false)?;
        }
        self.manager.sync(bundle.fd.as_fd())?;
        if admitting {
            for (name, data) in &copies {
                self.manager.reached(&format!("reread {name}"))?;
                if read_copy(bundle.fd.as_fd(), name)? != *data {
                    return refuse("encrypted input snapshot verification failed; admission refused");
                }
            }
        }
        put(&mut self.receipt, "target_sha256", json!(previous_hash));
        put(&mut self.receipt, "source_sha256", json!(sha256_hex(&incoming)));
        Ok(Inputs {
            folder,
            source_folder,
            snapshots,
            target_snapshot,
            source_snapshot,
            previous,
            stale,
            incoming,
            held,
        })
    }

    fn open_inputs(&mut self, inputs: &Inputs, started: Instant) -> Result<Opened> {
        let active = self.manager.broker.vault().ok_or_else(Refusal::failed)?;
        let admitting = self.plan.admission.is_some();
        let (disk, held) = match &inputs.held {
            Some(image) => {
                self.put("broker_sha256", json!(sha256_hex(image)));
                self.put("target_refreshed", json!(inputs.stale));
                let open = |image: &[u8]| {
                    open_image(image, &active).map(Arc::new).map_err(|_| {
                        Refusal::new(
                            "current target or broker image cannot be opened with held credentials; refresh refused",
                        )
                    })
                };
                let same = **image == inputs.previous;
                let disk = if admitting && same { Arc::clone(&active) } else { open(&inputs.previous)? };
                let held = match (admitting, same) {
                    (true, _) => Arc::clone(&active),
                    (false, true) => Arc::clone(&disk),
                    (false, false) => open(image)?,
                };
                (disk, held)
            }
            None => (Arc::clone(&active), Arc::clone(&active)),
        };
        let decrypted = Instant::now();
        let other = open_image(&inputs.incoming, &active).map(Arc::new).map_err(|_| {
            Refusal::new(
                "source cannot be opened with broker credentials; different source credentials are unsupported",
            )
        })?;
        if admitting {
            let timings = json!({
                "current_decrypt_s": seconds(started, decrypted),
                "source_decrypt_s": seconds(decrypted, Instant::now()),
            });
            self.put("timings", timings);
        }
        Ok(Opened { active, disk, held, other })
    }

    /// Prove that the image has everything that the known vaults have. The image itself becomes the vault.
    fn admit(&mut self, inputs: &Inputs, opened: &Opened) -> Result<Outcome> {
        let started = Instant::now();
        let timings = self.receipt.shift_remove("timings");
        let groups =
            self.plan.admission.as_ref().map_or(GroupVerifier::Semantic, |admission| admission.groups);
        let capsules = self.store.state().verified_capsules.clone();
        let trusted = capsules.as_ref().map(|capsules| (&*opened.active, capsules));
        let same = inputs.held.as_deref() == Some(&inputs.previous);
        // The vault on disk and the held one are often the same image: check it once.
        let known: &[&Vault] = if same { &[&opened.disk] } else { &[&opened.disk, &opened.held] };
        let admitted = admission::verify(&opened.other, known, trusted, groups)?;
        self.put("retained_capsules", json!(admitted.retained_capsules));
        if let Some(Value::Object(mut timings)) = timings {
            put(&mut timings, "validation_s", seconds(started, Instant::now()));
            self.put("timings", Value::Object(timings));
        }
        Ok(Outcome {
            encrypted: inputs.incoming.clone(),
            vault: Arc::clone(&opened.other),
            capsules: Some(admitted.capsules),
        })
    }

    fn merge(&self, inputs: &Inputs, opened: &Opened, bundle: &Bundle) -> Result<Outcome> {
        let originals: Vec<&Vault> = if self.plan.refresh_target {
            vec![&opened.disk, &opened.held, &opened.other]
        } else {
            vec![&opened.active, &opened.other]
        };
        check_ambiguity(&originals, self.plan.preserve)?;
        let ledger = versions::collect(&originals, self.plan.preserve)?;
        let stage =
            Stage { operation: self, bundle, active: &opened.active, originals: &originals, ledger: &ledger };
        if inputs.held.as_deref().is_some_and(|image| *image != inputs.previous) {
            stage.engine("broker.kdbx")?;
            let (reconciled, _) = stage.complete(&originals[..2], false)?;
            self.manager.write(bundle.fd.as_fd(), OsStr::new("reconciled.kdbx"), &reconciled, false)?;
            self.manager.sync(bundle.fd.as_fd())?;
        }
        stage.engine("source.kdbx")?;
        let (encrypted, vault) = stage.complete(&originals, true)?;
        Ok(Outcome { encrypted, vault: Arc::new(vault), capsules: Some(ledger) })
    }

    /// Bring the candidate to the disk before the receipt names it.
    fn finish_candidate(&mut self, inputs: &Inputs, outcome: &Outcome, bundle: &Bundle) -> Result<()> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let candidate = openat(&bundle.fd, CANDIDATE, flags, Mode::empty())?;
        fchmod(&candidate, Mode::from_raw_mode(0o600))?;
        self.manager.sync(candidate.as_fd())?;
        self.manager.sync(bundle.fd.as_fd())?;
        if self.plan.admission.is_some() {
            self.manager.reached("reread stage")?;
            if read_copy(bundle.fd.as_fd(), CANDIDATE)? != outcome.encrypted {
                return refuse("encrypted admission stage differs from verified source; refused");
            }
            self.check_snapshot_folder(inputs)?;
        }
        self.progress.candidate_ready = true;
        Ok(())
    }

    /// The external folder is still the one that has the copies.
    fn check_snapshot_folder(&self, inputs: &Inputs) -> Result<()> {
        let Some(admission) = &self.plan.admission else { return Ok(()) };
        let folder = self.snapshot_folder(inputs.folder.as_fd(), &admission.snapshots)?;
        if !same_folder(folder.as_fd(), inputs.snapshots.as_fd())? {
            return refuse("snapshot directory changed; admission refused");
        }
        Ok(())
    }

    fn unchanged_inputs(&self, inputs: &Inputs) -> Result<()> {
        self.store.check_current(inputs.folder.as_fd(), &inputs.target_snapshot)?;
        self.source.check_current(inputs.source_folder.as_fd(), &inputs.source_snapshot)?;
        Ok(self.store.check_keyfile()?)
    }

    /// Bring the unchanged vault to the disk, and check once more that it did not change.
    fn settle_target(&self, inputs: &Inputs) -> Result<()> {
        let name = self.store.path.file_name().unwrap_or_default();
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let target = openat(&inputs.folder, name, flags, Mode::empty())?;
        self.manager.sync(target.as_fd())?;
        self.manager.sync(inputs.folder.as_fd())?;
        self.unchanged_inputs(inputs)
    }

    /// Replace the vault with a copy of the candidate, by one rename in its own folder.
    fn replace_target(&mut self, inputs: &Inputs, outcome: &Outcome) -> Result<()> {
        let folder = inputs.folder.as_fd();
        let mut name = self.store.write_name("merge", &self.plan.operation);
        name.push(".replace");
        self.manager.reached("stage")?;
        self.manager.write(folder, &name, &outcome.encrypted, VaultStore::shared_folder(folder)?)?;
        let staged = Staged { folder, name };
        self.unchanged_inputs(inputs)?;
        self.check_snapshot_folder(inputs)?;
        self.progress.replacement_attempted = true;
        self.manager.reached("replace")?;
        renameat(folder, &staged.name, folder, self.store.path.file_name().unwrap_or_default())?;
        self.manager.reached("replaced")?;
        self.progress.replaced = true;
        self.manager.sync(folder)?;
        let (persisted, snapshot) = self.store.read(folder, true)?;
        if persisted != outcome.encrypted {
            return refuse("save outcome uncertain; restart and unlock");
        }
        let adopted = Outcome {
            encrypted: persisted,
            vault: Arc::clone(&outcome.vault),
            capsules: outcome.capsules.clone(),
        };
        self.adopt(snapshot, adopted)?;
        self.put("ok", json!(true));
        self.put("state", json!("saved"));
        Ok(())
    }

    /// Make the verified vault the broker's open one.
    fn adopt(&mut self, snapshot: Snapshot, outcome: Outcome) -> Result<()> {
        self.progress.adopted = true;
        {
            let mut state = self.store.state();
            state.expected = Some(snapshot);
            state.verified_encrypted = Some(Arc::new(outcome.encrypted));
        }
        let capsules = match outcome.capsules {
            Some(capsules) if self.plan.admission.is_some() => capsules,
            _ => versions::archives(&outcome.vault, None)?,
        };
        self.store.state().verified_capsules = Some(capsules);
        self.manager.broker.replace_vault(outcome.vault);
        self.manager.broker.invalidate_revision();
        Ok(())
    }

    /// Write the failure to the receipt. A vault that may have changed blocks saves until a restart.
    fn fail(&mut self, error: &Refusal) -> Object {
        if self.progress.replacement_attempted && !self.progress.replaced {
            // A file system can report an error after the name changed. Only a vault that is proven to be
            // the old one is a failure before the replacement.
            let unchanged = match (&self.folder, &self.target) {
                (Some(folder), Some(target)) => self.store.check_current(folder.as_fd(), target).is_ok(),
                _ => false,
            };
            self.progress.replaced = !unchanged;
        }
        let uncertain = self.progress.replaced || self.progress.adopted;
        if uncertain {
            self.store.require_recovery();
        }
        self.put("ok", json!(false));
        self.put("state", json!(if uncertain { "uncertain" } else { "failed" }));
        self.put("error", json!(error.message().unwrap_or("merge failed; save not confirmed")));
        if let Some(diagnostics) = error.diagnostics_json() {
            self.put("verification_diagnostics", diagnostics);
        }
        let Some(bundle) = self.bundle.clone() else { return self.receipt.clone() };
        // The earlier receipt on the disk stays true when this one cannot be written.
        if self.write_receipt(&bundle).is_err() {
            self.store.require_recovery();
            self.put("state", json!("uncertain"));
            self.put("error", json!("merge receipt could not be finalized; recovery required"));
        }
        if !self.progress.candidate_ready {
            let _ = unlinkat(&bundle.fd, CANDIDATE, AtFlags::empty());
        }
        self.answer(&bundle)
    }
}

fn seconds(from: Instant, to: Instant) -> Value {
    json!((to.duration_since(from).as_secs_f64() * 1e6).round() / 1e6)
}

/// One pass of the engine and the checks of its result.
struct Stage<'a> {
    operation: &'a Operation<'a>,
    bundle: &'a Bundle,
    active: &'a Vault,
    /// All inputs of the merge.
    originals: &'a [&'a Vault],
    ledger: &'a Ledger,
}

impl Stage<'_> {
    fn engine(&self, source: &str) -> Result<()> {
        self.operation.manager.reached("engine")?;
        run_engine(self.bundle.fd.as_fd(), self.active, source)?;
        self.operation.manager.reached("merged")
    }

    /// Add the preserved versions to the candidate, and prove that nothing of the inputs of this pass is
    /// missing. The last pass also applies deletions.
    fn complete(&self, inputs: &[&Vault], last: bool) -> Result<(Vec<u8>, Vault)> {
        let folder = self.bundle.fd.as_fd();
        let mut encrypted = read_copy(folder, CANDIDATE)?;
        let mut vault = open_image(&encrypted, self.active)
            .map_err(|_| Refusal::new("encrypted merge candidate could not be reopened"))?;
        let mut changed = last && synchronize_deletions(&mut vault, self.originals)?;
        changed |= versions::ensure(&mut vault, self.ledger)?;
        if changed {
            encrypted = crate::persistence::serialize_encrypted(&mut vault)?;
            self.operation.manager.write(folder, OsStr::new("candidate-final.kdbx"), &encrypted, false)?;
            renameat(folder, "candidate-final.kdbx", folder, CANDIDATE)?;
            vault = open_image(&encrypted, self.active).map_err(|error| match error {
                crate::persistence::OpenError::Save(error) => error.into(),
                _ => Refusal::failed(),
            })?;
        }
        versions::verify(&vault, self.ledger)?;
        if last {
            versions::verify_recycle_bins(&vault, self.originals)?;
        }
        if !self.operation.plan.preserve {
            verify_history(&vault, inputs, last)?;
        } else if last {
            selection::verify(&vault, self.originals, true)?;
        }
        Ok((encrypted, vault))
    }
}
