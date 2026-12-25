//! The vault file on Windows: folders held open, access lists, one lock and a receipt for every replacement.

use super::{OpenError, Ready, SaveError, open_unlocked, serialize_verified};
use crate::json::{self, Object, json};
use crate::runtime::client_sid;
use crate::unlock_keys::{UnlockKeys, open_with_keys};
use crate::versions::{self, Ledger, sha256_hex};
use crate::windows::files::{
    self, ADD_FILES, Checked, FileInfo, FileLock, LOOK, MAX_FILE, READ_WRITE, TrustedFolder, checked, parent,
    read_private, read_private_optional, replace, trusted_folder, write_new,
};
use crate::windows::handle::{is_missing, long_path};
use crate::windows::names::{fold_name, units};
use crate::windows::security::{broker_files, client_can_change, vault_files};
use akdbx_kdbx::Vault;
use parking_lot::{Mutex, MutexGuard};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::Arc;
use zeroize::Zeroizing;

const KEY_LIMIT: u64 = 1024 * 1024;
const RECEIPT_LIMIT: u64 = 16 * 1024;
const LOCATOR_LIMIT: u64 = 4096;
const SCAN_LIMIT: usize = 10_000;
/// The longest name of a file, and the longest path with its end mark.
const NAME_LIMIT: usize = 255;
const PATH_LIMIT: usize = 260;
const ADMISSION_POLICY: &str = "snapshot-admission-v1";
const SAVE_POLICY: &str = "windows-save-v1";
const FINAL_STATES: [&str; 4] = ["saved", "unchanged", "checked", "failed"];
const CHANGED: &str = "vault changed on disk; restart and unlock";
const KEY_CHANGED: &str = "key file changed on disk; restart and unlock";
const UNCERTAIN: &str = "save outcome uncertain; restart and unlock";
const FOREIGN: &str = "merge receipt not written by this broker account; do not infer success";

type Result<T, E = SaveError> = std::result::Result<T, E>;

fn refuse<T>(message: &'static str) -> Result<T> {
    Err(SaveError::refused(message))
}

pub type FileIdentity = FileInfo;

/// What the broker expects on disk: the file's identity and the hash of its bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Snapshot {
    pub file: FileIdentity,
    pub sha256: [u8; 32],
}

impl Snapshot {
    /// The volume and the number of the file: the same for every name of it.
    pub fn place(&self) -> (u32, u64) {
        self.file.place()
    }
}

/// What the store knows about the vault on disk. Its owner holds the broker's vault lock for a change.
#[derive(Default)]
pub struct StoreState {
    pub expected: Option<Snapshot>,
    pub verified_encrypted: Option<Arc<Vec<u8>>>,
    pub verified_capsules: Option<Ledger>,
    keyfile_path: Option<PathBuf>,
    keyfile_digest: Option<[u8; 32]>,
    keyfile_expected: Option<FileIdentity>,
    /// An earlier save or merge has an unknown result: refuse writes until a restart.
    pub recovery_required: bool,
}

/// Read a bounded receipt only from its private, correctly named folder.
///
/// `written_here`: the receipt is reported as a result of this broker, so a folder that the served desktop user owns
/// or can change is refused with [`FOREIGN`]. The scan for unfinished operations reads those too: they can only
/// block use, and that user can delete them anyway.
fn read_merge_receipt(bundle: &Path, operation: &str, written_here: bool) -> Result<Object> {
    let _scope = vault_files();
    let read = || -> io::Result<Option<Vec<u8>>> {
        let folder = checked(bundle, Checked { folder: true, ..Checked::default() })?;
        if written_here && client_can_change(&folder)? {
            return Ok(None);
        }
        Ok(Some(read_private(&bundle.join("receipt.json"), RECEIPT_LIMIT)?.0))
    };
    let data = match read() {
        Ok(Some(data)) => data,
        Ok(None) => return refuse(FOREIGN),
        Err(error) if is_missing(&error) => return Err(io::Error::from(io::ErrorKind::NotFound).into()),
        Err(error) if error.raw_os_error().is_some() || is_refusal(&error) => {
            return refuse("unsafe merge receipt");
        }
        Err(error) => return Err(error.into()),
    };
    let named = operation.len() == 32 && operation.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    match serde_json::from_slice(&data) {
        Ok(json::Value::Object(receipt))
            if named && receipt.get("operation_id") == Some(&json!(operation)) =>
        {
            Ok(receipt)
        }
        _ => refuse("invalid merge receipt"),
    }
}

/// A check of a path or an access list refused the file.
fn is_refusal(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidData)
}

fn is_digest(value: Option<&json::Value>) -> bool {
    value
        .and_then(json::Value::as_str)
        .is_some_and(|text| text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// The receipt of a save that ended.
fn is_saved(receipt: &json::Value) -> bool {
    receipt["policy"] == SAVE_POLICY
        && receipt["state"] == "saved"
        && ["previous_sha256", "candidate_sha256"].iter().all(|key| is_digest(receipt.get(key)))
}

fn fits(path: &Path) -> bool {
    units(&path.to_string_lossy()) < PATH_LIMIT
}

/// An absolute path on a drive, written exactly as Windows writes it.
fn is_plain(text: &str, path: &Path) -> bool {
    let mut parts = path.components();
    let drive =
        matches!(parts.next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)));
    drive
        && parts.next() == Some(Component::RootDir)
        && parts.all(|part| matches!(part, Component::Normal(_)))
        && path.components().collect::<PathBuf>().as_os_str() == text
}

/// Windows compares paths without regard to case.
fn is_below(path: &Path, folder: &Path) -> bool {
    let fold = |path: &Path| -> Vec<String> {
        path.components().map(|part| part.as_os_str().to_string_lossy().to_lowercase()).collect()
    };
    fold(path).starts_with(&fold(folder))
}

pub struct VaultStore {
    pub path: PathBuf,
    state: Mutex<StoreState>,
}

impl VaultStore {
    /// A store for a vault, with the long form of its name: the files beside it have that name. Links stay in the
    /// path, and refuse later.
    pub fn new(database: &Path) -> Result<VaultStore> {
        let path = std::path::absolute(crate::paths::expand_user(database))?;
        Ok(VaultStore::exact(long_path(&path).unwrap_or(path)))
    }

    /// A store for a path as given.
    pub fn exact(path: PathBuf) -> VaultStore {
        VaultStore { path, state: Mutex::default() }
    }

    pub fn state(&self) -> MutexGuard<'_, StoreState> {
        self.state.lock()
    }

    pub fn recovery_required(&self) -> bool {
        self.state.lock().recovery_required
    }

    pub fn require_recovery(&self) {
        self.state.lock().recovery_required = true;
    }

    /// The vault's folder.
    pub fn folder(&self) -> &Path {
        parent(&self.path)
    }

    /// `.NAME` and a suffix: every file that akdbx keeps beside the vault.
    pub fn beside(&self, suffix: &str) -> OsString {
        let mut name = OsString::from(".");
        name.push(self.path.file_name().unwrap_or_default());
        name.push(suffix);
        name
    }

    /// The name of a file that belongs to one save or merge.
    pub fn write_name(&self, kind: &str, token: &str) -> OsString {
        self.beside(&format!(".akdbx-{kind}-{token}"))
    }

    fn write_path(&self, kind: &str, token: &str) -> PathBuf {
        self.folder().join(self.write_name(kind, token))
    }

    /// The names of an ordinary save fit in the folder.
    fn save_names_fit(&self) -> bool {
        let mut longest = self.write_name("commit", &"0".repeat(32));
        longest.push(".json");
        units(&longest.to_string_lossy()) <= NAME_LIMIT && fits(&self.folder().join(longest))
    }

    /// The longest names of a merge fit in `folder`, with the copy that replaces the vault when it is that folder.
    pub fn merge_names_fit(&self, folder: &Path, replacement: bool) -> bool {
        let bundle = self.write_name("merge", &"0".repeat(32));
        let mut staged = bundle.clone();
        staged.push(".replace");
        units(&staged.to_string_lossy()) <= NAME_LIMIT
            && fits(&folder.join(bundle).join("candidate-final.kdbx"))
            && (!replacement || fits(&folder.join(staged)))
    }

    fn check_folder_access(&self) -> io::Result<()> {
        // Open the folder with the right to add files. This changes nothing on the disk.
        checked(
            self.folder(),
            Checked { folder: true, private: false, access: ADD_FILES, ..Checked::default() },
        )
        .map(drop)
    }

    /// `akdbx setup`: the broker's checks of the vault path. It reads no byte of the vault. An error means that the
    /// broker could not open the vault; a text says why it would refuse saves.
    pub fn check_location(&self) -> Result<Option<Cow<'static, str>>> {
        let _scope = vault_files();
        let _folder = trusted_folder(self.folder())?;
        let info = FileInfo::of(&checked(&self.path, Checked::default())?)?;
        if info.size > MAX_FILE {
            return refuse("the vault is larger than 128 MiB");
        }
        let problem = if info.read_only() {
            "the vault file is read-only"
        } else if self.check_folder_access().is_err() {
            "the vault folder does not let this user add the save files"
        } else if !self.save_names_fit() || !self.merge_names_fit(self.folder(), true) {
            "the vault path is too long for the save files"
        } else {
            return Ok(None);
        };
        Ok(Some(problem.into()))
    }

    /// `akdbx setup`: the broker's check of the key file path. It never reads the key.
    pub fn check_keyfile_location(&self, keyfile: &Path) -> Result<()> {
        let _scope = vault_files();
        let path = std::path::absolute(crate::paths::expand_user(keyfile))?;
        let path = long_path(&path).unwrap_or(path);
        let _folder = trusted_folder(parent(&path))?;
        if FileInfo::of(&checked(&path, Checked::default())?)?.size > KEY_LIMIT {
            return refuse("the key file is larger than 1 MiB");
        }
        Ok(())
    }

    /// The vault's bytes, read without a change meanwhile.
    pub fn read(&self) -> Result<(Vec<u8>, Snapshot)> {
        let (data, file) = read_private(&self.path, MAX_FILE)?;
        let sha256 = Sha256::digest(&data).into();
        Ok((data, Snapshot { file, sha256 }))
    }

    /// Open with the password, the broker's key file and the keys from the page.
    pub fn open(
        &self,
        password: Option<&str>,
        keyfile: Option<&Path>,
        keys: Option<&UnlockKeys>,
    ) -> Result<Vault, OpenError> {
        let _scope = vault_files();
        let _folder = trusted_folder(self.folder())?;
        let (encrypted, snapshot) = self.read()?;
        let mut key_bytes = None;
        if let Some(keyfile) = keyfile {
            let path = std::path::absolute(crate::paths::expand_user(keyfile))?;
            let (data, file) = read_private(&path, KEY_LIMIT)?;
            let data = Zeroizing::new(data);
            let mut state = self.state();
            state.keyfile_path = Some(path);
            state.keyfile_digest = Some(Sha256::digest(&*data).into());
            state.keyfile_expected = Some(file);
            key_bytes = Some(data);
        }
        if let Some(uploaded) = keys.and_then(|keys| keys.keyfile.clone()) {
            if key_bytes.is_some() {
                return Err(SaveError::refused("the broker already has a key file").into());
            }
            key_bytes = Some(uploaded);
        }
        let vault = open_with_keys(
            &encrypted,
            password,
            key_bytes.as_ref().map(|key| key.as_slice()),
            keys,
            |encrypted, password, material| open_unlocked(encrypted, password, material, keys),
        )?;
        let capsules = versions::archives(&vault, None)?;
        self.state().verified_capsules = Some(capsules);
        // The receipt of a save that still runs is no failed one: look at the receipts under the lock of the saves.
        let lock = self.advisory_lock()?;
        self.check_keyfile()?;
        if self.read()?.1 != snapshot {
            return Err(SaveError::refused(CHANGED).into());
        }
        self.check_recovery()?;
        drop(lock);
        let mut state = self.state();
        state.expected = Some(snapshot);
        state.verified_encrypted = Some(Arc::new(encrypted));
        Ok(vault)
    }

    /// The key file still has the bytes that opened the vault.
    pub fn check_keyfile(&self) -> Result<()> {
        let _scope = vault_files();
        let Some(path) = self.state().keyfile_path.clone() else { return Ok(()) };
        let (key, file) = read_private(&path, KEY_LIMIT)?;
        let key = Zeroizing::new(key);
        let mut state = self.state();
        if state.keyfile_digest != Some(Sha256::digest(&*key).into()) {
            return refuse(KEY_CHANGED);
        }
        state.keyfile_expected = Some(file);
        Ok(())
    }

    /// Whether a save could start, from metadata only: no read of the vault or key, no receipt scan, no lock.
    pub fn writable(&self) -> bool {
        self.is_writable(false).unwrap_or(false)
    }

    /// Whether a merge could start. It must also work after another program changed the vault.
    pub fn merge_writable(&self) -> bool {
        self.is_writable(true).unwrap_or(false)
    }

    fn is_writable(&self, merging: bool) -> Result<bool> {
        let _scope = vault_files();
        let (expected, keyfile, keyfile_expected) = {
            let state = self.state();
            if state.recovery_required {
                return Ok(false);
            }
            let Some(expected) = state.expected else { return Ok(false) };
            (expected, state.keyfile_path.clone(), state.keyfile_expected)
        };
        let _folder = trusted_folder(self.folder())?;
        self.check_folder_access()?;
        let info = FileInfo::of(&checked(&self.path, Checked::default())?)?;
        if info.read_only() || !merging && info != expected.file {
            return Ok(false);
        }
        // Every file of a save must fit before a password changes at a site.
        if !self.save_names_fit() || merging && !self.merge_names_fit(self.folder(), true) {
            return Ok(false);
        }
        match checked(&self.lock_path(), Checked { access: READ_WRITE, ..Checked::default() }) {
            Err(error) if !is_missing(&error) => return Err(error.into()),
            _ => {}
        }
        if let Some(keyfile) = keyfile {
            let info = FileInfo::of(&checked(&keyfile, Checked::default())?)?;
            if !merging && Some(info) != keyfile_expected {
                return Ok(false);
            }
        }
        if merging && let Some(external) = self.snapshot_directory(None)? {
            return Ok(self.merge_names_fit(&external, false));
        }
        Ok(true)
    }

    /// Whether a merge and a save could start, for the status of the broker. `saving` asks for the checks of
    /// [`VaultStore::check_write_inputs`] too.
    pub fn ready(&self, saving: bool) -> Ready {
        let merge = self.merge_writable() && !self.recovery_required();
        Ready { merge, save: saving && self.check_write_inputs().unwrap_or(false) }
    }

    /// Check the key file and look for unfinished saves and merges before a write is prepared.
    ///
    /// An operation that another broker began leaves this vault's metadata unchanged. This looks for it under the
    /// shared lock, so a new password is never accepted by a site and then refused at the save.
    pub fn check_write_inputs(&self) -> Result<bool> {
        let _scope = vault_files();
        let check = || -> Result<()> {
            self.check_keyfile()?;
            let _folder = trusted_folder(self.folder())?;
            let _lock = self.advisory_lock()?;
            self.check_recovery().inspect_err(|_| self.require_recovery())
        };
        Ok(check().is_ok() && self.writable())
    }

    fn lock_path(&self) -> PathBuf {
        self.folder().join(self.beside(".akdbx.lock"))
    }

    /// Exclude every other save, merge and scan, without a wait. The lock ends with the value.
    pub fn advisory_lock(&self) -> Result<FileLock> {
        match files::lock(checked(&self.lock_path(), Checked::LOCK)?) {
            Ok(Some(lock)) => Ok(lock),
            _ => refuse("vault write busy; update not saved"),
        }
    }

    /// The vault on disk is the one that was read.
    pub fn check_current(&self, snapshot: &Snapshot) -> Result<()> {
        let _scope = vault_files();
        if self.read()?.1 == *snapshot { Ok(()) } else { refuse(CHANGED) }
    }

    /// An interrupted save or merge blocks use, also after a restart of the broker.
    pub fn check_recovery(&self) -> Result<()> {
        let _scope = vault_files();
        self.scan_recovery(self.folder())?;
        match self.snapshot_directory(None) {
            Ok(None) => {}
            Ok(Some(external)) => match self.scan_recovery(&external) {
                Err(SaveError::Refused(message)) => return Err(SaveError::Refused(message)),
                Err(_) => self.require_recovery(),
                Ok(()) => {}
            },
            // A locator that cannot be read can hide an interrupted operation. That is no wrong password.
            Err(_) => self.require_recovery(),
        }
        Ok(())
    }

    fn scan_recovery(&self, folder: &Path) -> Result<()> {
        // Any spelling of the vault's name opens the same vault, so its files match in any spelling too.
        let prefix = fold_name(&self.beside(".akdbx-").to_string_lossy());
        let mut matched = 0;
        for item in std::fs::read_dir(folder)? {
            let name = item?.file_name();
            let Some(name) = name.to_str() else { continue };
            let folded = fold_name(name);
            let Some(rest) = folded.strip_prefix(&prefix) else { continue };
            matched += 1;
            if matched > SCAN_LIMIT {
                return refuse("Windows recovery directory exceeds the scan budget");
            }
            let path = folder.join(name);
            if rest.starts_with("COMMIT-") && rest.ends_with(".JSON") {
                // A file that is not JSON blocks use; one that cannot be read safely ends the scan.
                let data = match read_private(&path, RECEIPT_LIMIT) {
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => Vec::new(),
                    result => result?.0,
                };
                if !serde_json::from_slice(&data).is_ok_and(|receipt| is_saved(&receipt)) {
                    self.require_recovery();
                }
            } else if let Some(operation) = rest.strip_prefix("MERGE-") {
                // The copy that waits beside the vault is encrypted; the folder of its operation decides.
                if operation.ends_with(".REPLACE") {
                    continue;
                }
                let ended =
                    read_merge_receipt(&path, &operation.to_lowercase(), false).is_ok_and(|receipt| {
                        let state = receipt.get("state").and_then(json::Value::as_str);
                        state.is_some_and(|state| FINAL_STATES.contains(&state))
                    });
                if !ended {
                    self.require_recovery();
                }
            }
        }
        Ok(())
    }

    /// The external folder for snapshots, bound for good by a small file beside the vault. So a later call without
    /// the option cannot hide an interrupted operation. The file has no secret, and no encrypted original goes
    /// beside the vault.
    pub fn snapshot_directory(&self, requested: Option<&str>) -> Result<Option<PathBuf>> {
        let _scope = vault_files();
        let marker = self.folder().join(self.beside(".akdbx-admission.json"));
        let bound = match read_private_optional(&marker, LOCATOR_LIMIT) {
            Err(_) => return refuse("unsafe admission snapshot locator; recovery required"),
            Ok(None) => None,
            Ok(Some(data)) => {
                let value: json::Value = serde_json::from_slice(&data).unwrap_or_default();
                match (value["policy"].as_str(), value["snapshot_directory"].as_str()) {
                    (Some(ADMISSION_POLICY), Some(path)) => Some(path.to_owned()),
                    _ => return refuse("invalid admission snapshot locator; recovery required"),
                }
            }
        };
        if bound.is_some() && requested.is_some_and(|path| Some(path) != bound.as_deref()) {
            return refuse("admission snapshot directory differs from durable binding; refused");
        }
        let Some(text) = bound.as_deref().or(requested) else { return Ok(None) };
        let path = PathBuf::from(text);
        if !is_plain(text, &path) || is_below(&path, self.folder()) {
            return refuse("admission snapshots require an absolute external directory");
        }
        let private = trusted_folder(parent(&path))
            .and_then(|_folder| checked(&path, Checked { folder: true, ..Checked::default() }));
        if private.is_err() {
            return refuse("admission snapshot directory must be private to this user");
        }
        if bound.is_none() {
            let value = json!({"snapshot_directory": text, "policy": ADMISSION_POLICY});
            write_new(&marker, json::spaced(&value).as_bytes(), false)?;
        }
        Ok(Some(path))
    }

    /// True when this broker serves another user, and that user owns the vault folder or can change it. A vault that
    /// is saved there then gives that user full access, so its editors and sync tools can still open and save it.
    pub fn shared_folder(&self) -> Result<bool> {
        let _scope = vault_files();
        if client_sid().is_none() {
            return Ok(false);
        }
        let look = Checked { folder: true, private: false, access: LOOK, ..Checked::default() };
        Ok(client_can_change(&checked(self.folder(), look)?)?)
    }

    /// The receipt of a merge and the folder that it is in: beside the vault, or in the external folder.
    pub fn merge_receipt(&self, operation: &str) -> Result<(Object, PathBuf)> {
        let _scope = vault_files();
        let unsafe_folder = |error: SaveError| match error {
            SaveError::Io(error)
                if error.kind() != io::ErrorKind::NotFound
                    && (error.raw_os_error().is_some() || is_refusal(&error)) =>
            {
                SaveError::refused("unsafe merge receipt directory")
            }
            error => error,
        };
        let _folder = trusted_folder(self.folder()).map_err(|error| unsafe_folder(error.into()))?;
        let name = self.write_name("merge", operation);
        let external = self.snapshot_directory(None)?;
        let mut foreign = false;
        for root in std::iter::once(self.folder()).chain(external.as_deref()) {
            let folder = root.join(&name);
            match read_merge_receipt(&folder, operation, true) {
                Ok(receipt) => return Ok((receipt, folder)),
                Err(SaveError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
                // The desktop user may have put it there: look on for this broker's own receipt.
                Err(SaveError::Refused(message)) if message == FOREIGN => foreign = true,
                Err(error) => return Err(unsafe_folder(error)),
            }
        }
        if foreign { refuse(FOREIGN) } else { Err(io::Error::from(io::ErrorKind::NotFound).into()) }
    }

    /// Change a copy of the vault, save it, and return the copy that was read back from the new bytes. An error leaves
    /// the open vault as it was. The file is replaced only after the new bytes open again with every preserved
    /// version, and after an encrypted backup of the old file and a receipt are on the disk.
    pub fn commit<E: From<SaveError>>(
        &self,
        vault: &Vault,
        mutate: impl FnOnce(&mut Vault) -> std::result::Result<(), E>,
        verify: impl FnOnce(&Vault) -> std::result::Result<(), E>,
    ) -> std::result::Result<Vault, E> {
        let _scope = vault_files();
        if self.recovery_required() {
            return Err(SaveError::refused(UNCERTAIN).into());
        }
        let retained = versions::archives(vault, None).map_err(SaveError::from)?;
        let _folder: TrustedFolder = trusted_folder(self.folder()).map_err(SaveError::from)?;
        if !self.check_write_inputs()? {
            let message = "private writes unavailable; check vault/key changes and path safety";
            return Err(SaveError::refused(message).into());
        }
        let _lock = self.advisory_lock()?;
        self.check_recovery()?;
        if self.recovery_required() {
            return Err(
                SaveError::refused("incomplete save receipt; recovery required; update not saved").into()
            );
        }
        self.check_keyfile()?;
        let (previous, snapshot) = self.read()?;
        if Some(snapshot) != self.state().expected {
            return Err(SaveError::refused(CHANGED).into());
        }
        let mut candidate = vault.clone();
        {
            // The change can reach the broker's own state, such as its notifications.
            let _scope = broker_files();
            mutate(&mut candidate)?;
        }
        let (encrypted, verified) = serialize_verified(&mut candidate, &previous)?;
        if encrypted.len() as u64 > MAX_FILE {
            let message = "encrypted vault exceeds the Windows input budget; update not saved";
            return Err(SaveError::refused(message).into());
        }
        drop(candidate);
        versions::verify(&verified, &retained).map_err(SaveError::from)?;
        {
            let _scope = broker_files();
            verify(&verified)?;
        }
        self.replace(&previous, &snapshot, encrypted, retained)?;
        Ok(verified)
    }

    fn replace(
        &self,
        previous: &[u8],
        snapshot: &Snapshot,
        encrypted: Vec<u8>,
        retained: Ledger,
    ) -> Result<()> {
        let token = crate::random::hex(16);
        let staging = self.write_path("write", &token);
        let mut receipt_path = self.write_path("commit", &token).into_os_string();
        receipt_path.push(".json");
        let mut save = Save {
            store: self,
            staging,
            receipt: receipt_path.into(),
            receipt_temporary: self.write_path("receipt", &token),
            staged: false,
            receipt_staged: false,
            receipt_written: false,
            receipt_attempted: false,
            attempted: false,
        };
        let expected = match save.run(&self.write_path("backup", &token), previous, snapshot, &encrypted) {
            Ok(expected) => expected,
            Err(error) => return Err(save.fail(error)),
        };
        let mut state = self.state();
        state.expected = Some(expected);
        state.verified_encrypted = Some(Arc::new(encrypted));
        state.verified_capsules = Some(retained);
        Ok(())
    }

    /// Give the new file the vault's name.
    fn replace_vault(&self, staging: &Path) -> io::Result<()> {
        #[cfg(test)]
        if let Some(fault) = tests::fault() {
            return fault(staging, &self.path);
        }
        replace(staging, &self.path)
    }
}

/// The files of one save. Those that wait for a rename are removed at the end.
struct Save<'a> {
    store: &'a VaultStore,
    staging: PathBuf,
    receipt: PathBuf,
    receipt_temporary: PathBuf,
    staged: bool,
    receipt_staged: bool,
    receipt_attempted: bool,
    receipt_written: bool,
    /// The replacement began, so only a complete save has a known result.
    attempted: bool,
}

impl Save<'_> {
    fn run(
        &mut self,
        backup: &Path,
        previous: &[u8],
        snapshot: &Snapshot,
        encrypted: &[u8],
    ) -> Result<Snapshot> {
        let store = self.store;
        let receipt = |state: &str| {
            json::spaced(&json!({
                "state": state,
                "previous_sha256": sha256_hex(previous),
                "candidate_sha256": sha256_hex(encrypted),
                "policy": SAVE_POLICY,
            }))
        };
        // Both files are encrypted vaults.
        write_new(backup, previous, false)?;
        write_new(&self.staging, encrypted, store.shared_folder()?)?;
        self.staged = true;
        // The receipt survives a crash during the replacement, and blocks use until somebody looks at it.
        self.receipt_attempted = true;
        write_new(&self.receipt, receipt("prepared").as_bytes(), false)?;
        self.receipt_written = true;
        store.check_keyfile()?;
        if store.read()?.1 != *snapshot {
            return refuse(CHANGED);
        }
        self.attempted = true;
        store.replace_vault(&self.staging)?;
        self.staged = false;
        let (persisted, expected) = store.read()?;
        if persisted != encrypted {
            return refuse(UNCERTAIN);
        }
        write_new(&self.receipt_temporary, receipt("saved").as_bytes(), false)?;
        self.receipt_staged = true;
        replace(&self.receipt_temporary, &self.receipt)?;
        self.receipt_staged = false;
        Ok(expected)
    }

    fn fail(&self, error: SaveError) -> SaveError {
        if self.attempted {
            self.store.require_recovery();
            return SaveError::refused(UNCERTAIN);
        }
        if self.receipt_written {
            match std::fs::remove_file(&self.receipt) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => self.store.require_recovery(),
                _ => {}
            }
        }
        // A receipt that this save could not make can belong to another one: it stays, and blocks use when it has
        // no result.
        if self.receipt_attempted && self.store.check_recovery().is_err() {
            self.store.require_recovery();
        }
        error
    }
}

impl Drop for Save<'_> {
    fn drop(&mut self) {
        for (waits, path) in [(self.staged, &self.staging), (self.receipt_staged, &self.receipt_temporary)] {
            if waits {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{MASTER, private_folder};
    use akdbx_kdbx::{Cipher, Kdf, NewEntry};
    use std::cell::RefCell;
    use std::rc::Rc;

    type Fault = Rc<dyn Fn(&Path, &Path) -> io::Result<()>>;

    thread_local! {
        static FAULT: RefCell<Option<Fault>> = const { RefCell::new(None) };
    }

    /// What a test puts in the place of the replacement.
    pub(super) fn fault() -> Option<Fault> {
        FAULT.with_borrow(Clone::clone)
    }

    fn vault_file() -> (tempfile::TempDir, PathBuf) {
        let (folder, path) = private_folder();
        let path = path.join("Synthetic vault.kdbx");
        let mut vault = Vault::create(Some(MASTER), None, Cipher::Aes256, Kdf::Aes { rounds: 1 }, 4).unwrap();
        let root = vault.root_group().unwrap();
        vault
            .add_entry(root, NewEntry { title: "One", username: "u", password: "old", ..Default::default() });
        write_new(&path, &vault.save().unwrap(), false).unwrap();
        (folder, path)
    }

    fn open(path: &Path) -> (VaultStore, Vault) {
        let store = VaultStore::new(path).unwrap();
        let vault = store.open(Some(MASTER), None, None).unwrap();
        (store, vault)
    }

    fn change(vault: &mut Vault) -> Result<()> {
        vault.entries()[0].set_password(vault, "new");
        Ok(())
    }

    fn password(path: &Path) -> String {
        let data = read_private(path, MAX_FILE).unwrap().0;
        let vault = Vault::open(&data, Some(MASTER), None).unwrap();
        vault.entries()[0].password(&vault).unwrap().to_owned()
    }

    fn names(path: &Path, part: &str) -> Vec<String> {
        let names = std::fs::read_dir(parent(path)).unwrap();
        let names = names.map(|item| item.unwrap().file_name().into_string().unwrap());
        names.filter(|name| name.contains(part)).collect()
    }

    fn refusal<T>(result: Result<T>) -> String {
        result.err().expect("a refusal").public().expect("a public message").to_owned()
    }

    #[test]
    fn a_save_keeps_a_backup_and_a_receipt() {
        let (_folder, path) = vault_file();
        let (store, vault) = open(&path);
        assert!(store.writable() && store.merge_writable() && store.check_write_inputs().unwrap());
        assert_eq!(store.check_location().unwrap(), None);
        let saved = store.commit(&vault, change, |_| Ok(())).unwrap();
        assert_eq!(saved.entries()[0].password(&saved), Some("new"));
        assert_eq!(password(&path), "new");
        let backup = names(&path, ".akdbx-backup-");
        assert_eq!((backup.len(), password(&parent(&path).join(&backup[0]))), (1, "old".to_owned()));
        let receipt = names(&path, ".akdbx-commit-");
        let data = read_private(&parent(&path).join(&receipt[0]), RECEIPT_LIMIT).unwrap().0;
        assert!(is_saved(&serde_json::from_slice(&data).unwrap()));
        assert_eq!(names(&path, "").len(), 4, "the vault, its lock, a backup and a receipt");
        store.commit(&saved, change, |_| Ok(())).unwrap();
        assert!(!open(&path).0.recovery_required());
    }

    #[test]
    fn a_vault_that_changed_on_disk_is_never_replaced() {
        let (_folder, path) = vault_file();
        let (store, vault) = open(&path);
        let mut external = vault.clone();
        change(&mut external).unwrap();
        files::replace_private(&path, &external.save().unwrap(), true).unwrap();
        let before = std::fs::read(&path).unwrap();
        let message = "private writes unavailable; check vault/key changes and path safety";
        assert_eq!(refusal(store.commit(&vault, change, |_| Ok(()))), message);
        assert!(!store.writable() && store.merge_writable());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_failed_check_leaves_no_file() {
        let (_folder, path) = vault_file();
        let (store, vault) = open(&path);
        let error = refusal(store.commit(&vault, change, |_| refuse("synthetic refusal")));
        assert_eq!((error.as_str(), names(&path, "").len()), ("synthetic refusal", 2));
        assert!(store.writable());
    }

    #[test]
    fn an_uncertain_save_blocks_use_after_a_restart() {
        for after in [false, true] {
            let (_folder, path) = vault_file();
            let (store, vault) = open(&path);
            let fail = move |from: &Path, to: &Path| {
                if after {
                    replace(from, to)?;
                }
                Err(io::Error::other("synthetic"))
            };
            FAULT.set(Some(Rc::new(fail)));
            let error = refusal(store.commit(&vault, change, |_| Ok(())));
            FAULT.set(None);
            assert_eq!(error, UNCERTAIN);
            assert_eq!(refusal(store.commit(&vault, change, |_| Ok(()))), UNCERTAIN);
            assert!(names(&path, ".akdbx-write-").is_empty());
            // Any spelling of the name finds the receipt.
            let other = path.with_file_name("SYNTHETIC VAULT.KDBX");
            assert!(open(&other).0.recovery_required());
            assert_eq!(password(&path), if after { "new" } else { "old" });
        }
    }

    #[test]
    fn a_file_of_an_unfinished_operation_blocks_use() {
        let name = |text: &str| format!(".Synthetic vault.kdbx.akdbx-{text}");
        for bad in [name("admission.json"), name("commit-x.json"), name(&format!("merge-{}", "c".repeat(32)))]
        {
            let (_folder, path) = vault_file();
            write_new(&path.with_file_name(&bad), b"{}", false).unwrap();
            assert!(open(&path).0.recovery_required(), "{bad}");
        }
        let (_folder, path) = vault_file();
        write_new(&path.with_file_name(name("merge-x.replace")), b"", false).unwrap();
        write_new(&path.with_file_name(name("backup-x")), b"", false).unwrap();
        assert!(!open(&path).0.recovery_required());
    }

    #[test]
    fn a_read_only_file_and_a_second_name_disable_writes() {
        let (_folder, path) = vault_file();
        let (store, _) = open(&path);
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions.clone()).unwrap();
        assert!(!store.check_write_inputs().unwrap());
        assert_eq!(store.check_location().unwrap().as_deref(), Some("the vault file is read-only"));
        #[allow(clippy::permissions_set_readonly_false)] // Windows has one read-only flag for everybody.
        permissions.set_readonly(false);
        std::fs::set_permissions(&path, permissions).unwrap();
        std::fs::hard_link(&path, path.with_file_name("second.kdbx")).unwrap();
        assert!(!store.check_write_inputs().unwrap());
        assert!(read_private(&path, MAX_FILE).is_err());
    }

    #[test]
    fn a_running_save_excludes_another() {
        let (_folder, path) = vault_file();
        let (store, vault) = open(&path);
        let lock = store.advisory_lock().unwrap();
        assert_eq!(refusal(store.advisory_lock()), "vault write busy; update not saved");
        assert!(!store.check_write_inputs().unwrap() && !store.recovery_required());
        drop(lock);
        store.commit(&vault, change, |_| Ok(())).unwrap();
    }

    #[test]
    fn a_changed_key_file_refuses() {
        let (_folder, path) = vault_file();
        let key = path.with_file_name("key");
        write_new(&key, &[7; 32], false).unwrap();
        let material = akdbx_kdbx::Vault::open(&std::fs::read(&path).unwrap(), Some(MASTER), None).unwrap();
        drop(material);
        let store = VaultStore::new(&path).unwrap();
        // The vault has no key file, so the key is wrong.
        assert!(matches!(store.open(Some(MASTER), Some(&key), None), Err(OpenError::Credentials)));
        store.check_keyfile().unwrap();
        files::replace_private(&key, &[8; 32], true).unwrap();
        assert_eq!(refusal(store.check_keyfile()), KEY_CHANGED);
    }

    #[test]
    fn the_snapshot_folder_is_bound_once() {
        let (_folder, path) = vault_file();
        let (_other, external) = private_folder();
        let (store, _) = open(&path);
        assert_eq!(store.snapshot_directory(None).unwrap(), None);
        let outside = "admission snapshots require an absolute external directory";
        let inside = path.with_file_name("inside").to_string_lossy().to_uppercase();
        let text = external.to_str().unwrap();
        for bad in
            ["relative", r"\\server\share\x", inside.as_str(), &format!(r"{text}\"), &format!(r"{text}\..\x")]
        {
            assert_eq!(refusal(store.snapshot_directory(Some(bad))), outside, "{bad}");
        }
        assert_eq!(store.snapshot_directory(Some(text)).unwrap().as_deref(), Some(external.as_path()));
        assert_eq!(store.snapshot_directory(None).unwrap().as_deref(), Some(external.as_path()));
        assert_eq!(
            refusal(store.snapshot_directory(Some(r"C:\other"))),
            "admission snapshot directory differs from durable binding; refused"
        );
    }

    #[test]
    fn a_long_name_disables_writes() {
        let (_folder, path) = vault_file();
        // The lock of the vault still fits beside it, but the longer names of a save do not.
        let length = 225 - units(&parent(&path).join(".kdbx").to_string_lossy());
        let long = path.with_file_name("a".repeat(length) + ".kdbx");
        std::fs::rename(&path, &long).unwrap();
        let (store, _) = open(&long);
        assert!(!store.writable() && !store.merge_writable());
        let message = "the vault path is too long for the save files";
        assert_eq!(store.check_location().unwrap().as_deref(), Some(message));
    }
}
