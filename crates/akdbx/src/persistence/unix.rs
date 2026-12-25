//! The vault file on Linux and macOS: anchored folders, private files, one lock and an atomic replacement.

#![allow(clippy::unnecessary_cast)] // The field types differ between Linux and macOS.

use super::{OpenError, Ready, SaveError, open_unlocked, serialize_verified};
use crate::json::{self, Object, json};
use crate::runtime::{self, FOLDER_FLAGS, client_uid, own_uid, serves_another_user};
use crate::unlock_keys::{UnlockKeys, open_with_keys};
use crate::versions::{self, Ledger};
use akdbx_kdbx::Vault;
use parking_lot::{Mutex, MutexGuard};
use rustix::fs::{
    Access, AtFlags, Dir, FlockOperation, Mode, OFlags, Stat, accessat, flock, fstat, fsync, open, openat,
    renameat, statat, unlinkat,
};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const WRITE_TOKEN_BYTES: usize = 12;
const LOCK_WAIT: Duration = Duration::from_secs(4);
const RECEIPT_LIMIT: u64 = 16 * 1024;
const ADMISSION_POLICY: &str = "snapshot-admission-v1";
const FINAL_STATES: [&str; 4] = ["saved", "unchanged", "checked", "failed"];
const CHANGED: &str = "vault changed on disk; restart and unlock";
const KEY_CHANGED: &str = "key file changed on disk; restart and unlock";
const UNCERTAIN: &str = "save outcome uncertain; restart and unlock";
const READ_FLAGS: OFlags =
    OFlags::RDONLY.union(OFlags::NOFOLLOW).union(OFlags::NONBLOCK).union(OFlags::CLOEXEC);

type Result<T, E = SaveError> = std::result::Result<T, E>;

fn refuse<T>(message: &'static str) -> Result<T> {
    Err(SaveError::refused(message))
}

/// Device, inode, size, and the times of the last write and change in nanoseconds.
pub type FileIdentity = (u64, u64, u64, i128, i128);

fn identity(info: &Stat) -> FileIdentity {
    let nanos = |seconds: i64, nanos: i64| i128::from(seconds) * 1_000_000_000 + i128::from(nanos);
    (
        info.st_dev as u64,
        info.st_ino as u64,
        info.st_size as u64,
        nanos(info.st_mtime as i64, info.st_mtime_nsec as i64),
        nanos(info.st_ctime as i64, info.st_ctime_nsec as i64),
    )
}

/// What the broker expects on disk: the file's identity and the hash of its bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Snapshot {
    pub file: FileIdentity,
    pub sha256: [u8; 32],
}

impl Snapshot {
    /// The device and the number of the file: the same for every name of it.
    pub fn place(&self) -> (u64, u64) {
        (self.file.0, self.file.1)
    }
}

fn kind(info: &Stat) -> u32 {
    info.st_mode as u32 & 0o170000
}

fn regular(info: &Stat) -> bool {
    kind(info) == 0o100000
}

fn permissions(info: &Stat) -> u32 {
    info.st_mode as u32 & 0o7777
}

/// A file of this account that no other user can open, with one name.
fn private_file(info: &Stat) -> bool {
    regular(info) && info.st_uid == own_uid() && permissions(info) == 0o600 && info.st_nlink == 1
}

/// Accounts that may own the vault and its folders: this one, and the desktop user that it serves. A broker
/// in its own account may keep using the vault in that user's folder.
fn vault_owner(uid: u32) -> bool {
    uid == own_uid() || uid == client_uid()
}

fn check_acl(fd: BorrowedFd<'_>) -> Result<()> {
    if serves_another_user() {
        Ok(crate::macos_acl::require_owners(fd, &[own_uid(), client_uid()])?)
    } else {
        Ok(crate::macos_acl::require_private_acl(fd)?)
    }
}

/// True when a group, or a user other than the vault owners, can change this folder.
fn writable_by_others(fd: BorrowedFd<'_>, info: &Stat) -> bool {
    info.st_mode as u32 & 0o022 != 0
        && !(serves_another_user() && runtime::writable_only_by(fd, &[own_uid(), client_uid()]))
}

/// Let the desktop user read and write a vault that this broker saves in that user's folder.
fn share_with_client(fd: BorrowedFd<'_>) -> Result<()> {
    const NO_ACL: &str = "the vault folder keeps no file ACL, so the desktop user could not open the saved vault; update not saved";
    #[cfg(target_os = "linux")]
    {
        use crate::posix_acl::{GROUP_OBJ, MASK, NO_ID, OTHER, USER, USER_OBJ, write};
        let entries = [
            (USER_OBJ, 6, NO_ID),
            (USER, 6, client_uid()),
            (GROUP_OBJ, 0, NO_ID),
            (MASK, 6, NO_ID),
            (OTHER, 0, NO_ID),
        ];
        write(fd, false, &entries).or_else(|_| refuse(NO_ACL))
    }
    #[cfg(target_os = "macos")]
    crate::macos_acl::add(fd, client_uid(), crate::macos_acl::USER_FILE, 0)
        .map(|_| ())
        .or_else(|_| refuse(NO_ACL))
}

/// Create a private file and write it through to the disk. A failed attempt leaves no partial copy.
pub fn write_file(folder: BorrowedFd<'_>, name: &OsString, data: &[u8], shared: bool) -> Result<()> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(folder, name, flags, Mode::from_raw_mode(0o600))?;
    let write = || -> Result<()> {
        if shared {
            share_with_client(fd.as_fd())?;
        }
        let mut file = File::from(fd.try_clone()?);
        file.write_all(data)?;
        Ok(file.sync_all()?)
    };
    write().inspect_err(|_| {
        let _ = unlinkat(folder, name, AtFlags::empty());
    })
}

/// Read a bounded receipt only from its private, correctly named folder.
pub fn read_merge_receipt(bundle: BorrowedFd<'_>, operation: &str) -> Result<Object> {
    check_acl(bundle)?;
    let info = fstat(bundle)?;
    if kind(&info) != 0o040000 || info.st_uid != own_uid() || permissions(&info) != 0o700 {
        return refuse("unsafe merge receipt directory");
    }
    let fd = openat(bundle, "receipt.json", READ_FLAGS, Mode::empty())?;
    check_acl(fd.as_fd())?;
    let info = fstat(&fd)?;
    if !private_file(&info) || info.st_size as u64 > RECEIPT_LIMIT {
        return refuse("unsafe merge receipt");
    }
    let mut data = Vec::new();
    File::from(fd).take(RECEIPT_LIMIT + 1).read_to_end(&mut data)?;
    let named = operation.len() == 32 && operation.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    match serde_json::from_slice(&data) {
        Ok(json::Value::Object(receipt))
            if named
                && data.len() as u64 <= RECEIPT_LIMIT
                && receipt.get("operation_id") == Some(&json!(operation)) =>
        {
            Ok(receipt)
        }
        _ => refuse("invalid merge receipt"),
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

pub struct VaultStore {
    pub path: PathBuf,
    state: Mutex<StoreState>,
}

impl StoreState {
    /// The digest of the key file that opened the vault.
    pub fn keyfile_digest(&self) -> Option<[u8; 32]> {
        self.keyfile_digest
    }
}

/// The lock of the saves and merges of one vault. It ends when this value is dropped.
///
/// A program that another thread starts holds a copy of every descriptor until it runs. The end of the lock must not
/// wait for that copy, so it is an explicit unlock and not only the close of the descriptor.
#[derive(Debug)]
pub struct WriteLock(OwnedFd);

impl WriteLock {
    /// Lock the file without a wait, or give it back when a save or merge holds the lock.
    fn take(file: OwnedFd) -> Result<Result<WriteLock, OwnedFd>, Errno> {
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Ok(WriteLock(file))),
            Err(Errno::WOULDBLOCK) => Ok(Err(file)),
            Err(error) => Err(error),
        }
    }
}

impl Drop for WriteLock {
    fn drop(&mut self) {
        let _ = flock(&self.0, FlockOperation::Unlock);
    }
}

impl VaultStore {
    pub fn new(database: &Path) -> Result<VaultStore> {
        Ok(VaultStore::exact(database.canonicalize()?))
    }

    /// A store for a path as given: a symbolic link in it refuses later.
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

    fn file_name(&self) -> &std::ffi::OsStr {
        match self.path.components().next_back() {
            Some(part @ (Component::Normal(_) | Component::ParentDir)) => part.as_os_str(),
            _ => std::ffi::OsStr::new(""),
        }
    }

    /// `.NAME` and a suffix: every file that akdbx keeps beside the vault.
    pub fn beside(&self, suffix: &str) -> OsString {
        let mut name = OsString::from(".");
        name.push(self.file_name());
        name.push(suffix);
        name
    }

    /// The name of a file that belongs to one save or merge.
    pub fn write_name(&self, kind: &str, token: &str) -> OsString {
        self.beside(&format!(".akdbx-{kind}-{token}"))
    }

    fn fit(folder: BorrowedFd<'_>, names: &[OsString]) -> Result<bool> {
        // Every supported file system limits a name to at most this many bytes.
        let limit = rustix::fs::fstatvfs(folder)?.f_namemax;
        Ok(names.iter().all(|name| name.as_bytes().len() as u64 <= limit))
    }

    /// The names of an ordinary save fit in the folder.
    pub fn check_write_names(&self, folder: BorrowedFd<'_>) -> Result<()> {
        let token = "0".repeat(2 * WRITE_TOKEN_BYTES);
        if Self::fit(folder, &[self.write_name("backup", &token), self.write_name("write", &token)])? {
            return Ok(());
        }
        refuse("vault filename is too long for required write artifacts")
    }

    /// The longest name of a merge fits in its folder.
    pub fn check_merge_names(&self, folder: BorrowedFd<'_>, replacement: bool) -> Result<()> {
        let mut name = self.write_name("merge", &"0".repeat(32));
        if replacement {
            name.push(".replace");
        }
        if Self::fit(folder, &[name])? {
            Ok(())
        } else {
            refuse("vault filename is too long for required merge artifacts")
        }
    }

    /// Open the vault's folder one part at a time, so that nobody can swap a part between check and use.
    pub fn directory(&self, writing: bool) -> Result<OwnedFd> {
        let mut fd = open("/", FOLDER_FLAGS, Mode::empty())?;
        for part in self.path.parent().into_iter().flat_map(Path::components) {
            if !matches!(part, Component::Normal(_) | Component::ParentDir) {
                continue;
            }
            fd = openat(&fd, part.as_os_str(), FOLDER_FLAGS, Mode::empty())?;
            Self::check_folder(fd.as_fd(), writing)?;
        }
        Ok(fd)
    }

    fn check_folder(fd: BorrowedFd<'_>, writing: bool) -> Result<()> {
        let info = fstat(fd)?;
        check_acl(fd)?;
        let sticky = info.st_uid == 0 && info.st_mode as u32 & 0o1000 != 0;
        let trusted = info.st_uid == 0 || vault_owner(info.st_uid);
        if writing && (!trusted || writable_by_others(fd, &info) && !sticky) {
            return refuse("unsafe vault directory; use trusted ancestry");
        }
        Ok(())
    }

    fn checked_info(info: Stat, writing: bool) -> Result<Stat> {
        if !regular(&info) || writing && (!vault_owner(info.st_uid) || info.st_nlink != 1) {
            return refuse("unsafe vault file");
        }
        Ok(info)
    }

    fn file_info(fd: BorrowedFd<'_>, writing: bool) -> Result<Stat> {
        check_acl(fd)?;
        Self::checked_info(fstat(fd)?, writing)
    }

    /// `akdbx setup`: the broker's checks of the vault path, from metadata only. An error means that the
    /// broker could not open the vault; a text says why it would refuse saves.
    pub fn check_location(&self) -> Result<Option<Cow<'static, str>>> {
        let folder = self.directory(false)?;
        let info = Self::checked_info(statat(&folder, self.file_name(), AtFlags::SYMLINK_NOFOLLOW)?, false)?;
        let folder = match self.directory(true) {
            Err(SaveError::Refused(_)) => {
                return Ok(Some("a folder above the vault can be changed by another user".into()));
            }
            result => result?,
        };
        if Self::checked_info(info, true).is_err() {
            return Ok(Some("the vault file has another owner or a second hard link".into()));
        }
        match self.check_write_names(folder.as_fd()) {
            Err(SaveError::Refused(message)) => return Ok(Some(message)),
            result => result?,
        }
        Ok((!Self::can_write(folder.as_fd())).then(|| "the vault folder is not writable".into()))
    }

    fn can_write(folder: BorrowedFd<'_>) -> bool {
        accessat(folder, ".", Access::WRITE_OK | Access::EXEC_OK, AtFlags::EACCESS).is_ok()
    }

    /// `akdbx setup`: the broker's check of the key file path. It never reads the key.
    pub fn check_keyfile_location(&self, keyfile: &Path) -> Result<()> {
        Self::open_keyfile(&keyfile.canonicalize()?).map(|_| ())
    }

    /// The vault's bytes, read without a change meanwhile.
    pub fn read(&self, folder: BorrowedFd<'_>, writing: bool) -> Result<(Vec<u8>, Snapshot)> {
        let fd = openat(folder, self.file_name(), READ_FLAGS, Mode::empty())?;
        let before = Self::file_info(fd.as_fd(), writing)?;
        let mut data = Vec::with_capacity(before.st_size as usize);
        File::from(fd.try_clone()?).read_to_end(&mut data)?;
        let after = fstat(&fd)?;
        if identity(&before) != identity(&after) {
            return refuse(CHANGED);
        }
        let sha256 = Sha256::digest(&data).into();
        Ok((data, Snapshot { file: identity(&after), sha256 }))
    }

    /// Open with the password, the broker's key file and the keys from the page.
    pub fn open(
        &self,
        password: Option<&str>,
        keyfile: Option<&Path>,
        keys: Option<&UnlockKeys>,
    ) -> Result<Vault, OpenError> {
        let folder = self.directory(false)?;
        let (encrypted, snapshot) = self.read(folder.as_fd(), false)?;
        let mut key_bytes = None;
        if let Some(keyfile) = keyfile {
            let path = keyfile.canonicalize()?;
            let (data, file) = Self::read_keyfile(&path)?;
            let mut state = self.state();
            state.keyfile_path = Some(path);
            state.keyfile_digest = Some(Sha256::digest(&data).into());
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
        self.check_keyfile()?;
        if self.read(folder.as_fd(), false)?.1 != snapshot {
            return Err(SaveError::refused(CHANGED).into());
        }
        {
            let mut state = self.state();
            state.expected = Some(snapshot);
            state.verified_encrypted = Some(Arc::new(encrypted));
            state.verified_capsules = Some(capsules);
        }
        self.check_merge_recovery(folder.as_fd())?;
        Ok(vault)
    }

    /// Refuse a key that is not a regular file, without waiting for a pipe or following a new link.
    fn open_keyfile(path: &Path) -> Result<OwnedFd> {
        let fd = open(path, READ_FLAGS, Mode::empty())?;
        check_acl(fd.as_fd())?;
        if regular(&fstat(&fd)?) { Ok(fd) } else { refuse("key file must be a regular file") }
    }

    fn read_keyfile(path: &Path) -> Result<(Zeroizing<Vec<u8>>, FileIdentity)> {
        let fd = Self::open_keyfile(path)?;
        let before = identity(&fstat(&fd)?);
        let mut data = Zeroizing::new(Vec::with_capacity(before.2 as usize + 1));
        File::from(fd.try_clone()?).read_to_end(&mut data)?;
        if before != identity(&fstat(&fd)?) {
            return refuse(KEY_CHANGED);
        }
        Ok((data, before))
    }

    /// The key file still has the bytes that opened the vault.
    pub fn check_keyfile(&self) -> Result<()> {
        let mut state = self.state();
        let Some(path) = state.keyfile_path.clone() else { return Ok(()) };
        let fd = Self::open_keyfile(&path)?;
        let before = identity(&fstat(&fd)?);
        // Compare the length first: this bounds the read of a file that grew.
        if state.keyfile_expected.is_none_or(|expected| expected.2 != before.2) {
            return refuse(KEY_CHANGED);
        }
        let mut hash = Sha256::new();
        let mut buffer = Zeroizing::new(vec![0; 64 * 1024]);
        let mut file = File::from(fd.try_clone()?).take(before.2 + 1);
        loop {
            match file.read(&mut buffer)? {
                0 => break,
                size => hash.update(&buffer[..size]),
            }
        }
        if state.keyfile_digest != Some(hash.finalize().into()) || before != identity(&fstat(&fd)?) {
            return refuse(KEY_CHANGED);
        }
        state.keyfile_expected = Some(before);
        Ok(())
    }

    fn keyfile_unchanged(&self) -> Result<bool> {
        let (path, expected) = {
            let state = self.state();
            (state.keyfile_path.clone(), state.keyfile_expected)
        };
        match path {
            Some(path) => Ok(Some(identity(&fstat(Self::open_keyfile(&path)?)?)) == expected),
            None => Ok(true),
        }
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
        Ok(self.look(self.directory(true)?.as_fd(), merging)?.is_some())
    }

    /// `None` when no save, or no merge, can start in this folder. Else whether the files are the ones that were
    /// read, which a merge does not need.
    fn look(&self, folder: BorrowedFd<'_>, merging: bool) -> Result<Option<bool>> {
        self.check_write_names(folder)?;
        if merging {
            self.check_merge_names(folder, true)?;
        }
        let Some(unchanged) = self.is_unchanged(folder)? else { return Ok(None) };
        if !(unchanged || merging) || !Self::can_write(folder) {
            return Ok(None);
        }
        self.open_write_lock(folder, false)?;
        if let Some(external) = self.snapshot_directory(folder, None)?
            && merging
        {
            self.check_merge_names(external.as_fd(), false)?;
        }
        Ok(Some(unchanged))
    }

    /// Whether the vault and the key file are safe files and the ones that were read. `None` before the first read.
    fn is_unchanged(&self, folder: BorrowedFd<'_>) -> Result<Option<bool>> {
        let Some(expected) = self.state().expected else { return Ok(None) };
        let target = openat(folder, self.file_name(), READ_FLAGS, Mode::empty())?;
        let info = Self::file_info(target.as_fd(), true)?;
        Ok(Some(self.keyfile_unchanged()? && identity(&info) == expected.file))
    }

    /// Whether a merge and a save could start, for the status of the broker. `saving` asks for the checks of
    /// [`VaultStore::check_write_inputs`] too.
    pub fn ready(&self, saving: bool) -> Ready {
        let folder = self.directory(true).ok();
        let found = folder.as_ref().and_then(|folder| self.look(folder.as_fd(), true).ok().flatten());
        let merge = found.is_some() && !self.recovery_required();
        // What lets a merge start lets a save start too, when the files are the ones that were read.
        let looked = found == Some(true);
        Ready { merge, save: saving && self.check_inputs(folder, looked).unwrap_or(false) }
    }

    /// Check the key file and unfinished merges before a write is prepared.
    ///
    /// A merge that another broker began leaves this vault's metadata unchanged. This looks for it under the
    /// shared lock, so a new password is never accepted by a site and then refused at the save.
    pub fn check_write_inputs(&self) -> Result<bool> {
        self.check_inputs(self.directory(true).ok(), false)
    }

    /// `looked`: a save was just found possible in this folder.
    fn check_inputs(&self, folder: Option<OwnedFd>, looked: bool) -> Result<bool> {
        if !self.keyfile_unchanged()? {
            self.check_keyfile()?;
        }
        let Some(folder) = folder.filter(|_| !self.recovery_required()) else { return Ok(false) };
        let folder = folder.as_fd();
        // Nothing is made in an unsafe folder.
        if !looked && self.look(folder, false).ok().flatten().is_none() {
            return Ok(false);
        }
        let lock = self.open_write_lock(folder, true)?.expect("created");
        // A running save or merge holds the lock: not ready now, but no failed recovery.
        let Ok(lock) = WriteLock::take(lock)? else { return Ok(false) };
        match self.merges_finished(folder) {
            Ok(Some(true)) => {}
            Ok(Some(false)) => self.require_recovery(),
            // A folder changes now. That is no reason to refuse every later save, which looks here again.
            Ok(None) | Err(_) => return Ok(false),
        }
        drop(lock);
        // A save of another program can have ended before the lock, and the folder can have changed.
        let unchanged = || {
            self.check_folder_path(folder)?;
            Self::check_folder(folder, true)?;
            Ok::<_, SaveError>(Self::can_write(folder) && self.is_unchanged(folder)? == Some(true))
        };
        Ok(!self.recovery_required() && unchanged().unwrap_or(false))
    }

    /// An interrupted merge blocks saves, also after a restart of the broker.
    pub fn check_merge_recovery(&self, folder: BorrowedFd<'_>) -> Result<()> {
        if self.merges_finished(folder)? != Some(true) {
            self.require_recovery();
        }
        Ok(())
    }

    /// Whether every merge came to its end, in the vault's folder and in the external one. `None` when the folder of
    /// a merge cannot be read.
    fn merges_finished(&self, folder: BorrowedFd<'_>) -> Result<Option<bool>> {
        let here = self.scan_merges(folder)?;
        let external = self.snapshot_directory(folder, None)?;
        let there = external.map_or(Ok(Some(true)), |external| self.scan_merges(external.as_fd()))?;
        Ok(if here == Some(false) || there == Some(false) { Some(false) } else { here.and(there) })
    }

    fn scan_merges(&self, folder: BorrowedFd<'_>) -> Result<Option<bool>> {
        let prefix = self.beside(".akdbx-merge-").into_vec();
        let is_final = |state: &str| FINAL_STATES.contains(&state);
        let mut all = Some(true);
        for item in Dir::read_from(folder)? {
            let item = item?;
            let name = item.file_name().to_bytes();
            let Some(operation) = name.strip_prefix(&prefix[..]).filter(|rest| !rest.ends_with(b".replace"))
            else {
                continue;
            };
            let bundle = openat(folder, item.file_name(), FOLDER_FLAGS, Mode::empty());
            // Another program moves it away now.
            if matches!(bundle, Err(Errno::NOENT)) {
                all = None;
                continue;
            }
            let receipt = || read_merge_receipt(bundle?.as_fd(), &String::from_utf8_lossy(operation));
            let missing = [Errno::NOENT, Errno::NOTDIR, Errno::LOOP];
            let finished = match receipt() {
                Ok(receipt) => receipt.get("state").and_then(json::Value::as_str).map(is_final) == Some(true),
                Err(SaveError::Io(error)) if !missing.map(Some).contains(&Errno::from_io_error(&error)) => {
                    all = None;
                    continue;
                }
                Err(_) => false,
            };
            if !finished {
                return Ok(Some(false));
            }
        }
        Ok(all)
    }

    /// The external folder for snapshots, bound for good by a small file beside the vault. So a later call
    /// without the option cannot hide an interrupted operation. The file has no secret, and no encrypted
    /// original goes beside the vault.
    pub fn snapshot_directory(
        &self,
        folder: BorrowedFd<'_>,
        requested: Option<&str>,
    ) -> Result<Option<OwnedFd>> {
        let marker = self.beside(".akdbx-admission.json");
        let bound = match openat(folder, &marker, READ_FLAGS, Mode::empty()) {
            Err(Errno::NOENT) => None,
            Err(error) => return Err(error.into()),
            Ok(fd) => {
                check_acl(fd.as_fd())?;
                let info = fstat(&fd)?;
                if !private_file(&info) || info.st_size > 4096 {
                    return refuse("unsafe admission snapshot locator; recovery required");
                }
                let mut data = Vec::new();
                File::from(fd).take(4096).read_to_end(&mut data)?;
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
        let path = Path::new(text);
        let normal = path.is_absolute() && runtime::absolute(path)?.as_os_str() == path.as_os_str();
        if !normal || self.path.parent().is_some_and(|parent| path.starts_with(parent)) {
            return refuse("admission snapshots require an absolute external directory");
        }
        // The same checks as for the vault's own folder; the last name is never opened.
        let external = VaultStore::exact(path.join("sentinel")).directory(true)?;
        let info = fstat(&external)?;
        if info.st_uid != own_uid() || permissions(&info) != 0o700 {
            return refuse("admission snapshot directory must be owned and mode 0700");
        }
        if bound.is_none() {
            let value = json!({"snapshot_directory": text, "policy": ADMISSION_POLICY});
            write_file(folder, &marker, json::spaced(&value).as_bytes(), false)?;
            fsync(folder)?;
        }
        Ok(Some(external))
    }

    /// The one lock file of readiness checks, saves and merges.
    pub fn open_write_lock(&self, folder: BorrowedFd<'_>, create: bool) -> Result<Option<OwnedFd>> {
        let mut flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        if create {
            flags |= OFlags::CREATE;
        }
        let fd = match openat(folder, self.beside(".akdbx.lock"), flags, Mode::from_raw_mode(0o600)) {
            Err(Errno::NOENT) if !create => return Ok(None),
            result => result?,
        };
        let info = fstat(&fd)?;
        if !regular(&info)
            || info.st_uid != own_uid()
            || permissions(&info) & 0o077 != 0
            || info.st_nlink != 1
        {
            return refuse("unsafe vault write lock");
        }
        Ok(Some(fd))
    }

    /// Take the write lock for a merge, without a wait. The lock ends with the value.
    pub fn advisory_lock(&self, folder: BorrowedFd<'_>) -> Result<WriteLock> {
        let lock = self.open_write_lock(folder, true)?.expect("created");
        WriteLock::take(lock)?.or_else(|_| refuse("vault write busy; merge not started"))
    }

    /// The vault on disk and its folder are the ones that were read.
    pub fn check_current(&self, folder: BorrowedFd<'_>, snapshot: &Snapshot) -> Result<()> {
        if self.read(folder, true)?.1 != *snapshot {
            return refuse(CHANGED);
        }
        self.check_folder_path(folder)
    }

    fn check_folder_path(&self, folder: BorrowedFd<'_>) -> Result<()> {
        let parent = rustix::fs::lstat(self.path.parent().unwrap_or(Path::new("/")))?;
        let opened = fstat(folder)?;
        if (parent.st_dev, parent.st_ino) != (opened.st_dev, opened.st_ino) {
            return refuse("vault directory changed; restart and unlock");
        }
        Ok(())
    }

    /// True when this broker serves another user and saves the vault in that user's folder. The saved vault
    /// then gets an ACL for the user.
    pub fn shared_folder(folder: BorrowedFd<'_>) -> Result<bool> {
        Ok(serves_another_user() && fstat(folder)?.st_uid != own_uid())
    }

    /// Change a copy of the vault, save it, and return the copy that was read back from the new bytes. An
    /// error leaves the open vault as it was. The file is replaced only after the new bytes open again with
    /// every preserved version, and after an encrypted backup of the old file is on the disk.
    pub fn commit<E: From<SaveError>>(
        &self,
        vault: &Vault,
        mutate: impl FnOnce(&mut Vault) -> std::result::Result<(), E>,
        verify: impl FnOnce(&Vault) -> std::result::Result<(), E>,
    ) -> std::result::Result<Vault, E> {
        if self.recovery_required() {
            return Err(SaveError::refused(UNCERTAIN).into());
        }
        let retained = versions::archives(vault, None).map_err(SaveError::from)?;
        let folder = self.directory(true)?;
        let folder = folder.as_fd();
        self.check_write_names(folder)?;
        let _lock = self.wait_for_write_lock(folder)?;
        if self.check_merge_recovery(folder).is_err() {
            self.require_recovery();
            return Err(
                SaveError::refused("merge recovery state could not be verified; recovery required").into()
            );
        }
        if self.recovery_required() {
            return Err(
                SaveError::refused("incomplete merge receipt; recovery required; update not saved").into()
            );
        }
        self.check_keyfile()?;
        let (previous, snapshot) = self.read(folder, true)?;
        if Some(snapshot) != self.state().expected {
            return Err(SaveError::refused(CHANGED).into());
        }
        let mut candidate = vault.clone();
        mutate(&mut candidate)?;
        let (encrypted, verified) = serialize_verified(&mut candidate, &previous)?;
        drop(candidate);
        versions::verify(&verified, &retained).map_err(SaveError::from)?;
        verify(&verified)?;
        self.replace(folder, &previous, &snapshot, encrypted, retained)?;
        Ok(verified)
    }

    fn wait_for_write_lock(&self, folder: BorrowedFd<'_>) -> Result<WriteLock> {
        let mut file = self.open_write_lock(folder, true)?.expect("created");
        let deadline = Instant::now() + LOCK_WAIT;
        loop {
            match WriteLock::take(file)? {
                Ok(lock) => return Ok(lock),
                Err(busy) if Instant::now() < deadline => file = busy,
                Err(_) => return refuse("vault write busy; update not saved"),
            }
            sleep(Duration::from_millis(20));
        }
    }

    fn replace(
        &self,
        folder: BorrowedFd<'_>,
        previous: &[u8],
        snapshot: &Snapshot,
        encrypted: Vec<u8>,
        retained: Ledger,
    ) -> Result<()> {
        let token = || -> Result<String> {
            let mut data = [0; WRITE_TOKEN_BYTES];
            getrandom::fill(&mut data).map_err(|_| SaveError::Format(akdbx_kdbx::Error::System))?;
            Ok(versions::hex(&data))
        };
        // Each file here is an encrypted vault.
        write_file(folder, &self.write_name("backup", &token()?), previous, false)?;
        fsync(folder)?;
        let staging = self.write_name("write", &token()?);
        write_file(folder, &staging, &encrypted, Self::shared_folder(folder)?)?;
        let prepared = || -> Result<()> {
            if self.read(folder, true)?.1 != *snapshot {
                return refuse(CHANGED);
            }
            self.check_keyfile()?;
            self.check_folder_path(folder)
        };
        if let Err(error) = prepared() {
            let _ = unlinkat(folder, &staging, AtFlags::empty());
            return Err(error);
        }
        if let Err(error) = renameat(folder, &staging, folder, self.file_name()) {
            // A rename can take effect although its caller gets an error. Only a proven unchanged original is
            // a clean failure.
            let unchanged = self.check_current(folder, snapshot).is_ok();
            let _ = unlinkat(folder, &staging, AtFlags::empty());
            if unchanged {
                return Err(error.into());
            }
            self.require_recovery();
            return refuse(UNCERTAIN);
        }
        let confirmed = || -> Result<Snapshot> {
            fsync(folder)?;
            let (persisted, expected) = self.read(folder, true)?;
            if persisted == encrypted { Ok(expected) } else { refuse(UNCERTAIN) }
        };
        let Ok(expected) = confirmed() else {
            self.require_recovery();
            return refuse(UNCERTAIN);
        };
        let mut state = self.state();
        state.expected = Some(expected);
        state.verified_encrypted = Some(Arc::new(encrypted));
        state.verified_capsules = Some(retained);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_write_lock_ends_although_a_copy_of_its_descriptor_is_open() {
        let (_keep, folder) = crate::testing::private_folder();
        let open =
            || OwnedFd::from(File::options().create(true).append(true).open(folder.join("lock")).unwrap());
        let lock = WriteLock::take(open()).unwrap().unwrap();
        let _copy = lock.0.try_clone().unwrap();
        assert!(WriteLock::take(open()).unwrap().is_err());
        drop(lock);
        assert!(WriteLock::take(open()).unwrap().is_ok());
    }
}
