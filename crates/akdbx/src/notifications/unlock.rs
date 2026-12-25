//! The unlock events, and the state files of the unlock page that lie beside their file.
//!
//! These files are the block of the unlock link, the security key setups, the choice about the setup offer
//! and the fill budget. None holds a token or a callback URL.

use super::state::{self, MAX_STATE_FILE, StateError, absent};
use super::{Kind, Notifications, Options, Subscription};
use crate::json::{self, Object, Value, json};
use std::ffi::OsString;
use std::io;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// `unlock_notifications_blocked_event`: a subscription made with `blocked_events: true` also gets
/// `akdbx.unlock-blocked` when the unlock link is blocked, and stays subscribed for `akdbx.unlocked`.
pub fn capabilities() -> Value {
    json!({"unlock_notifications_supported": true, "unlock_notifications_protocol": 1,
           "unlock_notifications_until_unlock": true, "unlock_notifications_blocked_event": true})
}

pub struct Unlock;

impl Kind for Unlock {
    const LABEL: &'static str = "unlock";

    /// The wait becomes ready only after this broker accepts the vault.
    fn restore(_row: &Object, _item: &mut Subscription) -> Result<(), StateError> {
        Ok(())
    }

    fn save(_item: &Subscription, _row: &mut Object) {}

    fn payload(key: &str, item: &Subscription) -> Value {
        json!({"event": "akdbx.unlocked", "locked": false, "subscription_id": key,
               "event_id": item.event_id})
    }

    fn describe(_item: &Subscription, _receipt: &mut Object) {}
}

/// Files that do not lie beside the notification state.
#[derive(Clone, Default)]
pub struct StatePaths {
    /// Linux: the block of the unlock link, in a folder that a restart of the computer keeps.
    pub blocked: Option<PathBuf>,
    /// Windows default broker: the choice about the setup offer, in one file for every logon session. The
    /// name of the notification state changes with the session.
    pub offer: Option<PathBuf>,
    /// Windows default broker: the security key setups, in one file for the same reason.
    pub quick: Option<PathBuf>,
}

/// The lock of the setups file. It ends with this value.
pub struct HeldSetups {
    #[cfg(unix)]
    folder: std::fs::File,
    #[cfg(windows)]
    _file: std::os::windows::io::OwnedHandle,
}

/// Lock the folder of the file, which stays when a save replaces the file. `None` when another broker has the lock.
#[cfg(unix)]
fn hold(path: &Path) -> io::Result<Option<HeldSetups>> {
    use rustix::{fs, io::Errno};
    let folder = std::fs::File::open(path.parent().unwrap_or(path))?;
    match fs::flock(&folder, fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(HeldSetups { folder })),
        Err(Errno::WOULDBLOCK) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// A program that starts now has a copy of the descriptor for a moment, and the copy would keep the lock.
#[cfg(unix)]
impl Drop for HeldSetups {
    fn drop(&mut self) {
        let _ = rustix::fs::flock(&self.folder, rustix::fs::FlockOperation::Unlock);
    }
}

/// Hold a file beside it open alone, because a save replaces the file. `None` when another broker has it.
#[cfg(windows)]
fn hold(path: &Path) -> io::Result<Option<HeldSetups>> {
    use crate::windows::{files::exclusive, handle::is_busy};
    match exclusive(&renamed(path, |name| format!("{name}.lock"))) {
        Ok(_file) => Ok(Some(HeldSetups { _file })),
        Err(error) if is_busy(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

pub struct UnlockNotifications {
    events: Notifications<Unlock>,
    paths: StatePaths,
}

impl Deref for UnlockNotifications {
    type Target = Notifications<Unlock>;

    fn deref(&self) -> &Self::Target {
        &self.events
    }
}

/// The same folder with a changed file name.
fn renamed(path: &Path, change: impl FnOnce(&str) -> String) -> PathBuf {
    path.with_file_name(change(&path.file_name().unwrap_or_default().to_string_lossy()))
}

/// The setup that a record belongs to, or `None` for a damaged record, which is never merged away.
fn setup_key(record: &Value) -> Option<[&str; 3]> {
    Some([
        record.get("rp_id")?.as_str()?,
        record.get("vault")?.as_str()?,
        record.get("credential")?.as_str()?,
    ])
}

fn setups(records: &[Value]) -> Value {
    json!({"records": records})
}

fn fits(value: &Value) -> bool {
    json::spaced(value).len() <= MAX_STATE_FILE
}

/// The error of a save as the caller shows it. A folder that fails its checks gets one fixed text.
fn save_error(error: StateError, _folder: &'static str) -> io::Error {
    match error {
        StateError::Io(error) => error,
        #[cfg(unix)]
        StateError::Folder(_) => io::Error::other(_folder),
        error => io::Error::other(error.to_string()),
    }
}

const QUICK_FOLDER: &str = "the quick unlock state folder cannot be trusted";

impl UnlockNotifications {
    pub fn new(options: Options, paths: StatePaths) -> Result<Self, StateError> {
        Ok(UnlockNotifications { events: Notifications::new(options)?, paths })
    }

    fn write(&self, path: &Path, value: &Value, create: bool) -> Result<(), StateError> {
        state::write(path, value, create, self.makes_parents(path))
    }

    fn load(&self, path: &Path) -> Result<Option<Value>, StateError> {
        state::load(path, self.makes_parents(path))
    }

    /// The folders above these files may not exist on a new computer.
    fn makes_parents(&self, path: &Path) -> bool {
        let is = |other: Option<PathBuf>| other.is_some_and(|other| other == path);
        is(self.paths.blocked.clone()) || is(self.quick_path()) || is(self.offer_path())
    }

    /// The file of the block, or `None` for a broker that saves nothing.
    pub fn blocked_path(&self) -> Option<PathBuf> {
        let beside = || {
            let path = self.events.shared.options.state_path.as_ref()?;
            let mut name = OsString::from(path.file_name().unwrap_or_default());
            name.push(".unlock-blocked");
            Some(path.with_file_name(name))
        };
        self.paths.blocked.clone().or_else(beside)
    }

    /// The saved block of the unlock link; false without saved state.
    pub fn load_unlock_blocked(&self) -> Result<bool, StateError> {
        self.load_flag(self.blocked_path(), "blocked", "invalid unlock block state")
    }

    /// A file with one boolean. A missing file is false, before any check of its folder.
    fn load_flag(
        &self,
        path: Option<PathBuf>,
        name: &str,
        invalid: &'static str,
    ) -> Result<bool, StateError> {
        let Some(path) = path.filter(|path| !absent(path)) else { return Ok(false) };
        let data = match self.load(&path) {
            Err(StateError::Malformed) => return Err(StateError::Invalid(invalid)),
            result => result?,
        };
        let Some(data) = data else { return Ok(false) };
        let data = data.as_object().filter(|data| data.len() == 1);
        data.and_then(|data| data.get(name)?.as_bool()).ok_or(StateError::Invalid(invalid))
    }

    /// Why a block could not be saved: a problem with its folder, or `None`.
    #[cfg(unix)]
    pub fn unlock_block_folder_problem(&self) -> Option<crate::runtime::RuntimeError> {
        use crate::runtime::RuntimeError;
        let path = self.blocked_path()?;
        match state::folder(&path, self.makes_parents(&path)) {
            Ok(_) => None,
            Err(StateError::Folder(error)) => Some(error),
            Err(StateError::Io(error)) => {
                let text = error.to_string();
                let reason = text.split(" (os error").next().unwrap_or_default();
                Some(RuntimeError::Refused(format!("the folder could not be opened ({reason})")))
            }
            Err(error) => Some(RuntimeError::Refused(error.to_string())),
        }
    }

    #[cfg(unix)]
    fn folder_is_usable(&self) -> bool {
        self.unlock_block_folder_problem().is_none()
    }

    #[cfg(not(unix))]
    fn folder_is_usable(&self) -> bool {
        true
    }

    /// Save or clear the block, so a restart keeps it.
    pub fn save_unlock_blocked(&self, blocked: bool) -> Result<(), StateError> {
        let Some(path) = self.blocked_path() else { return Ok(()) };
        if !blocked && absent(&path) {
            // A block that was held only in memory: nothing to clear.
            return Ok(());
        }
        let _lock = self.events.shared.inner.lock();
        self.write(&path, &json!({"blocked": blocked}), blocked)
    }

    fn quick_path(&self) -> Option<PathBuf> {
        self.paths.quick.clone().or_else(|| self.beside_block())
    }

    /// The setups file beside the block: `quick-unlock-NAME` for `unlock-blocked-NAME`.
    fn beside_block(&self) -> Option<PathBuf> {
        Some(renamed(&self.blocked_path()?, |name| match name.strip_prefix("unlock-blocked-") {
            Some(rest) => format!("quick-unlock-{rest}"),
            None => name.replace(".unlock-blocked", "") + ".quick-unlock",
        }))
    }

    /// The fill budget beside the setups.
    fn approvals_path(&self) -> Option<PathBuf> {
        Some(renamed(&self.quick_path()?, |name| {
            if name.contains("quick-unlock") {
                name.replacen("quick-unlock", "fill-approvals", 1)
            } else {
                format!("{name}.fill-approvals")
            }
        }))
    }

    fn offer_path(&self) -> Option<PathBuf> {
        let beside = || {
            Some(renamed(&self.beside_block()?, |name| match name.strip_prefix("quick-unlock-") {
                Some(rest) => format!("quick-unlock-offer-{rest}"),
                None => format!("{name}-offer"),
            }))
        };
        self.paths.offer.clone().or_else(beside)
    }

    pub fn fill_approvals_available(&self) -> bool {
        self.approvals_path().is_some() && self.folder_is_usable()
    }

    /// The saved fill budget; `None` without a file.
    pub fn load_fill_approvals(&self) -> Result<Option<Object>, StateError> {
        let Some(path) = self.approvals_path() else { return Ok(None) };
        match self.load_setups(&path)? {
            None => Ok(None),
            Some(Value::Object(data)) => Ok(Some(data)),
            Some(_) => Err(StateError::Invalid("invalid fill approval state")),
        }
    }

    pub fn save_fill_approvals(&self, data: &Object) -> io::Result<()> {
        let path = self
            .approvals_path()
            .ok_or_else(|| io::Error::other("fill approvals need a private state folder"))?;
        let data = Value::Object(data.clone());
        if !fits(&data) {
            return Err(io::Error::other("the fill approval state does not fit in one file"));
        }
        let _lock = self.events.shared.inner.lock();
        self.write(&path, &data, true)
            .map_err(|error| save_error(error, "the fill approval state folder cannot be trusted"))
    }

    /// Whether setups can be saved. A folder that cannot hold the block cannot hold them either.
    pub fn quick_unlock_available(&self) -> bool {
        self.quick_path().is_some() && self.folder_is_usable()
    }

    /// The saved security key setups; none without a file.
    pub fn load_quick_unlock(&self) -> Result<Vec<Value>, StateError> {
        let Some(path) = self.quick_path() else { return Ok(Vec::new()) };
        let mut records = self.records(&path)?;
        // An older default broker on Windows kept one file for each logon session. Every one still counts, so
        // a setup of any session keeps working.
        for legacy in self.legacy_paths() {
            for record in self.records(&legacy)? {
                let key = setup_key(&record);
                if key.is_none() || !records.iter().any(|known| setup_key(known) == key) {
                    records.push(record);
                }
            }
        }
        Ok(records)
    }

    fn records(&self, path: &Path) -> Result<Vec<Value>, StateError> {
        match self.load_setups(path)? {
            None => Ok(Vec::new()),
            Some(mut data) => match data.get_mut("records").map(Value::take) {
                Some(Value::Array(records)) => Ok(records),
                _ => Err(StateError::Invalid("invalid quick unlock state")),
            },
        }
    }

    fn load_setups(&self, path: &Path) -> Result<Option<Value>, StateError> {
        if absent(path) {
            return Ok(None);
        }
        match self.load(path) {
            #[cfg(unix)]
            Err(StateError::Folder(_)) => Err(StateError::Invalid("invalid quick unlock state")),
            Err(StateError::Malformed) => Err(StateError::Invalid("invalid quick unlock state")),
            result => result,
        }
    }

    /// Keep the changes of other brokers that share the setups file away until the answer is dropped. The brokers of all
    /// logon sessions on Windows share it, and so do brokers with one `--notification-state`.
    pub fn hold_quick_unlock(&self, wait: Duration) -> io::Result<HeldSetups> {
        let path =
            self.quick_path().ok_or_else(|| io::Error::other("quick unlock needs a private state folder"))?;
        let end = Instant::now() + wait;
        loop {
            match hold(&path)? {
                Some(held) => return Ok(held),
                None if Instant::now() >= end => return Err(io::ErrorKind::WouldBlock.into()),
                None => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    }

    /// Replace the setups. Every save follows a load that merged the files of older brokers, so their setups
    /// are in `records`, less any that the user removed: they move to the one file.
    pub fn save_quick_unlock(&self, records: &[Value]) -> io::Result<()> {
        let path =
            self.quick_path().ok_or_else(|| io::Error::other("quick unlock needs a private state folder"))?;
        let _lock = self.events.shared.inner.lock();
        let read = |path: &Path| {
            self.records(path).map_err(|error| match error {
                StateError::Io(error) => error,
                _ => io::Error::other("the saved security key setups could not be read"),
            })
        };
        let old = self.legacy_paths().into_iter();
        let old: Vec<_> = old.map(|path| read(&path).map(|kept| (path, kept))).collect::<Result<_, _>>()?;
        let mut parts = vec![Vec::new(); old.len() + 1];
        if !old.is_empty() && !fits(&setups(records)) {
            // Too large for one file, because a setup holds the key file: each old file keeps its own setups,
            // so every file stays readable.
            let mine = read(&path)?;
            for record in records {
                let owner = old.iter().position(|(_, kept)| kept.contains(record));
                let owner = if mine.contains(record) { 0 } else { owner.map_or(0, |index| index + 1) };
                parts[owner].push(record.clone());
            }
        } else {
            parts[0] = records.to_vec();
        }
        if !fits(&setups(&parts[0])) {
            return Err(io::Error::other("the security key setups do not fit in one file"));
        }
        let write = |path: &Path, records: &[Value], create| {
            self.write(path, &setups(records), create).map_err(|error| save_error(error, QUICK_FOLDER))
        };
        write(&path, &parts[0], true)?;
        for ((legacy, before), after) in old.iter().zip(&parts[1..]) {
            if !after.is_empty() {
                if after != before {
                    write(legacy, after, false)?;
                }
                continue;
            }
            match std::fs::remove_file(legacy) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    // A setup that the user removed must not come back from the old file. When the file cannot
                    // be emptied either, the save fails.
                    if before.iter().any(|record| !records.contains(record)) {
                        write(legacy, &[], false)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The setups files of an older default broker on Windows: one for each logon session.
    fn legacy_paths(&self) -> Vec<PathBuf> {
        let Some(mine) =
            self.paths.quick.as_ref().and_then(|quick| self.beside_block().filter(|beside| beside != quick))
        else {
            return Vec::new();
        };
        let name = mine.file_name().unwrap_or_default().to_string_lossy().into_owned();
        // The default pipe ends in the session ID: the same name with any session ID. File names on Windows
        // ignore case, and so does the name of a pipe.
        let session = |name: &str| {
            let (stem, rest) = name.split_at(name.find('.').unwrap_or(name.len()));
            let (prefix, id) = stem.rsplit_once('-')?;
            let digits = !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit());
            (digits && !prefix.is_empty()).then(|| (prefix.to_lowercase(), rest.to_lowercase()))
        };
        let Some(wanted) = session(&name) else { return vec![mine] };
        let folder = mine.parent().map(std::fs::read_dir);
        let Some(Ok(files)) = folder else { return vec![mine] };
        let found = files.map(|file| Ok(file?.path())).collect::<io::Result<Vec<_>>>();
        let Ok(mut found) = found else { return vec![mine] };
        found.retain(|path| {
            path.file_name().and_then(|name| name.to_str()).and_then(session).as_ref() == Some(&wanted)
        });
        found.sort();
        found
    }

    /// True when the user hid the security key setup on the page after an unlock; false without a file.
    pub fn load_key_setup_hidden(&self) -> Result<bool, StateError> {
        const INVALID: &str = "invalid security key offer state";
        match self.load_flag(self.offer_path(), "hidden", INVALID) {
            #[cfg(unix)]
            Err(StateError::Folder(_)) => Err(StateError::Invalid(INVALID)),
            result => result,
        }
    }

    pub fn save_key_setup_hidden(&self, hidden: bool) -> io::Result<()> {
        let path = self
            .offer_path()
            .ok_or_else(|| io::Error::other("the security key offer needs a private state folder"))?;
        let _lock = self.events.shared.inner.lock();
        self.write(&path, &json!({"hidden": hidden}), true).map_err(|error| save_error(error, QUICK_FOLDER))
    }
}
