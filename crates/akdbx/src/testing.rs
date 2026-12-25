//! Helpers for the unit tests of this crate.

use crate::broker::{Broker, OpenVault, Settings};
use crate::cards::{Delivery, Pin, PinRefusal, Targets};
use crate::clock::Clock;
use crate::json::{Object, Value, json};
use crate::persistence::VaultStore;
use akdbx_kdbx::{Cipher, Entry, Kdf, NewEntry, Vault};
use parking_lot::Mutex;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;

/// A folder that only this user can open, below trusted folders, and its real path. The path is short enough
/// for a Unix socket.
#[cfg(unix)]
pub fn private_folder() -> (TempDir, PathBuf) {
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    let folder = tempfile::Builder::new().permissions(mode).tempdir().expect("a temporary folder");
    let path = folder.path().canonicalize().expect("its path");
    (folder, path)
}

/// A folder that only this user can open, below trusted folders, and its real path.
#[cfg(windows)]
pub fn private_folder() -> (TempDir, PathBuf) {
    let folder = tempfile::tempdir().expect("a temporary folder");
    let path = crate::windows::handle::long_path(folder.path()).expect("its path").join("private");
    crate::windows::files::create_private_folder(&path).expect("a private folder");
    (folder, path)
}

/// Whether the tests run on Wine. It lets a second server take the name of a pipe, does not wake a blocked read when
/// the socket is shut down, and takes no copied handle as a socket.
#[cfg(windows)]
pub fn is_wine() -> bool {
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::core::{s, w};
    // SAFETY: the names have their end marks, and this library is loaded in every process.
    unsafe {
        GetModuleHandleW(w!("ntdll.dll"))
            .is_ok_and(|library| GetProcAddress(library, s!("wine_get_version")).is_some())
    }
}

#[cfg(unix)]
mod access {
    use std::fs::{Permissions, create_dir, metadata, set_permissions, write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    /// Write a file that only this user can open.
    pub fn write_private(path: &Path, data: &[u8]) {
        write(path, data).expect("a file");
        set_permissions(path, Permissions::from_mode(0o600)).expect("private");
    }

    /// Write a program that a test starts. Another process writes it: a process that another test starts at this moment
    /// would hold a copy of an own descriptor, and the system runs no file that is open for writing.
    pub fn write_program(path: &Path, text: &str) {
        let source = path.with_extension("source");
        write(&source, text).expect("a file");
        let mut install = std::process::Command::new("/usr/bin/install");
        assert!(install.args(["-m", "700"]).args([&source, path]).status().expect("install").success());
        std::fs::remove_file(source).expect("a file");
    }

    pub fn create_private_folder(path: &Path) {
        create_dir(path).expect("a folder");
        set_permissions(path, Permissions::from_mode(0o700)).expect("private");
    }

    pub fn is_private(path: &Path) -> bool {
        let info = metadata(path).expect("its metadata");
        info.permissions().mode() & 0o7777 == if info.is_dir() { 0o700 } else { 0o600 }
    }

    /// Let other users write in a folder.
    pub fn share_with_writers(path: &Path) {
        set_permissions(path, Permissions::from_mode(0o777)).expect("shared");
    }

    /// Let other users open a file or a folder.
    pub fn share(path: &Path) {
        let mode = if path.is_dir() { 0o755 } else { 0o644 };
        set_permissions(path, Permissions::from_mode(mode)).expect("shared");
    }
}

#[cfg(windows)]
mod access {
    use crate::windows::files::{Checked, checked, create_private_folder as create, write_new};
    use std::path::Path;

    pub fn write_private(path: &Path, data: &[u8]) {
        if path.exists() {
            std::fs::write(path, data).expect("a file");
        } else {
            write_new(path, data, false).expect("a file");
        }
    }

    pub fn create_private_folder(path: &Path) {
        create(path).expect("a folder");
    }

    pub fn is_private(path: &Path) -> bool {
        checked(path, Checked { folder: path.is_dir(), ..Checked::PRIVATE }).is_ok()
    }

    pub fn share_with_writers(path: &Path) {
        crate::windows::security::set_list(path, "D:P(A;;FA;;;WD)").expect("shared");
    }

    pub fn share(path: &Path) {
        share_with_writers(path);
    }
}

#[cfg(unix)]
pub use access::write_program;
pub use access::{create_private_folder, is_private, share, share_with_writers, write_private};

/// The master password of a synthetic vault.
pub const MASTER: &str = "master";

/// A broker on a synthetic vault file with the group `Web`, whose clocks move only on request.
pub struct Bench {
    pub broker: Arc<Broker>,
    pub path: PathBuf,
    pub times: Arc<Mutex<(f64, f64)>>,
    _folder: TempDir,
}

impl Bench {
    pub fn new() -> Bench {
        Bench::with(|vault| {
            let root = vault.root_group().expect("a root group");
            let web = vault.add_group(root, "Web");
            let site = NewEntry { title: "Site", username: "ann", password: "old", ..Default::default() };
            vault.add_entry(web, site);
        })
    }

    /// A broker on a vault that `fill` completes.
    pub fn with(fill: impl FnOnce(&mut Vault)) -> Bench {
        const KDF: Kdf = Kdf::Aes { rounds: 1 };
        let (folder, path) = private_folder();
        let path = path.join("vault.kdbx");
        let mut vault = Vault::create(Some(MASTER), None, Cipher::Aes256, KDF, 4).expect("a vault");
        fill(&mut vault);
        write_private(&path, &vault.save(false).expect("its bytes"));
        let store = VaultStore::new(&path).expect("a store");
        let vault = store.open(Some(MASTER), None, None).expect("the vault");
        let times = Arc::new(Mutex::new((1000.0, crate::clock::wall().floor() + 100.0)));
        let (first, second) = (times.clone(), times.clone());
        let broker = Broker::start(Settings {
            vault: Some(OpenVault { vault: vault.into(), store: Some(Arc::new(store)) }),
            clock: Clock::new(move || first.lock().0),
            wall_clock: Clock::new(move || second.lock().1),
            sms_sources: Some(path.with_file_name("sms-sources.json")),
            ..Settings::default()
        })
        .expect("a broker");
        broker.writes.set_public_base(Some("https://node.example:9443".to_owned()));
        Bench { broker, path, times, _folder: folder }
    }

    pub fn wait(&self, seconds: f64) {
        let mut times = self.times.lock();
        times.0 += seconds;
        times.1 += seconds;
    }

    /// Set the wall clock, for codes that depend on the time.
    pub fn set_wall(&self, seconds: f64) {
        self.times.lock().1 = seconds;
    }

    pub fn ask(&self, request: Value) -> Value {
        self.broker.dispatch(request.as_object().expect("an object"), None)
    }

    /// The vault as the file has it now.
    pub fn saved(&self) -> Vault {
        Vault::open(&self.bytes(), Some(MASTER), None).expect("the saved vault")
    }

    pub fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.path).expect("the vault file")
    }

    /// Change the vault as another program does, and save it.
    pub fn change(&self, change: impl FnOnce(&mut Vault)) {
        let commit = |vault: &mut Vault| {
            change(vault);
            Ok(())
        };
        self.broker.commit(commit, |_| Ok(())).expect("a save");
    }

    /// Change only the open vault.
    pub fn change_open(&self, change: impl FnOnce(&mut Vault)) {
        let mut vault = self.broker.vault().expect("an open vault").vault.as_ref().clone();
        change(&mut vault);
        self.broker.replace_vault(vault);
    }
}

pub fn titled(vault: &Vault, title: &str) -> Vec<Entry> {
    vault.entries().into_iter().filter(|entry| entry.title(vault) == Some(title)).collect()
}

type Delay = Box<dyn Fn() + Send>;

/// Routes that record what a field would get. A target is the text of a JSON object: the pin's field and
/// request.
#[derive(Default, Clone)]
pub struct RecordingTargets {
    pub delivered: Arc<Mutex<Vec<(String, String, bool)>>>,
    pub closed: Arc<Mutex<usize>>,
    /// Runs in a fill, before the pin asks whether it may deliver.
    pub delay: Arc<Mutex<Option<Delay>>>,
}

struct RecordingPin {
    field: String,
    request: Option<Object>,
    targets: RecordingTargets,
}

impl Targets for RecordingTargets {
    fn pin(&self, _broker: &Broker, request: &Object) -> Result<Value, PinRefusal> {
        match request.get("selector").and_then(Value::as_str) {
            Some("slot") => Err(PinRefusal::Slot("browser slot invalid".to_owned())),
            Some("covered") => Err(PinRefusal::Check(Some("field-covered"))),
            Some("field") => Ok(json!({"ok": true, "target": "t"})),
            _ => Err(PinRefusal::Check(None)),
        }
    }

    fn consume(&self, _broker: &Broker, target: Option<&Value>) -> Option<Box<dyn Pin>> {
        let target: Value = serde_json::from_str(target?.as_str()?).ok()?;
        Some(Box::new(RecordingPin {
            field: target["field"].as_str()?.to_owned(),
            request: target["request"].as_object().cloned(),
            targets: self.clone(),
        }))
    }
}

impl Pin for RecordingPin {
    fn field(&self) -> &str {
        &self.field
    }

    fn request(&self) -> Option<&Object> {
        self.request.as_ref()
    }

    fn fill(&mut self, _broker: &Broker, delivery: Delivery) -> Value {
        if let Some(delay) = self.targets.delay.lock().as_ref() {
            delay();
        }
        if !(delivery.ready)() {
            return json!({"ok": false, "error": "too late"});
        }
        let found = (delivery.field.to_owned(), delivery.value.to_owned(), delivery.notify_page);
        self.targets.delivered.lock().push(found);
        json!({"ok": true, "filled": delivery.field})
    }
}

impl Drop for RecordingPin {
    fn drop(&mut self) {
        *self.targets.closed.lock() += 1;
    }
}
