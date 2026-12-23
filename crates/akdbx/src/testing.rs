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
pub fn private_folder() -> (TempDir, PathBuf) {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
    let folder = builder.tempdir().expect("a temporary folder");
    let path = folder.path().canonicalize().expect("its path");
    (folder, path)
}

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
        std::fs::write(&path, vault.save(false).expect("its bytes")).expect("a file");
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .expect("private");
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
