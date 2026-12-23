//! Helpers for the unit tests of this crate.

use std::path::PathBuf;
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

pub const MASTER: &str = "synthetic master";

/// A broker with a saved synthetic vault. The clocks stand still until a test moves them.
#[cfg(unix)]
pub struct TestBroker {
    pub broker: std::sync::Arc<crate::broker::Broker>,
    pub path: PathBuf,
    pub times: std::sync::Arc<parking_lot::Mutex<(f64, f64)>>,
    _folder: TempDir,
}

#[cfg(unix)]
impl TestBroker {
    /// `fill` adds the entries, and `adjust` changes the broker before its first use.
    pub fn new(
        fill: impl FnOnce(&mut akdbx_kdbx::Vault),
        adjust: impl FnOnce(&mut crate::broker::Broker),
    ) -> TestBroker {
        use crate::broker::{Broker, OpenVault};
        use crate::clock::{Clock, wall};
        use crate::persistence::VaultStore;
        use akdbx_kdbx::{Cipher, Kdf, Vault};
        let (folder, path) = private_folder();
        let path = path.join("vault.kdbx");
        let mut vault = Vault::create(Some(MASTER), None, Cipher::Aes256, Kdf::Aes { rounds: 1 }, 4).unwrap();
        fill(&mut vault);
        std::fs::write(&path, vault.save(false).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let store = VaultStore::new(&path).unwrap();
        let vault = store.open(Some(MASTER), None, None).unwrap();
        // The entries are new, so the next version needs a later second.
        let times = std::sync::Arc::new(parking_lot::Mutex::new((1000.0, wall().floor() + 100.0)));
        let (first, second) = (times.clone(), times.clone());
        let clocks = (Clock::new(move || first.lock().0), Clock::new(move || second.lock().1));
        let open = OpenVault { vault, store: Some(std::sync::Arc::new(store)) };
        let mut broker = Broker::new(Some(open), 3600, clocks.0, clocks.1);
        broker.writes.set_public_base(Some("https://node.example:9443".to_owned()));
        adjust(&mut broker);
        TestBroker { broker: std::sync::Arc::new(broker), path, times, _folder: folder }
    }

    pub fn dispatch(&self, request: crate::json::Value) -> crate::json::Value {
        self.broker.dispatch(request.as_object().expect("a request"), None)
    }

    /// The vault file, opened again.
    pub fn saved(&self) -> akdbx_kdbx::Vault {
        akdbx_kdbx::Vault::open(&std::fs::read(&self.path).unwrap(), Some(MASTER), None).unwrap()
    }

    pub fn pass(&self, seconds: f64) {
        let mut times = self.times.lock();
        times.0 += seconds;
        times.1 += seconds;
    }
}
