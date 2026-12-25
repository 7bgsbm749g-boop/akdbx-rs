//! The saved relay registration, key and certificate.

use super::api::{Endpoint, equals, origin_text, port, take_text};
use super::certificate::{CertificateInfo, check_chain, key_from_pem};
use super::folder::{FolderError, Held, LockError, PrivateFolder, state_directory};
use super::{CONFIG_NAME, LOCK_NAME, ROTATE_NAME, TLS_NAME};
use crate::json::{self, Value, json};
use std::fmt;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const KEY_START: &str = "-----BEGIN PRIVATE KEY-----";
const KEY_END: &str = "-----END PRIVATE KEY-----";
const MALFORMED: &str = "the saved relay configuration is malformed";

fn is_broker_id(text: &str) -> bool {
    text.len() == 12 && text.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

fn is_secret(text: &str) -> bool {
    text.len() == 43 && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// One registration with a relay. Only a checked one exists.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayConfig {
    pub relay: String,
    pub name: String,
    pub broker_id: String,
    pub public_port: u16,
    pub enabled: bool,
    pub(super) secret: Zeroizing<String>,
}

impl fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayConfig")
            .field("relay", &self.relay)
            .field("name", &self.name)
            .field("public_port", &self.public_port)
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

impl RelayConfig {
    /// `None` when a value is malformed or the name is not `ID.DOMAIN` of this relay.
    pub(super) fn new(
        endpoint: &Endpoint,
        name: &str,
        broker_id: &str,
        public_port: u16,
        enabled: bool,
        secret: Zeroizing<String>,
    ) -> Option<Self> {
        let valid = is_broker_id(broker_id)
            && name == format!("{broker_id}.{}", endpoint.domain())
            && is_secret(&secret);
        valid.then(|| RelayConfig {
            relay: endpoint.url.clone(),
            name: name.to_owned(),
            broker_id: broker_id.to_owned(),
            public_port,
            enabled,
            secret,
        })
    }

    pub fn origin(&self) -> String {
        origin_text(&self.name, self.public_port)
    }

    /// The saved text. Each value is plain ASCII without escapes.
    fn to_text(&self) -> Zeroizing<String> {
        let open = json!({"version": 1, "relay": self.relay, "name": self.name, "broker_id": self.broker_id,
                          "public_port": self.public_port, "origin": self.origin(), "enabled": self.enabled});
        let open = json::indented(&open, 2);
        let mut text = Zeroizing::new(String::with_capacity(open.len() + 80));
        for part in [open.trim_end_matches("\n}"), ",\n  \"secret\": \"", &self.secret, "\"\n}\n"] {
            text.push_str(part);
        }
        text
    }

    fn from_json(data: Value) -> Option<Self> {
        let Value::Object(mut data) = data else { return None };
        let secret = take_text(&mut data, "secret")?;
        let text = |key| data.get(key).and_then(Value::as_str);
        let endpoint = Endpoint::parse(text("relay")?).ok()?;
        let port = port(data.get("public_port"))?;
        let enabled = data.get("enabled")?.as_bool()?;
        let config = RelayConfig::new(&endpoint, text("name")?, text("broker_id")?, port, enabled, secret)?;
        (equals(data.get("version"), 1) && text("origin")? == config.origin()).then_some(config)
    }

    /// The same registration: relay host, name, identifier and secret.
    pub(super) fn is_same_registration(&self, other: &Self) -> bool {
        super::same_relay(&self.relay, &other.relay)
            && self.name == other.name
            && self.broker_id == other.broker_id
            && bool::from(self.secret.as_bytes().ct_eq(other.secret.as_bytes()))
    }
}

/// The private relay folder: `relay.json` (with the secret), `tls.pem` (key and chain) and, while a rotation is
/// not finished, `rotate.json` with the new registration.
#[derive(Clone, Debug)]
pub struct RelayStore {
    pub folder: PrivateFolder,
}

pub fn default_directory() -> Option<PathBuf> {
    state_directory("relay")
}

impl RelayStore {
    pub fn new(directory: &Path) -> Self {
        RelayStore { folder: PrivateFolder::new(directory) }
    }

    /// The store of this account, or `None` when the environment does not name its folder.
    pub fn of_account() -> Option<Self> {
        Some(Self::new(&default_directory()?))
    }

    pub fn config_path(&self) -> PathBuf {
        self.folder.path(CONFIG_NAME)
    }

    pub fn tls_path(&self) -> PathBuf {
        self.folder.path(TLS_NAME)
    }

    fn load_file(&self, name: &str, malformed: &str) -> Result<Option<RelayConfig>, FolderError> {
        let Some(data) = self.folder.read(name)? else { return Ok(None) };
        let refused = |message: &str| FolderError::Refused(message.to_owned());
        let data = serde_json::from_slice(&data).map_err(|_| refused(malformed))?;
        RelayConfig::from_json(data).map(Some).ok_or_else(|| refused(MALFORMED))
    }

    /// The saved configuration, or `None` when there is none.
    pub fn load(&self) -> Result<Option<RelayConfig>, FolderError> {
        self.load_file(CONFIG_NAME, MALFORMED)
    }

    pub fn save(&self, config: &RelayConfig) -> Result<(), FolderError> {
        self.folder.write(CONFIG_NAME, config.to_text().as_bytes())
    }

    /// The new registration of an unfinished rotation.
    pub fn load_rotation(&self) -> Result<Option<RelayConfig>, FolderError> {
        self.load_file(ROTATE_NAME, "the saved relay rotation is malformed")
    }

    pub fn save_rotation(&self, config: &RelayConfig) -> Result<(), FolderError> {
        self.folder.write(ROTATE_NAME, config.to_text().as_bytes())
    }

    pub fn clear_rotation(&self) -> Result<(), FolderError> {
        self.folder.remove(&[ROTATE_NAME])
    }

    pub fn read_tls(&self) -> Result<Option<Zeroizing<Vec<u8>>>, FolderError> {
        self.folder.read(TLS_NAME)
    }

    pub fn save_tls(&self, data: &[u8]) -> Result<(), FolderError> {
        self.folder.write(TLS_NAME, data)
    }

    /// The saved certificate's validity, or `None` without a usable key and certificate.
    pub fn certificate(&self, name: &str) -> Result<Option<CertificateInfo>, FolderError> {
        let Some(data) = self.read_tls()? else { return Ok(None) };
        let usable = || {
            let text = std::str::from_utf8(&data).ok()?;
            let end = text.find(KEY_END).filter(|_| text.starts_with(KEY_START))?;
            let key = key_from_pem(&text[..end + KEY_END.len()])?;
            check_chain(&data[end..], name, Some(&key)).ok()
        };
        Ok(usable())
    }

    /// Delete the saved files by their fixed names, without reading them, and the empty folder.
    ///
    /// Only the folder is checked, so this also removes untrusted or malformed files. The registration on the
    /// relay expires unused.
    pub fn forget(&self) -> Result<(), FolderError> {
        if !self.folder.exists()? {
            return Ok(());
        }
        // An open lock file cannot be deleted on Windows; `remove_folder` deletes it after the release.
        let lock: &[&str] = if cfg!(windows) { &[] } else { &[LOCK_NAME] };
        self.folder.remove(&[&[TLS_NAME, CONFIG_NAME, ROTATE_NAME], lock].concat())?;
        let _ = std::fs::remove_dir(&self.folder.directory);
        Ok(())
    }

    /// After [`RelayStore::forget`] and the release of the lock: delete the lock file and the empty folder.
    pub fn remove_folder(&self) -> Result<(), FolderError> {
        if self.folder.exists()? {
            if cfg!(windows) {
                self.folder.remove(&[LOCK_NAME])?;
            }
            let _ = std::fs::remove_dir(&self.folder.directory);
        }
        Ok(())
    }

    /// Hold the relay for one broker. One registration has one control connection: a second broker would
    /// replace the first one's connection again and again.
    pub fn lock(&self) -> Result<Held, LockError> {
        self.folder.lock()
    }
}

/// The origin of an enabled, trusted saved configuration.
pub fn saved_origin(store: &RelayStore) -> Option<String> {
    store.load().ok().flatten().filter(|config| config.enabled).map(|config| config.origin())
}
