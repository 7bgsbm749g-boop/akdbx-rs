//! SSH keys in the vault: records in the format of KeeAgent, signatures and new keys.
//!
//! A key is an entry with a `KeeAgent.settings` attachment, the format that KeePassXC and KeeAgent use. The
//! settings name a second attachment that holds the private key, as an OpenSSH or a PEM file. An encrypted key
//! opens with the entry's password, as in KeePassXC. The broker offers a key to SSH clients only when its
//! settings allow agent use and it has no constraint that the broker cannot enforce.
//!
//! The private key never leaves the broker: callers get the public key, the fingerprint and signatures.

mod openssh;
mod pem;
mod private;
mod settings;
pub mod wire;

pub use private::{Curve, KeyType, PrivateKey};
pub use settings::{MAX_SETTINGS_BYTES, Settings};

use crate::broker::{Broker, OpenVault};
use crate::entries::{Fields, MAX_TITLE_BYTES, append_entry, group_for};
use crate::failure::{Failure, Outcome, refuse};
use crate::json::{Object, Value, json, refused as refused_answer};
use crate::ssh_agent;
use crate::text;
use crate::versions::{self, Pool, active_entries, append_binary_with, binary_pool, live_entries};
use crate::writes::{has_keys, is_protocol};
use akdbx_kdbx::{Entry, Vault, encode64};
use parking_lot::{Mutex, RwLock};
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const SSH_PROTOCOL: i64 = 1;
pub const SETTINGS_NAME: &str = "KeeAgent.settings";
pub const MAX_KEY_BYTES: usize = 64 * 1024;
pub const MAX_KEYS: usize = 64;
pub const MIN_RSA_BITS: usize = 2048;

/// The flags of an agent's sign request that select the hash of an RSA signature.
pub const RSA_SHA2_256: u32 = 2;
pub const RSA_SHA2_512: u32 = 4;

const VERIFICATION_FAILED: &str = "SSH key save verification failed; vault update not confirmed";
const NOT_CONFIRMED: &str = "save failed; vault update not confirmed";

/// Why a key is not usable. No text holds a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshKeyError {
    Refused(&'static str),
    /// The key file is damaged in a way that leaves nothing to report: the list omits its entry.
    Broken,
}

fn refused<T>(reason: &'static str) -> Result<T, SshKeyError> {
    Err(SshKeyError::Refused(reason))
}

/// Why one attempt to read a key file failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unreadable {
    /// Not a key of this format, or not this password. Another attempt can work.
    Wrong,
    Unsupported,
    Broken,
}

/// The content of a key file that could be read.
#[expect(clippy::large_enum_variant, reason = "it lives only until the key is taken out")]
enum Loaded {
    Key(PrivateKey),
    /// An EC key on a curve that OpenSSH does not use.
    OtherCurve,
    OtherType,
}

pub fn capabilities() -> Value {
    json!({"ssh_key_protocol": SSH_PROTOCOL, "ssh_key_types": KeyType::ALL.map(KeyType::name)})
}

/// Read the KeeAgent settings that decide whether and how a key is offered.
pub fn parse_settings(data: &[u8]) -> Result<Settings, SshKeyError> {
    settings::parse(data)
}

/// The settings for a new key: agent use on, no constraints.
pub fn settings_file(attachment: &str) -> Vec<u8> {
    settings::write(attachment)
}

/// A new private key and its key file.
pub fn generate_key(kind: KeyType) -> Option<(PrivateKey, Zeroizing<String>)> {
    private::generate(kind)
}

/// Read an OpenSSH key file without a password. The inner `None` is a key of a type that is not supported.
pub fn read_plain_key(file: &[u8]) -> Option<Option<PrivateKey>> {
    match openssh::read(file, None).ok()? {
        Loaded::Key(key) => Some(Some(key)),
        Loaded::OtherCurve | Loaded::OtherType => Some(None),
    }
}

/// Open an OpenSSH or a PEM private key. Unsupported and weak keys are refused.
pub fn load_private_key(file: &[u8], password: Option<&str>) -> Result<PrivateKey, SshKeyError> {
    if file.is_empty() || file.len() > MAX_KEY_BYTES {
        return refused("private key attachment is missing or too large");
    }
    let password = password.filter(|password| !password.is_empty());
    let mut loaded = None;
    for read in [openssh::read, pem::read] {
        for password in [None, password].into_iter().take(1 + usize::from(password.is_some())) {
            if loaded.is_some() {
                break;
            }
            loaded = match read(file, password) {
                Ok(loaded) => Some(loaded),
                Err(Unreadable::Wrong) => None,
                Err(Unreadable::Broken) => return Err(SshKeyError::Broken),
                Err(Unreadable::Unsupported) => {
                    return refused(
                        "private key uses an unsupported algorithm or encryption (encrypted OpenSSH keys need the \
                         bcrypt package)",
                    );
                }
            };
        }
    }
    match loaded {
        None => refused("private key could not be opened with the entry password"),
        Some(Loaded::Key(PrivateKey::Rsa(key))) if key.n().bits() < MIN_RSA_BITS => {
            refused("RSA keys shorter than 2048 bits are refused")
        }
        Some(Loaded::Key(key)) => Ok(key),
        Some(Loaded::OtherCurve) => refused("ECDSA curve is not supported"),
        Some(Loaded::OtherType) => refused("key type is not supported; use Ed25519, ECDSA or RSA"),
    }
}

/// The fingerprint of a public key in its wire form.
pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", encode64(&Sha256::digest(blob)).trim_end_matches('='))
}

/// The entry's attachments by name. A name that is there twice is not usable.
fn attachments<'a>(vault: &'a Vault, entry: Entry, pool: &'a Pool<'_>) -> HashMap<&'a str, &'a [u8]> {
    let mut found = HashMap::new();
    let mut repeated = HashSet::new();
    for (name, number) in entry.attachments(vault) {
        let data = number.and_then(|number| pool.get(&number));
        if let (Some(name), Some(data)) = (name, data)
            && found.insert(name, &**data).is_some()
        {
            repeated.insert(name);
        }
    }
    found.retain(|name, _| !repeated.contains(name));
    found
}

fn is_ssh_key(vault: &Vault, entry: Entry) -> bool {
    entry.attachments(vault).iter().any(|(name, _)| *name == Some(SETTINGS_NAME))
}

/// One entry with an SSH key: the public metadata, and the private key while it is offered.
#[derive(Default)]
pub struct VaultKey {
    pub uuid: Option<Uuid>,
    pub title: String,
    pub group: String,
    pub attachment: String,
    /// Why the key is not offered; empty for an offered key.
    pub reason: &'static str,
    /// The public key in its wire form; empty when the key could not be read.
    pub blob: Vec<u8>,
    pub public_key: String,
    private: Option<PrivateKey>,
}

impl VaultKey {
    pub fn offered(&self) -> bool {
        self.private.is_some()
    }

    fn describe(&self) -> Value {
        let mut answer = json!({"title": self.title, "group": self.group, "attachment": self.attachment,
                                "agent": self.offered()});
        if !self.blob.is_empty() {
            answer["type"] = json!(self.public_key.split(' ').next());
            answer["fingerprint"] = json!(fingerprint(&self.blob));
            answer["public_key"] = json!(self.public_key);
        }
        if !self.reason.is_empty() {
            answer["reason"] = json!(self.reason);
        }
        answer
    }

    /// `None` for an entry whose key file is broken.
    fn read(vault: &Vault, entry: Entry, pool: &Pool<'_>) -> Option<VaultKey> {
        let mut path = entry.path(vault);
        path.pop();
        let mut key = VaultKey {
            uuid: entry.uuid(vault),
            title: entry.title(vault).unwrap_or("").to_owned(),
            group: path.into_iter().flatten().collect::<Vec<_>>().join("/"),
            ..Default::default()
        };
        match key.open(vault, entry, &attachments(vault, entry, pool)) {
            Ok(()) => {}
            Err(SshKeyError::Refused(reason)) => key.reason = reason,
            Err(SshKeyError::Broken) => return None,
        }
        Some(key)
    }

    fn open(
        &mut self,
        vault: &Vault,
        entry: Entry,
        attachments: &HashMap<&str, &[u8]>,
    ) -> Result<(), SshKeyError> {
        let settings = parse_settings(attachments.get(SETTINGS_NAME).unwrap_or(&&[][..]))?;
        self.attachment.clone_from(&settings.attachment);
        if settings.location != "attachment" {
            return refused("key file outside the vault; only attachments are used");
        }
        let file = attachments.get(settings.attachment.as_str()).filter(|file| !file.is_empty());
        let file = file.ok_or(SshKeyError::Refused("private key attachment is missing or repeated"))?;
        let private = load_private_key(file, entry.password(vault))?;
        self.blob = private.blob();
        self.public_key = private.public_line();
        if !settings.allow {
            return refused("agent use is off in the KeeAgent settings");
        }
        if settings.confirm {
            return refused("the key asks for a confirmation on each use, which the broker cannot show");
        }
        if settings.destination {
            return refused("the key has destination constraints, which the broker does not enforce");
        }
        if settings.lifetime {
            return refused("the key has a lifetime limit in the agent, which the broker does not enforce");
        }
        if !settings.at_open {
            return refused(
                "the key is added to the agent only by hand; turn on \"Add key to agent when database is opened\" \
                 to use it through akdbx",
            );
        }
        self.private = Some(private);
        Ok(())
    }
}

/// The request text within a limit, without control characters and line ends.
fn plain_text(value: Option<&Value>, limit: usize) -> Option<&str> {
    let value = value?.as_str()?;
    let line = value.len() <= limit && !value.chars().any(is_line_control);
    line.then_some(value)
}

fn is_line_control(c: char) -> bool {
    use icu_properties::props::GeneralCategory::{Control, LineSeparator, ParagraphSeparator};
    matches!(text::category(c), Control | LineSeparator | ParagraphSeparator)
}

/// The destination of a new key: a title names one key of a group.
fn destination(vault: &Vault, group: &str, title: &str) -> Outcome<akdbx_kdbx::Group> {
    let target = group_for(vault, group, false)?;
    let taken = |entry: &Entry| {
        entry.title(vault).unwrap_or("") == title
            && entry.parent(vault).is_some_and(|parent| parent.uuid(vault) == target.uuid(vault))
    };
    if active_entries(vault).iter().any(taken) {
        return refuse("an entry with this title already exists in that group");
    }
    Ok(target)
}

type Cached = (Weak<OpenVault>, Arc<[VaultKey]>);

/// The broker's SSH keys, read once for each revision of the open vault.
#[derive(Default)]
pub struct SshKeys {
    keys: Mutex<Option<Cached>>,
    agent_endpoint: RwLock<Option<PathBuf>>,
}

impl SshKeys {
    /// Where the agent listens, for the answers that name it.
    pub fn set_agent_endpoint(&self, endpoint: Option<PathBuf>) {
        *self.agent_endpoint.write() = endpoint;
    }

    pub fn agent_capabilities(&self) -> Value {
        ssh_agent::capabilities(self.agent_endpoint.read().as_deref().map(Path::as_os_str))
    }

    pub fn clear(&self) {
        *self.keys.lock() = None;
    }

    pub fn keys(&self, broker: &Broker) -> Outcome<Arc<[VaultKey]>> {
        let Some(open) = broker.vault() else { return Ok(Arc::default()) };
        if let Some((read, keys)) = &*self.keys.lock()
            && read.as_ptr() == Arc::as_ptr(&open)
        {
            return Ok(keys.clone());
        }
        let vault = &open.vault;
        let pool = binary_pool(vault)?;
        // A deleted entry stays in the recycle bin; KeePassXC offers no key from there either.
        let entries = live_entries(vault).into_iter().filter(|entry| is_ssh_key(vault, *entry));
        let found: Arc<[VaultKey]> =
            entries.filter_map(|entry| VaultKey::read(vault, entry, &pool)).take(MAX_KEYS).collect();
        let mut keys = self.keys.lock();
        // A lock or a save during the read replaced the vault: keep nothing.
        if broker.vault().is_some_and(|current| Arc::ptr_eq(&current, &open)) {
            *keys = Some((Arc::downgrade(&open), found.clone()));
        }
        Ok(found)
    }

    /// Use the offered keys, each public key once.
    fn with_offered<T>(&self, broker: &Broker, select: impl FnOnce(&[&VaultKey]) -> T) -> Outcome<T> {
        let keys = self.keys(broker)?;
        let mut seen = HashSet::new();
        let offered: Vec<&VaultKey> =
            keys.iter().filter(|key| key.offered() && seen.insert(key.blob.as_slice())).collect();
        Ok(select(&offered))
    }

    /// What an SSH client sees: each public key in its wire form, and its title.
    pub fn identities(&self, broker: &Broker) -> Outcome<Vec<(Vec<u8>, String)>> {
        let name = |key: &&VaultKey| {
            let title = if key.title.is_empty() { fingerprint(&key.blob) } else { key.title.clone() };
            (key.blob.clone(), title)
        };
        self.with_offered(broker, |keys| keys.iter().map(name).collect())
    }

    /// Sign with the offered key that has this public key. `None` when there is none.
    pub fn sign(&self, broker: &Broker, blob: &[u8], data: &[u8], flags: u32) -> Outcome<Option<Vec<u8>>> {
        self.with_offered(broker, |keys| {
            let key = keys.iter().find(|key| key.blob == blob)?;
            key.private.as_ref()?.sign(data, flags)
        })
    }

    pub fn list(&self, broker: &Broker, request: &Object) -> Value {
        if !has_keys(request, &["action"], &[]) {
            return refused_answer("ssh-list takes no arguments");
        }
        let Ok(keys) = self.keys(broker) else { return refused_answer("SSH key list failed") };
        let mut answer = json!({"ok": true, "keys": keys.iter().map(VaultKey::describe).collect::<Vec<_>>()});
        if let (Value::Object(answer), Value::Object(agent)) = (&mut answer, self.agent_capabilities()) {
            answer.extend(agent);
        }
        answer
    }

    /// Create an entry with a new key and answer only its public key and fingerprint. KeePassXC shows and uses
    /// the key too. The key file has no encryption of its own inside the encrypted vault.
    pub fn generate(&self, broker: &Broker, request: &Object) -> Value {
        self.create(broker, request).unwrap_or_else(|error| error.answer(NOT_CONFIRMED))
    }

    fn create(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        const KEYS: [&str; 5] = ["action", "ssh_key_protocol", "title", "group", "key_type"];
        if !has_keys(request, &KEYS, &["username"]) || !is_protocol(request, "ssh_key_protocol", SSH_PROTOCOL)
        {
            return refuse("ssh-generate takes title, group, key_type, optional username and protocol 1");
        }
        let title = plain_text(request.get("title"), MAX_TITLE_BYTES)
            .filter(|title| !title.is_empty() && text::strip(title) == *title)
            .ok_or(Failure::from("invalid title"))?;
        let group = plain_text(request.get("group"), 4096);
        let username =
            plain_text(Some(request.get("username").unwrap_or(&json!(""))), 4096).map(str::to_owned);
        let (Some(group), Some(username)) = (group, username) else {
            return refuse("invalid group or username");
        };
        let kind = request.get("key_type").and_then(Value::as_str).and_then(KeyType::find);
        let kind = kind.ok_or(Failure::from("key_type must be ed25519, ecdsa-p256, rsa-4096"))?;
        broker.writes.require_available(broker)?;
        if self.keys(broker)?.len() >= MAX_KEYS {
            return refuse("the vault already has 64 SSH-key entries, the most akdbx reads");
        }
        let open = broker.vault().ok_or(Failure::Other)?;
        destination(&open.vault, group, title)?;
        let (private, file) = generate_key(kind).ok_or(Failure::Other)?;
        let (blob, line) = (private.blob(), private.public_line());
        drop(private);
        let attachment = kind.attachment();
        let created = Cell::new(None);
        broker.commit(
            |candidate| {
                let group = destination(candidate, group, title)?;
                let values = Fields::from_iter([
                    ("title".to_owned(), title.to_owned()),
                    ("username".to_owned(), username),
                    ("url".to_owned(), String::new()),
                ]);
                let entry = append_entry(candidate, group, &values, "", None);
                let number = append_binary_with(candidate, file.as_bytes(), true)?;
                entry.add_attachment(candidate, number, attachment);
                let number = append_binary_with(candidate, &settings_file(attachment), false)?;
                entry.add_attachment(candidate, number, SETTINGS_NAME);
                created.set(entry.uuid(candidate));
                Ok(())
            },
            |candidate| {
                let entries = active_entries(candidate);
                let mut saved = entries.into_iter().filter(|entry| entry.uuid(candidate) == created.get());
                let (Some(entry), None) = (saved.next(), saved.next()) else {
                    return refuse(VERIFICATION_FAILED);
                };
                match VaultKey::read(candidate, entry, &versions::binary_pool(candidate)?) {
                    Some(key) if key.offered() && key.blob == blob => Ok(()),
                    _ => refuse(VERIFICATION_FAILED),
                }
            },
        )?;
        broker.writes.invalidate_revision(broker, None);
        Ok(json!({"ok": true, "state": "saved", "title": title, "group": group, "attachment": attachment,
                  "type": line.split(' ').next(), "fingerprint": fingerprint(&blob), "public_key": line}))
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests;
