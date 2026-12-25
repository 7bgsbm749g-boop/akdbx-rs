//! Quick unlock with a security key or passkey: a touch instead of the master password.
//!
//! Any FIDO2 security key, or a phone or laptop passkey, works when the browser supports the WebAuthn PRF
//! extension. After a normal unlock, the user sets a key up on the private page: the browser creates a
//! credential for this page's address (the relying party ID) and asks the key for its PRF secret for a random
//! salt. The broker then encrypts the open vault's unlock keys (the master password, the key material and the
//! result of the vault's key derivation) with a key derived from that secret, and keeps only the ciphertext,
//! the credential ID and the salt.
//!
//! A later unlock page asks the key for a signed assertion over a one-time challenge from the broker,
//! together with the same secret. The broker checks the signature with the public key saved at setup, and the
//! exact page origin, the relying party and user presence in it, so a touch on another page (even one on the
//! same host name, such as another localhost port) unlocks nothing. Then it decrypts the keys and opens the
//! vault as usual. The vault file never changes, so other KeePass apps still open it with the password. The
//! secret travels like the password: inside the page's HTTPS request, never stored.
//!
//! A bad assertion is a failed attempt of the unlock link. A valid assertion with a secret that does not
//! decrypt the setup (a browser that computes PRF wrongly) and a setup whose keys no longer open the vault
//! cost no attempt.
//!
//! The records sit in the broker's private state folder, next to the unlock-link block, with the same file
//! checks, and belong to one vault file. The user can also hide the setup offer for good, when a key that
//! replaces the master password does not fit their threat model.

pub(crate) mod public_key;
#[cfg(test)]
mod tests;
mod vault_id;

pub use public_key::PublicKey;
pub use vault_id::vault_id;

use crate::clock::Clock;
use crate::json::{self, Object, Value, json};
use crate::notifications::UnlockNotifications;
use crate::random;
use crate::site_url::{InvalidUrl, UrlParts};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use akdbx_kdbx::Vault;
use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use hkdf::Hkdf;
use indexmap::IndexMap;
use parking_lot::{Mutex, MutexGuard};
use sha2::{Digest, Sha256};
use std::any::Any;
use std::sync::Arc;
use std::time::Duration;
use std::{fmt, io};
use zeroize::{Zeroize, Zeroizing};

const INFO: &[u8] = b"akdbx quick unlock v1";
pub const SALT_BYTES: usize = 32;
pub const PRF_BYTES: usize = 32;
/// For one vault at one address.
pub const MAX_RECORDS: usize = 8;
/// For the whole broker.
pub const MAX_STORED: usize = 64;
/// The state reader takes at most 512 KiB; a setup never makes the file larger than this.
pub const MAX_FILE: usize = 480 * 1024;
/// The WebAuthn limit.
pub const MAX_CREDENTIAL_ID: usize = 1023;
const CHALLENGE_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;
const MAX_PENDING: usize = 64;
/// How long a change waits for another broker that changes the same file. A change takes a few milliseconds.
const HOLD_WAIT: Duration = Duration::from_secs(1);
/// How long a page's setup token or challenge lives, in seconds.
pub const PAGE_LIFETIME: f64 = 600.0;
/// COSE algorithms the page asks for: ES256, EdDSA, RS256.
pub const ALGORITHMS: [i64; 3] = [-7, -8, -257];

/// A fixed, secret-free reason; never a failed attempt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum QuickUnlockError {
    NoSetup,
    PageExpired,
    Damaged,
    /// The saved keys no longer open the vault.
    Stale,
    /// This vault has its most setups at this address.
    Full,
    /// The broker has its most setups, or no room in their file.
    BrokerFull,
    /// The key signed, but its secret does not decrypt the setup.
    Mismatch,
}

impl fmt::Display for QuickUnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QuickUnlockError::NoSetup => f.write_str(
                "this security key is not set up for this vault here; unlock with the password, then set it up",
            ),
            QuickUnlockError::PageExpired => f.write_str("this page expired; reload it and try again"),
            QuickUnlockError::Damaged => {
                f.write_str("the security key setup is damaged; set it up again")
            }
            QuickUnlockError::Stale => f.write_str(
                "the security key setup no longer opens the vault: its password or keys changed (for a vault \
                 with a hardware key, also when another app saved it with a new challenge). Unlock with the \
                 password, then set the key up again",
            ),
            QuickUnlockError::Full => write!(
                f,
                "{MAX_RECORDS} security keys are already set up for this vault here; remove them first"
            ),
            QuickUnlockError::BrokerFull => {
                write!(f, "this broker keeps {MAX_STORED} security key setups, its limit; remove them first")
            }
            QuickUnlockError::Mismatch => f.write_str(
                "the security key answered, but gave a different secret than at setup: another browser computed \
                 it differently, or the key asked for its PIN at one time and not the other (for example, a PIN \
                 set after setup). Unlock with the password, then set the key up again",
            ),
        }
    }
}

impl std::error::Error for QuickUnlockError {}

/// Why a signed answer was not accepted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VerifyError {
    /// The answer is not valid for this page: a failed attempt.
    BadAssertion,
    /// No failed attempt.
    Refused(QuickUnlockError),
    /// An address in the answer cannot be read: a malformed form.
    Malformed,
}

impl From<InvalidUrl> for VerifyError {
    fn from(_: InvalidUrl) -> Self {
        VerifyError::Malformed
    }
}

/// Why a setup was not saved.
#[derive(Debug)]
pub enum EnrollError {
    /// The page's answer is not valid.
    Invalid,
    /// `Full` or `BrokerFull`.
    Full(QuickUnlockError),
    /// The saved setups cannot be read or saved.
    Io(io::Error),
}

const URL_BASE64: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

pub fn b64u(data: &[u8]) -> String {
    URL_BASE64.encode(data)
}

/// Between 1 and `limit` bytes of URL-safe Base64 without padding.
pub fn unb64u(text: &str, limit: usize) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() > 4 * limit / 3 + 4 {
        return None;
    }
    let mut data = URL_BASE64.decode(text).ok()?;
    if (1..=limit).contains(&data.len()) {
        return Some(data);
    }
    data.zeroize();
    None
}

/// A lock that ends with this value.
pub type Held = Box<dyn Any>;

/// Where the setups and the choice about their offer are kept.
pub trait SetupStore: Send + Sync {
    /// Whether there is a private folder for setups.
    fn available(&self) -> bool;
    /// Every saved record, damaged ones too. The error is a file that cannot be read or trusted.
    fn load(&self) -> io::Result<Vec<Value>>;
    fn save(&self, records: &[Value]) -> io::Result<()>;
    /// Keep the changes of other brokers that share the file away until the answer is dropped. The error is also a
    /// broker that keeps this one away for longer than `wait`.
    fn hold(&self, wait: Duration) -> io::Result<Held>;
    fn load_offer_hidden(&self) -> io::Result<bool>;
    fn save_offer_hidden(&self, hidden: bool) -> io::Result<()>;
}

impl SetupStore for UnlockNotifications {
    fn available(&self) -> bool {
        self.quick_unlock_available()
    }

    fn load(&self) -> io::Result<Vec<Value>> {
        self.load_quick_unlock().map_err(|error| io::Error::other(error.to_string()))
    }

    fn save(&self, records: &[Value]) -> io::Result<()> {
        self.save_quick_unlock(records)
    }

    fn hold(&self, wait: Duration) -> io::Result<Held> {
        Ok(Box::new(self.hold_quick_unlock(wait)?))
    }

    fn load_offer_hidden(&self) -> io::Result<bool> {
        self.load_key_setup_hidden().map_err(|error| io::Error::other(error.to_string()))
    }

    fn save_offer_hidden(&self, hidden: bool) -> io::Result<()> {
        self.save_key_setup_hidden(hidden)
    }
}

/// The non-secret facts that the unlock page gives the browser.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Credential {
    pub id: String,
    pub salt: String,
}

/// A new credential from the page.
pub struct NewSetup<'a> {
    pub credential: &'a [u8],
    pub prf: &'a [u8],
    pub salt: &'a [u8],
    /// SubjectPublicKeyInfo, DER.
    pub public_key: &'a [u8],
    pub alg: i64,
}

/// A signed answer from the page.
pub struct Assertion<'a> {
    pub credential: &'a [u8],
    pub client_data: &'a [u8],
    pub authenticator_data: &'a [u8],
    pub signature: &'a [u8],
}

/// The keys that open the vault. They have no `Debug`: all are secrets.
#[derive(Default)]
pub struct SavedKeys {
    pub password: Option<Zeroizing<String>>,
    pub material: Option<Zeroizing<Vec<u8>>>,
    /// The result of the vault's key derivation. It saves time and is no key of its own: a setup without it, or with
    /// one for another version of the file, still opens the vault.
    pub derived: Option<Zeroizing<Vec<u8>>>,
}

impl SavedKeys {
    pub fn of(vault: &Vault) -> Self {
        SavedKeys {
            password: vault.password().map(|password| Zeroizing::new(password.to_owned())),
            material: vault.keyfile().map(|material| Zeroizing::new(material.to_vec())),
            derived: vault.derived_key(),
        }
    }
}

/// A setup token of a page that just unlocked.
struct Setup {
    rp_id: String,
    salt: [u8; SALT_BYTES],
    expiry: f64,
}

struct Challenge {
    rp_id: String,
    expiry: f64,
    action: String,
}

/// The security-key setups of one broker and vault.
pub struct QuickUnlock {
    store: Arc<dyn SetupStore>,
    vault: String,
    clock: Clock,
    setups: Mutex<IndexMap<String, Setup>>,
    challenges: Mutex<IndexMap<String, Challenge>>,
    /// Held from the read to the write of a change.
    changes: Mutex<()>,
}

/// A text field of a record that `valid` accepted.
fn text<'a>(record: &'a Value, name: &str) -> &'a str {
    record.get(name).and_then(Value::as_str).unwrap_or_default()
}

fn algorithm(record: &Value) -> Option<i64> {
    let alg = record.get("alg")?.as_f64()?;
    ALGORITHMS.into_iter().find(|known| *known as f64 == alg)
}

fn valid(record: &Value) -> bool {
    const TEXTS: [&str; 7] = ["rp_id", "vault", "credential", "salt", "nonce", "ciphertext", "public_key"];
    record.get("v").and_then(Value::as_f64) == Some(2.0)
        && algorithm(record).is_some()
        && TEXTS.iter().all(|name| record.get(name).is_some_and(Value::is_string))
}

/// The cipher of one setup. The host name of a page is always ASCII.
fn cipher(prf: &[u8], salt: &[u8], rp_id: &str, credential: &[u8]) -> Option<Aes256Gcm> {
    if !rp_id.is_ascii() {
        return None;
    }
    let mut key = Zeroizing::new([0; 32]);
    let info = [INFO, b"\0", rp_id.as_bytes(), b"\0", credential];
    Hkdf::<Sha256>::new(Some(salt), prf).expand_multi_info(&info, key.as_mut()).ok()?;
    Aes256Gcm::new_from_slice(key.as_ref()).ok()
}

/// The text that a setup encrypts, in one buffer that is wiped.
fn sealed_text(keys: &SavedKeys) -> Zeroizing<String> {
    let encoded = |data: &Option<Zeroizing<Vec<u8>>>| {
        data.as_ref().filter(|data| !data.is_empty()).map(|data| Zeroizing::new(b64u(data)))
    };
    let (material, derived) = (encoded(&keys.material), encoded(&keys.derived));
    let password = keys.password.as_ref().map(|password| password.as_str());
    let length = |text: &Option<Zeroizing<String>>| text.as_ref().map_or(0, |text| text.len());
    // A byte takes at most six in an escape, so the buffer never grows. The names and marks take less than 64 bytes, and
    // the writer of an escape asks for up to 64 more than it uses.
    let size = 128 + 6 * password.map_or(0, str::len) + length(&material) + length(&derived);
    let mut output = Zeroizing::new(String::with_capacity(size));
    let mut field = |name: &str, value: Option<&str>| {
        output.push_str(name);
        match value {
            Some(value) => json::string(value, true, &mut output),
            None => output.push_str("null"),
        }
    };
    field("{\"password\": ", password);
    field(", \"material\": ", material.as_ref().map(|text| text.as_str()));
    if let Some(derived) = &derived {
        field(", \"derived\": ", Some(derived));
    }
    output.push('}');
    output
}

fn saved_keys(plain: &[u8]) -> Option<SavedKeys> {
    let mut data: Value = serde_json::from_slice(plain).ok()?;
    let mut field = |name| match data.get_mut(name).map(Value::take) {
        Some(Value::String(text)) => Some(Some(Zeroizing::new(text))),
        None | Some(Value::Null) => Some(None),
        Some(_) => None,
    };
    let password = field("password")?;
    let mut bytes = |name| match field(name)?.filter(|text| !text.is_empty()) {
        Some(text) => Some(Some(Zeroizing::new(unb64u(&text, 1 << 21)?))),
        None => Some(None),
    };
    // The vault opens without the result of the key derivation, so a damaged one is as good as none.
    let (material, derived) = (bytes("material")?, bytes("derived").unwrap_or_default());
    Some(SavedKeys { password, material, derived })
}

/// The parts of a page address that must agree. The default port and no port are the same.
pub fn page_origin(url: &str) -> Result<(String, String, Option<u16>), InvalidUrl> {
    let parts = UrlParts::parse(url)?;
    let default = match parts.scheme.as_str() {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    };
    let port = parts.port()?.filter(|port| *port != 0).or(default);
    let host = parts.hostname().unwrap_or_default().to_lowercase();
    Ok((parts.scheme, host, port))
}

/// Add one item for a page, without the expired and the oldest ones above the limit.
fn remember<T>(items: &Mutex<IndexMap<String, T>>, key: String, item: T, live: impl Fn(&T) -> bool) {
    let mut items = items.lock();
    items.retain(|_, item| live(item));
    items.insert(key, item);
    while items.len() > MAX_PENDING {
        items.shift_remove_index(0);
    }
}

fn unreadable(_: io::Error) -> io::Error {
    io::Error::other("the saved security key setups could not be read")
}

impl QuickUnlock {
    /// `vault` is the `vault_id` of the open vault file, and `clock` the wall clock.
    pub fn new(store: Arc<dyn SetupStore>, vault: String, clock: Clock) -> Self {
        let (setups, challenges) = (Mutex::default(), Mutex::default());
        QuickUnlock { store, vault, clock, setups, challenges, changes: Mutex::default() }
    }

    pub fn vault(&self) -> &str {
        &self.vault
    }

    /// True when this broker has a private state folder to keep setups in.
    pub fn available(&self) -> bool {
        self.store.available()
    }

    /// True when the user hid the setup offer on the page after an unlock. A saved choice that cannot be read
    /// counts as hidden: the unlock page then offers the setup once, and the box there saves the choice again.
    pub fn offer_hidden(&self) -> bool {
        self.store.load_offer_hidden().unwrap_or(true)
    }

    /// Save the user's choice for the pages after later unlocks.
    pub fn hide_offer(&self, hidden: bool) -> io::Result<()> {
        self.store.save_offer_hidden(hidden)
    }

    /// Every saved record that is not damaged; none when the file cannot be read.
    fn all(&self) -> Vec<Value> {
        let mut records = self.store.load().unwrap_or_default();
        records.retain(valid);
        records
    }

    /// Keep all other changes away while this one reads and writes the file. A change that the user asked for goes on
    /// without the lock of the file when the system does not give it.
    fn hold(&self) -> (MutexGuard<'_, ()>, io::Result<Held>) {
        (self.changes.lock(), self.store.hold(HOLD_WAIT))
    }

    /// Every saved record, before a change. A write would drop a damaged setup, so it is an error here.
    fn all_for_change(&self) -> io::Result<Vec<Value>> {
        let records = self.store.load().map_err(unreadable)?;
        if records.iter().all(valid) {
            Ok(records)
        } else {
            Err(io::Error::other("a saved security key setup is damaged"))
        }
    }

    fn is_mine(&self, record: &Value, rp_id: &str) -> bool {
        text(record, "rp_id") == rp_id && text(record, "vault") == self.vault
    }

    fn mine(&self, rp_id: &str) -> Vec<Value> {
        let mut records = self.all();
        records.retain(|record| self.is_mine(record, rp_id));
        records
    }

    fn record(&self, rp_id: &str, credential: &[u8]) -> Result<Value, QuickUnlockError> {
        let name = b64u(credential);
        let mut records = self.mine(rp_id).into_iter();
        records.find(|record| text(record, "credential") == name).ok_or(QuickUnlockError::NoSetup)
    }

    pub fn credentials(&self, rp_id: &str) -> Vec<Credential> {
        let owned = |record: &Value, name| text(record, name).to_owned();
        let records = self.mine(rp_id);
        records.iter().map(|r| Credential { id: owned(r, "credential"), salt: owned(r, "salt") }).collect()
    }

    /// Credential IDs and setup times, for the private management page only.
    pub fn registrations(&self, rp_id: &str) -> Vec<(String, Option<i64>)> {
        let records = self.mine(rp_id);
        let time = |record: &Value| record.get("created").and_then(Value::as_i64);
        records.iter().map(|record| (text(record, "credential").to_owned(), time(record))).collect()
    }

    pub fn count(&self, rp_id: &str) -> usize {
        self.mine(rp_id).len()
    }

    /// True when this vault at this address has its most setups.
    pub fn full(&self, rp_id: &str) -> bool {
        self.count(rp_id) >= MAX_RECORDS
    }

    /// All setups of this broker, for every vault and address, damaged ones too.
    pub fn stored(&self) -> usize {
        self.store.load().map_or(0, |records| records.len())
    }

    /// True when a readable setup file holds a damaged setup: only removing all of them changes it.
    pub fn damaged(&self) -> bool {
        self.store.load().is_ok_and(|records| !records.iter().all(valid))
    }

    /// A one-time token and a fresh salt for one setup, given only to the page that just unlocked.
    pub fn new_setup(&self, rp_id: &str, lifetime: f64) -> (String, [u8; SALT_BYTES]) {
        let (token, salt) = (random::url_safe(32), random::bytes());
        let now = self.clock.now();
        let setup = Setup { rp_id: rp_id.to_owned(), salt, expiry: now + lifetime };
        remember(&self.setups, token.clone(), setup, |setup| setup.expiry > now);
        (token, salt)
    }

    /// A lock ends every setup token, so a page from before it changes nothing after a later unlock.
    pub fn end_setups(&self) {
        self.setups.lock().clear();
    }

    /// Whether this setup token is live now.
    pub fn issued(&self, token: &str) -> bool {
        let now = self.clock.now();
        self.setups.lock().get(token).is_some_and(|setup| setup.expiry > now)
    }

    /// The salt of a valid setup token for this address; the token works once.
    pub fn take_setup(&self, token: &str, rp_id: &str) -> Option<[u8; SALT_BYTES]> {
        let setup = self.setups.lock().shift_remove(token)?;
        (setup.rp_id == rp_id && setup.expiry > self.clock.now()).then_some(setup.salt)
    }

    /// Bind a one-time challenge to the page's route and request token.
    pub fn new_challenge(&self, rp_id: &str, lifetime: f64, action: &str) -> [u8; CHALLENGE_BYTES] {
        let challenge = random::bytes();
        let now = self.clock.now();
        let item = Challenge { rp_id: rp_id.to_owned(), expiry: now + lifetime, action: action.to_owned() };
        remember(&self.challenges, b64u(&challenge), item, |item| item.expiry > now);
        challenge
    }

    /// After an unlock, older pages are old: their challenges end.
    pub fn end_challenges(&self) {
        self.challenges.lock().clear();
    }

    /// The text that the cipher binds a setup to.
    fn bound(&self, rp_id: &str, credential: &[u8]) -> String {
        json::spaced_sorted(&json!({"rp_id": rp_id, "vault": self.vault, "credential": b64u(credential)}))
    }

    /// Encrypt the open vault's unlock keys for this credential and save them.
    pub fn enroll(&self, rp_id: &str, setup: &NewSetup<'_>, keys: &SavedKeys) -> Result<(), EnrollError> {
        let NewSetup { credential, prf, salt, public_key, alg } = *setup;
        if prf.len() != PRF_BYTES || !(1..=MAX_CREDENTIAL_ID).contains(&credential.len()) {
            return Err(EnrollError::Invalid);
        }
        PublicKey::parse(public_key, alg).ok_or(EnrollError::Invalid)?;
        if keys.password.is_none() && keys.material.is_none() {
            return Err(EnrollError::Invalid);
        }
        let name = b64u(credential);
        let _held = self.hold();
        let mut records = self.all_for_change().map_err(EnrollError::Io)?;
        records.retain(|record| !(self.is_mine(record, rp_id) && text(record, "credential") == name));
        if records.iter().filter(|record| self.is_mine(record, rp_id)).count() >= MAX_RECORDS {
            return Err(EnrollError::Full(QuickUnlockError::Full));
        }
        if records.len() >= MAX_STORED {
            return Err(EnrollError::Full(QuickUnlockError::BrokerFull));
        }
        let (nonce, ciphertext) =
            self.seal(rp_id, credential, prf, salt, keys).ok_or(EnrollError::Invalid)?;
        records.push(json!({
            "v": 2, "rp_id": rp_id, "vault": self.vault, "credential": name, "salt": b64u(salt),
            "nonce": nonce, "ciphertext": ciphertext, "public_key": b64u(public_key),
            "alg": alg, "created": self.clock.now() as i64
        }));
        self.save(records)
    }

    /// Encrypt the unlock keys for a credential: the nonce and the ciphertext.
    fn seal(
        &self,
        rp_id: &str,
        credential: &[u8],
        prf: &[u8],
        salt: &[u8],
        keys: &SavedKeys,
    ) -> Option<(String, String)> {
        let secret = sealed_text(keys);
        let nonce: [u8; NONCE_BYTES] = random::bytes();
        let bound = self.bound(rp_id, credential);
        let payload = Payload { msg: secret.as_bytes(), aad: bound.as_bytes() };
        let ciphertext = cipher(prf, salt, rp_id, credential)?.encrypt(&Nonce::from(nonce), payload).ok()?;
        Some((b64u(&nonce), b64u(&ciphertext)))
    }

    fn save(&self, records: Vec<Value>) -> Result<(), EnrollError> {
        let file = Object::from_iter([("records".to_owned(), Value::Array(records))]);
        if json::spaced(&Value::Object(file.clone())).len() > MAX_FILE {
            return Err(EnrollError::Full(QuickUnlockError::BrokerFull));
        }
        let records = file.get("records").and_then(Value::as_array).map(Vec::as_slice);
        self.store.save(records.unwrap_or_default()).map_err(EnrollError::Io)
    }

    /// Save the keys of the vault that this setup just opened, for the same credential and secret. The result of the key
    /// derivation is another one after a program saved the file with a new seed, and an old setup has none. Nobody asked
    /// for this change, so it does not wait for another one: the next unlock can do it.
    pub fn renew(
        &self,
        rp_id: &str,
        credential: &[u8],
        prf: &[u8],
        keys: &SavedKeys,
    ) -> Result<(), EnrollError> {
        let name = b64u(credential);
        let _change =
            self.changes.try_lock().ok_or_else(|| EnrollError::Io(io::ErrorKind::WouldBlock.into()))?;
        let _held = self.store.hold(Duration::ZERO).map_err(EnrollError::Io)?;
        let mut records = self.all_for_change().map_err(EnrollError::Io)?;
        let mut mine = records.iter_mut().filter(|record| self.is_mine(record, rp_id));
        let record = mine.find(|record| text(record, "credential") == name).ok_or(EnrollError::Invalid)?;
        let salt = unb64u(text(record, "salt"), SALT_BYTES).ok_or(EnrollError::Invalid)?;
        let sealed = self.seal(rp_id, credential, prf, &salt, keys).ok_or(EnrollError::Invalid)?;
        (record["nonce"], record["ciphertext"]) = (sealed.0.into(), sealed.1.into());
        self.save(records)
    }

    /// Check the key's signed answer for this page.
    pub fn verify(
        &self,
        rp_id: &str,
        origin: &str,
        answer: &Assertion<'_>,
        action: &str,
    ) -> Result<(), VerifyError> {
        const EXPIRED: VerifyError = VerifyError::Refused(QuickUnlockError::PageExpired);
        const DAMAGED: VerifyError = VerifyError::Refused(QuickUnlockError::Damaged);
        let record = self.record(rp_id, answer.credential).map_err(VerifyError::Refused)?;
        let data: Value =
            serde_json::from_slice(answer.client_data).map_err(|_| VerifyError::BadAssertion)?;
        let data = data.as_object().ok_or(EXPIRED)?;
        let challenge = data.get("challenge").ok_or(VerifyError::BadAssertion)?;
        // The challenge works once, also when the rest of the answer is wrong.
        let item = challenge.as_str().and_then(|name| self.challenges.lock().shift_remove(name));
        let now = self.clock.now();
        if !item.is_some_and(|item| item.rp_id == rp_id && item.expiry > now && item.action == action) {
            return Err(EXPIRED);
        }
        let field = |name: &str| data.get(name).and_then(Value::as_str);
        if field("type") != Some("webauthn.get") {
            return Err(VerifyError::BadAssertion);
        }
        let signed = field("origin").ok_or(VerifyError::BadAssertion)?;
        let known = rp_id.is_ascii().then(|| Sha256::digest(rp_id)).ok_or(VerifyError::Malformed);
        if page_origin(signed)? != page_origin(origin)?
            || data.get("crossOrigin") == Some(&Value::Bool(true))
            || answer.authenticator_data.len() < 37
            || answer.authenticator_data[..32] != known?[..]
            // The user touched the key.
            || answer.authenticator_data[32] & 0x01 == 0
        {
            return Err(VerifyError::BadAssertion);
        }
        let key = unb64u(text(&record, "public_key"), 4096)
            .and_then(|der| PublicKey::parse(&der, algorithm(&record)?))
            .ok_or(DAMAGED)?;
        let mut message = answer.authenticator_data.to_vec();
        message.extend_from_slice(&Sha256::digest(answer.client_data));
        if key.verify(&message, answer.signature) { Ok(()) } else { Err(VerifyError::BadAssertion) }
    }

    /// The saved keys for this credential's secret, after `verify`.
    pub fn open(&self, rp_id: &str, credential: &[u8], prf: &[u8]) -> Result<SavedKeys, QuickUnlockError> {
        let record = self.record(rp_id, credential)?;
        if prf.len() != PRF_BYTES {
            return Err(QuickUnlockError::Mismatch);
        }
        let field = |name, limit| unb64u(text(&record, name), limit).ok_or(QuickUnlockError::Damaged);
        let salt = field("salt", SALT_BYTES)?;
        let cipher = cipher(prf, &salt, rp_id, credential).ok_or(QuickUnlockError::Damaged)?;
        let nonce = field("nonce", NONCE_BYTES)?;
        let ciphertext = field("ciphertext", 1 << 20)?;
        if nonce.len() < 8 {
            return Err(QuickUnlockError::Damaged);
        }
        // Every setup has a nonce of 12 bytes: a shorter one is not the nonce of its ciphertext.
        let nonce = <[u8; NONCE_BYTES]>::try_from(nonce).map_err(|_| QuickUnlockError::Mismatch)?;
        let bound = self.bound(rp_id, credential);
        let payload = Payload { msg: &ciphertext, aad: bound.as_bytes() };
        let plain = cipher.decrypt(&Nonce::from(nonce), payload).map_err(|_| QuickUnlockError::Mismatch)?;
        saved_keys(&Zeroizing::new(plain)).ok_or(QuickUnlockError::Damaged)
    }

    /// Remove this address's setups for this vault, or one credential's. The answer is how many were removed.
    pub fn forget(&self, rp_id: &str, credential: Option<&[u8]>) -> io::Result<usize> {
        let _held = self.hold();
        let mut records = self.all_for_change()?;
        let before = records.len();
        let name = credential.map(b64u);
        records.retain(|record| {
            !self.is_mine(record, rp_id)
                || name.as_ref().is_some_and(|name| text(record, "credential") != name.as_str())
        });
        if records.len() != before {
            self.store.save(&records)?;
        }
        Ok(before - records.len())
    }

    /// Remove every setup of this broker, for all vaults and addresses and damaged ones too. The answer is how
    /// many were removed.
    pub fn forget_all(&self) -> io::Result<usize> {
        let _held = self.hold();
        let records = self.store.load().map_err(unreadable)?;
        if !records.is_empty() {
            self.store.save(&[])?;
        }
        Ok(records.len())
    }
}
