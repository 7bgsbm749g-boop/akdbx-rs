//! A passkey in an entry, as KeePassXC saves it.
//!
//! The user name and the relying party are plain fields; the credential ID, the private key and the user handle are
//! protected ones; the two backup flags are `1`. The credential ID and the user handle are Base64url texts, and the
//! private key is an unencrypted PKCS#8 PEM. The entry gets the tag `Passkey`. StrongBox writes two other names,
//! which KeePassXC reads first when they are there, and so does this module.

use super::credential::{Assertion, NewCredential};
use super::encoding::is_base64url;
use super::options::CreateOptions;
use super::{PasskeyError, Result};
use crate::entries::PASSKEY_PENDING;
use crate::json::{SecretObject, Value, json};
use akdbx_kdbx::{Entry, Vault};
use zeroize::Zeroizing;

pub(super) const USERNAME: &str = "KPEX_PASSKEY_USERNAME";
pub(super) const CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
pub(super) const PRIVATE_KEY: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
pub(super) const RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";
pub(super) const USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
pub(super) const FLAG_BE: &str = "KPEX_PASSKEY_FLAG_BE";
pub(super) const FLAG_BS: &str = "KPEX_PASSKEY_FLAG_BS";
/// The names of StrongBox, which are only read.
pub(super) const GENERATED_USER_ID: &str = "KPEX_PASSKEY_GENERATED_USER_ID";
const KPXC_USERNAME: &str = "KPXC_PASSKEY_USERNAME";
const TAG: &str = "Passkey";

/// Every field that a passkey can have.
const FIELDS: [&str; 9] = [
    USERNAME,
    CREDENTIAL_ID,
    PRIVATE_KEY,
    RELYING_PARTY,
    USER_HANDLE,
    FLAG_BE,
    FLAG_BS,
    GENERATED_USER_ID,
    KPXC_USERNAME,
];

fn is_protected(key: &str) -> bool {
    [CREDENTIAL_ID, PRIVATE_KEY, USER_HANDLE].contains(&key)
}

/// The passkey of an entry.
pub struct Stored {
    pub credential_id: String,
    pub private_key_pem: Zeroizing<String>,
    pub rp_id: String,
    pub user_handle: String,
    pub username: String,
    pub backup_eligible: bool,
    pub backed_up: bool,
}

/// The passkey that the entry has in KeePassXC's form.
pub fn stored(vault: &Vault, entry: Entry) -> Option<Stored> {
    let field = |key: &str| entry.field(vault, key).filter(|value| !value.is_empty());
    let text = |value: Option<&str>| value.unwrap_or_default().to_owned();
    let flag = |key: &str| entry.field(vault, key).is_none_or(|value| ["1", "true", "True"].contains(&value));
    Some(Stored {
        credential_id: field(GENERATED_USER_ID).or(field(CREDENTIAL_ID))?.to_owned(),
        private_key_pem: Zeroizing::new(field(PRIVATE_KEY)?.to_owned()),
        rp_id: field(RELYING_PARTY)?.to_owned(),
        user_handle: text(field(USER_HANDLE)),
        username: text(field(KPXC_USERNAME).or(field(USERNAME))),
        backup_eligible: flag(FLAG_BE),
        backed_up: flag(FLAG_BS),
    })
}

impl Stored {
    pub fn sign(&self, origin: &str, challenge: &[u8]) -> Result<Value> {
        self.sign_hash(origin, challenge, None)
    }

    /// Sign for a caller that made the client data itself, as an app on a phone does.
    pub fn sign_hash(&self, origin: &str, challenge: &[u8], client_hash: Option<[u8; 32]>) -> Result<Value> {
        let handle = &self.user_handle;
        let assertion = Assertion {
            rp_id: &self.rp_id,
            origin,
            challenge,
            credential_id: &self.credential_id,
            private_key_pem: &self.private_key_pem,
            user_handle: if is_base64url(handle) { handle } else { "" },
            backup_eligible: self.backup_eligible,
            backed_up: self.backed_up,
            client_hash,
        };
        assertion.sign()
    }
}

pub fn configured(vault: &Vault, entry: Entry) -> bool {
    crate::entries::has_passkey(vault, entry)
}

/// A new passkey of this entry waits until the site accepted it.
pub fn pending(vault: &Vault, entry: Entry) -> bool {
    entry.has_field(vault, PASSKEY_PENDING)
}

/// Whether the entry has any part of a passkey that a new one would replace.
pub(crate) fn has_parts(vault: &Vault, entry: Entry) -> bool {
    configured(vault, entry)
        || [CREDENTIAL_ID, PRIVATE_KEY, GENERATED_USER_ID].iter().any(|key| entry.has_field(vault, key))
}

/// Whether both entries have the same passkey fields with the same protection.
pub(super) fn same_fields(left: (&Vault, Entry), right: (&Vault, Entry)) -> bool {
    FIELDS.iter().all(|key| {
        let read = |(vault, entry): (&'_ Vault, Entry)| {
            (entry.has_field(vault, key), entry.is_protected(vault, key))
        };
        read(left) == read(right) && left.1.field(left.0, key) == right.1.field(right.0, key)
    })
}

/// The passkey fields to write.
pub(crate) struct NewPasskey {
    pub credential_id: String,
    pub private_key_pem: Zeroizing<String>,
    pub rp_id: String,
    pub username: String,
    pub user_handle: String,
    pub backed_up: bool,
}

impl NewPasskey {
    pub fn new(credential: NewCredential, options: &CreateOptions, backed_up: bool) -> (Self, Value) {
        let passkey = NewPasskey {
            credential_id: credential.credential_id,
            private_key_pem: credential.private_key_pem,
            rp_id: options.rp_id.clone(),
            username: options.username.clone(),
            user_handle: options.user_handle.clone(),
            backed_up,
        };
        (passkey, credential.response)
    }

    fn fields(&self) -> [(&'static str, &str); 7] {
        [
            (USERNAME, &self.username),
            (CREDENTIAL_ID, &self.credential_id),
            (PRIVATE_KEY, &self.private_key_pem),
            (RELYING_PARTY, &self.rp_id),
            (USER_HANDLE, &self.user_handle),
            (FLAG_BE, "1"),
            (FLAG_BS, if self.backed_up { "1" } else { "0" }),
        ]
    }

    pub fn write(&self, vault: &mut Vault, entry: Entry) {
        // The names of StrongBox would hide the new passkey.
        for key in [GENERATED_USER_ID, KPXC_USERNAME] {
            entry.remove_field(vault, key);
        }
        for (key, value) in self.fields() {
            entry.set_field(vault, key, value, Some(is_protected(key)));
        }
        let mut tags = entry.tags(vault);
        if !tags.iter().any(|tag| tag == TAG) {
            tags.push(TAG.to_owned());
            entry.set_child(vault, "Tags", &tags.join(";"));
        }
    }

    pub fn is_saved(&self, vault: &Vault, entry: Entry) -> bool {
        self.fields().into_iter().all(|(key, value)| {
            entry.has_field(vault, key)
                && entry.field(vault, key).unwrap_or_default() == value
                && entry.is_protected(vault, key) == is_protected(key)
        }) && ![GENERATED_USER_ID, KPXC_USERNAME].iter().any(|key| entry.has_field(vault, key))
            && entry.tags(vault).iter().any(|tag| tag == TAG)
    }

    /// The text of the protected field that holds a passkey until the site accepted it.
    pub fn pending_text(&self) -> Zeroizing<String> {
        SecretObject::new()
            .value("v", &json!(1))
            .text("credential_id", &self.credential_id)
            .text("private_key_pem", &self.private_key_pem)
            .text("rp_id", &self.rp_id)
            .text("username", &self.username)
            .text("user_handle", &self.user_handle)
            .finish()
    }

    /// The pending passkey of an entry. `None` when it is missing, unprotected or malformed.
    pub fn from_pending(vault: &Vault, entry: Entry) -> Option<Self> {
        if !entry.is_protected(vault, PASSKEY_PENDING) {
            return None;
        }
        let Ok(Value::Object(mut record)) = serde_json::from_str(entry.field(vault, PASSKEY_PENDING)?) else {
            return None;
        };
        // Taken first, so that a malformed record does not leave the key in memory.
        let mut take = |key: &str| match record.remove(key) {
            Some(Value::String(text)) => Some(text),
            _ => None,
        };
        let private_key_pem = Zeroizing::new(take("private_key_pem")?);
        let passkey = NewPasskey {
            credential_id: take("credential_id")?,
            private_key_pem,
            rp_id: take("rp_id")?,
            username: take("username")?,
            user_handle: take("user_handle")?,
            backed_up: true,
        };
        (record.len() == 1 && record.get("v")?.as_f64() == Some(1.0)).then_some(passkey)
    }
}

impl From<crate::failure::Failure> for PasskeyError {
    /// Only fixed texts reach a receipt.
    fn from(error: crate::failure::Failure) -> Self {
        match error {
            crate::failure::Failure::Refused(text) => super::Refusal::new(text).into(),
            _ => PasskeyError::Failed,
        }
    }
}
