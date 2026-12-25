//! Encrypted-only saves: no plain text on disk, and no content in an error.

use crate::hardware_key::HardwareKeyError;
use crate::unlock_keys::UnlockKeys;
use crate::versions::{self, PreservationError};
use akdbx_kdbx::Vault;
use std::borrow::Cow;
use std::fmt;
use std::io;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{FileIdentity, Snapshot, StoreState, VaultStore, WriteLock, read_merge_receipt, write_file};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{FileIdentity, Snapshot, StoreState, VaultStore};

/// What could start now with the vault on disk.
#[derive(Clone, Copy, Default, Debug)]
pub struct Ready {
    pub merge: bool,
    pub save: bool,
}

#[derive(Debug)]
pub enum SaveError {
    /// A refusal with a fixed message that a caller may show.
    Refused(Cow<'static, str>),
    /// Any other failure. Its details stay out of answers.
    Io(io::Error),
    Format(akdbx_kdbx::Error),
}

impl SaveError {
    pub fn refused(message: &'static str) -> Self {
        SaveError::Refused(Cow::Borrowed(message))
    }

    /// The message for the caller, or `None` for a failure that gets a generic answer.
    pub fn public(&self) -> Option<&str> {
        match self {
            SaveError::Refused(message) => Some(message),
            _ => None,
        }
    }
}

impl fmt::Display for SaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.public().unwrap_or("vault storage failed"))
    }
}

impl std::error::Error for SaveError {}

impl From<io::Error> for SaveError {
    fn from(error: io::Error) -> Self {
        SaveError::Io(error)
    }
}

#[cfg(unix)]
impl From<rustix::io::Errno> for SaveError {
    fn from(error: rustix::io::Errno) -> Self {
        SaveError::Io(error.into())
    }
}

impl From<PreservationError> for SaveError {
    fn from(error: PreservationError) -> Self {
        if error.expected() {
            SaveError::Refused(error.0)
        } else {
            SaveError::Format(akdbx_kdbx::Error::Malformed)
        }
    }
}

/// Why a vault did not open. Only `Credentials` says that the password or key was wrong.
#[derive(Debug)]
pub enum OpenError {
    Credentials,
    /// The vault's hardware-key challenge is not the one that the page showed.
    ChallengeChanged,
    HardwareKey(HardwareKeyError),
    /// A damaged XML key file.
    KeyFile,
    Save(SaveError),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::Credentials => f.write_str("invalid credentials"),
            OpenError::ChallengeChanged => f.write_str("the vault has another hardware key challenge"),
            OpenError::HardwareKey(error) => error.fmt(f),
            OpenError::KeyFile => f.write_str("the key file is damaged"),
            OpenError::Save(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<HardwareKeyError> for OpenError {
    fn from(error: HardwareKeyError) -> Self {
        OpenError::HardwareKey(error)
    }
}

impl From<akdbx_kdbx::Error> for OpenError {
    fn from(error: akdbx_kdbx::Error) -> Self {
        match error {
            akdbx_kdbx::Error::Credentials => OpenError::Credentials,
            akdbx_kdbx::Error::ProtectedFields => OpenError::Save(SaveError::refused(
                "protected record fields could not be verified; merge refused",
            )),
            error => OpenError::Save(SaveError::Format(error)),
        }
    }
}

impl<T: Into<SaveError>> From<T> for OpenError {
    fn from(error: T) -> Self {
        OpenError::Save(error.into())
    }
}

pub fn open_encrypted(
    encrypted: &[u8],
    password: Option<&str>,
    material: Option<&[u8]>,
) -> Result<Vault, OpenError> {
    Ok(Vault::open(encrypted, password, material)?)
}

/// [`open_encrypted`], without the key derivation when `keys` has its result.
fn open_unlocked(
    encrypted: &[u8],
    password: Option<&str>,
    material: Option<&[u8]>,
    keys: Option<&UnlockKeys>,
) -> Result<Vault, OpenError> {
    match keys.and_then(|keys| keys.derived.as_ref()) {
        Some(derived) => Ok(Vault::open_derived(encrypted, password, material, derived)?),
        None => open_encrypted(encrypted, password, material),
    }
}

fn requires_minor_1(vault: &Vault) -> bool {
    let doc = vault.doc();
    let filled = |node| doc.text(node).is_some_and(|text| !text.is_empty());
    doc.descendants(doc.root()).into_iter().any(|node| {
        let parent = doc.parent(node);
        let parent_tag = parent.map_or("", |parent| doc.tag(parent));
        let above = parent.and_then(|parent| doc.parent(parent)).map_or("", |node| doc.tag(node));
        match doc.tag(node) {
            "Tags" => parent_tag == "Group" && filled(node),
            "QualityCheck" => {
                let is_false = |text: &str| {
                    text.chars()
                        .map(|c| if "FALSE".contains(c) { c.to_ascii_lowercase() } else { c })
                        .eq("false".chars())
                };
                parent_tag == "Entry" && doc.text(node).is_some_and(is_false)
            }
            "Name" => parent_tag == "Icon" && above == "CustomIcons" && filled(node),
            "LastModificationTime" => {
                (parent_tag, above) == ("Icon", "CustomIcons")
                    || (parent_tag, above) == ("Item", "CustomData")
            }
            "PreviousParentGroup" => {
                matches!(parent_tag, "Entry" | "Group")
                    && !matches!(doc.text(node).unwrap_or("").trim(), "" | "AAAAAAAAAAAAAAAAAAAAAA==")
            }
            _ => false,
        }
    })
}

/// Encrypt a candidate in the format that its elements need.
pub fn serialize_encrypted(vault: &mut Vault) -> Result<Vec<u8>, SaveError> {
    prepare_format(vault)?;
    vault.save().map_err(SaveError::Format)
}

/// [`serialize_encrypted`], and the vault read back from the new bytes, which proves them. `current` is the encrypted
/// file that the vault comes from.
pub fn serialize_verified(vault: &mut Vault, current: &[u8]) -> Result<(Vec<u8>, Vault), SaveError> {
    prepare_format(vault)?;
    vault.save_and_open(current).map_err(|error| match OpenError::from(error) {
        OpenError::Save(error) => error,
        _ => SaveError::Format(akdbx_kdbx::Error::Credentials),
    })
}

/// Give the vault the format that its elements need.
fn prepare_format(vault: &mut Vault) -> Result<(), SaveError> {
    let (major, minor) = vault.version();
    let requires_41 = requires_minor_1(vault);
    if major >= 4 {
        if requires_41 {
            vault.set_minor_version(minor.max(1));
        }
        return Ok(());
    }
    let doc = vault.doc();
    let custom_data = doc.descendants(doc.root()).into_iter().any(|node| {
        doc.tag(node) == "CustomData"
            && doc.child(node, "Item").is_some()
            && doc.parent(node).is_some_and(|parent| matches!(doc.tag(parent), "Entry" | "Group"))
    });
    if requires_41 || custom_data {
        return Err(SaveError::refused("metadata requires KDBX 4; target not replaced"));
    }
    compact_binaries(vault)
}

/// Number the attachments of a KDBX 3 vault from 0 in order, for programs that index them by position.
fn compact_binaries(vault: &mut Vault) -> Result<(), SaveError> {
    let broken = || SaveError::Format(akdbx_kdbx::Error::Malformed);
    let table = versions::legacy_binary_table(vault).ok_or_else(broken)?;
    let container = vault.meta("Binaries");
    let doc = vault.doc_mut();
    let order: Vec<_> =
        container.map(|node| doc.children_named(node, "Binary").collect()).unwrap_or_default();
    if table.keys().copied().eq(0..table.len()) && table.values().eq(order.iter()) {
        return Ok(());
    }
    let numbers: std::collections::HashMap<usize, usize> =
        table.keys().enumerate().map(|(new, old)| (*old, new)).collect();
    for value in doc.descendants(doc.root()) {
        let is_reference = doc.tag(value) == "Value"
            && doc.parent(value).is_some_and(|node| {
                doc.tag(node) == "Binary" && doc.parent(node).is_some_and(|entry| doc.tag(entry) == "Entry")
            });
        if is_reference {
            let old: usize =
                doc.attribute(value, "Ref").and_then(|old| old.parse().ok()).ok_or_else(broken)?;
            let new = numbers.get(&old).ok_or_else(broken)?;
            doc.set_attribute(value, "Ref", &new.to_string());
        }
    }
    for (old, node) in &table {
        doc.set_attribute(*node, "ID", &numbers[old].to_string());
        doc.append(container.expect("a table comes from a container"), *node);
    }
    Ok(())
}
