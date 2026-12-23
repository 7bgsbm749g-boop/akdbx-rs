//! Passkeys and security keys for two-factor sign-in, answered by the broker through the browser extension.
//!
//! The broker is a WebAuthn authenticator for the user's own accounts. A credential is in the vault in the form of
//! KeePassXC, so other KeePass programs can use it too. The private key never leaves the broker: an agent sees fixed
//! receipts, and the browser sees what a security key gives a website.
//!
//! Nothing here signs without an approval. This module has the agent's way, a pin for one request; the click of a
//! person in the extension's window is in `passkey_window`, which uses the same checks, encodings and storage.
//!
//! A pin binds one document of a tab, its exact HTTPS origin, one entry, the mode and, for a sign-in, the relying
//! party of the entry. The extension then answers the first request of that document within 60 seconds. It seals the
//! page's request to the broker. The broker makes the client data itself, from the origin that the browser reports.
//!
//! A registration saves the new credential as the entry's *pending* passkey. `commit-passkey` moves it into the
//! fields of KeePassXC after the agent saw that the website accepted it.
//!
//! New credentials use ES256, which every relying party accepts. A sign-in also works with an Ed25519 or RSA key that
//! another program created.

mod credential;
mod encoding;
mod manager;
mod options;
mod reasons;
mod record;
#[cfg(test)]
pub(crate) mod tests;

pub use credential::{AAGUID, Assertion, ES256, NewCredential, Registration};
pub use encoding::rp_id_valid;
pub use manager::{PasskeyManager, on_origin, page_options};
pub(crate) use manager::{change_entry, not_verified};
pub use options::{Attachment, CreateOptions, GetOptions};
pub use reasons::describe;
pub(crate) use record::{NewPasskey, has_parts};
pub use record::{Stored, configured, pending, stored};

pub(crate) use credential::credential_bytes;

use crate::extension_route::versions::{self, Version};
use crate::json::{Value, json};
use std::borrow::Cow;
use std::fmt;

pub const PROTOCOL: i64 = 1;
pub const DELIVERY: &str = "extension-webauthn-v1";
/// The seconds that a pin waits for the page's request.
pub const PIN_TTL: f64 = 60.0;
/// The seconds that the extension has to arm a document. A busy page can be slow.
const ARM_TIMEOUT: f64 = 20.0;
/// The first extension that wraps `navigator.credentials` for a passkey pin.
pub const EXTENSION_VERSION: Version = (0, 22, 0);
/// The first extension whose credentials have writable methods, as the browser's own. Some sites assign them.
pub const PAGE_METHODS_VERSION: Version = (0, 25, 2);
/// The most seconds that `passkey-result` waits.
pub const MAX_RESULT_WAIT: i64 = 60;
const RESULT_TTL: f64 = 600.0;
const MAX_RESULTS: usize = 32;
/// The most characters of a page's request.
pub(crate) const MAX_REQUEST: usize = 32 * 1024;

pub const OLD_BROKER: &str = "broker lacks passkey protocol 1 (passkey_protocol); update the broker";

/// A page request that gets no credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The fixed text for the agent.
    pub reason: Cow<'static, str>,
    /// The name of the exception that the page sees.
    pub name: &'static str,
}

impl Refusal {
    pub(crate) fn new(reason: impl Into<Cow<'static, str>>) -> Self {
        Refusal { reason: reason.into(), name: "NotAllowedError" }
    }

    pub(crate) const fn with_name(reason: &'static str, name: &'static str) -> Self {
        Refusal { reason: Cow::Borrowed(reason), name }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeyError {
    Refused(Refusal),
    /// Anything else. Its details stay out of answers.
    Failed,
}

impl From<Refusal> for PasskeyError {
    fn from(refusal: Refusal) -> Self {
        PasskeyError::Refused(refusal)
    }
}

impl fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PasskeyError::Refused(refusal) => f.write_str(&refusal.reason),
            PasskeyError::Failed => f.write_str("passkey operation failed"),
        }
    }
}

impl std::error::Error for PasskeyError {}

pub type Result<T> = std::result::Result<T, PasskeyError>;

pub fn capabilities() -> Value {
    json!({
        "passkey_protocol": PROTOCOL, "passkey_routes": ["extension"], "passkey_delivery": DELIVERY,
        "passkey_algorithms": ["ES256"], "extension_passkey_min_version": versions::text(EXTENSION_VERSION),
        "extension_passkey_page_methods_min_version": versions::text(PAGE_METHODS_VERSION),
    })
}
