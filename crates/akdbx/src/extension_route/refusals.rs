//! Why the extension route refused.

use super::versions;
use crate::browser_slots::{PinError, SlotError};
use crate::target_error::TargetError;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

pub const NO_EXTENSION: &str = "extension route unavailable: no paired akdbx browser extension is connected";
pub const STALE: &str = "extension route unavailable: the browser runs an older akdbx extension service worker than the extension \
     files on disk (stale build); restart the browser, or reload akdbx on chrome://extensions, then pair it again";

/// The advice for a browser whose extension has other contents than this broker's.
pub fn mismatch(loaded: &str) -> SlotError {
    SlotError(format!(
        "extension route unavailable: the browser runs akdbx extension {loaded}, another build than this broker's \
         {}; rebuild the folder the browser loads with this akdbx (`akdbx extension build --output FOLDER`), or \
         restart the broker if akdbx was updated; then reload akdbx on chrome://extensions and pair it again. A \
         signed Firefox add-on: install the signed XPI from the release of this broker's akdbx version",
        versions::built_version()
    ))
}

/// Why the extension route refused. Callers answer with fixed texts that hold no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtensionError {
    Refused,
    /// A passkey pin names the check that failed. The code consists of known words.
    Reason(&'static str),
    /// A check before any entry was read refused; the code is one of `reasons::REASONS`.
    Page(&'static str),
    /// The browser runs another build. The message names the fix.
    Build(SlotError),
    /// The operation failed in a way that is no refusal.
    Failed,
}

pub type Result<T> = std::result::Result<T, ExtensionError>;

pub(crate) const REFUSED: ExtensionError = ExtensionError::Refused;

pub(crate) fn require(holds: bool) -> Result<()> {
    if holds { Ok(()) } else { Err(REFUSED) }
}

impl fmt::Display for ExtensionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExtensionError::Refused => f.write_str("extension request refused"),
            ExtensionError::Reason(reason) | ExtensionError::Page(reason) => f.write_str(reason),
            ExtensionError::Build(error) => error.fmt(f),
            ExtensionError::Failed => f.write_str("extension request failed"),
        }
    }
}

impl std::error::Error for ExtensionError {}

impl From<ExtensionError> for PinError {
    fn from(error: ExtensionError) -> Self {
        match error {
            ExtensionError::Build(error) => PinError::Slot(error),
            ExtensionError::Page(reason) => PinError::Target(TargetError::named(Some(reason))),
            _ => PinError::Target(TargetError::Unavailable),
        }
    }
}

const PLACES: [&str; 3] = ["no-access", "frame-gone", "error-page"];
const EXCEPTIONS: [&str; 6] = [
    "exception-typeerror",
    "exception-referenceerror",
    "exception-rangeerror",
    "exception-syntaxerror",
    "exception-domexception",
    "exception-error",
];

/// The exact codes that the extension can send for a refused passkey pin. Any other value counts as `reply`.
pub static EXTENSION_REASONS: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
    let plain = [
        "tab-url",
        "document",
        "busy",
        "spec",
        "install",
        "relay-inject",
        "relay-result",
        "page-inject",
        "page-result",
        "page-no-webauthn",
        "page-locked",
        "op",
        "untrusted",
    ];
    let mut codes: BTreeSet<String> =
        plain.iter().chain(&PLACES).chain(&EXCEPTIONS).map(|code| (*code).to_owned()).collect();
    for part in ["relay", "page"] {
        codes.extend(PLACES.iter().map(|place| format!("{part}-{place}")));
    }
    // An exception names its step, or the call around the pin.
    for step in ["tab", "document", "trust", "arm", "call"] {
        codes.extend(PLACES.iter().chain(&EXCEPTIONS).map(|code| format!("{step}-{code}")));
    }
    codes
});

pub fn extension_reason(reason: &str) -> Option<&'static str> {
    EXTENSION_REASONS.get(reason).map(String::as_str)
}
