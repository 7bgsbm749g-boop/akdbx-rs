//! Phone verification texts: receive SMS codes and fill them without showing them.
//!
//! A *source* is one phone number that forwards its texts to the broker: the user's own phone (an iOS
//! Shortcuts automation, `shortcut`), a virtual number (`twilio`), or any other service that can POST
//! (`webhook`). Each source has its own 256-bit webhook token. The broker keeps only the SHA-256 of a token, in
//! one private state file; the token itself appears only in the private setup page or is typed straight into a
//! pinned field.
//!
//! An incoming text is reduced at once to a masked preview (plain words only: no digits, no links, "[code]"
//! where the chosen code stands) and one verification code. A text without one unambiguous code is dropped and
//! never kept. Codes live only in memory, for [`MESSAGE_TTL`] seconds, and each can be filled once. No command
//! returns a code, a token or a message body.

mod inbox;
mod reader;
mod requests;
mod state;
#[cfg(test)]
mod tests;
mod words;

pub use inbox::{LockedInbox, Message, Received, Setup, SmsError, SmsInbox, Source, Wait};
pub use reader::{Reading, clean_sender, extract, mask, read};
pub use requests::{
    COMMANDS, FILL_START_TIMEOUT, Fault, PinError, PinnedField, PinnedWindow, SmsBroker, dispatch,
};
pub use state::StateError;

pub const PROTOCOL: i64 = 1;
pub const KINDS: [&str; 3] = ["shortcut", "twilio", "webhook"];
/// Seconds that a code stays in memory.
pub const MESSAGE_TTL: f64 = 600.0;
/// One hour: setting up the iPhone automation takes a while.
pub const SETUP_TTL: f64 = 3600.0;
pub const MAX_MESSAGES: usize = 32;
pub const MAX_SOURCES: usize = 16;
pub const MAX_WAIT: u32 = 300;
pub const MAX_WAITERS: usize = 4;
/// Per source: more texts than this in one minute are refused (HTTP 429).
pub const RATE_LIMIT: usize = 20;
/// In characters, as the two limits after it.
pub const MAX_TEXT: usize = 2048;
pub const MAX_SENDER: usize = 64;
pub const MAX_PREVIEW: usize = 160;
/// 32 rows must fit one 64 KiB answer, and JSON escapes a character outside the BMP as 12 bytes: preview and
/// sender are also bounded in encoded bytes.
pub const PREVIEW_BYTES: usize = 960;
pub const SENDER_BYTES: usize = 320;
pub const ROUTE_IN: &str = "/sms/in/";
pub const ROUTE_SETUP: &str = "/sms/setup";
pub const ROUTE_SETUP_WAIT: &str = "/sms/setup/wait";
/// The words of the iPhone setup page's Shortcuts automations, case-folded.
pub const FILTER_WORDS: [&str; 2] = ["code", "otp"];
/// A text with both words that arrives again from the same iPhone source within this time is the second
/// automation's copy (both run on one phone at once).
pub const DUPLICATE_WINDOW: f64 = 15.0;
/// Why the last text was kept or dropped; never text content.
pub const RESULTS: [&str; 5] = ["code", "empty", "no-code-word", "no-code", "several-codes"];
/// Scoped waits also distinguish a rejected Shortcut request from an accepted text.
pub const REQUEST_RESULTS: [&str; 10] = [
    "code",
    "empty",
    "no-code-word",
    "no-code",
    "several-codes",
    "none-observed",
    "missing-text",
    "invalid-request",
    "too-long",
    "limited",
];

/// A source name: 1 to 32 lowercase letters, digits or hyphens, and no hyphen first.
pub fn is_name(name: &str) -> bool {
    let known = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=32).contains(&name.len()) && name.bytes().all(|b| known(b) || b == b'-') && !name.starts_with('-')
}

/// A webhook or setup page token.
pub fn is_token(token: &str) -> bool {
    token.len() == 43 && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn is_message_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(is_hex)
}

fn is_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(is_hex)
}

fn is_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

pub fn webhook_url(origin: &str, token: &str) -> zeroize::Zeroizing<String> {
    zeroize::Zeroizing::new(format!("{}{ROUTE_IN}{token}", origin.trim_end_matches('/')))
}
