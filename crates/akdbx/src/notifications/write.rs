//! One-shot results of every private save page, keyed by write handle.
//!
//! A private save page waits for the user: a chosen password, an authenticator key or private import,
//! identity details, a card, or the approval of a cross-site URL (a decline is `cancelled`). An agent
//! registers a webhook for the page's write handle and ends its turn. When the page reaches a result, the
//! broker posts one `akdbx.write-result` event.
//!
//! It works as the card-save notification does, for every kind of page: the event never has a value, entry
//! metadata, write handle or page URL. A generated password has no page, so nobody can wait for it.

use super::card::{SaveKind, SaveNotifications};
use crate::json::{Value, json};

pub use super::card::RESULTS;

pub const PROTOCOL: i64 = 1;
/// The kinds of writes whose private page a subscription can follow.
pub const KINDS: [&str; 7] = ["password", "totp", "identity", "card", "url", "processor", "app"];
pub const COMMANDS: [&str; 3] = ["subscribe-write", "write-subscription-status", "unsubscribe-write"];

pub fn capabilities() -> Value {
    json!({"write_notifications_supported": true, "write_notifications_protocol": PROTOCOL,
           "write_notifications_until_result": true, "write_notification_kinds": KINDS})
}

pub struct Write;

impl SaveKind for Write {
    const LABEL: &'static str = "write";
    const EVENT: &'static str = "akdbx.write-result";
    const PROTOCOL_ERROR: &'static str = "write notification protocol 1 and exact write handle required";
    const INVALID_STATE: &'static str = "invalid write notification state";
}

pub type WriteNotifications = SaveNotifications<Write>;
