//! What the route needs from the other parts of the broker.

use crate::json::{Object, Value};
use akdbx_kdbx::{Entry, Vault};
use std::any::Any;
use zeroize::Zeroizing;

/// A texted code that left the inbox. Its own message can go back when the code never reached a field.
pub struct HeldText {
    pub code: Zeroizing<String>,
    pub message: Box<dyn Any + Send>,
}

/// The records, texts and links that the popup and the pairing use. Without an implementation a part is absent.
pub trait Services: Send + Sync {
    /// The user's approved processor origins in this vault.
    fn approved_processors(&self, _vault: &Vault) -> Vec<String> {
        Vec::new()
    }

    /// The `title`, `brand` and `last_four` of a card that can be used at this time.
    fn card_label(&self, _vault: &Vault, _entry: Entry, _now: f64) -> Option<Object> {
        None
    }

    /// One detail of a card in the asked format. `None` when the card does not have it.
    fn card_value(
        &self,
        _vault: &Vault,
        _entry: Entry,
        _field: &str,
        _format: Option<&str>,
        _now: f64,
    ) -> Option<Zeroizing<String>> {
        None
    }

    fn identity_value(&self, _vault: &Vault, _entry: Entry, _field: &str) -> Option<Zeroizing<String>> {
        None
    }

    /// The unexpired texts, newest first: `id`, `source`, `sender`, `preview`, `code_length` and `age_seconds`.
    fn texts(&self) -> Vec<Value> {
        Vec::new()
    }

    /// Take a text from the inbox for its only use.
    fn take_text(&self, _id: &str) -> Option<HeldText> {
        None
    }

    fn restore_text(&self, _text: HeldText) {}

    /// The private address that unlocks the vault.
    fn unlock_url(&self) -> Option<String> {
        None
    }

    /// The unlock link used all its attempts. Then no unlock or pairing link is offered.
    fn unlock_blocked(&self) -> bool {
        false
    }

    /// Wake the waits for the pairing of a browser.
    fn publish_paired(&self, _code: &str, _browser: &str) {}
}

pub struct NoServices;

impl Services for NoServices {}
