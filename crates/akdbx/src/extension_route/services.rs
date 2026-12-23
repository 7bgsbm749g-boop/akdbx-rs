//! What the route needs from the other parts of the broker.

use crate::json::Value;
use akdbx_kdbx::Vault;
use std::any::Any;
use zeroize::Zeroizing;

/// A texted code that left the inbox. Its own message can go back when the code never reached a field.
pub struct HeldText {
    pub code: Zeroizing<String>,
    pub message: Box<dyn Any + Send>,
}

/// The processors and texts that the popup uses. Without an implementation a part is absent.
pub trait Services: Send + Sync {
    /// The user's approved processor origins in this vault.
    fn approved_processors(&self, _vault: &Vault) -> Vec<String> {
        Vec::new()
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
}

pub struct NoServices;

impl Services for NoServices {}
