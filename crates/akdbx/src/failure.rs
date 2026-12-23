//! Why an operation on the vault did not work, with only the text that a caller may see.

use crate::json::{Value, refused};
use crate::persistence::SaveError;
use crate::site_url::InvalidUrl;
use crate::totp::TotpError;
use crate::versions::PreservationError;
use std::borrow::Cow;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// A refusal with a fixed message, never with a secret.
    Refused(Cow<'static, str>),
    /// A value that cannot be used. The operation has its own message for it.
    Invalid,
    /// Anything else. Its details stay out of answers.
    Other,
}

impl Failure {
    /// Give the failures without a text of their own this message.
    pub fn or(self, message: &'static str) -> Failure {
        match self {
            Failure::Refused(_) => self,
            _ => Failure::from(message),
        }
    }

    pub fn text(&self, other: &'static str) -> String {
        match self {
            Failure::Refused(message) => message.clone().into_owned(),
            _ => other.to_owned(),
        }
    }

    pub fn answer(&self, other: &'static str) -> Value {
        refused(self.text(other))
    }
}

impl From<&'static str> for Failure {
    fn from(message: &'static str) -> Self {
        Failure::Refused(Cow::Borrowed(message))
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Failure::Refused(Cow::Owned(message))
    }
}

impl From<SaveError> for Failure {
    fn from(error: SaveError) -> Self {
        match error {
            SaveError::Refused(message) => Failure::Refused(message),
            _ => Failure::Other,
        }
    }
}

impl From<PreservationError> for Failure {
    fn from(error: PreservationError) -> Self {
        Failure::Refused(error.0)
    }
}

impl From<InvalidUrl> for Failure {
    fn from(error: InvalidUrl) -> Self {
        match error {
            InvalidUrl::Refused => Failure::from("invalid site URL"),
            InvalidUrl::Unreadable => Failure::Invalid,
        }
    }
}

impl From<TotpError> for Failure {
    fn from(error: TotpError) -> Self {
        Failure::from(error.0)
    }
}

pub type Outcome<T> = Result<T, Failure>;

/// Stop with a fixed message.
pub fn refuse<T>(message: impl Into<Failure>) -> Outcome<T> {
    Err(message.into())
}
