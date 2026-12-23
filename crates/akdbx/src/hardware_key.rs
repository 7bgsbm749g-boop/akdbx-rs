//! Hardware key challenge-response over the operating system's own libraries.

use std::fmt;
use zeroize::Zeroizing;

/// A fixed, secret-free reason why no response came.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HardwareKeyError(pub &'static str);

impl fmt::Display for HardwareKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for HardwareKeyError {}

pub const NO_KEY: HardwareKeyError = HardwareKeyError("no hardware key found");

/// The answers of each key slot. `complete` is false when time ended before every slot was asked.
#[derive(Default)]
pub struct Responses {
    pub found: Vec<Zeroizing<Vec<u8>>>,
    pub complete: bool,
}

/// Ask every key on this computer.
pub fn responses(_challenge: &[u8]) -> Result<Responses, HardwareKeyError> {
    Err(NO_KEY)
}
