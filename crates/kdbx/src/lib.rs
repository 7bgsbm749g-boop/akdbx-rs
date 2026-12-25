//! KDBX 3.1 and 4.x: the encrypted file, its XML tree and the entries in it.
//!
//! The crate writes no file. It turns encrypted bytes into a [`Vault`] and back, and each save gets
//! fresh encryption keys.

mod argon2;
mod codec;
mod gzip;
pub mod keyfile;
pub mod time;
mod vault;
pub mod xml;

pub use codec::{Cipher, EncryptionPolicy, Error, Kdf, header_challenge};
pub use gzip::{gunzip, gzip};
pub use vault::{Entry, Group, NewEntry, RESERVED, Vault};
pub use xml::{Document, NodeId};

use base64::Engine;
use base64::alphabet;
use base64::engine::general_purpose::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

/// Standard Base64 with padding.
pub fn encode64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Strict Base64: no other character, and the right padding. Unused bits in the last character do
/// not matter.
pub fn decode64(text: &str) -> Option<Vec<u8>> {
    const ENGINE: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
    );
    ENGINE.decode(text).ok()
}

/// Base64 as other KeePass programs may write it: characters outside the alphabet are ignored.
pub fn decode64_lenient(text: &str) -> Option<Vec<u8>> {
    if let Some(data) = decode64(text) {
        return Some(data);
    }
    let kept: String =
        text.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')).collect();
    decode64(&kept)
}
