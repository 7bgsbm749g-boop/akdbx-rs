//! The keys of one connection to the extension, and the values that they seal.
//!
//! The broker's key for this connection and the extension's key agree a secret, from which each direction gets a key
//! of its own: a value that the broker sealed never passes as a captured one. The native host between them relays
//! ciphertext only. Each sealed text is bound to its context, such as one pin.

use super::MAX_CAPTURE_SEALED;
use super::versions::{CAPTURE, version_parts};
use crate::json::{Object, SecretObject, Value, json};
use crate::quick_unlock::{b64u, unb64u};
use crate::random;
use crate::relay::new_key;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use p256::PublicKey;
use p256::elliptic_curve::sec1::ToSec1Point;
use sha2::Sha256;
use zeroize::Zeroizing;

/// From the broker to the extension.
pub const HKDF_INFO: &[u8] = b"akdbx-extension-v1";
/// From the extension to the broker.
pub const CAPTURE_INFO: &[u8] = b"akdbx-extension-capture-v1";
/// An uncompressed P-256 point.
pub const POINT: usize = 65;
/// The same point in Base64url.
const POINT_TEXT: usize = 87;

/// The extension's public key from its text: an uncompressed P-256 point.
pub fn public_key(text: &str) -> Option<(PublicKey, [u8; POINT])> {
    if text.len() != POINT_TEXT {
        return None;
    }
    let raw: [u8; POINT] = unb64u(text, POINT)?.try_into().ok()?;
    if raw[0] != 4 {
        return None;
    }
    Some((PublicKey::from_sec1_bytes(&raw).ok()?, raw))
}

pub struct ChannelKeys {
    seal: Aes256Gcm,
    capture: Aes256Gcm,
    /// The broker's public key for this connection.
    pub broker_public_key: [u8; POINT],
}

fn derive(shared: &[u8], info: &[u8], bound: &[u8], extension: &[u8], broker: &[u8]) -> Aes256Gcm {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(&[0; 32]), shared)
        .expand_multi_info(&[info, bound, extension, broker], key.as_mut())
        .expect("32 bytes are a valid length");
    Aes256Gcm::new_from_slice(key.as_ref()).expect("a key of 32 bytes")
}

impl ChannelKeys {
    /// From the version that reads secrets on, the keys also bind the version that the extension reported. A host
    /// that reports another version makes every sealed message fail.
    pub fn agree(public_key: &PublicKey, raw: &[u8; POINT], version: Option<&str>) -> Self {
        Self::with_key(&new_key(), public_key, raw, version)
    }

    pub fn with_key(
        own: &p256::SecretKey,
        public_key: &PublicKey,
        raw: &[u8; POINT],
        version: Option<&str>,
    ) -> Self {
        let point = own.public_key().to_sec1_point(false);
        let broker_public_key: [u8; POINT] =
            point.as_bytes().try_into().expect("an uncompressed point has 65 bytes");
        let shared = p256::ecdh::diffie_hellman(own.to_nonzero_scalar(), public_key.as_affine());
        let bound = version
            .filter(|version| version_parts(version) >= Some(CAPTURE))
            .map_or(String::new(), |version| format!("/{version}"));
        let key = |info| derive(shared.raw_secret_bytes(), info, bound.as_bytes(), raw, &broker_public_key);
        ChannelKeys { seal: key(HKDF_INFO), capture: key(CAPTURE_INFO), broker_public_key }
    }

    /// Encrypt values and the facts that they are for. Only the paired extension can open them.
    pub fn seal(&self, values: SecretObject, facts: &Value, context: &str) -> Value {
        let text = SecretObject::new().object("values", values).value("facts", facts).finish();
        let nonce: [u8; 12] = random::bytes();
        let payload = Payload { msg: text.as_bytes(), aad: context.as_bytes() };
        let sealed = self.seal.encrypt(&Nonce::from(nonce), payload).expect("a message below the limit");
        json!({"iv": b64u(&nonce), "data": b64u(&sealed)})
    }

    /// Decrypt a text that the paired extension sealed for this context. `None` when it does not verify.
    pub fn open(&self, sealed: Option<&Value>, context: &str) -> Option<Object> {
        let sealed = sealed?.as_object().filter(|sealed| sealed.len() == 2)?;
        let part = |key: &str| {
            let text = sealed.get(key)?.as_str().filter(|text| text.len() <= MAX_CAPTURE_SEALED)?;
            unb64u(text, MAX_CAPTURE_SEALED)
        };
        let nonce: [u8; 12] = part("iv")?.try_into().ok()?;
        let data = part("data")?;
        let payload = Payload { msg: &data, aad: context.as_bytes() };
        let text = Zeroizing::new(self.capture.decrypt(&Nonce::from(nonce), payload).ok()?);
        match serde_json::from_slice(&text) {
            Ok(Value::Object(payload)) => Some(payload),
            _ => None,
        }
    }
}
