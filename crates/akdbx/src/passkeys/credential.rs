//! What a security key gives a website: a new credential, or a signature with a stored one.

use super::encoding::{Cbor, client_data_json};
use super::{PasskeyError, Result};
use crate::json::{Value, json};
use crate::quick_unlock::public_key::SHA256_PREFIX;
use crate::quick_unlock::{b64u, unb64u};
use crate::random;
use crate::relay::{key_to_pem, new_key};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::pkcs8::DecodePrivateKey as _;
use ed25519_dalek::{Signer, SigningKey as EdKey};
use p256::SecretKey;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::EncodePublicKey;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey as _;
use rsa::rand_core::{self, CryptoRng, RngCore};
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use sha2::{Digest, Sha256};
use uuid::{Uuid, uuid};
use zeroize::Zeroizing;

/// The provider ID in new credentials. The Android provider writes the same value. With the attestation `none` it
/// makes no claim of a certified device.
pub const AAGUID: Uuid = uuid!("dc7e23c2-babe-49f3-a060-9b92e818e504");
pub const ES256: i64 = -7;

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;
const HAS_CREDENTIAL: u8 = 0x40;
/// Always zero. Other KeePass programs never count, and a counter that rose here would make their next sign-in look
/// like that of a copied key.
const COUNTER: [u8; 4] = [0; 4];

/// What a page asked of a new credential.
pub struct Registration<'a> {
    pub rp_id: &'a str,
    pub origin: &'a str,
    pub challenge: &'a [u8],
    pub attachment: &'a str,
    /// The page wants to know that the credential can be found without its ID.
    pub cred_props: bool,
    pub backed_up: bool,
}

/// A new credential: the answer for the page, and the parts that the vault keeps.
pub struct NewCredential {
    pub response: Value,
    pub credential_id: String,
    pub private_key_pem: Zeroizing<String>,
}

impl Registration<'_> {
    pub fn create(&self) -> NewCredential {
        self.with_key(&new_key(), &random::bytes::<32>())
    }

    /// The answer for a given key, with the attestation `none`.
    pub fn with_key(&self, key: &SecretKey, credential_id: &[u8]) -> NewCredential {
        let public = key.public_key();
        let point = public.to_sec1_point(false);
        // An uncompressed point: a byte 4, then both coordinates.
        let (x, y) = point.as_bytes()[1..].split_at(32);
        let cose = Cbor::Map(vec![
            (Cbor::Int(1), Cbor::Int(2)),
            (Cbor::Int(3), Cbor::Int(ES256)),
            (Cbor::Int(-1), Cbor::Int(1)),
            (Cbor::Int(-2), Cbor::Bytes(x)),
            (Cbor::Int(-3), Cbor::Bytes(y)),
        ]);
        let backed_up = if self.backed_up { BACKED_UP } else { 0 };
        let flags = USER_PRESENT | USER_VERIFIED | BACKUP_ELIGIBLE | backed_up | HAS_CREDENTIAL;
        let mut data = authenticator_data(self.rp_id, flags);
        data.extend_from_slice(AAGUID.as_bytes());
        data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
        data.extend_from_slice(credential_id);
        data.extend(cose.encode());
        let attestation = Cbor::Map(vec![
            (Cbor::Text("fmt"), Cbor::Text("none")),
            (Cbor::Text("attStmt"), Cbor::Map(Vec::new())),
            (Cbor::Text("authData"), Cbor::Bytes(&data)),
        ]);
        let spki = public.to_public_key_der().expect("a valid key can be encoded");
        let client_data = client_data_json("webauthn.create", self.challenge, self.origin);
        let id = b64u(credential_id);
        let extensions = if self.cred_props { json!({"credProps": {"rk": true}}) } else { json!({}) };
        let response = json!({
            "id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": self.attachment,
            "response": {
                "clientDataJSON": b64u(client_data.as_bytes()), "attestationObject": b64u(&attestation.encode()),
                "authenticatorData": b64u(&data), "publicKey": b64u(spki.as_bytes()), "publicKeyAlgorithm": ES256,
                "transports": ["internal"],
            },
            "clientExtensionResults": extensions,
        });
        NewCredential { response, credential_id: id, private_key_pem: key_to_pem(key) }
    }
}

fn authenticator_data(rp_id: &str, flags: u8) -> Vec<u8> {
    let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
    data.push(flags);
    data.extend_from_slice(&COUNTER);
    data
}

/// One sign-in with a stored credential.
pub struct Assertion<'a> {
    pub rp_id: &'a str,
    pub origin: &'a str,
    pub challenge: &'a [u8],
    pub credential_id: &'a str,
    pub private_key_pem: &'a str,
    pub user_handle: &'a str,
    pub backup_eligible: bool,
    pub backed_up: bool,
    /// The hash of client data that the caller made itself. Then the answer has no client data.
    pub client_hash: Option<[u8; 32]>,
}

impl Assertion<'_> {
    pub fn sign(&self) -> Result<Value> {
        let key = PrivateKey::load(self.private_key_pem).ok_or(PasskeyError::Failed)?;
        let flag = |set: bool, flag: u8| if set { flag } else { 0 };
        let flags = USER_PRESENT
            | USER_VERIFIED
            | flag(self.backup_eligible, BACKUP_ELIGIBLE)
            | flag(self.backed_up, BACKED_UP);
        let data = authenticator_data(self.rp_id, flags);
        let client_data = client_data_json("webauthn.get", self.challenge, self.origin);
        let hash = self.client_hash.unwrap_or_else(|| Sha256::digest(client_data.as_bytes()).into());
        let signature = key.sign(&[data.as_slice(), &hash].concat()).ok_or(PasskeyError::Failed)?;
        let client_data =
            if self.client_hash.is_none() { b64u(client_data.as_bytes()) } else { String::new() };
        let user_handle = (!self.user_handle.is_empty()).then_some(self.user_handle);
        Ok(json!({
            "id": self.credential_id, "rawId": self.credential_id, "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": {"clientDataJSON": client_data, "authenticatorData": b64u(&data),
                         "signature": b64u(&signature), "userHandle": user_handle},
            "clientExtensionResults": {},
        }))
    }
}

/// The kinds of keys that KeePass programs save for a passkey.
enum PrivateKey {
    P256(SecretKey),
    Ed25519(EdKey),
    Rsa(Box<RsaPrivateKey>),
}

/// The label and the content of the first PEM block. Programs wrap the lines at different lengths.
fn pem_block(pem: &str) -> Option<(&str, Zeroizing<Vec<u8>>)> {
    let (label, rest) = pem.split_once("-----BEGIN ")?.1.split_once("-----")?;
    let (body, _) = rest.split_once(&format!("-----END {label}-----"))?;
    let mut text = Zeroizing::new(String::with_capacity(body.len()));
    text.extend(body.chars().filter(|c| !c.is_ascii_whitespace()));
    Some((label, Zeroizing::new(STANDARD.decode(text.as_bytes()).ok()?)))
}

impl PrivateKey {
    fn load(pem: &str) -> Option<PrivateKey> {
        let (label, der) = pem_block(pem)?;
        let rsa = |key| PrivateKey::Rsa(Box::new(key));
        match label {
            "PRIVATE KEY" => SecretKey::from_pkcs8_der(&der)
                .map(PrivateKey::P256)
                .ok()
                .or_else(|| EdKey::from_pkcs8_der(&der).map(PrivateKey::Ed25519).ok())
                .or_else(|| RsaPrivateKey::from_pkcs8_der(&der).map(rsa).ok()),
            "EC PRIVATE KEY" => SecretKey::from_sec1_der(&der).map(PrivateKey::P256).ok(),
            "RSA PRIVATE KEY" => RsaPrivateKey::from_pkcs1_der(&der).map(rsa).ok(),
            _ => None,
        }
    }

    fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
        match self {
            PrivateKey::P256(key) => {
                let signature: DerSignature = SigningKey::from(key).try_sign(message).ok()?;
                Some(signature.as_bytes().to_vec())
            }
            PrivateKey::Ed25519(key) => Some(key.sign(message).to_bytes().to_vec()),
            PrivateKey::Rsa(key) => {
                let scheme = Pkcs1v15Sign { hash_len: Some(32), prefix: SHA256_PREFIX.into() };
                // The random numbers blind the private operation against a measurement of its time.
                key.sign_with_rng(&mut SystemRandom, scheme, &Sha256::digest(message)).ok()
            }
        }
    }
}

/// The random numbers of the system for the RSA library.
struct SystemRandom;

impl CryptoRng for SystemRandom {}

impl RngCore for SystemRandom {
    fn next_u32(&mut self) -> u32 {
        u32::from_le_bytes(random::bytes())
    }

    fn next_u64(&mut self) -> u64 {
        u64::from_le_bytes(random::bytes())
    }

    fn fill_bytes(&mut self, target: &mut [u8]) {
        target.copy_from_slice(&random::vec(target.len()));
    }

    fn try_fill_bytes(&mut self, target: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
        self.fill_bytes(target);
        Ok(())
    }
}

/// The bytes of a stored credential ID.
pub(crate) fn credential_bytes(id: &str) -> Option<Vec<u8>> {
    const LONGEST: usize = 64 * 1024;
    unb64u(id, LONGEST)
}
