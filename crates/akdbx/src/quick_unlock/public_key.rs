//! The public key of a credential, and its signatures.

use ed25519_dalek::{Signature as EdSignature, Verifier, VerifyingKey as EdKey};
use p256::ecdsa::{Signature as EcSignature, VerifyingKey as EcKey};
use p256::pkcs8::DecodePublicKey;
use rsa::pkcs1::der::Decode;
use rsa::pkcs8::{ObjectIdentifier, SubjectPublicKeyInfoRef};
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, Pkcs1v15Sign, RsaPublicKey};
use sha2::{Digest, Sha256};

const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const RSA_BITS: std::ops::RangeInclusive<usize> = 2048..=16384;
/// The ASN.1 text before a SHA-256 hash in an RSA signature.
pub(crate) const SHA256_PREFIX: [u8; 19] =
    [0x30, 0x31, 0x30, 0x0d, 0x06, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1, 5, 0, 4, 0x20];

pub enum PublicKey {
    Es256(EcKey),
    /// Checked on use: a value that is no point is a key without valid signatures.
    EdDsa([u8; 32]),
    Rs256(RsaPublicKey),
}

impl PublicKey {
    /// A key from the page (SubjectPublicKeyInfo, DER), checked against its COSE algorithm.
    pub fn parse(der: &[u8], alg: i64) -> Option<PublicKey> {
        if alg == -7 {
            return EcKey::from_public_key_der(der).ok().map(PublicKey::Es256);
        }
        let info = SubjectPublicKeyInfoRef::from_der(der).ok()?;
        let key = info.subject_public_key.as_bytes()?;
        match alg {
            -8 if info.algorithm.oid == ED25519 && info.algorithm.parameters.is_none() => {
                key.try_into().ok().map(PublicKey::EdDsa)
            }
            -257 if info.algorithm.oid == RSA => {
                let key = rsa::pkcs1::RsaPublicKey::from_der(key).ok()?;
                let number = |value: rsa::pkcs1::UintRef<'_>| BigUint::from_bytes_be(value.as_bytes());
                let (n, e) = (number(key.modulus), number(key.public_exponent));
                let key = RsaPublicKey::new_with_max_size(n, e, *RSA_BITS.end()).ok()?;
                RSA_BITS.contains(&key.n().bits()).then_some(PublicKey::Rs256(key))
            }
            _ => None,
        }
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            PublicKey::Es256(key) => EcSignature::from_der(signature)
                .is_ok_and(|signature| key.verify(message, &signature).is_ok()),
            PublicKey::EdDsa(key) => EdKey::from_bytes(key).is_ok_and(|key| {
                EdSignature::from_slice(signature)
                    .is_ok_and(|signature| key.verify(message, &signature).is_ok())
            }),
            PublicKey::Rs256(key) => {
                let scheme = Pkcs1v15Sign { hash_len: Some(32), prefix: SHA256_PREFIX.into() };
                key.verify(scheme, &Sha256::digest(message), signature).is_ok()
            }
        }
    }
}
