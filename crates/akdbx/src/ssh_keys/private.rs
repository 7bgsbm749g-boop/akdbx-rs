//! One private key: its public form, its signatures, and new keys.

use super::openssh;
use super::wire::{put, put_number, strings};
use super::{RSA_SHA2_256, RSA_SHA2_512};
use crate::random;
use akdbx_kdbx::encode64;
use p256::ecdsa::signature::Signer;
use rsa::rand_core::{CryptoRng, RngCore};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BigUint, Pkcs1v15Sign, RsaPrivateKey};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

/// The curves that OpenSSH signs with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    pub const ALL: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

    pub fn name(self) -> &'static str {
        match self {
            Curve::P256 => "nistp256",
            Curve::P384 => "nistp384",
            Curve::P521 => "nistp521",
        }
    }

    pub fn algorithm(self) -> &'static str {
        match self {
            Curve::P256 => "ecdsa-sha2-nistp256",
            Curve::P384 => "ecdsa-sha2-nistp384",
            Curve::P521 => "ecdsa-sha2-nistp521",
        }
    }

    pub fn size(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }

    /// The key with this big-endian secret number; `None` for zero and for a number beyond the curve's order.
    pub fn key(self, secret: &[u8]) -> Option<PrivateKey> {
        let start = secret.iter().position(|b| *b != 0)?;
        let mut padded = Zeroizing::new(vec![0; self.size()]);
        let place = self.size().checked_sub(secret.len() - start)?;
        padded[place..].copy_from_slice(&secret[start..]);
        Some(match self {
            Curve::P256 => PrivateKey::P256(p256::ecdsa::SigningKey::from_slice(&padded).ok()?),
            Curve::P384 => PrivateKey::P384(p384::ecdsa::SigningKey::from_slice(&padded).ok()?),
            Curve::P521 => PrivateKey::P521(p521::ecdsa::SigningKey::from_slice(&padded).ok()?),
        })
    }
}

/// It has no `Debug`: nothing may print it.
pub enum PrivateKey {
    Ed25519(ed25519_dalek::SigningKey),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
    Rsa(Box<RsaPrivateKey>),
}

/// The operating system's random numbers for the RSA functions.
struct SystemRandom;

impl RngCore for SystemRandom {
    fn next_u32(&mut self) -> u32 {
        u32::from_le_bytes(random::bytes())
    }

    fn next_u64(&mut self) -> u64 {
        u64::from_le_bytes(random::bytes())
    }

    fn fill_bytes(&mut self, output: &mut [u8]) {
        getrandom::fill(output).expect("the system gives random numbers");
    }

    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
        self.fill_bytes(output);
        Ok(())
    }
}

impl CryptoRng for SystemRandom {}

/// The DigestInfo header of a PKCS #1 signature: the hash algorithm, before the hash itself.
fn digest_info(oid: &[u8], length: u8) -> Box<[u8]> {
    let size = oid.len() as u8;
    let mut header = vec![0x30, size + 8 + length, 0x30, size + 4, 0x06, size];
    header.extend_from_slice(oid);
    header.extend_from_slice(&[0x05, 0x00, 0x04, length]);
    header.into()
}

const SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

impl PrivateKey {
    pub fn ed25519(secret: &[u8; 32]) -> PrivateKey {
        PrivateKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(secret))
    }

    pub fn curve(&self) -> Option<Curve> {
        match self {
            PrivateKey::P256(_) => Some(Curve::P256),
            PrivateKey::P384(_) => Some(Curve::P384),
            PrivateKey::P521(_) => Some(Curve::P521),
            _ => None,
        }
    }

    /// The uncompressed public point of an ECDSA key.
    pub(super) fn point(&self) -> Option<Vec<u8>> {
        Some(match self {
            PrivateKey::P256(key) => key.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
            PrivateKey::P384(key) => key.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
            PrivateKey::P521(key) => key.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
            _ => return None,
        })
    }

    /// Whether `point` is the public point of this ECDSA key, in any of the forms of SEC 1.
    pub(super) fn is_public(&self, point: &[u8]) -> bool {
        let Some(own) = self.point() else { return false };
        let odd = own.last().map_or(0, |byte| byte & 1);
        let half = own.len().div_ceil(2);
        match point.split_first() {
            Some((4, rest)) => rest == &own[1..],
            Some((6 | 7, rest)) => point[0] & 1 == odd && rest == &own[1..],
            Some((2 | 3, rest)) => point[0] & 1 == odd && rest == &own[1..half],
            _ => false,
        }
    }

    pub(super) fn curve_secret(&self) -> Option<Zeroizing<Vec<u8>>> {
        Some(Zeroizing::new(match self {
            PrivateKey::P256(key) => key.to_bytes().to_vec(),
            PrivateKey::P384(key) => key.to_bytes().to_vec(),
            PrivateKey::P521(key) => key.to_bytes().to_vec(),
            _ => return None,
        }))
    }

    pub fn algorithm(&self) -> &'static str {
        match self {
            PrivateKey::Ed25519(_) => "ssh-ed25519",
            PrivateKey::Rsa(_) => "ssh-rsa",
            PrivateKey::P256(_) => Curve::P256.algorithm(),
            PrivateKey::P384(_) => Curve::P384.algorithm(),
            PrivateKey::P521(_) => Curve::P521.algorithm(),
        }
    }

    /// The public key in its wire form.
    pub fn blob(&self) -> Vec<u8> {
        let mut blob = strings(&[self.algorithm().as_bytes()]);
        match self {
            PrivateKey::Ed25519(key) => put(&mut blob, key.verifying_key().as_bytes()),
            PrivateKey::Rsa(key) => {
                put_number(&mut blob, &key.e().to_bytes_be());
                put_number(&mut blob, &key.n().to_bytes_be());
            }
            _ => {
                put(&mut blob, self.curve().map_or("", Curve::name).as_bytes());
                put(&mut blob, &self.point().unwrap_or_default());
            }
        }
        blob
    }

    /// The OpenSSH public key line, without a comment.
    pub fn public_line(&self) -> String {
        format!("{} {}", self.algorithm(), encode64(&self.blob()))
    }

    /// An agent signature: the algorithm and the signature. The flags select the hash of an RSA signature.
    pub fn sign(&self, data: &[u8], flags: u32) -> Option<Vec<u8>> {
        let pair = |algorithm: &str, joined: &[u8]| {
            let (r, s) = joined.split_at(joined.len() / 2);
            let mut numbers = Vec::new();
            put_number(&mut numbers, r);
            put_number(&mut numbers, s);
            strings(&[algorithm.as_bytes(), &numbers])
        };
        Some(match self {
            PrivateKey::Ed25519(key) => strings(&[b"ssh-ed25519", &key.sign(data).to_bytes()]),
            PrivateKey::P256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(data);
                pair(self.algorithm(), &signature.to_bytes())
            }
            PrivateKey::P384(key) => {
                let signature: p384::ecdsa::Signature = key.sign(data);
                pair(self.algorithm(), &signature.to_bytes())
            }
            PrivateKey::P521(key) => {
                let signature: p521::ecdsa::Signature = key.sign(data);
                pair(self.algorithm(), &signature.to_bytes())
            }
            PrivateKey::Rsa(key) => {
                let (algorithm, oid, hash): (&str, _, Vec<u8>) = if flags & RSA_SHA2_512 != 0 {
                    ("rsa-sha2-512", SHA512, Sha512::digest(data).to_vec())
                } else if flags & RSA_SHA2_256 != 0 {
                    ("rsa-sha2-256", SHA256, Sha256::digest(data).to_vec())
                } else {
                    ("ssh-rsa", SHA1, Sha1::digest(data).to_vec())
                };
                let prefix = digest_info(oid, hash.len() as u8);
                let padding = Pkcs1v15Sign { hash_len: Some(hash.len()), prefix };
                // The random numbers blind the private operation; the signature does not depend on them.
                let signature = key.sign_with_rng(&mut SystemRandom, padding, &hash).ok()?;
                strings(&[algorithm.as_bytes(), &signature])
            }
        })
    }
}

/// The kinds of key that can be made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyType {
    Ed25519,
    EcdsaP256,
    Rsa4096,
}

impl KeyType {
    pub const ALL: [KeyType; 3] = [KeyType::Ed25519, KeyType::EcdsaP256, KeyType::Rsa4096];

    pub fn name(self) -> &'static str {
        match self {
            KeyType::Ed25519 => "ed25519",
            KeyType::EcdsaP256 => "ecdsa-p256",
            KeyType::Rsa4096 => "rsa-4096",
        }
    }

    /// The file name that `ssh-keygen` gives such a key.
    pub fn attachment(self) -> &'static str {
        match self {
            KeyType::Ed25519 => "id_ed25519",
            KeyType::EcdsaP256 => "id_ecdsa",
            KeyType::Rsa4096 => "id_rsa",
        }
    }

    pub fn find(name: &str) -> Option<KeyType> {
        KeyType::ALL.into_iter().find(|kind| kind.name() == name)
    }
}

/// A new key and its OpenSSH file. The file is not encrypted: the vault encrypts it.
pub fn generate(kind: KeyType) -> Option<(PrivateKey, Zeroizing<String>)> {
    let key = match kind {
        KeyType::Ed25519 => PrivateKey::ed25519(&Zeroizing::new(random::bytes())),
        KeyType::EcdsaP256 => loop {
            // Almost every 32-byte number is below the order of the curve; take the first one.
            if let Some(key) = Curve::P256.key(&Zeroizing::new(random::bytes::<32>())[..]) {
                break key;
            }
        },
        KeyType::Rsa4096 => PrivateKey::Rsa(Box::new(RsaPrivateKey::new(&mut SystemRandom, 4096).ok()?)),
    };
    let file = openssh::write(&key)?;
    Some((key, file))
}

/// The numbers of an RSA key file, big-endian. The CRT numbers are only checked: the key computes its own.
pub(super) struct RsaNumbers<'a> {
    pub n: &'a [u8],
    pub e: &'a [u8],
    pub d: &'a [u8],
    pub p: &'a [u8],
    pub q: &'a [u8],
    /// `d mod (p - 1)` and `d mod (q - 1)`.
    pub exponents: Option<(&'a [u8], &'a [u8])>,
    /// The inverse of `q` modulo `p`.
    pub coefficient: &'a [u8],
}

impl RsaNumbers<'_> {
    pub fn key(&self) -> Option<PrivateKey> {
        let number = BigUint::from_bytes_be;
        let primes = vec![number(self.p), number(self.q)];
        let key =
            RsaPrivateKey::from_components(number(self.n), number(self.e), number(self.d), primes).ok()?;
        let exponents = self
            .exponents
            .is_none_or(|(dp, dq)| key.dp() == Some(&number(dp)) && key.dq() == Some(&number(dq)));
        (exponents && key.crt_coefficient()? == number(self.coefficient))
            .then(|| PrivateKey::Rsa(Box::new(key)))
    }
}
