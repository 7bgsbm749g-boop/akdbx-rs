//! Synthetic attestations: the key of a phone with a chain to a root that only the test trusts.

use super::*;
use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, Issuer, KeyPair};

pub(crate) const APP: &str = "org.akdbx.provider";

pub(crate) fn signer() -> Digest256 {
    Sha256::digest(b"synthetic signing certificate").into()
}

// ----- DER of synthetic key descriptions -----

pub(crate) fn tlv(first: u8, number: u64, content: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    if number < 31 {
        data.push(first | number as u8);
    } else {
        data.extend([first | 0x1f, 0x80 | (number >> 7) as u8, number as u8 & 0x7f]);
    }
    match content.len() {
        size @ 0..0x80 => data.push(size as u8),
        size => data.extend([0x82, (size >> 8) as u8, size as u8]),
    }
    data.extend(content);
    data
}

fn number(kind: u64, value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = (0..7).find(|at| !(bytes[*at] == 0 && bytes[at + 1] < 0x80)).unwrap_or(7);
    tlv(0, kind, &bytes[start..])
}

fn integer(value: i64) -> Vec<u8> {
    number(Class::INTEGER, value)
}

fn octets(value: &[u8]) -> Vec<u8> {
    tlv(0, Class::OCTETS, value)
}

fn sequence(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x20, Class::SEQUENCE, &items.concat())
}

fn set(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x20, Class::SET, &items.concat())
}

fn tagged(number: u64, inner: Vec<u8>) -> Vec<u8> {
    tlv(0xa0, number, &inner)
}

pub(crate) struct Key {
    pub level: i64,
    pub purpose: i64,
    pub user: bool,
    pub timeout: Option<i64>,
    pub free: bool,
    pub package: &'static str,
    pub digests: Vec<Digest256>,
}

impl Default for Key {
    fn default() -> Self {
        Key {
            level: 1,
            purpose: 2,
            user: true,
            timeout: Some(60),
            free: false,
            package: APP,
            digests: vec![signer()],
        }
    }
}

impl Key {
    pub(crate) fn description(&self, challenge: &[u8]) -> Vec<u8> {
        let mut hardware = vec![
            tagged(tag::PURPOSE, set(&[integer(self.purpose)])),
            tagged(tag::ALGORITHM, integer(EC)),
            tagged(tag::EC_CURVE, integer(P_256)),
        ];
        if self.free {
            hardware.push(tagged(tag::NO_AUTH_REQUIRED, tlv(0, 5, b"")));
        }
        if self.user {
            hardware.push(tagged(tag::USER_AUTH_TYPE, integer(3)));
        }
        hardware.extend(self.timeout.map(|timeout| tagged(tag::AUTH_TIMEOUT, integer(timeout))));
        let root = [
            octets(&[0; 32]),
            tlv(0, Class::BOOLEAN, &[0xff]),
            number(Class::ENUMERATED, 0),
            octets(&[0; 32]),
        ];
        hardware.push(tagged(tag::ROOT_OF_TRUST, sequence(&root)));
        let packages = set(&[sequence(&[octets(self.package.as_bytes()), integer(1)])]);
        let digests: Vec<_> = self.digests.iter().map(|digest| octets(digest)).collect();
        let software = tagged(tag::APPLICATION_ID, octets(&sequence(&[packages, set(&digests)])));
        let level = number(Class::ENUMERATED, self.level);
        let version = integer(300);
        sequence(&[
            version.clone(),
            level.clone(),
            version,
            level,
            octets(challenge),
            octets(b""),
            sequence(&[software]),
            sequence(&hardware),
        ])
    }
}

// ----- a synthetic phone -----

fn params(name: &str, description: Option<Vec<u8>>) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    let oid = [1, 3, 6, 1, 4, 1, 11129, 2, 1, 17];
    params.custom_extensions =
        description.into_iter().map(|data| CustomExtension::from_oid_content(&oid, data)).collect();
    params
}

pub(crate) fn new_key() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
}

/// An attestation root, a batch key under it, and an attested key.
pub(crate) struct Phone {
    pub root: KeyPair,
    pub batch: KeyPair,
    pub key: KeyPair,
}

impl Phone {
    pub(crate) fn new() -> Self {
        Phone { root: new_key(), batch: new_key(), key: new_key() }
    }

    pub(crate) fn chain_of(&self, description: Vec<u8>, batch: Option<Vec<u8>>) -> Vec<Vec<u8>> {
        let issued = |params: CertificateParams, key: &KeyPair, name: &str, issuer: &KeyPair| {
            let issuer = Issuer::new(self::params(name, None), issuer);
            params.signed_by(key, &issuer).unwrap().der().to_vec()
        };
        vec![
            issued(params("Android Keystore Key", Some(description)), &self.key, "batch", &self.batch),
            issued(params("batch", batch), &self.batch, "root", &self.root),
            params("root", None).self_signed(&self.root).unwrap().der().to_vec(),
        ]
    }

    pub(crate) fn chain(&self, key: &Key, challenge: &[u8]) -> Vec<Vec<u8>> {
        self.chain_of(key.description(challenge), None)
    }
}
