//! The attestation of the Android app's signing key.
//!
//! The AKDBX app makes its signing key in the phone's secure hardware (a TEE or StrongBox), with a rule that each
//! use needs the user's biometric or screen lock, and sends the key's attestation: a certificate chain from one of
//! Google's attestation roots whose first certificate describes the key. The broker checks it once per pairing,
//! before the paired key can sign an operation. A paired key is then one that only the official AKDBX app on that
//! phone can use, and only after the user unlocks it there.
//!
//! It does not prove that the phone's system is intact: a rooted phone with a leaked attestation key can describe
//! a key falsely. The broker does not fetch Google's revocation list for such leaked keys.

mod der;

use crate::json::{Value, json};
use der::{Class, Element};
use ml_dsa::{MlDsa87, Verifier};
use rustls::pki_types::{SignatureVerificationAlgorithm, alg_id};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::FromDer;

/// The extension that describes an attested key.
const KEY_DESCRIPTION: &str = "1.3.6.1.4.1.11129.2.1.17";

type Digest256 = [u8; 32];

const fn digest(hex: &str) -> Digest256 {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("a lower-case hex digit"),
        }
    }
    let (hex, mut bytes, mut at) = (hex.as_bytes(), [0; 32], 0);
    assert!(hex.len() == 64);
    while at < 32 {
        bytes[at] = nibble(hex[2 * at]) << 4 | nibble(hex[2 * at + 1]);
        at += 1;
    }
    bytes
}

/// SHA-256 of the public key (SubjectPublicKeyInfo) of each of Google's attestation roots, as
/// <https://android.googleapis.com/attestation/root> lists them: the RSA root (every certificate of it has this
/// key), the ECDSA P-384 root of 2025 and the ML-DSA-87 root of 2026.
pub const ROOTS: [Digest256; 3] = [
    digest("feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae"),
    digest("3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec"),
    digest("448683040b314116a2de8d318812da1d14ee2102a661859d8a8750ab1e4234c1"),
];
/// The official app: its package name and the SHA-256 of its signing certificate.
pub const APPS: [(&str, Digest256); 1] =
    [("org.akdbx.provider", digest("3b523259efe1de5602c5849b16e9418bcad6809b63265c7bab8ca71764f70c64"))];
pub const MAX_CHAIN: usize = 8;
pub const MAX_AUTH_SECONDS: i64 = 120;

const LEVELS: [(i64, &str); 2] = [(1, "TEE"), (2, "StrongBox")];
const BOOT: [&str; 4] = ["verified", "self-signed", "unverified", "failed"];

/// KeyMint authorization tags, without their type bits.
mod tag {
    pub const PURPOSE: u64 = 1;
    pub const ALGORITHM: u64 = 2;
    pub const EC_CURVE: u64 = 10;
    pub const NO_AUTH_REQUIRED: u64 = 503;
    pub const USER_AUTH_TYPE: u64 = 504;
    pub const AUTH_TIMEOUT: u64 = 505;
    pub const ROOT_OF_TRUST: u64 = 704;
    pub const APPLICATION_ID: u64 = 709;
}
/// KeyMint values.
const SIGN: i64 = 2;
const EC: i64 = 3;
const P_256: i64 = 1;
/// The password and biometric bits of a user authentication type.
const USER_BITS: u8 = 1 | 2;

/// The chain does not show a key that the broker accepts; the text says why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused(Cow<'static, str>);

impl Refused {
    const UNREADABLE: Refused = Refused(Cow::Borrowed("the key attestation cannot be read"));
}

impl From<&'static str> for Refused {
    fn from(text: &'static str) -> Self {
        Refused(Cow::Borrowed(text))
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

type Result<T> = std::result::Result<T, Refused>;

fn refuse<T>(text: &'static str) -> Result<T> {
    Err(text.into())
}

/// What the broker shows of an accepted key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttestedKey {
    pub level: &'static str,
    /// The state of the phone's verified boot, when the attestation has it.
    pub boot: Option<&'static str>,
    /// Whether the phone's boot loader is locked.
    pub locked: Option<bool>,
}

impl AttestedKey {
    pub fn to_json(&self) -> Value {
        json!({"level": self.level, "boot": self.boot, "locked": self.locked})
    }
}

/// What an attestation must show. The default is the broker's rules; a test can give others.
#[derive(Clone, Copy, Debug)]
pub struct Rules<'a> {
    pub roots: &'a [Digest256],
    /// The accepted apps; `None` accepts every app.
    pub apps: Option<&'a [(&'a str, Digest256)]>,
    /// Each use of the key needs the user's unlock.
    pub need_user: bool,
}

impl Default for Rules<'_> {
    fn default() -> Self {
        Rules { roots: &ROOTS, apps: Some(&APPS), need_user: true }
    }
}

/// The fields of a KeyDescription that the check uses.
struct Description<'a> {
    level: i64,
    keymint_level: i64,
    challenge: &'a [u8],
    software: der::Authorizations<'a>,
    hardware: der::Authorizations<'a>,
}

impl<'a> Description<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        let fields = der::items(der::one(data)?.sequence()?)?;
        let [_, level, _, keymint_level, challenge, _, software, hardware, ..] = &fields[..] else {
            return refuse("the key attestation has too few fields");
        };
        Ok(Description {
            level: level.enumerated()?,
            keymint_level: keymint_level.enumerated()?,
            challenge: challenge.octets()?,
            software: der::authorizations(software.sequence()?)?,
            hardware: der::authorizations(hardware.sequence()?)?,
        })
    }
}

/// The package names and signing certificate digests of an AttestationApplicationId.
fn application<'a>(item: &Element<'a>) -> Result<(BTreeSet<&'a str>, BTreeSet<&'a [u8]>)> {
    let [packages, digests] = der::exactly(der::one(item.octets()?)?.sequence()?)?;
    let mut names = BTreeSet::new();
    for package in der::items(packages.set()?)? {
        let [name, _version] = der::exactly(package.sequence()?)?;
        names.insert(std::str::from_utf8(name.octets()?).map_err(|_| Refused::UNREADABLE)?);
    }
    let digests = der::items(digests.set()?)?.iter().map(Element::octets).collect::<Result<_>>()?;
    Ok((names, digests))
}

/// One certificate, and the parts of its text that a signature check needs.
struct Certificate<'a> {
    parsed: X509Certificate<'a>,
    /// The content of the signature's AlgorithmIdentifier.
    algorithm: &'a [u8],
}

impl<'a> Certificate<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        let (rest, parsed) = X509Certificate::from_der(data).ok()?;
        let [_, algorithm, _] = der::exactly(der::one(data).ok()?.sequence().ok()?).ok()?;
        rest.is_empty().then_some(Certificate { parsed, algorithm: algorithm.sequence().ok()? })
    }

    fn public_key(&self) -> &'a [u8] {
        self.parsed.tbs_certificate.subject_pki.raw
    }

    /// The KeyDescription. A certificate with a repeated or malformed extension is not read.
    fn key_description(&self) -> Result<Option<&'a [u8]>> {
        let extensions = self.parsed.extensions();
        self.parsed.extensions_map().map_err(|_| Refused::UNREADABLE)?;
        if extensions.iter().any(|item| matches!(item.parsed_extension(), ParsedExtension::ParseError { .. }))
        {
            return Err(Refused::UNREADABLE);
        }
        Ok(extensions.iter().find(|item| item.oid.to_id_string() == KEY_DESCRIPTION).map(|item| item.value))
    }

    /// Whether `issuer` signed this certificate and has the name that it gives.
    fn issued_by(&self, issuer: &Certificate<'_>) -> bool {
        let tbs = &self.parsed.tbs_certificate;
        if tbs.signature != self.parsed.signature_algorithm
            || tbs.issuer.as_raw() != issuer.parsed.tbs_certificate.subject.as_raw()
            || self.parsed.signature_value.unused_bits != 0
        {
            return false;
        }
        let key = &issuer.parsed.tbs_certificate.subject_pki;
        let Ok([key_algorithm, _]) =
            der::one(key.raw).and_then(|key| key.sequence()).and_then(der::exactly::<2>)
        else {
            return false;
        };
        let Ok(key_algorithm) = key_algorithm.sequence() else { return false };
        verify(
            key_algorithm,
            &key.subject_public_key.data,
            self.algorithm,
            tbs.as_ref(),
            &self.parsed.signature_value.data,
        )
    }
}

/// Check a signature with the one algorithm that both the key and the signature name.
fn verify(key_algorithm: &[u8], key: &[u8], algorithm: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if algorithm == alg_id::ML_DSA_87.as_ref() {
        return key_algorithm == algorithm && verify_ml_dsa(key, message, signature) == Some(true);
    }
    #[allow(deprecated)]
    // It has no post-quantum algorithms; the one that Google signs with is checked above.
    let provider = rustls::crypto::ring::default_provider();
    let supported = provider.signature_verification_algorithms.all;
    supported
        .iter()
        .filter(|item: &&&dyn SignatureVerificationAlgorithm| {
            item.public_key_alg_id().as_ref() == key_algorithm
                && item.signature_alg_id().as_ref() == algorithm
        })
        .any(|item| item.verify_signature(key, message, signature).is_ok())
}

fn verify_ml_dsa(key: &[u8], message: &[u8], signature: &[u8]) -> Option<bool> {
    let key = ml_dsa::VerifyingKey::<MlDsa87>::decode(key.try_into().ok()?);
    let signature = ml_dsa::Signature::<MlDsa87>::decode(signature.try_into().ok()?)?;
    Some(key.verify(message, &signature).is_ok())
}

/// Check the attestation `chain` (DER certificates, the key's first) of the public key `public`
/// (SubjectPublicKeyInfo), made for `challenge`.
pub fn describe<T: AsRef<[u8]>>(chain: &[T], public: &[u8], challenge: &[u8]) -> Result<AttestedKey> {
    describe_with(chain, public, challenge, Rules::default())
}

pub fn describe_with<T: AsRef<[u8]>>(
    chain: &[T],
    public: &[u8],
    challenge: &[u8],
    rules: Rules<'_>,
) -> Result<AttestedKey> {
    if !(2..=MAX_CHAIN).contains(&chain.len()) {
        return Err(Refused(format!("the attestation must have 2 to {MAX_CHAIN} certificates").into()));
    }
    let certificates: Option<Vec<_>> = chain.iter().map(|item| Certificate::parse(item.as_ref())).collect();
    let certificates = certificates.ok_or("a certificate of the attestation cannot be read")?;
    let (Some((first, above)), Some(root)) = (certificates.split_first(), certificates.last()) else {
        return Err(Refused::UNREADABLE);
    };
    if first.public_key() != public {
        return refuse("the attestation describes another key");
    }
    if !certificates.windows(2).all(|pair| pair[0].issued_by(&pair[1])) || !root.issued_by(root) {
        return refuse("the attestation chain is not signed in order");
    }
    if !rules.roots.contains(&Sha256::digest(root.public_key()).into()) {
        return refuse("the attestation does not come from Google's attestation roots");
    }
    for certificate in above {
        if certificate.key_description()?.is_some() {
            return refuse("a certificate above the first describes a key of its own");
        }
    }
    let description = first.key_description()?.ok_or("the first certificate has no key attestation")?;
    check(&Description::parse(description)?, challenge, rules)
}

fn check(description: &Description<'_>, challenge: &[u8], rules: Rules<'_>) -> Result<AttestedKey> {
    let level = LEVELS.iter().find(|level| level.0 == description.level);
    let Some((_, level)) = level.filter(|_| description.keymint_level == description.level) else {
        return refuse("the key is not in secure hardware (a TEE or StrongBox)");
    };
    if description.challenge != challenge {
        return refuse("the key was made for another broker");
    }
    let (hardware, software) = (&description.hardware, &description.software);
    check_kind(hardware)?;
    if rules.need_user {
        check_user(hardware, software)?;
    }
    if let Some(apps) = rules.apps {
        let item = hardware.get(&tag::APPLICATION_ID).or_else(|| software.get(&tag::APPLICATION_ID));
        let (packages, digests) = application(item.ok_or("the attestation does not name the app")?)?;
        let accepted = |app: &(&str, Digest256)| packages.contains(app.0) && digests.contains(&app.1[..]);
        if packages.len() != 1 || digests.len() != 1 || !apps.iter().any(accepted) {
            return refuse("the key belongs to another app or another signing certificate");
        }
    }
    let (mut boot, mut locked) = (None, None);
    if let Some(root) = hardware.get(&tag::ROOT_OF_TRUST)
        && let [_, lock, state, ..] = &der::items(root.sequence()?)?[..]
    {
        locked = Some(lock.boolean()? == [0xff]);
        boot = usize::try_from(state.enumerated()?).ok().and_then(|state| BOOT.get(state).copied());
    }
    Ok(AttestedKey { level, boot, locked })
}

/// A P-256 signing key that the secure hardware holds.
fn check_kind(hardware: &der::Authorizations<'_>) -> Result<()> {
    let mut signs = false;
    if let Some(purposes) = hardware.get(&tag::PURPOSE) {
        for purpose in der::items(purposes.set()?)? {
            signs |= purpose.integer()? == SIGN;
        }
    }
    let is = |tag, wanted| -> Result<bool> {
        hardware.get(&tag).map_or(Ok(false), |item| Ok(item.integer()? == wanted))
    };
    if !signs || !is(tag::ALGORITHM, EC)? || !is(tag::EC_CURVE, P_256)? {
        return refuse("the key is not a P-256 signing key held by the secure hardware");
    }
    Ok(())
}

/// Each use, or each short time of use, needs the user's biometric or screen lock.
fn check_user(hardware: &der::Authorizations<'_>, software: &der::Authorizations<'_>) -> Result<()> {
    const FREE: &str = "the key can be used without the user's unlock";
    let free = [hardware, software].iter().any(|list| list.contains_key(&tag::NO_AUTH_REQUIRED));
    let kind = hardware.get(&tag::USER_AUTH_TYPE).filter(|_| !free).ok_or(FREE)?;
    // The bits are in the last byte, whatever the length of the number.
    if kind.number(Class::INTEGER)?.last().is_none_or(|byte| byte & USER_BITS == 0) {
        return refuse(FREE);
    }
    if let Some(timeout) = hardware.get(&tag::AUTH_TIMEOUT)
        && !(0..=MAX_AUTH_SECONDS).contains(&timeout.integer()?)
    {
        return Err(Refused(
            format!("one unlock lets the key sign for more than {MAX_AUTH_SECONDS} seconds").into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod synthetic;
#[cfg(test)]
mod tests;
