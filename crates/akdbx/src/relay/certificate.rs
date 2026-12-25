//! The key and certificate of the private pages.

use super::RelayError;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::DateTime;
use p256::SecretKey;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use regex::bytes::Regex;
use serde_json::Value;
use std::sync::LazyLock;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

const MAX_CHAIN: usize = 8;
const INVALID_CHAIN: &str = "the relay sent an invalid certificate chain";
const MICRO: i64 = 1_000_000;

static PEM_CERTIFICATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?")
        .expect("a pattern")
});

/// The validity of a certificate, in seconds since 1970.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateInfo {
    pub not_before: i64,
    pub not_after: i64,
}

impl CertificateInfo {
    /// Renew when less than one third of the lifetime remains. In microseconds: the shown time is cut to a
    /// second, so the third is rounded first.
    fn renew_at_micros(&self) -> i64 {
        let life = i128::from(self.not_after - self.not_before) * i128::from(MICRO);
        let (third, rest) = (life.div_euclid(3), life.rem_euclid(3));
        self.not_after * MICRO - (third + i128::from(rest == 2)) as i64
    }

    pub fn renew_at(&self) -> f64 {
        self.renew_at_micros() as f64 / MICRO as f64
    }

    /// `certificate_not_after` and `certificate_renews_after`, for a status answer.
    pub fn facts(&self) -> [(&'static str, Value); 2] {
        [
            ("certificate_not_after", rfc3339(self.not_after).into()),
            ("certificate_renews_after", rfc3339(self.renew_at_micros().div_euclid(MICRO)).into()),
        ]
    }
}

pub fn rfc3339(seconds: i64) -> String {
    DateTime::from_timestamp(seconds, 0)
        .map_or_else(String::new, |time| time.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

pub fn new_key() -> SecretKey {
    loop {
        // The chance that random bytes are outside the group is about 2^-32.
        let bytes = Zeroizing::new(crate::random::bytes::<32>());
        if let Ok(key) = SecretKey::from_slice(&*bytes) {
            return key;
        }
    }
}

/// The unencrypted PKCS#8 form, as the saved files hold it.
pub fn key_to_pem(key: &SecretKey) -> Zeroizing<String> {
    key.to_pkcs8_pem(LineEnding::LF).expect("a P-256 key has a PKCS#8 form")
}

pub fn key_from_pem(pem: &str) -> Option<SecretKey> {
    SecretKey::from_pkcs8_pem(pem.trim()).ok()
}

struct RequestKey {
    key: SigningKey,
    point: Box<[u8]>,
}

impl rcgen::PublicKeyData for RequestKey {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for RequestKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let signature: Signature = self.key.sign(message);
        Ok(signature.to_der().as_bytes().to_vec())
    }
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut data = vec![tag];
    match u8::try_from(content.len()) {
        Ok(length @ 0..=127) => data.push(length),
        Ok(length) => data.extend([0x81, length]),
        Err(_) => data.extend([0x82, (content.len() >> 8) as u8, content.len() as u8]),
    }
    data.extend_from_slice(content);
    data
}

/// A new P-256 key and a signing request with exactly one DNS name and no subject.
pub fn new_key_and_csr(name: &str) -> Result<(SecretKey, String), RelayError> {
    let key = new_key();
    let mut parameters = rcgen::CertificateParams::default();
    parameters.distinguished_name = rcgen::DistinguishedName::new();
    // Written by hand because the library marks the name as critical when there is no subject.
    let names = der(0x30, &der(0x82, name.as_bytes()));
    parameters.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 17], names)];
    let signer = RequestKey { point: key.public_key().to_sec1_bytes(), key: SigningKey::from(&key) };
    let request = parameters
        .serialize_request(&signer)
        .and_then(|request| request.pem())
        .map_err(|_| RelayError::new("could not make a certificate request"))?;
    Ok((key, request.replace("\r\n", "\n")))
}

fn blocks(chain: &[u8]) -> Vec<&[u8]> {
    PEM_CERTIFICATE.find_iter(chain).map(|block| block.as_bytes()).collect()
}

/// The certificates of a PEM text and nothing else.
pub fn certificates_only(chain: &[u8]) -> Vec<u8> {
    blocks(chain).concat()
}

fn decode(block: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(block).ok()?;
    let body = text.trim_end().strip_prefix("-----BEGIN CERTIFICATE-----")?;
    let body = body.strip_suffix("-----END CERTIFICATE-----")?;
    STANDARD.decode(body.replace(['\r', '\n'], "")).ok()
}

fn parse(data: &[u8]) -> Option<X509Certificate<'_>> {
    let (rest, certificate) = X509Certificate::from_der(data).ok()?;
    let readable = |extension: &x509_parser::extensions::X509Extension<'_>| {
        !matches!(extension.parsed_extension(), ParsedExtension::ParseError { .. })
    };
    (rest.is_empty() && certificate.extensions().iter().all(readable)).then_some(certificate)
}

/// The leaf's validity, after a check that it is this broker's certificate.
///
/// The leaf (the first certificate) must name exactly `name` and no address and, with `key`, hold that key's
/// public key. The browser checks the chain against its own trust store.
pub fn check_chain(chain: &[u8], name: &str, key: Option<&SecretKey>) -> Result<CertificateInfo, RelayError> {
    let invalid = || RelayError::new(INVALID_CHAIN);
    let blocks = blocks(chain);
    if blocks.is_empty() || blocks.len() > MAX_CHAIN {
        return Err(invalid());
    }
    let certificates: Vec<_> =
        blocks.iter().map(|block| decode(block)).collect::<Option<_>>().ok_or_else(invalid)?;
    let parsed: Vec<_> =
        certificates.iter().map(|data| parse(data)).collect::<Option<_>>().ok_or_else(invalid)?;
    let leaf = &parsed[0];
    let names = leaf.subject_alternative_name().ok().flatten().ok_or_else(invalid)?;
    if !matches!(names.value.general_names.as_slice(), [GeneralName::DNSName(found)] if *found == name) {
        return Err(RelayError::new("the relay sent a certificate for another name"));
    }
    if let Some(key) = key {
        let wanted = key.public_key().to_public_key_der().map_err(|_| invalid())?;
        if leaf.public_key().raw != wanted.as_bytes() {
            return Err(RelayError::new("the relay sent a certificate for another key"));
        }
    }
    let validity = leaf.validity();
    let info = CertificateInfo {
        not_before: validity.not_before.timestamp(),
        not_after: validity.not_after.timestamp(),
    };
    if info.not_after <= info.not_before { Err(invalid()) } else { Ok(info) }
}

#[cfg(test)]
mod tests {
    use super::super::fakes::{Authority, now};
    use super::*;
    use x509_parser::prelude::X509CertificationRequest;

    const NAME: &str = "abcdefghijkl.akdbx.link";
    const DAY: i64 = 86400;

    #[test]
    fn a_request_has_one_name_and_a_valid_signature() {
        let (key, request) = new_key_and_csr(NAME).unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(request.as_bytes()).unwrap();
        let (rest, request) = X509CertificationRequest::from_der(&pem.contents).unwrap();
        assert!(rest.is_empty());
        assert_eq!(request.certification_request_info.subject.iter().count(), 0);
        let wanted = key.public_key().to_public_key_der().unwrap();
        assert_eq!(request.certification_request_info.subject_pki.raw, wanted.as_bytes());
        let extensions: Vec<_> = request.requested_extensions().unwrap().collect();
        let [ParsedExtension::SubjectAlternativeName(names)] = extensions[..] else {
            panic!("one extension")
        };
        assert_eq!(names.general_names, [GeneralName::DNSName(NAME)]);
        let point = p256::ecdsa::VerifyingKey::from(key.public_key());
        let signature = Signature::from_der(&request.signature_value.data).unwrap();
        p256::ecdsa::signature::Verifier::verify(&point, request.certification_request_info.raw, &signature)
            .unwrap();
        assert_ne!(key_to_pem(&key), key_to_pem(&new_key()));
    }

    #[test]
    fn a_long_name_has_a_long_length() {
        let name = [&"a".repeat(63); 3].map(String::as_str).join(".") + ".example";
        let (key, request) = new_key_and_csr(&name).unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(request.as_bytes()).unwrap();
        let (_, request) = X509CertificationRequest::from_der(&pem.contents).unwrap();
        let extensions: Vec<_> = request.requested_extensions().unwrap().collect();
        let [ParsedExtension::SubjectAlternativeName(names)] = extensions[..] else {
            panic!("one extension")
        };
        assert_eq!(names.general_names, [GeneralName::DNSName(&name)]);
        assert_eq!(key_from_pem(&key_to_pem(&key)), Some(key));
    }

    #[test]
    fn only_this_brokers_certificate_passes() {
        let authority = Authority::new("chain test");
        let key = new_key();
        let chain = |names: &[&str], from, to| authority.chain(&key, names, now() + from, now() + to);
        let good = chain(&[NAME], -DAY, DAY);
        let info = check_chain(good.as_bytes(), NAME, Some(&key)).unwrap();
        assert_eq!(info.not_after - info.not_before, 2 * DAY);
        let refusal = |chain: &str, key: Option<&SecretKey>| {
            check_chain(chain.as_bytes(), NAME, key).unwrap_err().to_string()
        };
        assert_eq!(refusal(&good, Some(&new_key())), "the relay sent a certificate for another key");
        for names in [&["other.akdbx.link"][..], &[NAME, "other.akdbx.link"], &[NAME, "127.0.0.1"]] {
            assert_eq!(
                refusal(&chain(names, -DAY, DAY), None),
                "the relay sent a certificate for another name"
            );
        }
        for bad in [
            "not a certificate",
            &chain(&[], -DAY, DAY),
            &chain(&[NAME], DAY, -DAY),
            &good.repeat(5),
            &good.replacen("MI", "MJ", 1),
        ] {
            assert_eq!(refusal(bad, None), INVALID_CHAIN);
        }
        // Text between the certificates is dropped.
        assert_eq!(certificates_only(format!("x\n{good}y").as_bytes()), good.as_bytes());
    }

    #[test]
    fn a_certificate_renews_in_the_last_third_of_its_life() {
        let info = CertificateInfo { not_before: 0, not_after: 90 * DAY };
        assert_eq!(info.renew_at(), (60 * DAY) as f64);
        let facts = CertificateInfo { not_before: 0, not_after: 100 }.facts();
        assert_eq!(facts[0].1, "1970-01-01T00:01:40Z");
        assert_eq!(facts[1].1, "1970-01-01T00:01:06Z");
    }
}
