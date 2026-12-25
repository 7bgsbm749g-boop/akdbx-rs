//! Checks of a certificate signing request.
//!
//! A broker sends a request (never a private key). The relay accepts it only when it names exactly the broker's own
//! host name, so that no broker can get a certificate for another name through the relay.

use crate::text::strip;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use rsa::{BigUint, Pkcs1v15Sign, RsaPublicKey};
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use x509_parser::asn1_rs::Header;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::cri_attributes::{ParsedCriAttribute, X509CriAttribute};
use x509_parser::extensions::{GeneralName, ParsedExtension, X509Extension};
use x509_parser::oid_registry::{
    OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_PKCS1_RSAENCRYPTION, OID_PKCS1_SHA224WITHRSA,
    OID_PKCS1_SHA256WITHRSA, OID_PKCS1_SHA384WITHRSA, OID_PKCS1_SHA512WITHRSA, OID_PKCS9_EXTENSION_REQUEST,
    OID_SIG_ECDSA_WITH_SHA224, OID_SIG_ECDSA_WITH_SHA256, OID_SIG_ECDSA_WITH_SHA384,
    OID_SIG_ECDSA_WITH_SHA512, OID_X509_COMMON_NAME, OID_X509_EXT_BASIC_CONSTRAINTS,
    OID_X509_EXT_EXTENDED_KEY_USAGE, OID_X509_EXT_KEY_USAGE, OID_X509_EXT_SUBJECT_ALT_NAME, Oid,
};
use x509_parser::prelude::FromDer;
use x509_parser::public_key::PublicKey;

pub const MAX_PEM: usize = 16 * 1024;
const RSA_KEY_BITS: [usize; 3] = [2048, 3072, 4096];
const SIGNATURE: &str = "csr signature is not valid";
const UNCHECKED: &str = "csr signature could not be checked";
const UNPARSED: &str = "csr could not be parsed";
const EXTENSIONS: &str = "csr extensions could not be parsed";

/// Why a request is refused. The text goes to the broker.
pub type Refused = &'static str;

/// Check a PEM request for this name. Gives its DER form.
pub fn validate(pem: &str, expected_name: &str) -> Result<Vec<u8>, Refused> {
    if strip(pem).is_empty() {
        return Err("csr must be a PEM string");
    }
    if !pem.is_ascii() {
        return Err("csr must be ASCII PEM");
    }
    if pem.len() > MAX_PEM {
        return Err("csr is too large");
    }
    if pem.matches("-----BEGIN CERTIFICATE REQUEST-----").count() != 1 {
        return Err("csr must contain exactly one CERTIFICATE REQUEST block");
    }
    let blocks = pem::parse_many(pem).map_err(|_| UNPARSED)?;
    let block = blocks.into_iter().find(|block| block.tag() == "CERTIFICATE REQUEST").ok_or(UNPARSED)?;
    let der = block.into_contents();
    check(&der, expected_name)?;
    Ok(der)
}

/// An element in DER.
fn element(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length = parts.iter().map(|part| part.len()).sum::<usize>();
    let bytes = length.to_be_bytes();
    let used = &bytes[bytes.iter().take_while(|byte| **byte == 0).count()..];
    let mut data = vec![tag];
    match length {
        ..128 => data.push(length as u8),
        _ => data.extend([&[0x80 | used.len() as u8], used].concat()),
    }
    parts.iter().for_each(|part| data.extend_from_slice(part));
    data
}

/// Whether the bytes around the signed part are the only encoding of what was parsed. The parser is less strict,
/// and the signature protects only the part inside.
fn is_exact(der: &[u8], request: &X509CertificationRequest) -> bool {
    let name = element(6, &[request.signature_algorithm.algorithm.as_bytes()]);
    let signature = element(3, &[&[0], &request.signature_value.data]);
    // An algorithm for RSA has a NULL parameter.
    [&[][..], &[5, 0]].into_iter().any(|parameter| {
        let algorithm = element(0x30, &[&name, parameter]);
        element(0x30, &[request.certification_request_info.raw, &algorithm, &signature]) == der
    })
}

fn check(der: &[u8], expected_name: &str) -> Result<(), Refused> {
    let (_, request) = X509CertificationRequest::from_der(der).map_err(|_| UNPARSED)?;
    let info = &request.certification_request_info;
    if !is_exact(der, &request) || info.version.0 != 0 || info.subject_pki.subject_public_key.unused_bits != 0
    {
        return Err(UNPARSED);
    }
    check_signature(&request)?;
    check_subject(&request, expected_name)?;
    check_extensions(&request, expected_name)?;
    let mut attributes = request.certification_request_info.iter_attributes();
    if attributes.any(|attribute| attribute.oid != OID_PKCS9_EXTENSION_REQUEST) {
        return Err("csr contains an attribute that is not allowed");
    }
    if !info.iter_attributes().all(|attribute| is_only_list(&request, attribute)) {
        return Err(EXTENSIONS);
    }
    Ok(())
}

/// The hash of the signed data, and the DER header in front of it in an RSA signature.
fn hash(bits: u16, data: &[u8]) -> Option<(Vec<u8>, Box<[u8]>)> {
    // The last arc of the hash identifier (2.16.840.1.101.3.4.2.x).
    let (arc, hash) = match bits {
        224 => (4, Sha224::digest(data).to_vec()),
        256 => (1, Sha256::digest(data).to_vec()),
        384 => (2, Sha384::digest(data).to_vec()),
        512 => (3, Sha512::digest(data).to_vec()),
        _ => return None,
    };
    let length = hash.len() as u8;
    let oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, arc];
    let header =
        [&[0x30, 17 + length, 0x30, 0x0d, 0x06, 0x09][..], &oid, &[0x05, 0x00, 0x04, length]].concat();
    Some((hash, header.into()))
}

/// The key must be a P-256 or RSA key, and the request must be signed with it.
fn check_signature(request: &X509CertificationRequest) -> Result<(), Refused> {
    let info = &request.certification_request_info;
    let hash_bits = |algorithms: &[(Oid, u16)]| {
        let found = algorithms.iter().find(|(oid, _)| *oid == request.signature_algorithm.algorithm);
        found.map(|(_, bits)| *bits).ok_or(UNCHECKED)
    };
    let signature = &request.signature_value.data[..];
    let key = &info.subject_pki;
    if key.algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY {
        let curve =
            key.algorithm.parameters.as_ref().and_then(|curve| curve.as_oid().ok()).ok_or(UNPARSED)?;
        if curve != OID_EC_P256 {
            return Err("ECDSA keys must use P-256");
        }
        let algorithms = [
            (OID_SIG_ECDSA_WITH_SHA224, 224),
            (OID_SIG_ECDSA_WITH_SHA256, 256),
            (OID_SIG_ECDSA_WITH_SHA384, 384),
            (OID_SIG_ECDSA_WITH_SHA512, 512),
        ];
        let bits = hash_bits(&algorithms)?;
        let point = VerifyingKey::from_sec1_bytes(&key.subject_public_key.data).map_err(|_| UNCHECKED)?;
        let (hash, _) = hash(bits, info.raw).ok_or(UNCHECKED)?;
        let signature = Signature::from_der(signature).map_err(|_| SIGNATURE)?;
        return point.verify_prehash(&hash, &signature).map_err(|_| SIGNATURE);
    }
    if key.algorithm.algorithm != OID_PKCS1_RSAENCRYPTION {
        return Err("key must be ECDSA P-256 or RSA 2048 or larger");
    }
    let Ok(PublicKey::RSA(numbers)) = key.parsed() else { return Err(UNCHECKED) };
    let modulus = BigUint::from_bytes_be(numbers.modulus);
    if !RSA_KEY_BITS.contains(&modulus.bits()) {
        return Err("RSA keys must be 2048, 3072 or 4096 bits");
    }
    let algorithms = [
        (OID_PKCS1_SHA224WITHRSA, 224),
        (OID_PKCS1_SHA256WITHRSA, 256),
        (OID_PKCS1_SHA384WITHRSA, 384),
        (OID_PKCS1_SHA512WITHRSA, 512),
    ];
    let bits = hash_bits(&algorithms)?;
    let public =
        RsaPublicKey::new(modulus, BigUint::from_bytes_be(numbers.exponent)).map_err(|_| UNCHECKED)?;
    let (hash, prefix) = hash(bits, info.raw).ok_or(UNCHECKED)?;
    let padding = Pkcs1v15Sign { hash_len: Some(hash.len()), prefix };
    public.verify(padding, &hash, signature).map_err(|_| SIGNATURE)
}

fn check_subject(request: &X509CertificationRequest, expected_name: &str) -> Result<(), Refused> {
    for attribute in request.certification_request_info.subject.iter_attributes() {
        if attribute.attr_type() != &OID_X509_COMMON_NAME {
            return Err("subject may contain only a common name");
        }
        if !attribute.as_str().is_ok_and(|name| name.to_lowercase() == expected_name) {
            return Err("subject common name must equal the broker name");
        }
    }
    Ok(())
}

/// Whether the request ends with this one list of extensions. The parser reads only the first list of an attribute,
/// so a second one could hold a name that nothing here checks.
fn is_only_list(request: &X509CertificationRequest, attribute: &X509CriAttribute) -> bool {
    let info = &request.certification_request_info;
    let Ok((list, _)) = Header::from_der(attribute.value) else { return false };
    let kind = element(6, &[attribute.oid.as_bytes()]);
    let attributes = element(0xa0, &[&element(0x30, &[&kind, &element(0x31, &[list])])]);
    info.iter_attributes().count() == 1 && info.raw.ends_with(&attributes)
}

fn check_extensions(request: &X509CertificationRequest, expected_name: &str) -> Result<(), Refused> {
    let mut requests = request.certification_request_info.iter_attributes();
    let requested = requests.find(|attribute| attribute.oid == OID_PKCS9_EXTENSION_REQUEST);
    let extensions: &[X509Extension] = match requested.map(|attribute| attribute.parsed_attribute()) {
        Some(ParsedCriAttribute::ExtensionRequest(request)) => &request.extensions,
        Some(_) => return Err(EXTENSIONS),
        None => &[],
    };
    for (index, extension) in extensions.iter().enumerate() {
        let repeated = extensions[..index].iter().any(|earlier| earlier.oid == extension.oid);
        if repeated || matches!(extension.parsed_extension(), ParsedExtension::ParseError { .. }) {
            return Err(EXTENSIONS);
        }
    }
    let mut alternative_names = None;
    for extension in extensions {
        let allowed = [
            OID_X509_EXT_SUBJECT_ALT_NAME,
            OID_X509_EXT_KEY_USAGE,
            OID_X509_EXT_EXTENDED_KEY_USAGE,
            OID_X509_EXT_BASIC_CONSTRAINTS,
        ];
        if !allowed.contains(&extension.oid) {
            return Err("csr contains an extension that is not allowed");
        }
        match extension.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(names) => alternative_names = Some(&names.general_names),
            ParsedExtension::BasicConstraints(constraints) if constraints.ca => {
                return Err("csr must not request a CA certificate");
            }
            _ => {}
        }
    }
    let names = alternative_names.ok_or("csr must contain a subjectAltName extension")?;
    let [name] = &names[..] else { return Err("csr must contain exactly one subjectAltName entry") };
    match name {
        GeneralName::DNSName(name) if name.to_lowercase() == expected_name => Ok(()),
        GeneralName::DNSName(_) => Err("the DNS name must equal the broker name"),
        GeneralName::Invalid(..) => Err(EXTENSIONS),
        _ => Err("the subjectAltName entry must be a DNS name"),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use rcgen::{
        CertificateParams, CustomExtension, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
        KeyUsagePurpose, SanType,
    };

    const NAME: &str = "abcdefghijkl.akdbx.link";

    pub fn p256_key() -> KeyPair {
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
    }

    pub fn parameters(names: &[&str]) -> CertificateParams {
        let names: Vec<String> = names.iter().map(ToString::to_string).collect();
        let mut parameters = CertificateParams::new(names).unwrap();
        parameters.distinguished_name = DistinguishedName::new();
        parameters
    }

    pub fn pem(parameters: &CertificateParams, key: &KeyPair) -> String {
        parameters.serialize_request(key).unwrap().pem().unwrap()
    }

    /// A good request for the name, from a new P-256 key.
    pub fn request(name: &str) -> String {
        pem(&parameters(&[name]), &p256_key())
    }

    fn check(change: impl FnOnce(&mut CertificateParams)) -> Result<Vec<u8>, Refused> {
        let mut parameters = parameters(&[NAME]);
        change(&mut parameters);
        validate(&pem(&parameters, &p256_key()), NAME)
    }

    #[test]
    fn a_request_for_the_own_name_is_accepted() {
        let der = check(|_| {}).unwrap();
        assert!(X509CertificationRequest::from_der(&der).unwrap().0.is_empty());
        check(|p| p.distinguished_name.push(DnType::CommonName, "ABCDEFGHIJKL.akdbx.link")).unwrap();
        check(|p| p.subject_alt_names = vec![SanType::DnsName(NAME.to_uppercase().try_into().unwrap())])
            .unwrap();
        check(|p| {
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        })
        .unwrap();
        let key = rsa::RsaPrivateKey::new(&mut crate::acme::SystemRandom, 2048).unwrap();
        let der = rsa::pkcs8::EncodePrivateKey::to_pkcs8_der(&key).unwrap();
        let key = KeyPair::try_from(der.as_bytes()).unwrap();
        validate(&pem(&parameters(&[NAME]), &key), NAME).unwrap();
    }

    #[test]
    fn other_requests_are_refused() {
        let ip = SanType::IpAddress([192, 0, 2, 1].into());
        for (found, why) in [
            (check(|p| p.subject_alt_names.clear()), "csr must contain a subjectAltName extension"),
            (
                check(|p| p.subject_alt_names.push(SanType::DnsName("b.link".try_into().unwrap()))),
                "csr must contain exactly one subjectAltName entry",
            ),
            (
                check(|p| p.subject_alt_names = vec![SanType::DnsName("www.akdbx.link".try_into().unwrap())]),
                "the DNS name must equal the broker name",
            ),
            (check(|p| p.subject_alt_names = vec![ip]), "the subjectAltName entry must be a DNS name"),
            (
                check(|p| p.distinguished_name.push(DnType::CommonName, "www.akdbx.link")),
                "subject common name must equal the broker name",
            ),
            (
                check(|p| p.distinguished_name.push(DnType::OrganizationName, "x")),
                "subject may contain only a common name",
            ),
            (
                check(|p| {
                    p.custom_extensions =
                        vec![CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 24], vec![0x30, 0])]
                }),
                "csr contains an extension that is not allowed",
            ),
        ] {
            assert_eq!(found, Err(why));
        }
        let ca = CustomExtension::from_oid_content(&[2, 5, 29, 19], vec![0x30, 3, 1, 1, 0xff]);
        assert_eq!(check(|p| p.custom_extensions = vec![ca]), Err("csr must not request a CA certificate"));
        let p384 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        assert_eq!(validate(&pem(&parameters(&[NAME]), &p384), NAME), Err("ECDSA keys must use P-256"));
        let ed25519 = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        assert_eq!(
            validate(&pem(&parameters(&[NAME]), &ed25519), NAME),
            Err("key must be ECDSA P-256 or RSA 2048 or larger")
        );
    }

    /// A signed request with these attributes, each with these values.
    fn with_attributes(attributes: &[&[&str]]) -> Vec<u8> {
        use p256::ecdsa::signature::Signer;
        let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let curve =
            [element(6, &[OID_KEY_TYPE_EC_PUBLIC_KEY.as_bytes()]), element(6, &[OID_EC_P256.as_bytes()])]
                .concat();
        let public = element(0x30, &[&element(0x30, &[&curve]), &element(3, &[&[0], point.as_bytes()])]);
        let extensions = |name: &&str| {
            let names = element(4, &[&element(0x30, &[&element(0x82, &[name.as_bytes()])])]);
            let extension =
                element(0x30, &[&element(6, &[OID_X509_EXT_SUBJECT_ALT_NAME.as_bytes()]), &names]);
            element(0x30, &[&extension])
        };
        let attributes: Vec<u8> = attributes
            .iter()
            .flat_map(|names| {
                let values: Vec<u8> = names.iter().flat_map(extensions).collect();
                let kind = element(6, &[OID_PKCS9_EXTENSION_REQUEST.as_bytes()]);
                element(0x30, &[&kind, &element(0x31, &[&values])])
            })
            .collect();
        let info = element(
            0x30,
            &[&element(2, &[&[0]]), &element(0x30, &[]), &public, &element(0xa0, &[&attributes])],
        );
        let signature: Signature = key.sign(&info);
        let algorithm = element(0x30, &[&element(6, &[OID_SIG_ECDSA_WITH_SHA256.as_bytes()])]);
        element(0x30, &[&info, &algorithm, &element(3, &[&[0], signature.to_der().as_bytes()])])
    }

    #[test]
    fn a_second_list_of_extensions_is_refused() {
        let check = |attributes: &[&[&str]]| super::check(&with_attributes(attributes), NAME);
        assert_eq!(check(&[&[NAME]]), Ok(()));
        assert_eq!(check(&[&["www.akdbx.link"]]), Err("the DNS name must equal the broker name"));
        for attributes in [&[&[NAME][..], &["www.akdbx.link"]][..], &[&[NAME, "www.akdbx.link"]]] {
            assert_eq!(check(attributes), Err(EXTENSIONS), "{attributes:?}");
        }
    }

    #[test]
    fn other_texts_are_refused() {
        let good = request(NAME);
        for (text, why) in [
            (" \n".to_owned(), "csr must be a PEM string"),
            (format!("é{good}"), "csr must be ASCII PEM"),
            (format!("{good}{}", " ".repeat(MAX_PEM)), "csr is too large"),
            ("hello".to_owned(), "csr must contain exactly one CERTIFICATE REQUEST block"),
            (format!("{good}{good}"), "csr must contain exactly one CERTIFICATE REQUEST block"),
            (good.replace("-----END", "-----EN"), UNPARSED),
            (good.replacen("\nMI", "\nAA", 1), UNPARSED),
        ] {
            assert_eq!(validate(&text, NAME), Err(why));
        }
        validate(&format!("text\n{}", good.replace('\n', "\r\n")), NAME).unwrap();
    }

    #[test]
    fn changed_bytes_are_refused() {
        let der = validate(&request(NAME), NAME).unwrap();
        for bit in 0..der.len() * 8 {
            let mut changed = der.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            let text = pem::encode(&pem::Pem::new("CERTIFICATE REQUEST", changed));
            assert!(validate(&text, NAME).is_err(), "bit {bit} of {der:02x?}");
        }
    }
}
