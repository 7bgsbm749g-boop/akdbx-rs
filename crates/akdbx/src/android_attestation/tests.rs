use super::*;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, Issuer, KeyPair, PublicKeyData};

const APP: &str = "org.akdbx.provider";
const CHALLENGE: &[u8] = b"challenge";

fn signer() -> Digest256 {
    Sha256::digest(b"synthetic signing certificate").into()
}

// ----- DER of synthetic key descriptions -----

fn tlv(first: u8, number: u64, content: &[u8]) -> Vec<u8> {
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

struct Key {
    level: i64,
    purpose: i64,
    user: bool,
    timeout: Option<i64>,
    free: bool,
    package: &'static str,
    digests: Vec<Digest256>,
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
    fn description(&self) -> Vec<u8> {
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
            octets(CHALLENGE),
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

fn new_key() -> KeyPair {
    KeyPair::generate().unwrap()
}

/// An attestation root, a batch key under it, and an attested key.
struct Phone {
    root: KeyPair,
    batch: KeyPair,
    key: KeyPair,
}

impl Phone {
    fn new() -> Self {
        Phone { root: new_key(), batch: new_key(), key: new_key() }
    }

    fn chain_of(&self, description: Vec<u8>, batch: Option<Vec<u8>>) -> Vec<Vec<u8>> {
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

    fn chain(&self, key: &Key) -> Vec<Vec<u8>> {
        self.chain_of(key.description(), None)
    }

    fn check(&self, chain: &[Vec<u8>], key: &KeyPair, challenge: &[u8]) -> Result<AttestedKey> {
        let roots = [Sha256::digest(self.root.subject_public_key_info()).into()];
        let rules = Rules { roots: &roots, apps: Some(&[(APP, signer())]), need_user: true };
        describe_with(chain, &key.subject_public_key_info(), challenge, rules)
    }

    fn refusal(&self, chain: &[Vec<u8>], key: &KeyPair, challenge: &[u8]) -> String {
        self.check(chain, key, challenge).unwrap_err().to_string()
    }
}

// ----- a real phone and Google's roots -----

fn pem(text: &str) -> Vec<Vec<u8>> {
    text.split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .map(|part| {
            let body = part.split("-----END").next().unwrap();
            STANDARD.decode(body.split_whitespace().collect::<String>()).unwrap()
        })
        .collect()
}

fn public_key(certificate: &[u8]) -> Vec<u8> {
    Certificate::parse(certificate).unwrap().public_key().to_vec()
}

#[test]
fn the_pinned_roots_are_the_keys_of_googles_published_roots() {
    let text = include_str!("../../tests/fixtures/android-attestation-roots.json");
    let texts: Vec<String> = serde_json::from_str(text).unwrap();
    let mut found = BTreeSet::new();
    for data in texts.iter().flat_map(|text| pem(text)) {
        let root = Certificate::parse(&data).unwrap();
        // One root each with an RSA, an ECDSA P-384 and an ML-DSA-87 signature.
        assert!(root.issued_by(&root));
        found.insert(Digest256::from(Sha256::digest(root.public_key())));
        let mut damaged = data.clone();
        *damaged.last_mut().unwrap() ^= 1;
        let damaged = Certificate::parse(&damaged).unwrap();
        assert!(!damaged.issued_by(&damaged));
    }
    assert_eq!(found, BTreeSet::from(ROOTS));
}

#[test]
fn a_real_chain_is_read_and_its_key_without_user_unlock_is_refused() {
    let chain = pem(include_str!("../../tests/fixtures/android-attestation-tee.pem"));
    let public = public_key(&chain[0]);
    let check = |challenge: &[u8], rules| describe_with(&chain, &public, challenge, rules);
    let error = |challenge: &[u8], rules| check(challenge, rules).unwrap_err().to_string();
    // The phone's key works without a user unlock and belongs to system packages.
    let rules = Rules::default();
    assert_eq!(
        describe(&chain, &public, b"abc").unwrap_err().to_string(),
        "the key can be used without the user's unlock"
    );
    assert!(error(b"abc", Rules { need_user: false, ..rules }).contains("another app"));
    let any = Rules { need_user: false, apps: None, ..rules };
    let expected = AttestedKey { level: "TEE", boot: Some("unverified"), locked: Some(false) };
    assert_eq!(check(b"abc", any), Ok(expected));
    assert_eq!(
        crate::json::spaced(&expected.to_json()),
        r#"{"level": "TEE", "boot": "unverified", "locked": false}"#
    );
    assert!(error(b"abd", any).contains("another broker"));
}

// ----- each rule -----

#[test]
fn a_key_of_the_app_in_secure_hardware_that_needs_the_user_is_accepted() {
    let phone = Phone::new();
    let accepted = AttestedKey { level: "TEE", boot: Some("verified"), locked: Some(true) };
    assert_eq!(phone.check(&phone.chain(&Key::default()), &phone.key, CHALLENGE), Ok(accepted));
    let strong = phone.chain(&Key { level: 2, timeout: None, ..Key::default() });
    assert_eq!(phone.check(&strong, &phone.key, CHALLENGE).unwrap().level, "StrongBox");
}

#[test]
fn a_key_that_breaks_a_rule_is_refused() {
    let phone = Phone::new();
    let other = Sha256::digest(b"other").into();
    for (key, reason) in [
        (Key { level: 0, ..Key::default() }, "not in secure hardware"),
        (Key { user: false, timeout: None, ..Key::default() }, "without the user's unlock"),
        (Key { free: true, ..Key::default() }, "without the user's unlock"),
        (Key { timeout: Some(3600), ..Key::default() }, "more than 120 seconds"),
        (Key { timeout: Some(-1), ..Key::default() }, "more than 120 seconds"),
        (Key { purpose: 0, ..Key::default() }, "not a P-256 signing key"),
        (Key { package: "org.example.other", ..Key::default() }, "another app"),
        (Key { digests: vec![other], ..Key::default() }, "another app"),
        (Key { digests: vec![signer(), other], ..Key::default() }, "another app"),
    ] {
        let error = phone.refusal(&phone.chain(&key), &phone.key, CHALLENGE);
        assert!(error.contains(reason), "{error}");
    }
}

#[test]
fn a_chain_of_another_key_root_or_order_is_refused() {
    let phone = Phone::new();
    let chain = phone.chain(&Key::default());
    let has = |error: String, text: &str| assert!(error.contains(text), "{error}");
    has(phone.refusal(&chain, &new_key(), CHALLENGE), "another key");
    has(phone.refusal(&chain, &phone.key, b"other challenge"), "another broker");
    let error = describe(&chain, &phone.key.subject_public_key_info(), CHALLENGE).unwrap_err();
    has(error.to_string(), "Google's attestation roots");
    let swapped = [chain[0].clone(), chain[2].clone(), chain[1].clone()];
    has(phone.refusal(&swapped, &phone.key, CHALLENGE), "not signed in order");
    has(phone.refusal(&chain[..1], &phone.key, CHALLENGE), "2 to 8");
    let damaged = [chain[0].clone(), b"not a certificate".to_vec(), chain[2].clone()];
    has(phone.refusal(&damaged, &phone.key, CHALLENGE), "cannot be read");
    // A key that attests other keys may not stand above the first certificate.
    let description = Key::default().description();
    let attesting = phone.chain_of(description.clone(), Some(description));
    has(phone.refusal(&attesting, &phone.key, CHALLENGE), "describes a key of its own");
}

#[test]
fn a_damaged_key_description_is_refused() {
    let phone = Phone::new();
    let good = Key::default().description();
    for cut in (0..good.len()).step_by(7) {
        assert!(phone.check(&phone.chain_of(good[..cut].to_vec(), None), &phone.key, CHALLENGE).is_err());
    }
}

#[test]
fn numbers_of_any_length_are_read() {
    let read = |content: &[u8]| der::one(&tlv(0, Class::INTEGER, content)).unwrap().integer();
    assert_eq!(read(&[0xff]), Ok(-1));
    assert_eq!(read(&[&[0; 12][..], &[1]].concat()), Ok(1));
    assert_eq!(read(&[&[0xff; 12][..], &[0x80]].concat()), Ok(-128));
    assert_eq!(read(&[&[0; 4][..], &[0x80, 0, 0, 0, 0, 0, 0, 0]].concat()), Ok(i64::MAX));
    assert_eq!(read(&[&[0xff; 4][..], &[0; 8]].concat()), Ok(i64::MIN));
    assert!(read(&[]).is_err());
}
