use super::synthetic::{APP, Key, Phone, new_key, signer, tlv};
use super::*;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::{KeyPair, PublicKeyData};

const CHALLENGE: &[u8] = b"challenge";

impl Phone {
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
    assert_eq!(phone.check(&phone.chain(&Key::default(), CHALLENGE), &phone.key, CHALLENGE), Ok(accepted));
    let strong = phone.chain(&Key { level: 2, timeout: None, ..Key::default() }, CHALLENGE);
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
        let error = phone.refusal(&phone.chain(&key, CHALLENGE), &phone.key, CHALLENGE);
        assert!(error.contains(reason), "{error}");
    }
}

#[test]
fn a_chain_of_another_key_root_or_order_is_refused() {
    let phone = Phone::new();
    let chain = phone.chain(&Key::default(), CHALLENGE);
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
    let description = Key::default().description(CHALLENGE);
    let attesting = phone.chain_of(description.clone(), Some(description));
    has(phone.refusal(&attesting, &phone.key, CHALLENGE), "describes a key of its own");
}

#[test]
fn a_damaged_key_description_is_refused() {
    let phone = Phone::new();
    let good = Key::default().description(CHALLENGE);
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
