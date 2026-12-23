//! A vault that another application locked with a hardware key opens with the key's response.

use akdbx::persistence::{OpenError, open_encrypted};
use akdbx::unlock_keys::{key_material, parse_hex, read_challenge, uses_hardware_key};
use std::path::{Path, PathBuf};

const SEED: &str = "011ed85afa703341893596fba2da60b6cacabaa5468a0e9ea74698b901bc89ab";
const RESPONSE: &str = "ae7244b336f3360e4669ec9eaf4ddc23785aef03";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

#[test]
fn the_challenge_and_the_composite_key_match_the_other_application() {
    let path = fixture("hardware-key-kdbx4.kdbx");
    let encrypted = std::fs::read(&path).unwrap();
    let seed = parse_hex(SEED, 32).unwrap();
    assert_eq!(read_challenge(&path).unwrap(), *seed);

    let material = key_material(None, Some(&parse_hex(RESPONSE, 20).unwrap())).unwrap().unwrap();
    assert!(uses_hardware_key(Some(&material)));
    let vault = open_encrypted(&encrypted, Some("demo"), Some(&material)).unwrap();
    let titles: Vec<_> =
        vault.entries().iter().map(|entry| entry.title(&vault).unwrap().to_owned()).collect();
    assert_eq!(titles, ["Demo entry"]);

    let other = key_material(None, Some(&[0; 20])).unwrap();
    assert!(matches!(
        open_encrypted(&encrypted, Some("demo"), other.as_deref().map(Vec::as_slice)),
        Err(OpenError::Credentials)
    ));
}

#[test]
fn a_file_without_a_supported_challenge_has_none() {
    assert_eq!(read_challenge(&fixture("empty-3.1.kdbx")), None);
    assert_eq!(read_challenge(&fixture("README.md")), None);
}
