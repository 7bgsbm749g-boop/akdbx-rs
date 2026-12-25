//! Unlock keys that the user brings to the private page.
//!
//! A key file or a hardware key can join the master password, or replace it in a vault that has none.
//! The page uploads the key file over the same HTTPS connection as the password; the broker keeps it only
//! in memory. A hardware key answers an HMAC-SHA1 challenge, and its response is a secret like the password.
//!
//! The KDBX 4 composite key with a hardware key is `SHA-256(SHA-256(password) || key-file key ||
//! SHA-256(response))`, and the challenge is the key derivation seed. The codec hashes
//! `SHA-256(password) || key-file key`, so it gets a key file in memory whose key is `key-file key ||
//! SHA-256(response)`. Only KDBX 4 vaults with an Argon2 key derivation work this way.

use crate::hardware_key::{self, HardwareKeyError};
use crate::persistence::OpenError;
use akdbx_kdbx::{Vault, header_challenge, keyfile};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const KEYFILE_LIMIT: usize = 1024 * 1024;
pub const RESPONSE_BYTES: usize = 20;
/// A key may answer on both slots, and a user may have several keys.
pub const MAX_RESPONSES: usize = 4;
/// The first bytes of the key file in memory that carries a hardware key response. Quick unlock and a restart keep
/// such a key file, and compare it byte for byte. Other versions of the broker know by these bytes that a save must
/// keep the seed of the key derivation, which is the challenge of the key.
const MARKER: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><KeyFile><Meta><Version>2.0</Version>\
                      <Generator>akdbx challenge-response</Generator></Meta>";
const PLAIN: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><KeyFile><Meta><Version>2.0</Version></Meta>";
const HEADER_LIMIT: u64 = 1024 * 1024;
const SEARCH_INCOMPLETE: HardwareKeyError = HardwareKeyError(
    "the hardware key search ran out of time; try again and touch the key as soon as it flashes",
);

pub type Secret = Zeroizing<Vec<u8>>;

/// Keys from the page. `responses` answer `challenge` and come from a key on the browsing computer;
/// `broker_key` asks the key on the broker's own computer instead.
#[derive(Clone, Default)]
pub struct UnlockKeys {
    pub keyfile: Option<Secret>,
    pub challenge: Option<Vec<u8>>,
    pub responses: Vec<Secret>,
    pub broker_key: bool,
    /// The open vault's whole key material, from a quick unlock.
    pub material: Option<Secret>,
    /// The result of the key derivation, also from a quick unlock. The vault opens without it, but later.
    pub derived: Option<Secret>,
}

impl UnlockKeys {
    pub fn hardware(&self) -> bool {
        !self.responses.is_empty() || self.broker_key
    }
}

// Never show key material in a panic message or log.
impl fmt::Debug for UnlockKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UnlockKeys(keyfile={}, responses={}, broker_key={}, material={}, derived={})",
            self.keyfile.is_some(),
            self.responses.len(),
            self.broker_key,
            self.material.is_some(),
            self.derived.is_some()
        )
    }
}

/// The challenge of the vault file now, for the page.
pub fn read_challenge(database: &Path) -> Option<Vec<u8>> {
    let mut header = Vec::new();
    File::open(database).ok()?.take(HEADER_LIMIT).read_to_end(&mut header).ok()?;
    header_challenge(&header)
}

/// Exactly `size` bytes of hex; whitespace is ignored.
pub fn parse_hex(text: &str, size: usize) -> Option<Secret> {
    let digits: Zeroizing<String> = Zeroizing::new(text.split_whitespace().collect());
    if digits.len() != 2 * size {
        return None;
    }
    keyfile::unhex(&digits).map(Zeroizing::new)
}

/// The key file that the vault opens with, in memory. The error is a damaged XML key file.
pub fn key_material(keyfile: Option<&[u8]>, response: Option<&[u8]>) -> Result<Option<Secret>, OpenError> {
    if keyfile.is_none() && response.is_none() {
        return Ok(None);
    }
    let mut key = Zeroizing::new(Vec::new());
    if let Some(data) = keyfile {
        key.extend_from_slice(&keyfile::key(data).ok_or(OpenError::KeyFile)?);
    }
    if let Some(response) = response {
        key.extend_from_slice(&Zeroizing::new(Sha256::digest(response).to_vec()));
    }
    let hex = |data: &[u8]| Zeroizing::new(data.iter().map(|b| format!("{b:02X}")).collect::<String>());
    let check = hex(&Sha256::digest(&key)[..4]);
    let mut material = Zeroizing::new(Vec::with_capacity(512));
    for part in [
        if response.is_some() { MARKER } else { PLAIN },
        "<Key><Data Hash=\"",
        &check,
        "\">",
        &hex(&key),
        "</Data></Key></KeyFile>",
    ] {
        material.extend_from_slice(part.as_bytes());
    }
    Ok(Some(material))
}

/// The responses to try, and whether every key was asked.
fn candidates(
    keys: Option<&UnlockKeys>,
    seed: Option<Vec<u8>>,
) -> Result<(Vec<Option<Secret>>, bool), OpenError> {
    let Some(keys) = keys.filter(|keys| keys.hardware()) else { return Ok((vec![None], true)) };
    if !keys.responses.is_empty() {
        if seed.is_none() || keys.challenge != seed {
            return Err(OpenError::ChallengeChanged);
        }
        return Ok((keys.responses.iter().cloned().map(Some).collect(), true));
    }
    let seed = seed.ok_or(HardwareKeyError("this vault does not use a hardware key"))?;
    let mut found = hardware_key::responses(&seed)?;
    found.found.truncate(MAX_RESPONSES);
    Ok((found.found.into_iter().map(Some).collect(), found.complete))
}

/// Open with each hardware key response in turn; one wrong set of keys is one failure. A changed
/// challenge or a silent key says nothing about the password.
pub fn open_with_keys(
    encrypted: &[u8],
    password: Option<&str>,
    key_bytes: Option<&[u8]>,
    keys: Option<&UnlockKeys>,
    opener: impl Fn(&[u8], Option<&str>, Option<&[u8]>) -> Result<Vault, OpenError>,
) -> Result<Vault, OpenError> {
    if let Some(material) = keys.and_then(|keys| keys.material.as_ref()) {
        return opener(encrypted, password, Some(material));
    }
    let seed = keys.filter(|keys| keys.hardware()).and_then(|_| header_challenge(encrypted));
    let (candidates, complete) = candidates(keys, seed)?;
    for response in candidates {
        let material = key_material(key_bytes, response.as_ref().map(|value| value.as_slice()))?;
        match opener(encrypted, password, material.as_ref().map(|value| value.as_slice())) {
            Err(OpenError::Credentials) => {}
            result => return result,
        }
    }
    // When time cut the key search short, the right slot may not have answered: not a failed attempt.
    Err(if complete { OpenError::Credentials } else { SEARCH_INCOMPLETE.into() })
}

/// Whether the page's keys are the ones that the open vault was unlocked with. It reads no vault file and
/// derives no key, so a file that another program changed since cannot decide.
pub fn held_keys_match(
    vault: &Vault,
    password: Option<&str>,
    keys: Option<&UnlockKeys>,
    configured_keyfile: Option<&Path>,
) -> Result<bool, OpenError> {
    let same = |left: &[u8], right: &[u8]| bool::from(left.ct_eq(right));
    match (password, vault.password()) {
        (None, None) => {}
        (Some(given), Some(held)) if same(given.as_bytes(), held.as_bytes()) => {}
        _ => return Ok(false),
    }
    let held = vault.keyfile();
    if let Some(material) = keys.and_then(|keys| keys.material.as_ref()) {
        return Ok(held.is_some_and(|held| same(material, held)));
    }
    let mut key_bytes = keys.and_then(|keys| keys.keyfile.clone());
    if key_bytes.is_none()
        && let Some(path) = configured_keyfile
    {
        key_bytes = Some(Zeroizing::new(std::fs::read(path)?));
    }
    let seed = keys.filter(|keys| keys.hardware()).and_then(|_| vault.challenge());
    let (candidates, complete) = candidates(keys, seed)?;
    for response in candidates {
        let material = key_material(
            key_bytes.as_ref().map(|value| value.as_slice()),
            response.as_ref().map(|value| value.as_slice()),
        )?;
        match (&material, held) {
            (None, None) => return Ok(true),
            (Some(material), Some(held)) if same(material, held) => return Ok(true),
            _ => {}
        }
    }
    if complete { Ok(false) } else { Err(SEARCH_INCOMPLETE.into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use akdbx_kdbx::{Cipher, Kdf};

    const KDF: Kdf = Kdf::Argon2 { id: false, iterations: 1, memory: 1 << 16, parallelism: 1, version: 0x13 };

    fn vault(material: Option<&[u8]>) -> Vec<u8> {
        Vault::create(Some("p"), material, Cipher::Aes256, KDF, 4).unwrap().save().unwrap()
    }

    fn open(data: &[u8], password: Option<&str>, keyfile: Option<&[u8]>) -> Result<Vault, OpenError> {
        Ok(Vault::open(data, password, keyfile)?)
    }

    #[test]
    fn a_response_opens_the_vault_only_for_its_challenge() {
        let material = key_material(Some(b"key file"), Some(&[5; 20])).unwrap().unwrap();
        // The seed of the first save is random, so make the vault, then answer what it asks.
        let data = vault(Some(&material));
        let mut keys = UnlockKeys {
            challenge: header_challenge(&data),
            responses: vec![Zeroizing::new(vec![1; 20]), Zeroizing::new(vec![5; 20])],
            ..Default::default()
        };
        let opened = open_with_keys(&data, Some("p"), Some(b"key file"), Some(&keys), open).unwrap();
        assert!(
            held_keys_match(
                &opened,
                Some("p"),
                Some(&UnlockKeys { keyfile: Some(Zeroizing::new(b"key file".to_vec())), ..keys.clone() }),
                None
            )
            .unwrap()
        );
        assert!(!held_keys_match(&opened, Some("q"), None, None).unwrap());
        assert!(!held_keys_match(&opened, Some("p"), None, None).unwrap());
        keys.responses.pop();
        assert!(matches!(
            open_with_keys(&data, Some("p"), Some(b"key file"), Some(&keys), open),
            Err(OpenError::Credentials)
        ));
        keys.challenge = Some(vec![0; 32]);
        assert!(matches!(
            open_with_keys(&data, Some("p"), None, Some(&keys), open),
            Err(OpenError::ChallengeChanged)
        ));
    }

    #[test]
    fn key_material_has_the_same_bytes_in_every_version() {
        let text = |keyfile, response| {
            let material = key_material(keyfile, response).unwrap().unwrap();
            String::from_utf8(material.to_vec()).unwrap()
        };
        let start = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><KeyFile><Meta><Version>2.0</Version>";
        let marker = "<Generator>akdbx challenge-response</Generator>";
        let file = "49FA4F610A5B1E8F4FC2324CDFA03ACD797BAC470233355F93512CDB34E1014E";
        let response = "1FEB94D49848F44EF7A01DE00DFCE695F438DA4EAF1BAC2C6CD48CBB743742F2";
        let end = |check: &str, key: &str| {
            format!("</Meta><Key><Data Hash=\"{check}\">{key}</Data></Key></KeyFile>")
        };
        assert_eq!(text(None, Some(&[5; 20])), format!("{start}{marker}{}", end("46C5F60D", response)));
        assert_eq!(
            text(Some(b"key file"), Some(&[5; 20])),
            format!("{start}{marker}{}", end("06AA1A1F", &format!("{file}{response}")))
        );
        assert_eq!(text(Some(b"key file"), None), format!("{start}{}", end("951B4D03", file)));
    }

    #[test]
    fn hex_is_exact_and_debug_text_has_no_key() {
        assert_eq!(*parse_hex("0a 0B", 2).unwrap(), [10, 11]);
        assert!(parse_hex("0a0", 1).is_none() && parse_hex("0_0a", 2).is_none());
        let keys = UnlockKeys { material: Some(Zeroizing::new(vec![42])), ..Default::default() };
        assert_eq!(
            format!("{keys:?}"),
            "UnlockKeys(keyfile=false, responses=0, broker_key=false, material=true, derived=false)"
        );
    }
}
