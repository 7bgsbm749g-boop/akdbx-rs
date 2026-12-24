//! The outer file format: headers, key derivation, encryption and integrity checks.

use crate::keyfile;
use crate::xml::{Document, valid_text};
use crate::{decode64_lenient, encode64};
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{
    Array, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit, StreamCipher,
};
use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use hmac::{Hmac, Mac};
use rayon::prelude::*;
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const SIGNATURE: [u8; 8] = [0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5];
const AES_ID: [u8; 16] =
    [0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF];
const TWOFISH_ID: [u8; 16] =
    [0xAD, 0x68, 0xF2, 0x9F, 0x57, 0x6F, 0x4B, 0xB9, 0xA3, 0x6A, 0xD4, 0x7A, 0xF9, 0x65, 0x34, 0x6C];
const CHACHA_ID: [u8; 16] =
    [0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5, 0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A];
const ARGON2D: [u8; 16] =
    [0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C];
const ARGON2ID: [u8; 16] =
    [0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6];
const AES_KDF: [u8; 16] =
    [0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60, 0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F, 0xEA];
const SEED: usize = 32;
const BLOCK: usize = 1 << 20;
const SALSA_NONCE: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

/// The largest challenge that a hardware key takes.
const CHALLENGE_BYTES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// The file is not a KeePass database.
    NotKeePass,
    /// A cipher, key derivation or version that this program does not know.
    Unsupported,
    /// The outer header does not match its checksum.
    HeaderChecksum,
    /// A wrong password, key file or hardware key.
    Credentials,
    /// A data block does not match its checksum.
    PayloadChecksum,
    /// A protected value cannot be read back exactly.
    ProtectedFields,
    /// The content breaks the format.
    Malformed,
    /// The operating system gave no random bytes or not enough memory.
    System,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::NotKeePass => "not a KeePass database",
            Error::Unsupported => "unsupported database format",
            Error::HeaderChecksum => "corrupted database",
            Error::Credentials => "invalid credentials",
            Error::PayloadChecksum => "error reading database contents",
            Error::ProtectedFields => "protected record fields could not be verified",
            Error::Malformed => "malformed database",
            Error::System => "the system refused a resource",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cipher {
    Aes256,
    Twofish,
    ChaCha20,
}

impl Cipher {
    fn iv_length(self) -> usize {
        if self == Cipher::ChaCha20 { 12 } else { 16 }
    }

    fn encrypt(self, key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
        let bad = |_| Error::Malformed;
        Ok(match self {
            Cipher::Aes256 => cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv)
                .map_err(bad)?
                .encrypt_padded_vec::<Pkcs7>(data),
            Cipher::Twofish => cbc::Encryptor::<twofish::Twofish>::new_from_slices(key, iv)
                .map_err(bad)?
                .encrypt_padded_vec::<Pkcs7>(data),
            Cipher::ChaCha20 => {
                let mut output = data.to_vec();
                chacha20::ChaCha20::new_from_slices(key, iv).map_err(bad)?.apply_keystream(&mut output);
                output
            }
        })
    }

    fn decrypt(self, key: &[u8], iv: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let bad = |_| Error::Malformed;
        Ok(Zeroizing::new(match self {
            Cipher::Aes256 => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
                .map_err(bad)?
                .decrypt_padded_vec::<Pkcs7>(data)
                .map_err(|_| Error::Malformed)?,
            Cipher::Twofish => cbc::Decryptor::<twofish::Twofish>::new_from_slices(key, iv)
                .map_err(bad)?
                .decrypt_padded_vec::<Pkcs7>(data)
                .map_err(|_| Error::Malformed)?,
            Cipher::ChaCha20 => {
                let mut output = data.to_vec();
                chacha20::ChaCha20::new_from_slices(key, iv).map_err(bad)?.apply_keystream(&mut output);
                output
            }
        }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kdf {
    Aes { rounds: u64 },
    Argon2 { id: bool, iterations: u64, memory: u64, parallelism: u32, version: u32 },
}

/// One header item, kept as written so that an unknown value or order survives a save.
type Item = (u8, Vec<u8>);

#[derive(Clone)]
pub(crate) struct Header {
    pub minor: u16,
    pub major: u16,
    items: Vec<Item>,
}

mod field {
    pub const CIPHER: u8 = 2;
    pub const COMPRESSION: u8 = 3;
    pub const MASTER_SEED: u8 = 4;
    pub const TRANSFORM_SEED: u8 = 5;
    pub const TRANSFORM_ROUNDS: u8 = 6;
    pub const IV: u8 = 7;
    pub const STREAM_KEY: u8 = 8;
    pub const START_BYTES: u8 = 9;
    pub const STREAM_ID: u8 = 10;
    pub const KDF: u8 = 11;
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(size).ok_or(Error::Malformed)?;
        self.0 = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn sized(&mut self) -> Result<&'a [u8], Error> {
        let size = self.u32()? as usize;
        self.take(size)
    }
}

/// Add an item, or replace the value of an earlier one with the same number.
fn put(items: &mut Vec<Item>, id: u8, data: &[u8]) {
    match items.iter_mut().find(|item| item.0 == id) {
        Some(item) => item.1 = data.to_vec(),
        None => items.push((id, data.to_vec())),
    }
}

impl Header {
    /// Parse the outer header; also return its length in the file.
    pub fn parse(data: &[u8]) -> Result<(Header, usize), Error> {
        let mut reader = Reader(data);
        if reader.take(8).ok() != Some(&SIGNATURE[..]) {
            return Err(Error::NotKeePass);
        }
        let (minor, major) = (reader.u16()?, reader.u16()?);
        if major != 3 && major != 4 {
            return Err(Error::Unsupported);
        }
        let mut items = Vec::new();
        loop {
            let id = reader.u8()?;
            let value = if major == 3 {
                let size = reader.u16()? as usize;
                reader.take(size)?
            } else {
                reader.sized()?
            };
            let known = if major == 3 { id <= 10 } else { matches!(id, 0..=4 | 7 | 11 | 12) };
            if !known {
                return Err(Error::Unsupported);
            }
            put(&mut items, id, value);
            if id == 0 {
                break;
            }
        }
        Ok((Header { minor, major, items }, data.len() - reader.0.len()))
    }

    /// The header of a new vault. The seeds are set at each save.
    pub fn new(major: u16, cipher: Cipher, kdf: Kdf) -> Result<Header, Error> {
        let id = match cipher {
            Cipher::Aes256 => AES_ID,
            Cipher::Twofish => TWOFISH_ID,
            Cipher::ChaCha20 => CHACHA_ID,
        };
        let seed = random(SEED)?;
        let mut items = vec![
            (field::CIPHER, id.to_vec()),
            (field::COMPRESSION, 1u32.to_le_bytes().to_vec()),
            (field::MASTER_SEED, seed.clone()),
            (field::IV, random(cipher.iv_length())?),
        ];
        match (major, kdf) {
            (3, Kdf::Aes { rounds }) => items.extend([
                (field::TRANSFORM_SEED, seed.clone()),
                (field::TRANSFORM_ROUNDS, rounds.to_le_bytes().to_vec()),
                (field::STREAM_KEY, seed.clone()),
                (field::START_BYTES, seed),
                (field::STREAM_ID, 2u32.to_le_bytes().to_vec()),
            ]),
            (4, kdf) => items.push((field::KDF, variant_dictionary(kdf, &seed))),
            _ => return Err(Error::Unsupported),
        }
        items.push((0, b"\r\n\r\n".to_vec()));
        Ok(Header { minor: if major == 3 { 1 } else { 0 }, major, items })
    }

    pub fn build(&self) -> Vec<u8> {
        let mut output = SIGNATURE.to_vec();
        output.extend(self.minor.to_le_bytes());
        output.extend(self.major.to_le_bytes());
        for (id, value) in &self.items {
            output.push(*id);
            if self.major == 3 {
                output.extend((value.len() as u16).to_le_bytes());
            } else {
                output.extend((value.len() as u32).to_le_bytes());
            }
            output.extend(value);
        }
        output
    }

    fn get(&self, id: u8) -> Result<&[u8], Error> {
        self.items.iter().find(|item| item.0 == id).map(|item| item.1.as_slice()).ok_or(Error::Malformed)
    }

    fn set(&mut self, id: u8, value: &[u8]) {
        put(&mut self.items, id, value);
    }

    pub fn cipher(&self) -> Result<Cipher, Error> {
        match <[u8; 16]>::try_from(self.get(field::CIPHER)?) {
            Ok(AES_ID) => Ok(Cipher::Aes256),
            Ok(TWOFISH_ID) => Ok(Cipher::Twofish),
            Ok(CHACHA_ID) => Ok(Cipher::ChaCha20),
            _ => Err(Error::Unsupported),
        }
    }

    fn compressed(&self) -> Result<bool, Error> {
        Ok(self.get(field::COMPRESSION)?.first().is_some_and(|flags| flags & 1 == 1))
    }

    fn kdf_parameters(&self) -> Result<Vec<(u8, String, Vec<u8>)>, Error> {
        let mut reader = Reader(self.get(field::KDF)?);
        if reader.u16()? >> 8 != 1 {
            return Err(Error::Unsupported);
        }
        let mut found = Vec::new();
        loop {
            let kind = reader.u8()?;
            if kind == 0 {
                return Ok(found);
            }
            let key = String::from_utf8(reader.sized()?.to_vec()).map_err(|_| Error::Malformed)?;
            found.push((kind, key, reader.sized()?.to_vec()));
        }
    }

    fn set_kdf_salt(&mut self, salt: &[u8]) -> Result<(), Error> {
        let version = self.get(field::KDF)?[..2].to_vec();
        let mut output = version;
        for (kind, key, value) in self.kdf_parameters()? {
            let value = if key == "S" { salt.to_vec() } else { value };
            output.push(kind);
            output.extend((key.len() as u32).to_le_bytes());
            output.extend(key.as_bytes());
            output.extend((value.len() as u32).to_le_bytes());
            output.extend(value);
        }
        output.push(0);
        self.set(field::KDF, &output);
        Ok(())
    }

    /// The key derivation function and its salt.
    pub fn kdf(&self) -> Result<(Kdf, Vec<u8>), Error> {
        if self.major == 3 {
            let rounds = self.get(field::TRANSFORM_ROUNDS)?.try_into().map_err(|_| Error::Malformed)?;
            let kdf = Kdf::Aes { rounds: u64::from_le_bytes(rounds) };
            return Ok((kdf, self.get(field::TRANSFORM_SEED)?.to_vec()));
        }
        let parameters = self.kdf_parameters()?;
        let get = |name: &str| {
            parameters
                .iter()
                .rev()
                .find(|item| item.1 == name)
                .map(|item| item.2.as_slice())
                .ok_or(Error::Malformed)
        };
        let number = |name: &str| -> Result<u64, Error> {
            let value = get(name)?;
            if value.len() > 8 {
                return Err(Error::Malformed);
            }
            let mut bytes = [0; 8];
            bytes[..value.len()].copy_from_slice(value);
            Ok(u64::from_le_bytes(bytes))
        };
        let salt = get("S")?.to_vec();
        let small =
            |name: &str| number(name).and_then(|value| u32::try_from(value).map_err(|_| Error::Malformed));
        let kdf = match <[u8; 16]>::try_from(get("$UUID")?) {
            Ok(AES_KDF) => Kdf::Aes { rounds: number("R")? },
            Ok(kind @ (ARGON2D | ARGON2ID)) => Kdf::Argon2 {
                id: kind == ARGON2ID,
                iterations: number("I")?,
                memory: number("M")?,
                parallelism: small("P")?,
                version: small("V")?,
            },
            _ => return Err(Error::Unsupported),
        };
        Ok((kdf, salt))
    }
}

/// How a vault is encrypted, without the values that each save replaces. Two vaults with an equal policy have
/// the same protection, whatever the order or number type of the header items.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EncryptionPolicy {
    cipher: Vec<u8>,
    kdf: BTreeMap<String, Parameter>,
    stream: Vec<u8>,
    others: BTreeMap<u8, Vec<u8>>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum Parameter {
    Number(i128),
    Bytes(u8, Vec<u8>),
}

impl Parameter {
    fn new(kind: u8, data: Vec<u8>) -> Parameter {
        let number = match (kind, data.as_slice()) {
            (0x04, &[a, b, c, d, ..]) => Some(u32::from_le_bytes([a, b, c, d]).into()),
            (0x0C, &[a, b, c, d, ..]) => Some(i32::from_le_bytes([a, b, c, d]).into()),
            (0x05, value) => value.first_chunk().map(|value| u64::from_le_bytes(*value).into()),
            (0x0D, value) => value.first_chunk().map(|value| i64::from_le_bytes(*value).into()),
            (0x08, &[flag, ..]) => Some(i128::from(flag != 0)),
            _ => None,
        };
        number.map_or(Parameter::Bytes(kind, data), Parameter::Number)
    }
}

pub(crate) fn policy(content: &Content) -> Result<EncryptionPolicy, Error> {
    let header = &content.header;
    let kdf = header.kdf_parameters()?.into_iter().filter(|item| item.1 != "S");
    let varying = [0, field::CIPHER, field::COMPRESSION, field::MASTER_SEED, field::IV, field::KDF];
    let stream = content.inner.items.iter().find(|item| item.0 == 1).ok_or(Error::Malformed)?;
    Ok(EncryptionPolicy {
        cipher: header.get(field::CIPHER)?.to_vec(),
        kdf: kdf.map(|(kind, name, data)| (name, Parameter::new(kind, data))).collect(),
        stream: stream.1.clone(),
        others: header.items.iter().filter(|item| !varying.contains(&item.0)).cloned().collect(),
    })
}

fn variant_dictionary(kdf: Kdf, salt: &[u8]) -> Vec<u8> {
    let mut output = vec![0, 1];
    let mut add = |kind: u8, key: &str, value: &[u8]| {
        output.push(kind);
        output.extend((key.len() as u32).to_le_bytes());
        output.extend(key.as_bytes());
        output.extend((value.len() as u32).to_le_bytes());
        output.extend(value);
    };
    match kdf {
        Kdf::Aes { rounds } => {
            add(0x42, "$UUID", &AES_KDF);
            add(0x05, "R", &rounds.to_le_bytes());
        }
        Kdf::Argon2 { id, iterations, memory, parallelism, version } => {
            add(0x42, "$UUID", if id { &ARGON2ID } else { &ARGON2D });
            add(0x05, "I", &iterations.to_le_bytes());
            add(0x05, "M", &memory.to_le_bytes());
            add(0x04, "P", &parallelism.to_le_bytes());
            add(0x04, "V", &version.to_le_bytes());
        }
    }
    add(0x42, "S", salt);
    output.push(0);
    output
}

/// The key derivation seed that a hardware key gets as its challenge: only for KDBX 4 with Argon2.
/// Other vaults mix the response into the key in another way.
pub fn header_challenge(encrypted: &[u8]) -> Option<Vec<u8>> {
    challenge(&Header::parse(encrypted).ok()?.0)
}

pub(crate) fn challenge(header: &Header) -> Option<Vec<u8>> {
    if header.major < 4 {
        return None;
    }
    match header.kdf().ok()? {
        (Kdf::Argon2 { .. }, salt) if (1..=CHALLENGE_BYTES).contains(&salt.len()) => Some(salt),
        _ => None,
    }
}

fn derive(header: &Header, composite: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (kdf, salt) = header.kdf()?;
    match kdf {
        Kdf::Aes { rounds } => {
            let cipher = aes::Aes256::new_from_slice(&salt).map_err(|_| Error::Malformed)?;
            let mut halves: [Array<u8, _>; 2] =
                [Array::try_from(&composite[..16]).unwrap(), Array::try_from(&composite[16..]).unwrap()];
            for _ in 0..rounds {
                cipher.encrypt_blocks(&mut halves);
            }
            let mut joined = [halves[0].as_slice(), halves[1].as_slice()].concat();
            let key = Zeroizing::new(Sha256::digest(&joined).to_vec());
            joined.zeroize();
            Ok(key)
        }
        Kdf::Argon2 { id, iterations, memory, parallelism, version } => {
            let small = |value: u64| u32::try_from(value).map_err(|_| Error::Unsupported);
            let parameters =
                argon2::Params::new(small(memory / 1024)?, small(iterations)?, parallelism, Some(32))
                    .map_err(|_| Error::Unsupported)?;
            let version = argon2::Version::try_from(version).map_err(|_| Error::Unsupported)?;
            let algorithm = if id { argon2::Algorithm::Argon2id } else { argon2::Algorithm::Argon2d };
            // Reserve first: a header that asks for more memory than there is must not end the process.
            let mut blocks: Vec<argon2::Block> = Vec::new();
            blocks.try_reserve_exact(parameters.block_count()).map_err(|_| Error::System)?;
            // Every processor fills a part: the first write to each page of a large memory takes most of the time.
            (0..parameters.block_count())
                .into_par_iter()
                .map(|_| argon2::Block::default())
                .collect_into_vec(&mut blocks);
            let mut key = Zeroizing::new(vec![0; 32]);
            argon2::Argon2::new(algorithm, version, parameters)
                .hash_password_into_with_memory(composite, &salt, &mut key, &mut blocks)
                .map_err(|_| Error::Unsupported)?;
            Ok(key)
        }
    }
}

/// The largest memory of a key derivation that two runs may use at the same time.
const TWICE_MEMORY: u64 = 256 << 20;

/// The result of a second run of the key derivation, with all that it depends on.
pub(crate) struct Repeated {
    kdf: (Kdf, Vec<u8>),
    composite: Zeroizing<Vec<u8>>,
    transformed: Zeroizing<Vec<u8>>,
}

/// Run the key derivation twice at the same time: one key encrypts, and the other one proves the file. A fault in
/// one of the runs then shows, as if the file was opened later. There is no second key when the memory of two runs
/// could be too much.
fn derive_twice(header: &Header, composite: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Option<Repeated>), Error> {
    let kdf = header.kdf()?;
    if matches!(kdf.0, Kdf::Argon2 { memory, .. } if memory > TWICE_MEMORY) {
        return Ok((derive(header, composite)?, None));
    }
    let (first, second) = rayon::join(|| derive(header, composite), || derive(header, composite));
    let composite = Zeroizing::new(composite.to_vec());
    Ok((first?, second.ok().map(|transformed| Repeated { kdf, composite, transformed })))
}

/// The inner header of KDBX 4: the protected stream and the attachments.
#[derive(Clone, Default)]
pub(crate) struct Inner {
    items: Vec<Item>,
    /// Each attachment with its first flag byte.
    pub binaries: Vec<Vec<u8>>,
}

impl Inner {
    pub fn new() -> Result<Inner, Error> {
        let items = vec![(1, 3u32.to_le_bytes().to_vec()), (2, random(64)?), (0, Vec::new())];
        Ok(Inner { items, binaries: Vec::new() })
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.binaries.zeroize();
        for item in &mut self.items {
            item.1.zeroize();
        }
    }
}

pub(crate) struct Content {
    pub header: Header,
    pub inner: Inner,
    pub document: Document,
    pub transformed: Zeroizing<Vec<u8>>,
}

pub(crate) enum StreamKind {
    None,
    Salsa20,
    ChaCha20,
}

fn stream_kind(value: &[u8]) -> Result<StreamKind, Error> {
    match value.try_into().map(u32::from_le_bytes) {
        Ok(0) => Ok(StreamKind::None),
        Ok(2) => Ok(StreamKind::Salsa20),
        Ok(3) => Ok(StreamKind::ChaCha20),
        _ => Err(Error::Unsupported),
    }
}

fn stream(kind: StreamKind, key: &[u8]) -> Option<Box<dyn StreamCipher>> {
    match kind {
        StreamKind::None => None,
        StreamKind::Salsa20 => {
            let key = Sha256::digest(key);
            Some(Box::new(salsa20::Salsa20::new_from_slices(&key, &SALSA_NONCE).expect("fixed sizes")))
        }
        StreamKind::ChaCha20 => {
            let hash = Sha512::digest(key);
            Some(Box::new(
                chacha20::ChaCha20::new_from_slices(&hash[..32], &hash[32..44]).expect("fixed sizes"),
            ))
        }
    }
}

fn protected_values(document: &Document) -> Vec<crate::NodeId> {
    document
        .descendants(document.root())
        .into_iter()
        .filter(|node| {
            document.tag(*node) == "Value" && document.attribute(*node, "Protected") == Some("True")
        })
        .collect()
}

fn unprotect(document: &mut Document, cipher: Option<Box<dyn StreamCipher>>) -> Result<(), Error> {
    if let Some(mut cipher) = cipher {
        for node in protected_values(document) {
            let Some(text) = document.text(node) else { continue };
            let mut data = Zeroizing::new(decode64_lenient(text).ok_or(Error::ProtectedFields)?);
            cipher.apply_keystream(&mut data);
            // Text that XML cannot hold would be lost at the next save: refuse the vault instead.
            let text = std::str::from_utf8(&data).ok().filter(|text| valid_text(text));
            document.set_text(node, Some(text.ok_or(Error::ProtectedFields)?));
        }
    }
    // Another spelling of the flag marks a value that this reader left encrypted.
    let unclear = document.descendants(document.root()).into_iter().any(|node| {
        document.tag(node) == "Value"
            && document.attribute(node, "Protected").is_some_and(|flag| flag != "True" && flag != "False")
    });
    if unclear { Err(Error::ProtectedFields) } else { Ok(()) }
}

fn protect(document: &Document, cipher: Option<Box<dyn StreamCipher>>) -> Document {
    let mut document = document.clone();
    if let Some(mut cipher) = cipher {
        for node in protected_values(&document) {
            let Some(text) = document.text(node) else { continue };
            let mut data = text.as_bytes().to_vec();
            cipher.apply_keystream(&mut data);
            document.set_text(node, Some(&encode64(&data)));
        }
    }
    document
}

pub(crate) fn random(size: usize) -> Result<Vec<u8>, Error> {
    let mut data = vec![0; size];
    getrandom::fill(&mut data).map_err(|_| Error::System)?;
    Ok(data)
}

pub fn gunzip(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut output = Zeroizing::new(Vec::new());
    MultiGzDecoder::new(data).read_to_end(&mut output).map_err(|_| Error::Malformed)?;
    Ok(output)
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
    encoder.write_all(data).and_then(|()| encoder.finish()).expect("writing to memory")
}

struct BlockKeys(Zeroizing<Vec<u8>>);

impl BlockKeys {
    fn new(seed: &[u8], transformed: &[u8]) -> Self {
        let hash = Sha512::new().chain_update(seed).chain_update(transformed).chain_update([1]).finalize();
        BlockKeys(Zeroizing::new(hash.to_vec()))
    }

    fn mac(&self, index: u64) -> Hmac<Sha256> {
        let key = Sha512::new().chain_update(index.to_le_bytes()).chain_update(&self.0).finalize();
        <Hmac<Sha256> as KeyInit>::new_from_slice(&key).expect("any key length")
    }

    fn header(&self, header: &[u8]) -> Vec<u8> {
        self.mac(u64::MAX).chain_update(header).finalize().into_bytes().to_vec()
    }

    fn block(&self, index: u64, data: &[u8]) -> Vec<u8> {
        self.mac(index)
            .chain_update(index.to_le_bytes())
            .chain_update((data.len() as u32).to_le_bytes())
            .chain_update(data)
            .finalize()
            .into_bytes()
            .to_vec()
    }
}

fn same(left: &[u8], right: &[u8]) -> bool {
    left.ct_eq(right).into()
}

fn master_key(header: &Header, transformed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let hash =
        Sha256::new().chain_update(header.get(field::MASTER_SEED)?).chain_update(transformed).finalize();
    Ok(Zeroizing::new(hash.to_vec()))
}

pub(crate) fn open(
    encrypted: &[u8],
    password: Option<&str>,
    keyfile: Option<&[u8]>,
    repeated: Option<Repeated>,
) -> Result<Content, Error> {
    let (header, length) = Header::parse(encrypted)?;
    let (raw_header, body) = encrypted.split_at(length);
    if header.major >= 4 {
        let sum = body.get(..32).ok_or(Error::Malformed)?;
        if !same(&Sha256::digest(raw_header), sum) {
            return Err(Error::HeaderChecksum);
        }
    }
    let composite = keyfile::composite(password, keyfile).ok_or(Error::Credentials)?;
    let kdf = header.kdf()?;
    let transformed = match repeated {
        Some(known) if known.kdf == kdf && same(&known.composite, &composite) => known.transformed,
        _ => derive(&header, &composite)?,
    };
    let master = master_key(&header, &transformed)?;
    let (inner, document) = if header.major >= 4 {
        open_4(&header, raw_header, &body[32..], &transformed, &master)?
    } else {
        (Inner::default(), open_3(&header, body, &master)?)
    };
    Ok(Content { header, inner, document, transformed })
}

fn open_4(
    header: &Header,
    raw: &[u8],
    body: &[u8],
    transformed: &[u8],
    master: &[u8],
) -> Result<(Inner, Document), Error> {
    let keys = BlockKeys::new(header.get(field::MASTER_SEED)?, transformed);
    let mut reader = Reader(body);
    if !same(&keys.header(raw), reader.take(32)?) {
        return Err(Error::Credentials);
    }
    let mut data = Vec::with_capacity(body.len());
    for index in 0u64.. {
        let sum = reader.take(32)?;
        let block = reader.sized()?;
        if !same(&keys.block(index, block), sum) {
            return Err(Error::PayloadChecksum);
        }
        if block.is_empty() {
            break;
        }
        data.extend_from_slice(block);
    }
    let mut payload = header.cipher()?.decrypt(master, header.get(field::IV)?, &data)?;
    if header.compressed()? {
        payload = gunzip(&payload)?;
    }
    let mut inner = Inner::default();
    let mut reader = Reader(&payload);
    loop {
        let id = reader.u8()?;
        let value = reader.sized()?;
        match id {
            3 => inner.binaries.push(value.to_vec()),
            0..=2 => put(&mut inner.items, id, value),
            _ => return Err(Error::Unsupported),
        }
        if id == 0 {
            break;
        }
    }
    if inner.binaries.iter().any(Vec::is_empty) {
        return Err(Error::Malformed);
    }
    let mut document = Document::parse(reader.0).map_err(|_| Error::Malformed)?;
    let cipher = inner_stream(&inner)?;
    unprotect(&mut document, cipher)?;
    Ok((inner, document))
}

fn inner_stream(inner: &Inner) -> Result<Option<Box<dyn StreamCipher>>, Error> {
    let get = |id| {
        inner.items.iter().find(|item| item.0 == id).map(|item| item.1.as_slice()).ok_or(Error::Malformed)
    };
    Ok(stream(stream_kind(get(1)?)?, get(2)?))
}

fn open_3(header: &Header, body: &[u8], master: &[u8]) -> Result<Document, Error> {
    // With a wrong key the padding is wrong too: both mean wrong credentials.
    let payload =
        header.cipher()?.decrypt(master, header.get(field::IV)?, body).map_err(|_| Error::Credentials)?;
    let mut reader = Reader(&payload);
    let start = reader.take(32).map_err(|_| Error::Credentials)?;
    if !same(start, header.get(field::START_BYTES)?) {
        return Err(Error::Credentials);
    }
    let mut data = Zeroizing::new(Vec::with_capacity(payload.len()));
    for index in 0u32.. {
        if reader.u32()? != index {
            return Err(Error::PayloadChecksum);
        }
        let sum = reader.take(32)?;
        let block = reader.sized()?;
        let expected = if block.is_empty() { vec![0; 32] } else { Sha256::digest(block).to_vec() };
        if !same(&expected, sum) {
            return Err(Error::PayloadChecksum);
        }
        if block.is_empty() {
            break;
        }
        data.extend_from_slice(block);
    }
    if header.compressed()? {
        data = gunzip(&data)?;
    }
    let mut document = Document::parse(&data).map_err(|_| Error::Malformed)?;
    let kind = stream_kind(header.get(field::STREAM_ID)?)?;
    unprotect(&mut document, stream(kind, header.get(field::STREAM_KEY)?))?;
    Ok(document)
}

/// Encrypt with a fresh master seed, IV and stream key. `keep_salt` keeps the key derivation seed
/// and the key made from it: the seed is a hardware key's challenge, and a new one needs its touch.
/// `twice` also gives the key of a second derivation, for [`open`].
pub(crate) fn save(
    content: &mut Content,
    password: Option<&str>,
    keyfile: Option<&[u8]>,
    keep_salt: bool,
    twice: bool,
) -> Result<(Vec<u8>, Option<Repeated>), Error> {
    let header = &mut content.header;
    let mut repeated = None;
    let cipher = header.cipher()?;
    header.set(field::MASTER_SEED, &random(SEED)?);
    header.set(field::IV, &random(cipher.iv_length())?);
    if header.major >= 4 {
        let key = content.inner.items.iter_mut().find(|item| item.0 == 2).ok_or(Error::Malformed)?;
        key.1 = random(key.1.len())?;
    } else {
        let length = header.get(field::STREAM_KEY)?.len();
        header.set(field::STREAM_KEY, &random(length)?);
        header.set(field::START_BYTES, &random(SEED)?);
    }
    if !keep_salt {
        let salt = random(SEED)?;
        if header.major >= 4 {
            header.set_kdf_salt(&salt)?;
        } else {
            header.set(field::TRANSFORM_SEED, &salt);
        }
        let composite = keyfile::composite(password, keyfile).ok_or(Error::Credentials)?;
        if twice {
            (content.transformed, repeated) = derive_twice(header, &composite)?;
        } else {
            content.transformed = derive(header, &composite)?;
        }
    }
    let master = master_key(header, &content.transformed)?;
    let mut output = header.build();
    let iv = header.get(field::IV)?.to_vec();
    if header.major >= 4 {
        let keys = BlockKeys::new(header.get(field::MASTER_SEED)?, &content.transformed);
        let (sum, mac) = (Sha256::digest(&output).to_vec(), keys.header(&output));
        output.extend(sum);
        output.extend(mac);
        let mut payload = Zeroizing::new(Vec::new());
        let item = |payload: &mut Vec<u8>, id: u8, value: &[u8]| {
            payload.push(id);
            payload.extend((value.len() as u32).to_le_bytes());
            payload.extend(value);
        };
        for (id, value) in content.inner.items.iter().filter(|item| item.0 != 0) {
            item(&mut payload, *id, value);
        }
        for value in &content.inner.binaries {
            item(&mut payload, 3, value);
        }
        item(&mut payload, 0, b"");
        payload.extend(
            Zeroizing::new(protect(&content.document, inner_stream(&content.inner)?).to_bytes()).iter(),
        );
        if content.header.compressed()? {
            payload = Zeroizing::new(gzip(&payload));
        }
        let data = cipher.encrypt(&master, &iv, &payload)?;
        for (index, block) in data.chunks(BLOCK).chain([&[][..]]).enumerate() {
            output.extend(keys.block(index as u64, block));
            output.extend((block.len() as u32).to_le_bytes());
            output.extend(block);
        }
        return Ok((output, repeated));
    }
    // KDBX 3.1 has no header checksum in the file itself: the encrypted XML holds the hash.
    let document = &mut content.document;
    let meta = document.child(document.root(), "Meta").ok_or(Error::Malformed)?;
    let hash = encode64(&Sha256::digest(&output));
    match document.child(meta, "HeaderHash") {
        Some(node) => document.set_text(node, Some(&hash)),
        None => {
            document.add(meta, "HeaderHash", Some(&hash));
        }
    }
    let kind = stream_kind(header.get(field::STREAM_ID)?)?;
    let mut data = Zeroizing::new(protect(document, stream(kind, header.get(field::STREAM_KEY)?)).to_bytes());
    if header.compressed()? {
        data = Zeroizing::new(gzip(&data));
    }
    let mut payload = Zeroizing::new(header.get(field::START_BYTES)?.to_vec());
    for (index, block) in data.chunks(BLOCK).chain([&[][..]]).enumerate() {
        payload.extend((index as u32).to_le_bytes());
        payload.extend(if block.is_empty() { vec![0; 32] } else { Sha256::digest(block).to_vec() });
        payload.extend((block.len() as u32).to_le_bytes());
        payload.extend(block);
    }
    output.extend(cipher.encrypt(&master, &iv, &payload)?);
    Ok((output, repeated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_key_proves_only_the_vault_that_it_belongs_to() {
        let kdfs = [
            Kdf::Argon2 { id: true, iterations: 1, memory: 1 << 20, parallelism: 2, version: 0x13 },
            Kdf::Aes { rounds: 10 },
        ];
        for kdf in kdfs {
            let mut content = Content {
                header: Header::new(4, Cipher::Aes256, kdf).unwrap(),
                inner: Inner::new().unwrap(),
                document: Document::new("KeePassFile"),
                transformed: Zeroizing::default(),
            };
            let mut save = |twice| save(&mut content, Some("synthetic"), None, false, twice).unwrap();
            let (first, known) = save(true);
            let known = known.unwrap();
            let again = |change: fn(&mut Repeated)| {
                let mut copy = Repeated {
                    kdf: known.kdf.clone(),
                    composite: known.composite.clone(),
                    transformed: known.transformed.clone(),
                };
                change(&mut copy);
                Some(copy)
            };
            let open = |data: &[u8], repeated| open(data, Some("synthetic"), None, repeated);
            assert!(open(&first, again(|_| ())).is_ok());
            // A fault in one of the two runs.
            let faulty = open(&first, again(|copy| copy.transformed[0] ^= 1));
            assert_eq!(faulty.err(), Some(Error::Credentials));
            // A key for another password or another seed is not used.
            assert!(open(&first, again(|copy| (copy.composite[0], copy.transformed[0]) = (0, 0))).is_ok());
            let (second, none) = save(false);
            assert!(none.is_none());
            assert!(open(&second, again(|_| ())).is_ok());
            assert_eq!(
                super::open(&first, Some("other"), None, again(|_| ())).err(),
                Some(Error::Credentials)
            );
        }
    }

    #[test]
    fn a_large_key_derivation_never_runs_twice_at_once() {
        let kdf = Kdf::Argon2 {
            id: false,
            iterations: 1,
            memory: TWICE_MEMORY + 1024,
            parallelism: 4,
            version: 0x13,
        };
        let header = Header::new(4, Cipher::Aes256, kdf).unwrap();
        assert!(derive_twice(&header, &[0; 32]).unwrap().1.is_none());
    }
}
