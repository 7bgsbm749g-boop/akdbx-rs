//! The outer file format: headers, key derivation, encryption and integrity checks.

use crate::keyfile;
use crate::xml::{Document, NodeId, Output, valid_text};
use crate::{decode64_lenient, encode64};
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{
    Array, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit, StreamCipher,
};
use flate2::read::MultiGzDecoder;
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use hmac::{Hmac, Mac};
use rayon::prelude::*;
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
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
const WINDOW_BITS: u8 = 15;
/// The text goes to and from the compressor in parts of this size.
const PART: usize = 16 << 10;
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

    /// The header of a new vault. Each save sets new seeds, but the one of the key derivation stays.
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

/// The result of a key derivation, with all that it depends on.
#[derive(Clone)]
pub(crate) struct DerivedKey {
    kdf: (Kdf, Vec<u8>),
    composite: Zeroizing<Vec<u8>>,
    transformed: Zeroizing<Vec<u8>>,
}

impl DerivedKey {
    fn new(header: &Header, composite: Zeroizing<Vec<u8>>) -> Result<DerivedKey, Error> {
        Ok(DerivedKey { kdf: header.kdf()?, transformed: derive(header, &composite)?, composite })
    }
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
    /// The key of the last file. A new vault has none before its first save.
    pub key: Option<DerivedKey>,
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

/// True for a value that the inner stream encrypts.
fn is_protected(document: &Document, node: NodeId) -> bool {
    document.has_attributes(node)
        && document.tag(node) == "Value"
        && document.attribute(node, "Protected") == Some("True")
}

fn unprotect(document: &mut Document, cipher: Option<Box<dyn StreamCipher>>) -> Result<(), Error> {
    let nodes = document.descendants(document.root());
    if let Some(mut cipher) = cipher {
        for node in &nodes {
            if !is_protected(document, *node) {
                continue;
            }
            let Some(text) = document.text(*node) else { continue };
            let mut data = Zeroizing::new(decode64_lenient(text).ok_or(Error::ProtectedFields)?);
            cipher.apply_keystream(&mut data);
            // Text that XML cannot hold would be lost at the next save: refuse the vault instead.
            let text = std::str::from_utf8(&data).ok().filter(|text| valid_text(text));
            document.set_text(*node, Some(text.ok_or(Error::ProtectedFields)?));
        }
    }
    // Another spelling of the flag marks a value that this reader left encrypted.
    let unclear = nodes.into_iter().any(|node| {
        document.has_attributes(node)
            && document.tag(node) == "Value"
            && document.attribute(node, "Protected").is_some_and(|flag| flag != "True" && flag != "False")
    });
    if unclear { Err(Error::ProtectedFields) } else { Ok(()) }
}

/// Write the XML with its protected values encrypted.
fn write_protected(document: &Document, cipher: Option<Box<dyn StreamCipher>>, output: &mut Output) {
    let Some(mut cipher) = cipher else { return document.write(output, &mut |_, _| None) };
    document.write(output, &mut |document, node| {
        let text = document.text(node).filter(|_| is_protected(document, node))?;
        let mut data = Zeroizing::new(text.as_bytes().to_vec());
        cipher.apply_keystream(&mut data);
        Some(encode64(&data))
    });
}

pub(crate) fn random(size: usize) -> Result<Vec<u8>, Error> {
    let mut data = vec![0; size];
    getrandom::fill(&mut data).map_err(|_| Error::System)?;
    Ok(data)
}

pub fn gunzip(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    // The last four bytes are the length. With room for the whole text, the decompressor needs no window of its own,
    // and no part of the text stays behind in freed memory. The limit is for a false length.
    let length = data.last_chunk().map_or(0, |bytes| u32::from_le_bytes(*bytes) as usize);
    let mut output = Zeroizing::new(Vec::new());
    if output.try_reserve_exact(length.min(data.len().saturating_mul(64)) + 1).is_ok() {
        let mut stream = Decompress::new_gzip(WINDOW_BITS);
        let status = stream.decompress_vec(data, &mut output, FlushDecompress::Finish);
        if matches!(status, Ok(Status::StreamEnd)) && stream.total_in() == data.len() as u64 {
            return Ok(output);
        }
    }
    drop(output);
    // Another length than it says, several members, or damaged data.
    let mut decoder = MultiGzDecoder::new(data);
    let (mut output, mut part) = (Output::default(), Zeroizing::new([0; PART]));
    loop {
        match decoder.read(&mut *part).map_err(|_| Error::Malformed)? {
            0 => return Ok(output.finish()),
            length => output.push(&part[..length]),
        }
    }
}

pub fn gzip(data: &[u8]) -> Zeroizing<Vec<u8>> {
    // For the identifiers and passwords of a vault, a higher level takes more time and saves nothing.
    let mut stream = Compress::new_gzip(Compression::new(5), WINDOW_BITS);
    let (mut output, mut part) = (Output::default(), Zeroizing::new([0; PART]));
    let mut all = |data: &[u8], output: &mut Output| {
        stream.reset();
        loop {
            let (read, written) = (stream.total_in() as usize, stream.total_out());
            let status =
                stream.compress(&data[read..], &mut *part, FlushCompress::Finish).expect("valid parameters");
            output.push(&part[..(stream.total_out() - written) as usize]);
            if status == Status::StreamEnd {
                return;
            }
        }
    };
    all(data, &mut output);
    // The window has the end of the text, and its memory is not cleared. This takes the place of the text.
    all(&[0; 4 << WINDOW_BITS], &mut Output::default());
    output.finish()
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

/// An encrypted file, split into its parts.
struct Image<'a> {
    header: Header,
    raw_header: &'a [u8],
    /// After the header and its checksum.
    body: &'a [u8],
}

impl<'a> Image<'a> {
    fn parse(encrypted: &'a [u8]) -> Result<Image<'a>, Error> {
        let (header, length) = Header::parse(encrypted)?;
        let (raw_header, mut body) = encrypted.split_at(length);
        if header.major >= 4 {
            let (sum, rest) = body.split_at_checked(32).ok_or(Error::Malformed)?;
            if !same(&Sha256::digest(raw_header), sum) {
                return Err(Error::HeaderChecksum);
            }
            body = rest;
        }
        Ok(Image { header, raw_header, body })
    }

    /// Check that a key belongs to this KDBX 4 file. Return the keys of its blocks, and the blocks.
    fn blocks(&self, transformed: &[u8]) -> Result<(BlockKeys, Reader<'a>), Error> {
        let keys = BlockKeys::new(self.header.get(field::MASTER_SEED)?, transformed);
        let mut reader = Reader(self.body);
        if !same(&keys.header(self.raw_header), reader.take(32)?) {
            return Err(Error::Credentials);
        }
        Ok((keys, reader))
    }

    /// Check that a key belongs to this KDBX 3 file. Return the decrypted data, which begins with 32 checked bytes.
    fn payload(&self, transformed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let master = master_key(&self.header, transformed)?;
        // With a wrong key the padding is wrong too: both mean wrong credentials.
        let payload = self
            .header
            .cipher()?
            .decrypt(&master, self.header.get(field::IV)?, self.body)
            .map_err(|_| Error::Credentials)?;
        let start = payload.get(..32).ok_or(Error::Credentials)?;
        if !same(start, self.header.get(field::START_BYTES)?) {
            return Err(Error::Credentials);
        }
        Ok(payload)
    }

    fn check_key(&self, transformed: &[u8]) -> Result<(), Error> {
        if self.header.major >= 4 {
            self.blocks(transformed).map(drop)
        } else {
            self.payload(transformed).map(drop)
        }
    }

    fn open(&self, transformed: &[u8]) -> Result<(Inner, Document), Error> {
        if self.header.major >= 4 {
            self.open_4(transformed)
        } else {
            Ok((Inner::default(), self.open_3(transformed)?))
        }
    }
}

/// Open a file. A known key takes the place of the key derivation when it depends on the same things.
pub(crate) fn open(
    encrypted: &[u8],
    password: Option<&str>,
    keyfile: Option<&[u8]>,
    known: &[&DerivedKey],
) -> Result<Content, Error> {
    let image = Image::parse(encrypted)?;
    let composite = keyfile::composite(password, keyfile).ok_or(Error::Credentials)?;
    let kdf = image.header.kdf()?;
    let known = known.iter().find(|key| key.kdf == kdf && same(&key.composite, &composite));
    // Copy the key first: what opens the file is then what a later save encrypts with.
    let known = known.map(|key| (*key).clone()).map(|key| (image.open(&key.transformed), key));
    let (opened, key) = match known {
        Some((opened, key)) if !matches!(opened, Err(Error::Credentials)) => (opened, key),
        // Also after a fault in the memory of the known key.
        _ => {
            let key = DerivedKey::new(&image.header, composite)?;
            (image.open(&key.transformed), key)
        }
    };
    let (inner, document) = opened?;
    Ok(Content { header: image.header, inner, document, key: Some(key) })
}

/// [`save`], and the content that the new bytes give when they are opened again.
///
/// The key derivation does not run, so a fault in the memory of the key must show in another way: the copy of the key
/// that opens the new bytes also has to open `current`, the file that the content comes from.
pub(crate) fn save_and_open(content: &mut Content, current: &[u8]) -> Result<(Vec<u8>, Content), Error> {
    let key = content.key.clone().ok_or(Error::Credentials)?;
    let has_seed =
        |image: &Image| if image.header.kdf()? == key.kdf { Ok(()) } else { Err(Error::Credentials) };
    let image = Image::parse(current)?;
    has_seed(&image)?;
    image.check_key(&key.transformed)?;
    let encrypted = save(content, None, None)?;
    let image = Image::parse(&encrypted)?;
    has_seed(&image)?;
    let (inner, document) = image.open(&key.transformed)?;
    let opened = Content { header: image.header, inner, document, key: Some(key) };
    Ok((encrypted, opened))
}

impl Image<'_> {
    fn open_4(&self, transformed: &[u8]) -> Result<(Inner, Document), Error> {
        let header = &self.header;
        let (keys, mut reader) = self.blocks(transformed)?;
        let master = master_key(header, transformed)?;
        let mut data = Vec::with_capacity(self.body.len());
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
        let mut payload = header.cipher()?.decrypt(&master, header.get(field::IV)?, &data)?;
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

    fn open_3(&self, transformed: &[u8]) -> Result<Document, Error> {
        let header = &self.header;
        let payload = self.payload(transformed)?;
        let mut reader = Reader(&payload[32..]);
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
}

fn inner_stream(inner: &Inner) -> Result<Option<Box<dyn StreamCipher>>, Error> {
    let get = |id| {
        inner.items.iter().find(|item| item.0 == id).map(|item| item.1.as_slice()).ok_or(Error::Malformed)
    };
    Ok(stream(stream_kind(get(1)?)?, get(2)?))
}

/// Encrypt with a fresh master seed, IV and stream key.
///
/// The seed of the key derivation stays, and with it the derived key: each guess of the password still costs one key
/// derivation, whatever the number of saved versions. The encryption keys come from the fresh master seed. The seed is
/// also the challenge of a hardware key: a new one would need a touch of that key at each save.
pub(crate) fn save(
    content: &mut Content,
    password: Option<&str>,
    keyfile: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    let header = &mut content.header;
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
    let transformed = match &content.key {
        Some(key) => &key.transformed,
        None => {
            let composite = keyfile::composite(password, keyfile).ok_or(Error::Credentials)?;
            &content.key.insert(DerivedKey::new(header, composite)?).transformed
        }
    };
    let master = master_key(header, transformed)?;
    let mut output = header.build();
    let iv = header.get(field::IV)?.to_vec();
    if header.major >= 4 {
        let keys = BlockKeys::new(header.get(field::MASTER_SEED)?, transformed);
        let (sum, mac) = (Sha256::digest(&output).to_vec(), keys.header(&output));
        output.extend(sum);
        output.extend(mac);
        let mut payload = Output::default();
        let item = |payload: &mut Output, id: u8, value: &[u8]| {
            payload.push(&[id]);
            payload.push(&(value.len() as u32).to_le_bytes());
            payload.push(value);
        };
        for (id, value) in content.inner.items.iter().filter(|item| item.0 != 0) {
            item(&mut payload, *id, value);
        }
        for value in &content.inner.binaries {
            item(&mut payload, 3, value);
        }
        item(&mut payload, 0, b"");
        write_protected(&content.document, inner_stream(&content.inner)?, &mut payload);
        let mut payload = payload.finish();
        if content.header.compressed()? {
            payload = gzip(&payload);
        }
        let data = cipher.encrypt(&master, &iv, &payload)?;
        for (index, block) in data.chunks(BLOCK).chain([&[][..]]).enumerate() {
            output.extend(keys.block(index as u64, block));
            output.extend((block.len() as u32).to_le_bytes());
            output.extend(block);
        }
        return Ok(output);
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
    let mut data = Output::default();
    write_protected(document, stream(kind, header.get(field::STREAM_KEY)?), &mut data);
    let mut data = data.finish();
    if header.compressed()? {
        data = gzip(&data);
    }
    let mut payload = Zeroizing::new(header.get(field::START_BYTES)?.to_vec());
    for (index, block) in data.chunks(BLOCK).chain([&[][..]]).enumerate() {
        payload.extend((index as u32).to_le_bytes());
        payload.extend(if block.is_empty() { vec![0; 32] } else { Sha256::digest(block).to_vec() });
        payload.extend((block.len() as u32).to_le_bytes());
        payload.extend(block);
    }
    output.extend(cipher.encrypt(&master, &iv, &payload)?);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KDFS: [(u16, Kdf); 3] = [
        (4, Kdf::Argon2 { id: true, iterations: 1, memory: 1 << 20, parallelism: 2, version: 0x13 }),
        (4, Kdf::Aes { rounds: 10 }),
        (3, Kdf::Aes { rounds: 10 }),
    ];

    fn content(major: u16, kdf: Kdf) -> Content {
        let mut document = Document::new("KeePassFile");
        document.add(document.root(), "Meta", None);
        let header = Header::new(major, Cipher::Aes256, kdf).unwrap();
        Content { header, inner: Inner::new().unwrap(), document, key: None }
    }

    fn key(content: &Content) -> &DerivedKey {
        content.key.as_ref().unwrap()
    }

    #[test]
    fn compressed_text_comes_back_whatever_its_length_and_members_are() {
        let mut text: Vec<u8> =
            (0..60_000u32).flat_map(|n| n.wrapping_mul(0x9E37_79B9).to_le_bytes()).collect();
        text.resize(500_000, b' ');
        for size in [0, 1, PART, PART + 1, 240_000, 500_000] {
            let data = gzip(&text[..size]);
            assert!(*gunzip(&data).unwrap() == text[..size]);
            assert!(gunzip(&data[..data.len() - 1]).is_err());
            for length in [0u32, 1, u32::MAX] {
                let mut data = data.to_vec();
                let at = data.len() - 4;
                data[at..].copy_from_slice(&length.to_le_bytes());
                assert_eq!(gunzip(&data).is_ok(), length as usize == size, "{length} for {size}");
            }
        }
        // A text that packs better than the limit of the first try, and more than one member.
        let spaces = vec![b' '; 3_000_000];
        assert!(gzip(&spaces).len() * 64 < spaces.len());
        assert!(*gunzip(&gzip(&spaces)).unwrap() == spaces);
        let two = [&gzip(b"one, ")[..], &gzip(b"two")[..]].concat();
        assert_eq!(*gunzip(&two).unwrap(), b"one, two");
        assert!(gunzip(b"").is_err());
        assert!(gunzip(&[&gzip(b"one")[..], b"x"].concat()).is_err());
    }

    #[test]
    fn a_known_key_opens_only_the_files_that_it_belongs_to() {
        for (major, kdf) in KDFS {
            let mut content = content(major, kdf);
            let file = save(&mut content, Some("synthetic"), None).unwrap();
            let open = |password, known: &DerivedKey| open(&file, Some(password), None, &[known]);
            assert!(open("synthetic", key(&content)).is_ok());
            assert_eq!(open("other", key(&content)).err(), Some(Error::Credentials));
            // A changed key, and a key for another password, do not stop the key derivation.
            for change in
                [|key: &mut DerivedKey| key.transformed[0] ^= 1, |key: &mut DerivedKey| key.composite[0] ^= 1]
            {
                let mut known = key(&content).clone();
                change(&mut known);
                let opened = open("synthetic", &known).unwrap();
                assert!(*key(&opened).transformed == *key(&content).transformed);
            }
        }
    }

    #[test]
    fn a_save_keeps_the_derived_key_and_replaces_all_other_seeds() {
        for (major, kdf) in KDFS {
            let mut content = content(major, kdf);
            let first = save(&mut content, Some("synthetic"), None).unwrap();
            let (second, opened) = save_and_open(&mut content, &first).unwrap();
            let [one, two] = [&first, &second].map(|file| Header::parse(file).unwrap().0);
            assert_eq!(one.kdf().unwrap(), two.kdf().unwrap());
            let mut fresh = vec![field::MASTER_SEED, field::IV];
            if major == 3 {
                fresh.extend([field::STREAM_KEY, field::START_BYTES]);
            }
            for id in fresh {
                assert_ne!(one.get(id).unwrap(), two.get(id).unwrap());
            }
            let streams = [open(&first, Some("synthetic"), None, &[]).unwrap(), opened];
            assert!(major == 3 || streams[0].inner.items[1] != streams[1].inner.items[1]);
        }
    }

    #[test]
    fn a_key_that_does_not_open_the_current_file_encrypts_nothing() {
        for (major, kdf) in KDFS {
            let mut content = content(major, kdf);
            assert!(save_and_open(&mut content, b"").is_err());
            let current = save(&mut content, Some("synthetic"), None).unwrap();
            assert!(save_and_open(&mut content, &current).is_ok());
            content.key.as_mut().unwrap().transformed[0] ^= 1;
            assert_eq!(save_and_open(&mut content, &current).err(), Some(Error::Credentials));
            // Also a file with another seed of the key derivation.
            let other = save(&mut self::content(major, kdf), Some("synthetic"), None).unwrap();
            content.key = open(&other, Some("synthetic"), None, &[]).unwrap().key;
            assert_eq!(save_and_open(&mut content, &current).err(), Some(Error::Credentials));
        }
    }
}
