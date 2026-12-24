//! Private key files in PEM: PKCS #8, plain or encrypted, and the older forms of RSA, EC and DSA keys.

use super::private::{Curve, PrivateKey, RsaNumbers};
use super::{Loaded, Unreadable};
use crate::versions;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockCipherDecrypt, BlockModeDecrypt, KeyInit, KeyIvInit};
use akdbx_kdbx::decode64;
use md5::Md5;
use pkcs8::pkcs5::EncryptionScheme;
use pkcs8::pkcs5::pbes2;
use sha1::Sha1;
use sha2::Digest;
use zeroize::Zeroizing;

type Read<T> = Result<T, Unreadable>;
type Secret = Zeroizing<Vec<u8>>;

fn wrong<T>(value: Option<T>) -> Read<T> {
    value.ok_or(Unreadable::Wrong)
}

// ----- PEM -----

struct Block<'a> {
    tag: &'a str,
    headers: Vec<(&'a str, &'a str)>,
    data: Secret,
}

impl Block<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().rev().find(|(key, _)| *key == name).map(|(_, value)| *value)
    }
}

/// What is before and after a marker. A byte that breaks a partial match starts no new one, so a marker with
/// one more dash before it is no marker.
fn split<'a>(data: &'a [u8], marker: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let mut found = 0;
    for (place, byte) in data.iter().enumerate() {
        found = if *byte == marker[found] { found + 1 } else { 0 };
        if found == marker.len() {
            return Some((&data[..place + 1 - found], &data[place + 1..]));
        }
    }
    None
}

/// Every block of a file. One bad block refuses the file; one without an end is not a block.
fn blocks(mut file: &[u8]) -> Option<Vec<Block<'_>>> {
    let mut blocks = Vec::new();
    let mut next = || {
        let (_, rest) = split(file, b"-----BEGIN ")?;
        let (begin, rest) = split(rest, b"-----")?;
        let (body, rest) = split(rest.trim_ascii_start(), b"-----END ")?;
        let (end, rest) = split(rest, b"-----")?;
        file = rest;
        Some((begin, body, end))
    };
    while let Some((begin, body, end)) = next() {
        let (headers, data) =
            split(body, b"\n\n").or_else(|| split(body, b"\r\n\r\n")).unwrap_or((b"", body));
        let tag = std::str::from_utf8(begin).ok().filter(|tag| !tag.is_empty() && begin == end)?;
        let headers = std::str::from_utf8(headers).ok()?.lines();
        let headers = headers.map(|line| line.split_once(':').map(|(key, value)| (key.trim(), value.trim())));
        let text = Zeroizing::new(std::str::from_utf8(data).ok()?.split_whitespace().collect::<String>());
        blocks.push(Block {
            tag,
            headers: headers.collect::<Option<_>>()?,
            data: Zeroizing::new(decode64(&text)?),
        });
    }
    Some(blocks)
}

/// Undo the encryption that the headers of an older key file describe.
fn decrypt_block(block: &Block<'_>, password: Option<&str>) -> Read<Option<Secret>> {
    match block.header("Proc-Type") {
        None => return Ok(None),
        Some("4,ENCRYPTED") => {}
        Some(_) => return Err(Unreadable::Wrong),
    }
    let (cipher, iv) = wrong(block.header("DEK-Info").and_then(|info| info.split_once(',')))?;
    let password = wrong(password)?.as_bytes();
    let iv = wrong(unhex(iv))?;
    let salt = wrong(iv.get(..8))?;
    let mut key = Zeroizing::new(Vec::new());
    while key.len() < 32 {
        let last = key.len().saturating_sub(16);
        let digest = Md5::new().chain_update(&key[last..]).chain_update(password).chain_update(salt);
        key.extend_from_slice(&digest.finalize());
    }
    let opened = match cipher {
        "AES-128-CBC" => open_cbc::<aes::Aes128>(&key[..16], &iv, &block.data),
        "AES-256-CBC" => open_cbc::<aes::Aes256>(&key[..32], &iv, &block.data),
        "DES-EDE3-CBC" => open_cbc::<des::TdesEde3>(&key[..24], &iv, &block.data),
        _ => None,
    };
    wrong(opened).map(Some)
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    let digit = |byte: u8| char::from(byte).to_digit(16).map(|digit| digit as u8);
    let data = pairs.iter().map(|[high, low]| Some(digit(*high)? << 4 | digit(*low)?)).collect();
    if rest.is_empty() { data } else { None }
}

fn open_cbc<C: BlockCipherDecrypt + KeyInit>(key: &[u8], iv: &[u8], data: &[u8]) -> Option<Secret> {
    let mut output = Zeroizing::new(data.to_vec());
    let cipher = cbc::Decryptor::<C>::new_from_slices(key, iv).ok()?;
    let size = cipher.decrypt_padded::<Pkcs7>(&mut output).ok()?.len();
    output.truncate(size);
    Some(output)
}

/// Read a key file. `password` opens an encrypted one; a plain file does not accept one.
pub(super) fn read(file: &[u8], password: Option<&str>) -> Read<Loaded> {
    const TAGS: [&str; 5] =
        ["PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"];
    let blocks = wrong(blocks(file))?;
    let block = wrong(blocks.iter().find(|block| TAGS.contains(&block.tag)))?;
    let decrypted = decrypt_block(block, password)?;
    let data = decrypted.as_ref().unwrap_or(&block.data);
    if block.tag == "ENCRYPTED PRIVATE KEY" {
        return pkcs8(&wrong(decrypt_pkcs8(data, wrong(password)?))?);
    }
    wrong((password.is_some() == decrypted.is_some()).then_some(()))?;
    match block.tag {
        "RSA PRIVATE KEY" => rsa(data),
        "EC PRIVATE KEY" => ec(data, None),
        "DSA PRIVATE KEY" => dsa(data),
        _ => pkcs8(data),
    }
}

// ----- DER -----

const INTEGER: u8 = 0x02;
const BITS: u8 = 0x03;
const OCTETS: u8 = 0x04;
const NULL: u8 = 0x05;
const OID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;

/// Reads DER values from their start. Every wrong tag and every length that is not the shortest one fails.
#[derive(Clone, Copy)]
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn tag(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn value(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (head, mut rest) = self.0.split_first_chunk::<2>()?;
        let mut length = usize::from(head[1]);
        if length > 0x7f {
            let (bytes, after) = rest.split_at_checked(length - 0x80).filter(|(bytes, _)| bytes.len() < 4)?;
            length = bytes.iter().fold(0, |length, byte| length << 8 | usize::from(*byte));
            let shortest = length > 0x7f && bytes[0] != 0;
            rest = shortest.then_some(after)?;
        }
        let (value, rest) = rest.split_at_checked(length)?;
        self.0 = rest;
        (head[0] == tag).then_some(value)
    }

    /// A value that can be left out.
    fn optional(&mut self, tag: u8) -> Option<Option<&'a [u8]>> {
        if self.tag() == Some(tag) { self.value(tag).map(Some) } else { Some(None) }
    }

    fn sequence(&mut self) -> Option<Der<'a>> {
        self.value(SEQUENCE).map(Der)
    }

    fn oid(&mut self) -> Option<&'a [u8]> {
        // Each part ends with a byte below 0x80 and has no empty first byte.
        self.value(OID).filter(|value| {
            let starts = value.iter().zip([0].iter().chain(*value));
            value.last().is_some_and(|last| *last < 0x80)
                && starts.into_iter().all(|(b, before)| *b != 0x80 || *before > 0x7f)
        })
    }

    /// A number that is not negative.
    fn number(&mut self) -> Option<&'a [u8]> {
        self.value(INTEGER).filter(|value| match value {
            [] => false,
            [0, next, ..] => *next > 0x7f,
            [first, ..] => *first <= 0x7f,
        })
    }

    fn version(&mut self, version: u8) -> Option<()> {
        (self.number()? == [version]).then_some(())
    }

    fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// The only value of a document.
fn only(data: &[u8]) -> Option<Der<'_>> {
    let mut reader = Der(data);
    let value = reader.sequence()?;
    reader.end()?;
    Some(value)
}

// ----- keys -----

fn rsa(data: &[u8]) -> Read<Loaded> {
    let read = || {
        let mut key = only(data)?;
        key.version(0)?;
        let mut number = || key.number();
        let [n, e, d, p, q] = [number()?, number()?, number()?, number()?, number()?];
        let numbers =
            RsaNumbers { n, e, d, p, q, exponents: Some((number()?, number()?)), coefficient: number()? };
        key.end()?;
        numbers.key()
    };
    wrong(read()).map(Loaded::Key)
}

fn dsa(data: &[u8]) -> Read<Loaded> {
    let read = || {
        let mut key = only(data)?;
        key.version(0)?;
        for _ in 0..5 {
            key.number()?;
        }
        key.end()
    };
    wrong(read()).map(|()| Loaded::OtherType)
}

enum Group {
    Supported(Curve),
    /// Known, but OpenSSH has no keys on it.
    Other,
}

fn named_curve(oid: &[u8]) -> Option<Group> {
    const SEC: [u8; 4] = [0x2b, 0x81, 0x04, 0x00];
    const PRIME: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01];
    const BRAINPOOL: [u8; 8] = [0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01];
    let (last, family) = oid.split_last()?;
    Some(match last {
        7 if family == PRIME => Group::Supported(Curve::P256),
        34 if family == SEC => Group::Supported(Curve::P384),
        35 if family == SEC => Group::Supported(Curve::P521),
        1 if family == PRIME => Group::Other,
        10 | 33 if family == SEC => Group::Other,
        7 | 9 | 11 | 13 if family == BRAINPOOL => Group::Other,
        _ => return None,
    })
}

/// The curves that a file can describe with all their numbers instead of a name: the SHA-256 of the prime, the two
/// coefficients, the generator and the order, and the seed that a file can add. The Brainpool curves with 256, 320,
/// 384 and 512 bits have no OpenSSH keys.
const DESCRIBED: [(Option<Curve>, &str, &str); 7] = [
    (
        Some(Curve::P256),
        "3504cbd609df2f1c4d457a3aa076790cb33f9d0cc19e8e98b44152130561ec65",
        "00c49d360886e704936a6678e1139d26b7819f7e90",
    ),
    (
        Some(Curve::P384),
        "361339a484a206ad2d11b77e51b85d557ba1de198b9a8f6a3b465e4addcb3858",
        "00a335926aa319a27a1d00896a6773a4827acdac73",
    ),
    (
        Some(Curve::P521),
        "549f3a34329642ebc6460a9c3a4f93225722a430e5f549ea493aeccc886bcb2a",
        "00d09e8800291cb85396cc6717393284aaa0da64ba",
    ),
    (None, "12cc3f71b806749d429da355d887d5a8668992004413ed98f177362b6ce46a2b", ""),
    (None, "dbabd40bf17115ad0deb23674c8ef991853148ab4d017265d0a69cab866aa25d", ""),
    (None, "6202d3e9d5de8572fe4f2fcd2aa2cf4d3deb7caf60c892f7c4d4ee3c1d36b228", ""),
    (None, "c22762bb850e79ab2e8d0883fe9c6776dc15347a0d5ff6f47507aabc3914b515", ""),
];

/// The count of unused bits, and then the bits: the unused ones at the end are zero.
fn is_bits(value: &[u8]) -> bool {
    match value {
        [] => false,
        [unused] => *unused == 0,
        [unused, .., last] => *unused < 8 && last & ((1 << unused) - 1) == 0,
    }
}

fn described_curve(mut parameters: Der<'_>) -> Option<Option<Group>> {
    const PRIME_FIELD: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x01, 0x01];
    const BINARY_FIELD: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x01, 0x02];
    let version = parameters.number()?;
    let mut field = parameters.sequence()?;
    let kind = field.oid()?;
    let prime = if kind == PRIME_FIELD {
        field.number()?
    } else {
        field.sequence().filter(|_| kind == BINARY_FIELD)?;
        &[]
    };
    field.end()?;
    let mut curve = parameters.sequence()?;
    let (a, b) = (curve.value(OCTETS)?, curve.value(OCTETS)?);
    let seed = curve.optional(BITS)?;
    seed.is_none_or(is_bits).then_some(())?;
    curve.end()?;
    let (generator, order) = (parameters.value(OCTETS)?, parameters.number()?);
    let cofactor = parameters.optional(INTEGER)?;
    parameters.end()?;
    if version != [1] || cofactor != Some(&[1]) {
        return Some(None);
    }
    let digest = versions::sha256_hex(&[prime, a, b, generator, order].concat());
    let known = DESCRIBED.into_iter().find(|(_, domain, known_seed)| {
        *domain == digest && seed.is_none_or(|seed| versions::hex(seed) == *known_seed)
    });
    Some(known.map(|(curve, ..)| curve.map_or(Group::Other, Group::Supported)))
}

fn group(parameters: &[u8]) -> Read<Group> {
    let mut reader = Der(parameters);
    let found = if reader.tag() == Some(OID) {
        named_curve(wrong(reader.oid())?)
    } else {
        wrong(reader.sequence().and_then(described_curve))?
    };
    wrong(reader.end())?;
    found.ok_or(Unreadable::Unsupported)
}

/// An EC key. In PKCS #8 the parameters are outside of the key, and the key can repeat them.
fn ec(data: &[u8], outside: Option<&[u8]>) -> Read<Loaded> {
    let read = || {
        let mut key = only(data)?;
        key.version(1)?;
        let secret = key.value(OCTETS)?;
        let inside = key.optional(0xa0)?;
        let public = match key.optional(0xa1)? {
            Some(value) => {
                let mut bits = Der(value);
                let point = bits.value(BITS).filter(|bits| is_bits(bits))?;
                bits.end()?;
                Some(point)
            }
            None => None,
        };
        key.end()?;
        Some((secret, inside, public))
    };
    let (secret, inside, public) = wrong(read())?;
    if let (Some(outside), Some(inside)) = (outside, inside) {
        wrong((outside == inside).then_some(()))?;
    }
    match group(wrong(outside.or(inside))?)? {
        Group::Other => Ok(Loaded::OtherCurve),
        Group::Supported(curve) => {
            let key = wrong(curve.key(secret))?;
            let is_own = |point: &[u8]| point.strip_prefix(&[0]).is_some_and(|point| key.is_public(point));
            wrong(public.is_none_or(is_own).then_some(Loaded::Key(key)))
        }
    }
}

fn pkcs8(data: &[u8]) -> Read<Loaded> {
    let read = || {
        let mut info = only(data)?;
        // The second version can add the public key, but no program here writes one.
        info.number().filter(|version| matches!(version, [0 | 1]))?;
        let mut algorithm = info.sequence()?;
        let oid = algorithm.oid()?;
        let key = info.value(OCTETS)?;
        let mut attributes = Der(info.optional(0xa0)?.unwrap_or_default());
        while !attributes.0.is_empty() {
            let mut attribute = attributes.sequence()?;
            attribute.oid()?;
            attribute.value(SET)?;
            attribute.end()?;
        }
        info.end()?;
        Some((oid, algorithm.0, key))
    };
    let (oid, parameters, key) = wrong(read())?;
    // Keys of these algorithms are octets in octets, of one size, and have no parameters.
    let octets = |size: usize| {
        let mut reader = Der(key);
        let secret = reader.value(OCTETS).filter(|secret| secret.len() == size && parameters.is_empty());
        wrong(secret.filter(|_| reader.end().is_some()))
    };
    let seed = |size: u8| {
        wrong(
            (key.starts_with(&[0x80, size]) && key.len() == usize::from(size) + 2)
                .then_some(Loaded::OtherType),
        )
    };
    match oid {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, kind @ (0x01 | 0x0a)] => {
            wrong((*kind != 0x01 || parameters.is_empty() || parameters == [NULL, 0]).then_some(()))?;
            rsa(key)
        }
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] => ec(key, Some(parameters)),
        [0x2b, 0x65, 0x70] => {
            let secret = wrong(octets(32)?.first_chunk::<32>())?;
            Ok(Loaded::Key(PrivateKey::ed25519(secret)))
        }
        [0x2b, 0x65, 0x71] => octets(57).map(|_| Loaded::OtherType),
        [0x2b, 0x65, 0x6e] => octets(32).map(|_| Loaded::OtherType),
        [0x2b, 0x65, 0x6f] => octets(56).map(|_| Loaded::OtherType),
        // DSA and the two forms of Diffie-Hellman: one number.
        [0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01]
        | [0x2a, 0x86, 0x48, 0xce, 0x3e, 0x02, 0x01]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x03, 0x01] => {
            let mut reader = Der(key);
            wrong(reader.number().and_then(|_| reader.end())).map(|()| Loaded::OtherType)
        }
        // ML-DSA and ML-KEM, only as a seed.
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11..=0x13] => seed(32),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02 | 0x03] => seed(64),
        _ => {
            // Even for an unknown algorithm, the parameters are one value or nothing.
            let mut rest = Der(parameters);
            wrong(rest.tag().map_or(Some(()), |tag| rest.value(tag).and_then(|_| rest.end())))?;
            Err(Unreadable::Unsupported)
        }
    }
}

// ----- encrypted PKCS #8 -----

fn decrypt_pkcs8(data: &[u8], password: &str) -> Option<Secret> {
    let mut info = only(data)?;
    let before = info.0;
    let mut algorithm = info.sequence()?;
    let scheme = &before[..before.len() - info.0.len()];
    let sealed = info.value(OCTETS)?;
    info.end()?;
    let older = match algorithm.oid()? {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d] => None,
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x03] => Some(false),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03] => Some(true),
        _ => return None,
    };
    let Some(triple) = older else {
        let scheme = EncryptionScheme::try_from(scheme).ok()?;
        let authenticated = |scheme: &pbes2::Parameters| {
            use pbes2::EncryptionScheme::{Aes128Gcm, Aes256Gcm};
            matches!(scheme.encryption, Aes128Gcm { .. } | Aes256Gcm { .. })
        };
        if scheme.pbes2().is_none_or(authenticated) {
            return None;
        }
        return scheme.decrypt(password, sealed).ok().map(Zeroizing::new);
    };
    let mut parameters = algorithm.sequence()?;
    algorithm.end()?;
    let salt = parameters.value(OCTETS)?;
    let rounds = parameters.number().filter(|rounds| rounds.len() <= 5)?;
    let rounds = rounds.iter().fold(0u64, |rounds, byte| rounds << 8 | u64::from(*byte));
    parameters.end()?;
    if rounds == 0 {
        return None;
    }
    if triple {
        let key = pkcs12_key(password, salt, rounds, 1, 24);
        let iv = pkcs12_key(password, salt, rounds, 2, 8);
        return open_cbc::<des::TdesEde3>(&key, &iv, sealed);
    }
    let first = Md5::new().chain_update(password).chain_update(salt).finalize();
    let key = Zeroizing::new((1..rounds).fold(first, |digest, _| Md5::digest(digest)).to_vec());
    open_cbc::<des::Des>(&key[..8], &key[8..], sealed)
}

/// The key derivation of PKCS #12, RFC 7292 appendix B, with SHA-1. `purpose` is 1 for a key, 2 for an IV.
fn pkcs12_key(password: &str, salt: &[u8], rounds: u64, purpose: u8, size: usize) -> Secret {
    const BLOCK: usize = 64;
    let password: Secret =
        Zeroizing::new(password.encode_utf16().chain([0]).flat_map(u16::to_be_bytes).collect());
    let fill = |value: &[u8]| -> Secret {
        let length = value.len().div_ceil(BLOCK) * BLOCK;
        Zeroizing::new(value.iter().copied().cycle().take(length).collect())
    };
    let mut input = fill(salt);
    input.extend_from_slice(&fill(&password));
    let mut output = Zeroizing::new(Vec::new());
    while output.len() < size {
        let first = Sha1::new().chain_update([purpose; BLOCK]).chain_update(&input).finalize();
        let digest = (1..rounds).fold(first, |digest, _| Sha1::digest(digest));
        output.extend_from_slice(&digest);
        // Each block of the input grows by the digest, repeated to a block, plus one.
        for block in input.as_chunks_mut::<BLOCK>().0 {
            let mut carry = 1;
            for (place, byte) in block.iter_mut().enumerate().rev() {
                let sum = u16::from(*byte) + u16::from(digest[place % digest.len()]) + carry;
                *byte = sum as u8;
                carry = sum >> 8;
            }
        }
    }
    output.truncate(size);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unused_bits_are_few_and_zero() {
        for (value, valid) in [
            (&[][..], false),
            (&[0], true),
            (&[1], false),
            (&[0, 0xff], true),
            (&[4, 0xf0], true),
            (&[4, 0xf8], false),
            (&[8, 0], false),
            (&[0xff, 0], false),
        ] {
            assert_eq!(is_bits(value), valid, "{value:?}");
        }
    }
}
