//! Private key files in OpenSSH's own format, `openssh-key-v1`.

use super::private::{Curve, PrivateKey, RsaNumbers};
use super::wire::{Reader, put, put_number, strings};
use super::{Loaded, Unreadable};
use crate::random;
use aes::Aes256;
use aes::cipher::{BlockModeDecrypt, KeyIvInit, StreamCipher, block_padding::NoPadding};
use aes_gcm::aead::{Aead, KeyInit};
use akdbx_kdbx::{decode64_lenient, encode64};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const START: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const END: &str = "-----END OPENSSH PRIVATE KEY-----";
const MAGIC: &[u8] = b"openssh-key-v1\0";
const LINE: usize = 64;
/// The numbers 1 to 16: the padding at the end of the private part.
const PADDING: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

type Read<T> = Result<T, Unreadable>;

fn wrong<T>(value: Option<T>) -> Read<T> {
    value.ok_or(Unreadable::Wrong)
}

fn check(valid: bool) -> Read<()> {
    if valid { Ok(()) } else { Err(Unreadable::Wrong) }
}

#[derive(Clone, Copy, PartialEq)]
enum Format {
    Ed25519,
    Ecdsa(Curve),
    Rsa,
    Dsa,
    /// The composite of ML-DSA-44 and Ed25519.
    Mldsa,
}

impl Format {
    fn find(name: &[u8]) -> Read<Format> {
        Ok(match name {
            b"ssh-ed25519" => Format::Ed25519,
            b"ssh-rsa" => Format::Rsa,
            b"ssh-dss" => Format::Dsa,
            b"ssh-mldsa44-ed25519" => Format::Mldsa,
            _ => {
                let curve = Curve::ALL.into_iter().find(|curve| curve.algorithm().as_bytes() == name);
                Format::Ecdsa(curve.ok_or(Unreadable::Unsupported)?)
            }
        })
    }

    /// The public fields. The private part repeats them, except for RSA, where it has another order.
    fn public<'a>(self, data: &mut Reader<'a>) -> Read<Vec<&'a [u8]>> {
        match self {
            Format::Ed25519 | Format::Mldsa => Ok(vec![wrong(data.string())?]),
            Format::Rsa => Ok(vec![wrong(data.big_number())?, wrong(data.big_number())?]),
            Format::Dsa => (0..4).map(|_| wrong(data.big_number())).collect(),
            Format::Ecdsa(curve) => {
                let fields = vec![wrong(data.string())?, wrong(data.string())?];
                check(fields[0] == curve.name().as_bytes())?;
                match fields[1].first() {
                    None => Err(Unreadable::Wrong),
                    Some(4) => Ok(fields),
                    Some(_) => Err(Unreadable::Broken),
                }
            }
        }
    }

    fn private(self, data: &mut Reader<'_>, public: &[&[u8]]) -> Read<Loaded> {
        if self == Format::Rsa {
            let mut fields = [&[][..]; 6];
            for field in &mut fields {
                *field = wrong(data.big_number())?;
            }
            let [n, e, d, coefficient, p, q] = fields;
            check(same_number(e, public[0]) && same_number(n, public[1]))?;
            return wrong(RsaNumbers { n, e, d, p, q, exponents: None, coefficient }.key()).map(Loaded::Key);
        }
        let repeated = self.public(data)?;
        let secret = if matches!(self, Format::Ed25519 | Format::Mldsa) {
            wrong(data.string())?
        } else {
            wrong(data.big_number())?
        };
        let equal = |(left, right): (&&[u8], &&[u8])| {
            if self == Format::Dsa { same_number(left, right) } else { left == right }
        };
        check(repeated.iter().zip(public).all(equal))?;
        match self {
            Format::Ed25519 => {
                let (secret, point) = wrong(secret.split_first_chunk::<32>())?;
                let key = PrivateKey::ed25519(secret);
                let PrivateKey::Ed25519(pair) = &key else { return Err(Unreadable::Wrong) };
                check(point == public[0] && point == pair.verifying_key().as_bytes())?;
                Ok(Loaded::Key(key))
            }
            Format::Ecdsa(curve) => {
                let key = wrong(curve.key(secret))?;
                check(key.point().as_deref() == Some(public[1]))?;
                Ok(Loaded::Key(key))
            }
            Format::Dsa => {
                let bits = |number: &[u8]| {
                    let start = number.iter().position(|b| *b != 0).unwrap_or(number.len());
                    number.get(start).map_or(0, |b| (number.len() - start) * 8 - b.leading_zeros() as usize)
                };
                check(bits(public[0]) == 1024)?;
                Ok(Loaded::OtherType)
            }
            Format::Mldsa | Format::Rsa => {
                check(secret.len() == 64 && public[0].len() == 1312 + 32)?;
                let (_, secret) = wrong(secret.split_last_chunk::<32>())?;
                let PrivateKey::Ed25519(pair) = PrivateKey::ed25519(secret) else {
                    return Err(Unreadable::Wrong);
                };
                check(&public[0][1312..] == pair.verifying_key().as_bytes())?;
                Ok(Loaded::OtherType)
            }
        }
    }
}

fn same_number(left: &[u8], right: &[u8]) -> bool {
    let plain = |number: &[u8]| number.iter().position(|b| *b != 0).unwrap_or(number.len());
    left[plain(left)..] == right[plain(right)..]
}

/// The ciphers that can encrypt the private part.
#[derive(Clone, Copy, PartialEq)]
enum Cipher {
    Ctr,
    Cbc,
    Gcm,
}

impl Cipher {
    fn find(name: &[u8]) -> Option<Cipher> {
        match name {
            b"aes256-ctr" => Some(Cipher::Ctr),
            b"aes256-cbc" => Some(Cipher::Cbc),
            b"aes256-gcm@openssh.com" => Some(Cipher::Gcm),
            _ => None,
        }
    }

    fn decrypt(self, data: &[u8], tag: &[u8], options: &[u8], password: &str) -> Read<Zeroizing<Vec<u8>>> {
        let mut options = Reader(options);
        let salt = wrong(options.string())?;
        let rounds = wrong(options.number())?;
        check(options.is_empty() && !password.is_empty())?;
        let mut seed = Zeroizing::new([0; 48]);
        let seed = &mut seed[..if self == Cipher::Gcm { 44 } else { 48 }];
        bcrypt_pbkdf::bcrypt_pbkdf(password, salt, rounds, seed).map_err(|_| Unreadable::Wrong)?;
        let (key, iv) = seed.split_at(32);
        let mut output = Zeroizing::new(data.to_vec());
        match self {
            Cipher::Ctr => ctr::Ctr128BE::<Aes256>::new_from_slices(key, iv)
                .map_err(|_| Unreadable::Wrong)?
                .apply_keystream(&mut output),
            Cipher::Cbc => {
                cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
                    .map_err(|_| Unreadable::Wrong)?
                    .decrypt_padded::<NoPadding>(&mut output)
                    .map_err(|_| Unreadable::Wrong)?;
            }
            Cipher::Gcm => {
                let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|_| Unreadable::Wrong)?;
                let nonce = aes_gcm::Nonce::try_from(iv).map_err(|_| Unreadable::Wrong)?;
                let sealed = [data, tag].concat();
                let opened = cipher.decrypt(&nonce, sealed.as_slice()).map_err(|_| Unreadable::Broken)?;
                output = Zeroizing::new(opened);
            }
        }
        Ok(output)
    }
}

/// Read a key file. `password` opens an encrypted one; a plain file does not use it.
pub(super) fn read(file: &[u8], password: Option<&str>) -> Read<Loaded> {
    let find = |from: usize, marker: &str| {
        file[from..]
            .windows(marker.len())
            .position(|part| part == marker.as_bytes())
            .map(|place| from + place)
    };
    let start = wrong(find(0, START))? + START.len();
    let end = wrong(find(start, END))?;
    let text: Zeroizing<String> =
        Zeroizing::new(file[start..end].iter().filter(|b| b.is_ascii()).copied().map(char::from).collect());
    let data = Zeroizing::new(wrong(decode64_lenient(&text))?);
    let mut data = Reader(wrong(data.strip_prefix(MAGIC))?);
    let (cipher, kdf, options) = (wrong(data.string())?, wrong(data.string())?, wrong(data.string())?);
    check(wrong(data.number())? == 1)?;
    let mut public = Reader(wrong(data.string())?);
    let name = wrong(public.string())?;
    let format = Format::find(name)?;
    let fields = format.public(&mut public)?;
    check(public.is_empty())?;
    let sealed;
    let secret = if cipher == b"none" && kdf == b"none" {
        let secret = wrong(data.string())?;
        check(data.is_empty() && !secret.is_empty() && secret.len() % 8 == 0)?;
        secret
    } else {
        let cipher = Cipher::find(cipher).ok_or(Unreadable::Unsupported)?;
        if kdf != b"bcrypt" {
            return Err(Unreadable::Unsupported);
        }
        let secret = wrong(data.string())?;
        // OpenSSH writes the tag of an authenticated cipher after the private part.
        check(data.0.len() == if cipher == Cipher::Gcm { 16 } else { 0 })?;
        check(!secret.is_empty() && secret.len() % 16 == 0)?;
        sealed = cipher.decrypt(secret, data.0, options, wrong(password)?)?;
        &sealed
    };
    let mut secret = Reader(secret);
    let checks = (wrong(secret.number())?, wrong(secret.number())?);
    check(bool::from(checks.0.ct_eq(&checks.1)) && wrong(secret.string())? == name)?;
    let key = format.private(&mut secret, &fields)?;
    wrong(secret.string())?;
    check(PADDING.get(..secret.0.len()) == Some(secret.0))?;
    Ok(key)
}

/// The key as an OpenSSH file without encryption and without a comment.
pub(super) fn write(key: &PrivateKey) -> Option<Zeroizing<String>> {
    let blob = key.blob();
    let number = random::bytes::<4>();
    let mut secret = Zeroizing::new([number, number].concat());
    match key {
        PrivateKey::Ed25519(pair) => {
            secret.extend_from_slice(&blob);
            put(&mut secret, &Zeroizing::new(pair.to_keypair_bytes())[..]);
        }
        PrivateKey::Rsa(pair) => {
            put(&mut secret, key.algorithm().as_bytes());
            let [p, q] = pair.primes() else { return None };
            let coefficient = pair.crt_coefficient()?;
            for value in [pair.n(), pair.e(), pair.d(), &coefficient, p, q] {
                put_number(&mut secret, &Zeroizing::new(value.to_bytes_be()));
            }
        }
        _ => {
            secret.extend_from_slice(&blob);
            put_number(&mut secret, &key.curve_secret()?);
        }
    }
    put(&mut secret, b"");
    let padding = 8 - secret.len() % 8;
    secret.extend_from_slice(&PADDING[..padding]);
    let mut data = Zeroizing::new(MAGIC.to_vec());
    data.extend_from_slice(&strings(&[b"none", b"none", b""]));
    data.extend_from_slice(&1u32.to_be_bytes());
    put(&mut data, &blob);
    put(&mut data, &secret);
    let text = Zeroizing::new(encode64(&data));
    let mut file = Zeroizing::new(format!("{START}\n"));
    let mut rest = text.as_str();
    while !rest.is_empty() {
        let (line, after) = rest.split_at(rest.len().min(LINE));
        file.push_str(line);
        file.push('\n');
        rest = after;
    }
    file.push_str(END);
    file.push('\n');
    Some(file)
}
