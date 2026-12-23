//! RFC 6238 one-time codes. Setup keys and codes never belong in answers of the broker.

pub(crate) mod query;

use crate::json::{Value, json};
use crate::site_url::{self, Origin};
use crate::text;
use akdbx_kdbx::{Entry, Vault};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MAX_SETUP_LENGTH: usize = 4096;
/// A code with fewer seconds left is not typed.
pub const MIN_VALIDITY: u32 = 8;

/// Fixed messages only: details of a parser or library error can contain secrets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TotpError(pub &'static str);

impl fmt::Display for TotpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for TotpError {}

pub const INVALID_SETUP: TotpError =
    TotpError("invalid TOTP setup; use a Base32 key or supported otpauth TOTP URI");
pub const NO_SETUP: TotpError = TotpError("no TOTP configuration on this entry; import it privately first");
pub const UNSUPPORTED_SETUP: TotpError =
    TotpError("unsupported saved TOTP configuration; import it privately again");
pub const INVALID_CLOCK: TotpError = TotpError("invalid authenticator clock; no code filled");
pub const INVALID_SITE: TotpError =
    TotpError("TOTP requires a verified ASCII HTTPS site URL without credentials");

pub fn capabilities() -> Value {
    json!({"totp_supported": true, "totp_protocol": 1, "totp_import_supported": true,
           "totp_import_protocol": 1})
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        [Algorithm::Sha1, Algorithm::Sha256, Algorithm::Sha512].into_iter().find(|item| item.name() == name)
    }
}

/// One authenticator key and how it makes codes.
#[derive(Clone)]
pub struct Configuration {
    pub secret: Zeroizing<Vec<u8>>,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u32,
    pub label: String,
    pub issuer: String,
}

// Never show the key in a panic message or log.
impl fmt::Debug for Configuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Configuration")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("label", &self.label)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

impl PartialEq for Configuration {
    fn eq(&self, other: &Self) -> bool {
        let settings = |item: &Self| (item.algorithm, item.digits, item.period);
        bool::from(self.secret.ct_eq(&other.secret))
            && settings(self) == settings(other)
            && self.label == other.label
            && self.issuer == other.issuer
    }
}

impl Eq for Configuration {}

impl Configuration {
    pub fn uri(&self) -> Zeroizing<String> {
        let size = 128 + 2 * self.secret.len() + 3 * (self.label.len() + self.issuer.len());
        let mut uri = Zeroizing::new(String::with_capacity(size));
        uri.push_str("otpauth://totp/");
        query::quote(&self.label, false, &mut uri);
        uri.push_str("?secret=");
        uri.push_str(&base32_encode(&self.secret));
        uri.push_str(&format!(
            "&algorithm={}&digits={}&period={}",
            self.algorithm.name(),
            self.digits,
            self.period
        ));
        if !self.issuer.is_empty() {
            uri.push_str("&issuer=");
            query::quote(&self.issuer, true, &mut uri);
        }
        uri
    }
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Base32 without padding.
fn base32_encode(data: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(data.len().div_ceil(5) * 8));
    for chunk in data.chunks(5) {
        let mut block = [0; 8];
        block[3..3 + chunk.len()].copy_from_slice(chunk);
        let bits = u64::from_be_bytes(block);
        for index in 0..(chunk.len() * 8).div_ceil(5) {
            text.push(BASE32[(bits >> (35 - 5 * index) & 31) as usize].into());
        }
    }
    text
}

/// Base32 without padding. `None` for another character, an impossible length or unused bits that are set.
fn base32_decode(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::with_capacity(text.len() * 5 / 8));
    let (mut bits, mut count) = (0u32, 0);
    for byte in text.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return None,
        };
        bits = bits << 5 | u32::from(digit);
        count += 5;
        if count >= 8 {
            count -= 8;
            data.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    (count < 5 && bits == 0).then_some(data)
}

/// Accept a Base32 key or a strict otpauth TOTP address, never HOTP or a migration. `label` names a plain
/// key.
pub fn parse_setup(value: &str, label: &str) -> Result<Configuration, TotpError> {
    parse(value, label).ok_or(INVALID_SETUP)
}

fn parse(value: &str, label: &str) -> Option<Configuration> {
    if value.is_empty() || value.chars().count() > MAX_SETUP_LENGTH {
        return None;
    }
    let value = text::strip(value);
    let configuration =
        if value.starts_with("otpauth:") { from_uri(value)? } else { from_key(value, label)? };
    (configuration.uri().len() <= MAX_SETUP_LENGTH).then_some(configuration)
}

/// Every `%` starts an escape with two hex digits.
fn escapes_are_complete(text: &str) -> bool {
    text.split('%').skip(1).all(|rest| rest.bytes().take_while(u8::is_ascii_hexdigit).take(2).count() == 2)
}

fn from_uri(value: &str) -> Option<Configuration> {
    if value.chars().any(|c| text::is_space(c) || c < ' ') || !escapes_are_complete(value) {
        return None;
    }
    let (url, query) = query::split_query(value)?;
    if url.scheme != "otpauth" || url.netloc != "totp" {
        return None;
    }
    let label = query::unquote(url.path.strip_prefix('/')?)?;
    const NAMES: [&str; 5] = ["secret", "issuer", "algorithm", "digits", "period"];
    let mut found: [Option<Zeroizing<String>>; 5] = Default::default();
    for (name, value) in query::query_pairs(&query, true)? {
        let slot = &mut found[NAMES.iter().position(|known| *known == name)?];
        if slot.replace(value).is_some() {
            return None;
        }
    }
    let [secret, issuer, algorithm, digits, period] = &found;
    let setting = |value: &Option<Zeroizing<String>>, other: &str| {
        value.as_ref().map_or_else(|| other.to_owned(), |value| value.to_string())
    };
    let issuer = setting(issuer, "");
    if label.is_empty() || label.chars().chain(issuer.chars()).any(|c| c < ' ' || c == '\u{7f}') {
        return None;
    }
    if !issuer.is_empty() && label.split_once(':').is_some_and(|(prefix, _)| prefix != issuer) {
        return None;
    }
    let mut configuration = from_key(secret.as_ref()?, &label)?;
    configuration.issuer = issuer;
    configuration.algorithm = Algorithm::from_name(&setting(algorithm, "SHA1"))?;
    configuration.digits = match setting(digits, "6").as_str() {
        "6" => 6,
        "8" => 8,
        _ => return None,
    };
    let period = setting(period, "30");
    if !(1..=3).contains(&period.len()) || !period.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    configuration.period = period.parse().ok().filter(|period| (15..=120).contains(period))?;
    Some(configuration)
}

/// A key as printed, often in groups with spaces between them. No other punctuation is accepted.
fn from_key(value: &str, label: &str) -> Option<Configuration> {
    let encoded = Zeroizing::new(Zeroizing::new(value.replace(' ', "")).to_uppercase());
    let unpadded = encoded.trim_end_matches('=');
    let padding = encoded.len() - unpadded.len();
    if unpadded.is_empty() || padding > 0 && padding != unpadded.len().wrapping_neg() % 8 {
        return None;
    }
    let secret = base32_decode(unpadded)?;
    (10..=128).contains(&secret.len()).then(|| Configuration {
        secret,
        algorithm: Algorithm::Sha1,
        digits: 6,
        period: 30,
        label: label.to_owned(),
        issuer: String::new(),
    })
}

/// Tell presence only; malformed saved data still fails on a fill.
pub fn configured(vault: &Vault, entry: Entry) -> bool {
    entry.field_names(vault).contains(&"otp")
}

pub fn read_configuration(vault: &Vault, entry: Entry) -> Result<Configuration, TotpError> {
    // The standard property of KeePassXC holds an otpauth address. Another text or an older format is not
    // read as a key.
    match entry.field(vault, "otp") {
        None => Err(NO_SETUP),
        Some(value) if value.starts_with("otpauth://totp/") => parse_setup(value, ""),
        Some(_) => Err(UNSUPPORTED_SETUP),
    }
}

/// The number of whole periods before a time. The remainder comes first, so a time just before a border does
/// not round up to the next period.
fn periods(timestamp: f64, period: f64) -> f64 {
    ((timestamp - timestamp % period) / period).round()
}

pub fn code_at(configuration: &Configuration, timestamp: f64) -> Result<Zeroizing<String>, TotpError> {
    if !timestamp.is_finite() || timestamp < 0.0 {
        return Err(INVALID_CLOCK);
    }
    let counter = periods(timestamp, configuration.period.into());
    if counter >= u64::MAX as f64 {
        return Err(INVALID_CLOCK);
    }
    let message = (counter as u64).to_be_bytes();
    let digest = match configuration.algorithm {
        Algorithm::Sha1 => authenticate::<Hmac<Sha1>>(&configuration.secret, &message),
        Algorithm::Sha256 => authenticate::<Hmac<Sha256>>(&configuration.secret, &message),
        Algorithm::Sha512 => authenticate::<Hmac<Sha512>>(&configuration.secret, &message),
    };
    let offset = usize::from(digest[digest.len() - 1] & 15);
    let number = digest[offset..offset + 4].iter().fold(0, |number, byte| number << 8 | u32::from(*byte));
    let digits = configuration.digits;
    let code = (number & 0x7fff_ffff) % 10u32.pow(digits);
    Ok(Zeroizing::new(format!("{code:0width$}", width = digits as usize)))
}

fn authenticate<M: Mac + KeyInit>(secret: &[u8], message: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut mac = <M as KeyInit>::new_from_slice(secret).expect("a key of any length");
    mac.update(message);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

/// The exact origin of an HTTPS address, checked before any authenticator data is read. The caller states the
/// address; it does not prove what a window shows.
pub fn https_origin(url: Option<&str>) -> Result<Origin, TotpError> {
    url.and_then(|url| site_url::https_origin(url).ok()).ok_or(INVALID_SITE)
}

#[cfg(test)]
mod tests;
