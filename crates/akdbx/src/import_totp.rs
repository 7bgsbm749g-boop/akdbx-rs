//! Bounded reading of the export of an authenticator app. Payloads and parser errors are never logged.
//!
//! The protobuf wire form is read here directly, so no message type can print a key. An unknown field, a
//! counter-based key and an unsupported setting refuse the whole import.

use crate::totp::split::{self, SplitUrl};
use crate::totp::{Algorithm, Configuration, TotpError, parse_setup};
use akdbx_kdbx::decode64;
use std::collections::{BTreeMap, HashSet};
use zeroize::Zeroizing;

pub const MAX_FRAMES: usize = 8;
pub const MAX_ACCOUNTS: usize = 32;
pub const MAX_FRAME: usize = 8192;
pub const MAX_IMPORT: usize = 32768;

pub const IMPORT_REJECTED: TotpError =
    TotpError("import rejected; use supported TOTP keys or one complete Google export batch");

#[derive(Clone, Copy)]
enum Field<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

fn varint(data: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for shift in (0..70).step_by(7) {
        let (byte, rest) = data.split_first()?;
        *data = rest;
        if shift == 63 && *byte > 1 {
            return None;
        }
        value |= u64::from(byte & 127) << shift;
        if *byte < 128 {
            return Some(value);
        }
    }
    None
}

/// The fields of a message in their order. Each has the form that `schema` names for its number, and only
/// `repeated` may come more than once.
fn fields<'a>(mut data: &'a [u8], schema: &[bool], repeated: Option<u64>) -> Option<Vec<(u64, Field<'a>)>> {
    let mut result: Vec<(u64, Field)> = Vec::new();
    while !data.is_empty() {
        let tag = varint(&mut data)?;
        let (number, wire) = (tag >> 3, tag & 7);
        let bytes = *schema.get(usize::try_from(number).ok()?.checked_sub(1)?)?;
        if wire != if bytes { 2 } else { 0 } {
            return None;
        }
        let before = result.iter().filter(|field| field.0 == number).count();
        if before >= if repeated == Some(number) { MAX_ACCOUNTS } else { 1 } {
            return None;
        }
        let value = varint(&mut data)?;
        let field = if bytes {
            let (content, rest) = data.split_at_checked(usize::try_from(value).ok()?)?;
            data = rest;
            Field::Bytes(content)
        } else {
            Field::Number(value)
        };
        result.push((number, field));
    }
    Some(result)
}

fn number(fields: &[(u64, Field)], number: u64) -> Option<u64> {
    fields.iter().find_map(|field| match field {
        (found, Field::Number(value)) if *found == number => Some(*value),
        _ => None,
    })
}

fn bytes<'a>(fields: &[(u64, Field<'a>)], number: u64) -> Option<&'a [u8]> {
    fields.iter().find_map(|field| match field {
        (found, Field::Bytes(value)) if *found == number => Some(*value),
        _ => None,
    })
}

fn configuration(data: &[u8]) -> Option<Configuration> {
    let found = fields(data, &[true, true, true, false, false, false, false], None)?;
    // Only time-based keys: a counter-based one is never converted silently.
    if number(&found, 6) != Some(2) || number(&found, 7).unwrap_or(0) != 0 {
        return None;
    }
    let algorithm = match number(&found, 4)? {
        1 => Algorithm::Sha1,
        2 => Algorithm::Sha256,
        3 => Algorithm::Sha512,
        _ => return None,
    };
    let digits = match number(&found, 5)? {
        1 => 6,
        2 => 8,
        _ => return None,
    };
    let text = |number| std::str::from_utf8(bytes(&found, number).unwrap_or_default()).ok();
    let (label, issuer) = (text(2)?, text(3)?);
    if label.is_empty() || label.chars().count() > 512 || issuer.chars().count() > 512 {
        return None;
    }
    let configuration = Configuration {
        secret: Zeroizing::new(bytes(&found, 1)?.to_vec()),
        algorithm,
        digits,
        period: 30,
        label: label.to_owned(),
        issuer: issuer.to_owned(),
    };
    // The same checks of the key size, label and settings as for any other setup.
    parse_setup(&configuration.uri(), "").ok()
}

struct Frame {
    /// The number of frames and the batch.
    identity: (u64, u64),
    index: u64,
    accounts: Vec<Configuration>,
}

fn frame(payload: &str) -> Option<Frame> {
    let payload = split::cleaned(payload);
    let url = SplitUrl::new(&payload)?;
    let mut pairs = split::query_pairs(url.query, false)?;
    if url.scheme != "otpauth-migration"
        || url.netloc != "offline"
        || !matches!(url.path, "" | "/")
        || !url.fragment.is_empty()
        || pairs.len() != 1
    {
        return None;
    }
    let (name, mut encoded) = pairs.pop()?;
    if name != "data" || !encoded.is_ascii() {
        return None;
    }
    let padding = encoded.len().wrapping_neg() % 4;
    encoded.push_str(&"="[..1].repeat(padding));
    let raw = Zeroizing::new(decode64(&encoded)?);
    let found = fields(&raw, &[true, false, false, false, false], Some(1))?;
    let (size, index) = (number(&found, 3).unwrap_or(1), number(&found, 4).unwrap_or(0));
    if number(&found, 2) != Some(1) || !(1..=MAX_FRAMES as u64).contains(&size) || index >= size {
        return None;
    }
    let accounts = found.iter().filter_map(|field| match field {
        (1, Field::Bytes(data)) => Some(configuration(data)),
        _ => None,
    });
    Some(Frame {
        identity: (size, number(&found, 5).unwrap_or(0)),
        index,
        accounts: accounts.collect::<Option<_>>()?,
    })
}

/// The configurations of one key or of one complete export, in the order of the export. They go only to the
/// private import page, never into an answer of the broker.
pub fn parse_import(payloads: &[&str], label: &str) -> Result<Vec<Configuration>, TotpError> {
    parse(payloads, label).ok_or(IMPORT_REJECTED)
}

fn parse(payloads: &[&str], label: &str) -> Option<Vec<Configuration>> {
    let sizes: Vec<_> = payloads.iter().map(|payload| payload.chars().count()).collect();
    if !(1..=MAX_FRAMES).contains(&sizes.len())
        || sizes.iter().any(|size| !(1..=MAX_FRAME).contains(size))
        || sizes.iter().sum::<usize>() > MAX_IMPORT
    {
        return None;
    }
    if let [payload] = payloads
        && !payload.starts_with("otpauth-migration:")
    {
        return Some(vec![parse_setup(payload, label).ok()?]);
    }
    let mut parts = BTreeMap::new();
    let mut batch = None;
    for payload in payloads {
        let frame = frame(payload)?;
        if *batch.get_or_insert(frame.identity) != frame.identity
            || parts.insert(frame.index, frame.accounts).is_some()
        {
            return None;
        }
    }
    // Each index is below the size, so the count alone shows that the batch is complete.
    if parts.len() as u64 != batch?.0 {
        return None;
    }
    let accounts: Vec<_> = parts.into_values().flatten().collect();
    // Two records of one name would confuse the user, also when their keys agree.
    let names: HashSet<_> = accounts.iter().map(|account| (&account.issuer, &account.label)).collect();
    let valid = (1..=MAX_ACCOUNTS).contains(&accounts.len()) && names.len() == accounts.len();
    valid.then_some(accounts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use akdbx_kdbx::encode64;

    const KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const URI: &str =
        "otpauth://totp/Example:synthetic-account?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example";

    fn varint(mut value: u64) -> Vec<u8> {
        let mut result = Vec::new();
        while value > 127 {
            result.push((value & 127) as u8 | 128);
            value >>= 7;
        }
        result.push(value as u8);
        result
    }

    fn number(key: u64, value: u64) -> Vec<u8> {
        [varint(key << 3), varint(value)].concat()
    }

    fn blob(key: u64, value: &[u8]) -> Vec<u8> {
        [&varint(key << 3 | 2)[..], &varint(value.len() as u64), value].concat()
    }

    fn account(label: &str, algorithm: u64, digits: u64, kind: u64) -> Vec<u8> {
        [
            blob(1, b"12345678901234567890"),
            blob(2, label.as_bytes()),
            blob(3, b"Example"),
            number(4, algorithm),
            number(5, digits),
            number(6, kind),
        ]
        .concat()
    }

    fn migration(accounts: &[Vec<u8>], size: u64, index: u64, batch: u64, version: u64) -> String {
        let mut raw: Vec<u8> = accounts.iter().flat_map(|account| blob(1, account)).collect();
        for (key, value) in [(2, version), (3, size), (4, index), (5, batch)] {
            raw.extend(number(key, value));
        }
        let mut uri = "otpauth-migration://offline?data=".to_owned();
        split::quote(&encode64(&raw), false, &mut uri);
        uri
    }

    fn plain(label: &str) -> Vec<u8> {
        account(label, 1, 1, 2)
    }

    #[test]
    fn keys_addresses_and_exports_are_read() {
        assert_eq!(parse_import(&[KEY], "").unwrap(), [parse_setup(KEY, "").unwrap()]);
        assert_eq!(parse_import(&[URI], "").unwrap(), [parse_setup(URI, "").unwrap()]);
        for (algorithm, name) in [(1, Algorithm::Sha1), (2, Algorithm::Sha256), (3, Algorithm::Sha512)] {
            for (digits, length) in [(1, 6), (2, 8)] {
                let payload = migration(&[account("Example:a", algorithm, digits, 2)], 1, 0, 123, 1);
                let found = parse_import(&[&payload], "").unwrap();
                assert_eq!((found[0].algorithm, found[0].digits, found[0].period), (name, length, 30));
            }
        }
    }

    #[test]
    fn a_batch_must_be_complete_and_is_put_in_order() {
        let second = migration(&[plain("Example:second")], 2, 1, 123, 1);
        let first = migration(&[plain("Example:first")], 2, 0, 123, 1);
        let found = parse_import(&[&second, &first], "").unwrap();
        assert_eq!([&found[0].label, &found[1].label], ["Example:first", "Example:second"]);
        let other = migration(&[plain("Example:first")], 2, 0, 999, 1);
        let many: Vec<_> = (0..=MAX_ACCOUNTS).map(|index| plain(&format!("Example:{index}"))).collect();
        let same = plain("Example:first");
        for invalid in [
            vec![second.clone()],
            vec![second.clone(), first.clone(), second.clone()],
            vec![second, other],
            vec![migration(&[plain("a")], MAX_FRAMES as u64 + 1, 0, 123, 1)],
            vec![migration(&[plain("a")], 1, 1, 123, 1)],
            vec![migration(&[same.clone(), same], 1, 0, 123, 1)],
            vec![migration(&[], 1, 0, 123, 1)],
            vec![migration(&many, 1, 0, 123, 1)],
            vec![migration(&[plain("a")], 1, 0, 123, 0)],
            vec![migration(&[account("a", 1, 1, 1)], 1, 0, 123, 1)],
            vec![migration(&[account("a", 4, 1, 2)], 1, 0, 123, 1)],
            vec![migration(&[account("a", 1, 0, 2)], 1, 0, 123, 1)],
            vec![first.clone() + "&data=AAAA"],
            vec![first + "#fragment"],
            vec![],
            vec!["x".repeat(MAX_FRAME + 1)],
            vec!["x".into(); 9],
            vec![URI.into(), URI.into()],
            vec!["otpauth-migration://evil?data=AAAA".into()],
            vec!["otpauth-migration://offline?data=%%%".into()],
        ] {
            let payloads: Vec<_> = invalid.iter().map(String::as_str).collect();
            assert_eq!(parse_import(&payloads, ""), Err(IMPORT_REJECTED));
        }
    }

    #[test]
    fn random_wire_data_is_refused_without_a_panic() {
        for size in 0..300 {
            let mut uri = "otpauth-migration://offline?data=".to_owned();
            split::quote(&encode64(&crate::random::vec(size)), false, &mut uri);
            assert_eq!(parse_import(&[&uri], ""), Err(IMPORT_REJECTED));
        }
    }
}
