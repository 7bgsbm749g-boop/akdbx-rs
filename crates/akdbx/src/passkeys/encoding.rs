//! The encodings of WebAuthn, and its rule for relying party IDs.

use crate::json;
use crate::public_suffix::registrable_domain;
use crate::quick_unlock::{b64u, unb64u};
use crate::site_url::Origin;

/// The CBOR values that a credential needs.
pub(super) enum Cbor<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Map(Vec<(Cbor<'a>, Cbor<'a>)>),
}

fn head(major: u8, number: u64) -> Vec<u8> {
    let bytes = number.to_be_bytes();
    let (info, size) = match number {
        0..24 => return vec![major << 5 | bytes[7]],
        24..0x100 => (24, 1),
        0x100..0x1_0000 => (25, 2),
        0x1_0000..0x1_0000_0000 => (26, 4),
        _ => (27, 8),
    };
    let mut head = vec![major << 5 | info];
    head.extend_from_slice(&bytes[8 - size..]);
    head
}

impl Cbor<'_> {
    /// The bytes, with map keys in the canonical order of CTAP2: major type, length, then bytes.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Cbor::Int(number) if *number >= 0 => head(0, number.unsigned_abs()),
            Cbor::Int(number) => head(1, !*number as u64),
            Cbor::Bytes(data) => [head(2, data.len() as u64), data.to_vec()].concat(),
            Cbor::Text(text) => [head(3, text.len() as u64), text.as_bytes().to_vec()].concat(),
            Cbor::Map(items) => {
                let mut items: Vec<_> =
                    items.iter().map(|(key, value)| (key.encode(), value.encode())).collect();
                items.sort_by(|(a, _), (b, _)| (a[0] >> 5, a.len(), a).cmp(&(b[0] >> 5, b.len(), b)));
                let mut bytes = head(5, items.len() as u64);
                for (key, value) in items {
                    bytes.extend(key);
                    bytes.extend(value);
                }
                bytes
            }
        }
    }
}

/// The client data that a browser would make. The origin comes from the browser's facts for the document, and never
/// from the page.
pub(super) fn client_data_json(kind: &str, challenge: &[u8], origin: &str) -> String {
    json::compact(
        &json::json!({"type": kind, "challenge": b64u(challenge), "origin": origin, "crossOrigin": false}),
    )
}

/// The bytes of an unpadded Base64url text of at most `limit` characters. An empty text has none.
pub(super) fn decode(text: &str, limit: usize) -> Option<Vec<u8>> {
    if text.is_empty() { Some(Vec::new()) } else { unb64u(text, limit) }
}

pub(super) fn is_base64url(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// The rule of WebAuthn: the host of the origin, or a suffix of it that somebody can register.
pub fn rp_id_valid(rp_id: &str, origin: &Origin) -> bool {
    let host = origin.host.as_str();
    let named = |host: &str| !host.contains(':') && !host.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    if !(1..=253).contains(&rp_id.len())
        || !rp_id.is_ascii()
        || rp_id.bytes().any(|b| b.is_ascii_uppercase())
        || !named(host)
    {
        return false;
    }
    rp_id == host
        || host.strip_suffix(rp_id).is_some_and(|rest| rest.ends_with('.'))
            && registrable_domain(rp_id).is_some()
}
