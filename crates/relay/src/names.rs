//! Broker names, secrets and stream identifiers.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const NAME_LENGTH: usize = 12;
const RESERVED: [&str; 4] = ["www", "api", "relay", "mail"];

/// The identifier of a stream: 32 hex digits in texts.
pub type StreamId = [u8; 16];

pub fn random<const N: usize>() -> [u8; N] {
    let mut data = [0; N];
    getrandom::fill(&mut data).expect("the system gives random numbers");
    data
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Twelve random characters. No broker can choose its name.
pub fn new_broker_id() -> String {
    random::<NAME_LENGTH>().iter().map(|byte| char::from(ALPHABET[usize::from(byte % 32)])).collect()
}

pub fn is_broker_id(label: &str) -> bool {
    label.len() == NAME_LENGTH && label.bytes().all(|b| ALPHABET.contains(&b)) && !RESERVED.contains(&label)
}

/// The broker identifier of `<id>.<domain>`, or `None` for any other name.
pub fn broker_id_from_host(host: &str, domain: &str) -> Option<String> {
    let host = host.to_lowercase();
    let label = host.trim_end_matches('.').strip_suffix(domain)?.strip_suffix('.')?;
    is_broker_id(label).then(|| label.to_owned())
}

/// A bearer secret with 256 random bits, as 43 characters.
pub fn new_secret() -> Zeroizing<String> {
    Zeroizing::new(URL_SAFE_NO_PAD.encode(Zeroizing::new(random::<32>())))
}

/// What the state file holds of a secret.
pub fn hash_secret(secret: &str) -> String {
    hex(&Sha256::digest(secret))
}

pub fn parse_stream_id(text: &str) -> Option<StreamId> {
    let digits = text.as_bytes();
    if digits.len() != 32 || !digits.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    u128::from_str_radix(text, 16).ok().map(u128::to_be_bytes)
}

/// Whether the text is one label of a host name.
fn is_label(label: &str) -> bool {
    let inner = |b: u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-');
    (1..=63).contains(&label.len())
        && label.bytes().all(inner)
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// Whether the text is a host name in lower case.
pub fn is_hostname(name: &str) -> bool {
    (1..=253).contains(&name.len()) && name.split('.').all(is_label)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn broker_ids() {
        let ids: HashSet<_> = (0..300).map(|_| new_broker_id()).collect();
        assert_eq!(ids.len(), 300);
        assert!(ids.iter().all(|id| is_broker_id(id)));
        for label in [
            "www",
            "api",
            "relay",
            "mail",
            "abc",
            "abcdefghijk",
            "abcdefghijklm",
            "abcdefghijk1",
            "ABCDEFGHIJKL",
        ] {
            assert!(!is_broker_id(label), "{label}");
        }
        assert!(is_broker_id("abcdefghijkl"));
    }

    #[test]
    fn a_broker_id_comes_only_from_a_name_directly_below_the_domain() {
        let id = |host| broker_id_from_host(host, "akdbx.link");
        assert_eq!(id("abcdefghijkl.akdbx.link").as_deref(), Some("abcdefghijkl"));
        assert_eq!(id("ABCDEFGHIJKL.AKDBX.LINK.").as_deref(), Some("abcdefghijkl"));
        for host in [
            "www.akdbx.link",
            "akdbx.link",
            "x.abcdefghijkl.akdbx.link",
            "abcdefghijkl.evilakdbx.link",
            "abcdefghijklakdbx.link",
            "abcdefghijkl.akdbx.link.evil.com",
        ] {
            assert_eq!(id(host), None, "{host}");
        }
    }

    #[test]
    fn secrets_and_stream_ids() {
        let secret = new_secret();
        assert!(
            secret.len() == 43 && secret.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        );
        assert_eq!(hash_secret("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let stream: StreamId = random();
        assert_eq!(parse_stream_id(&hex(&stream)), Some(stream));
        for text in
            ["", "0", &"g".repeat(32), &"A".repeat(32), &"0".repeat(33), "+0000000000000000000000000000000"]
        {
            assert_eq!(parse_stream_id(text), None, "{text}");
        }
    }

    #[test]
    fn host_names() {
        assert!(is_hostname("relay.akdbx.link") && is_hostname("localhost") && is_hostname("a-b.c"));
        for name in ["", "a..b", "-a.b", "a-.b", "a_b.c", "A.b", "a.b.", "a\n.b", &"a".repeat(64)] {
            assert!(!is_hostname(name), "{name}");
        }
    }
}
