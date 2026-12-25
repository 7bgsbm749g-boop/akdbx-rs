//! Key files, and the composite key of a vault.

use crate::xml::Document;
use crate::{decode64_lenient, encode64};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The key in a key file, read the same way as KeePassXC: an XML key file (1.0 or 2.0), 32 raw
/// bytes, 64 hex digits, or the SHA-256 of any other file. `None` for an XML 2.0 file with a wrong
/// check value.
pub fn key(data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    match xml_key(data) {
        XmlKey::Key(key) => return Some(Zeroizing::new(key)),
        XmlKey::Invalid => return None,
        XmlKey::NotXml => {}
    }
    if data.len() == 32 {
        return Some(Zeroizing::new(data.to_vec()));
    }
    if data.len() == 64
        && let Some(key) = std::str::from_utf8(data).ok().and_then(unhex)
    {
        return Some(Zeroizing::new(key));
    }
    Some(Zeroizing::new(Sha256::digest(data).to_vec()))
}

enum XmlKey {
    Key(Vec<u8>),
    Invalid,
    NotXml,
}

fn xml_key(data: &[u8]) -> XmlKey {
    let Ok(document) = Document::parse(data) else { return XmlKey::NotXml };
    let root = document.root();
    let version = document.find(root, "Meta/Version").and_then(|node| document.text(node));
    let node = document.find(root, "Key/Data");
    let text = node.and_then(|node| document.text(node));
    let (Some(version), Some(node), Some(text)) = (version, node, text) else { return XmlKey::NotXml };
    if version.starts_with("1.0") {
        return decode64_lenient(text).map_or(XmlKey::Invalid, XmlKey::Key);
    }
    if !version.starts_with("2.0") {
        return XmlKey::NotXml;
    }
    let digits: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let (Some(key), Some(check)) = (unhex(&digits), document.attribute(node, "Hash").and_then(unhex)) else {
        return XmlKey::Invalid;
    };
    if Sha256::digest(&key)[..4] == check[..] { XmlKey::Key(key) } else { XmlKey::Invalid }
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok()).collect()
}

/// The composite key that the key derivation function gets.
pub(crate) fn composite(password: Option<&str>, keyfile: Option<&[u8]>) -> Option<Zeroizing<Vec<u8>>> {
    let mut hash = Sha256::new();
    if let Some(password) = password {
        hash.update(Zeroizing::new(Sha256::digest(password.as_bytes()).to_vec()));
    }
    if let Some(data) = keyfile {
        hash.update(key(data)?);
    }
    Some(Zeroizing::new(hash.finalize().to_vec()))
}

/// A key file in XML 1.0, for a test or an export.
pub fn xml_v1(key: &[u8]) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{}</Data></Key></KeyFile>",
        encode64(key)
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kind_of_key_file() {
        let raw = [7u8; 32];
        assert_eq!(*key(&raw).unwrap(), raw);
        assert_eq!(*key("07".repeat(32).as_bytes()).unwrap(), raw);
        assert_eq!(*key(&xml_v1(&raw)).unwrap(), raw);
        let check: String = Sha256::digest(raw)[..4].iter().map(|b| format!("{b:02X}")).collect();
        let v2 = |check: &str| {
            format!(
                "<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash=\"{check}\">\n {}\n</Data></Key></KeyFile>",
                "07070707 ".repeat(8)
            )
        };
        assert_eq!(*key(v2(&check).as_bytes()).unwrap(), raw);
        assert!(key(v2("00000000").as_bytes()).is_none());
        assert_eq!(*key(b"any file").unwrap(), Sha256::digest(b"any file").to_vec());
        // 64 characters that are not all hex digits are any other file.
        let mixed = format!(" {}", "0".repeat(63));
        assert_eq!(*key(mixed.as_bytes()).unwrap(), Sha256::digest(mixed.as_bytes()).to_vec());
    }
}
