//! The code that a phone shows to be paired, and the limits of a pairing.

use crate::notifications::pairing::is_device;
use crate::site_url::{UrlParts, https_origin};

/// The letters and digits of a short code, without those that look alike.
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const MAX_LIMITS: usize = 32;
const MAX_LIMIT_LENGTH: usize = 256;

/// The 8-character code that the phone shows for a 32-digit device hash, such as `ABCD-EFGH`.
///
/// Its 40 bits cannot be ground for an attested key: each try is a new key in the phone's secure hardware.
pub fn short_code(device: &str) -> Option<String> {
    let bits = u64::from_str_radix(device.get(..10)?, 16).ok()?;
    let letter = |shift: u32| char::from(ALPHABET[(bits >> shift & 31) as usize]);
    let letters: String = (0..8).rev().map(|place| letter(5 * place)).collect();
    Some(format!("{}-{}", &letters[..4], &letters[4..]))
}

/// A typed code as the broker takes it: 32 lower-case hexadecimal digits, or a short code as `ABCD-EFGH`.
pub fn parse(text: &str) -> Option<String> {
    let plain: String = text.chars().filter(|c| !crate::text::is_space(*c) && *c != '-').collect();
    if !plain.is_ascii() {
        return None;
    }
    let device = plain.to_ascii_lowercase();
    if is_device(&device) {
        return Some(device);
    }
    let code = plain.to_ascii_uppercase();
    let valid = code.len() == 8 && code.bytes().all(|byte| ALPHABET.contains(&byte));
    valid.then(|| format!("{}-{}", &code[..4], &code[4..]))
}

/// The lower-case host of an HTTPS origin or of a bare host name.
fn host(value: &str) -> Option<String> {
    if value.chars().count() > MAX_LIMIT_LENGTH || value.contains(['?', '#']) {
        return None;
    }
    let url = if value.contains("://") { value.to_owned() } else { format!("https://{value}") };
    let origin = https_origin(&url).ok()?;
    let path = UrlParts::parse(&url).ok()?.path;
    matches!(path.as_str(), "" | "/").then_some(origin.host)
}

fn distinct(values: Option<Vec<String>>) -> Option<Vec<String>> {
    let mut found = Vec::new();
    for value in values? {
        if !found.contains(&value) {
            found.push(value);
        }
    }
    Some(found)
}

/// The site hosts and group paths that a pairing may use, in the order given; empty means no limit.
pub fn limits(sites: &[&str], groups: &[&str]) -> Result<(Vec<String>, Vec<String>), String> {
    if sites.len() > MAX_LIMITS || groups.len() > MAX_LIMITS {
        return Err(format!("name at most {MAX_LIMITS} sites and {MAX_LIMITS} groups"));
    }
    let hosts = distinct(sites.iter().map(|site| host(site)).collect())
        .ok_or("name each site as an HTTPS origin or a host name, for example example.com")?;
    let path = |group: &&str| {
        let path = group.trim_matches('/');
        (group.chars().count() <= MAX_LIMIT_LENGTH && !path.is_empty()).then(|| path.to_owned())
    };
    let paths = distinct(groups.iter().map(path).collect())
        .ok_or("name each group by its path, for example Internet/Shopping")?;
    Ok((hosts, paths))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_code_comes_from_the_first_forty_bits() {
        assert_eq!(short_code(&"0".repeat(32)).as_deref(), Some("AAAA-AAAA"));
        assert_eq!(short_code(&"f".repeat(32)).as_deref(), Some("9999-9999"));
        assert_eq!(short_code("0123456789abcdef0123456789abcdef").as_deref(), Some("AETW-L36K"));
        assert_eq!(short_code("0123"), None);
    }

    #[test]
    fn a_typed_code_may_have_spaces_dashes_and_either_case() {
        assert_eq!(parse(" abcd efgh ").as_deref(), Some("ABCD-EFGH"));
        assert_eq!(parse("AB-CDEF-GH").as_deref(), Some("ABCD-EFGH"));
        let device = "0123456789ABCDEF0123456789abcdef";
        assert_eq!(parse(device), Some(device.to_lowercase()));
        for bad in ["", "ABCD-EFG", "ABCD-EFG0", "ABCD-EFGI", "ABCD-EFG\u{c9}", &device[1..]] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn limits_are_hosts_and_group_paths() {
        let (sites, groups) = limits(
            &["https://Shop.example/", "shop.example", "other.example"],
            &["/Internet/Shopping/", "Internet/Shopping", "Work"],
        )
        .unwrap();
        assert_eq!(sites, ["shop.example", "other.example"]);
        assert_eq!(groups, ["Internet/Shopping", "Work"]);
        for bad in ["http://shop.example", "shop.example/path", "shop.example?x=1", ""] {
            assert!(limits(&[bad], &[]).unwrap_err().contains("name each site"), "{bad}");
        }
        assert!(limits(&[], &["/"]).unwrap_err().contains("name each group"));
        assert!(limits(&["shop.example"; 33], &[]).unwrap_err().contains("at most 32 sites"));
    }
}
