//! Offline registrable-domain lookup from the vendored Public Suffix List.
//!
//! Hosts are the ASCII (punycode) spelling of an HTTPS origin. The list includes private suffixes such as
//! `github.io`, so the subdomains of different users are different sites, as in Chrome.

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use std::collections::HashSet;
use std::sync::LazyLock;

pub(crate) const LIST: &str = include_str!("../assets/public_suffix_assets/public_suffix_list.dat");

pub struct Rules {
    /// Suffixes, also with `*` as a label.
    pub rules: HashSet<String>,
    pub exceptions: HashSet<String>,
}

pub static RULES: LazyLock<Rules> = LazyLock::new(|| {
    let mut found = Rules { rules: HashSet::new(), exceptions: HashSet::new() };
    for line in LIST.lines() {
        let rule = line.trim().split(' ').next().unwrap_or_default();
        if rule.is_empty() || rule.starts_with("//") {
            continue;
        }
        let name = rule.trim_start_matches('!').to_lowercase();
        // A rule without an ASCII form cannot match an ASCII host.
        let labels: Option<Vec<String>> = name.split('.').map(ascii_label).collect();
        let Some(labels) = labels else { continue };
        let set = if rule.starts_with('!') { &mut found.exceptions } else { &mut found.rules };
        set.insert(labels.join("."));
    }
    assert!(found.rules.len() >= 1000, "public suffix list missing or truncated");
    found
});

fn ascii_label(label: &str) -> Option<String> {
    if label == "*" {
        return Some(label.to_owned());
    }
    let encoded =
        Uts46::new().to_ascii(label.as_bytes(), AsciiDenyList::STD3, Hyphens::Check, DnsLength::Verify);
    encoded.ok().map(Into::into)
}

/// The host's registrable domain, or `None` for a public suffix, an IP address or an invalid host.
///
/// A browser reads a host whose last label is a number (127.0.0.1, 127.1, 0x7f.1) as an IPv4 address. An address
/// has no registrable domain: otherwise 127.0.0.1 and 10.0.0.1 would both give "0.1", one site.
pub fn registrable_domain(host: &str) -> Option<String> {
    if host.is_empty() || !host.is_ascii() || host.ends_with('.') || host.contains("..") || host.contains(':')
    {
        return None;
    }
    let host = host.to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    let last = labels.last()?;
    let hexadecimal = last.strip_prefix("0x").is_some_and(|rest| rest.bytes().all(|c| c.is_ascii_hexdigit()));
    if hexadecimal || !last.is_empty() && last.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut suffix = 1; // The implicit "*" rule.
    for start in 0..labels.len() {
        let name = labels[start..].join(".");
        let size = labels.len() - start;
        if RULES.exceptions.contains(&name) {
            suffix = size - 1;
            break;
        }
        let rest = &name[labels[start].len()..];
        if RULES.rules.contains(&name) || RULES.rules.contains(&format!("*{rest}")) {
            suffix = suffix.max(size);
        }
    }
    (labels.len() > suffix).then(|| labels[labels.len() - suffix - 1..].join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_site_is_one_label_below_its_public_suffix() {
        for (host, site) in [
            ("www.example.com", Some("example.com")),
            ("example.com", Some("example.com")),
            ("A.B.Example.CO.UK", Some("example.co.uk")),
            ("co.uk", None),
            ("com", None),
            ("user.github.io", Some("user.github.io")),
            ("a.user.github.io", Some("user.github.io")),
            ("github.io", None),
            ("a.b.ck", Some("a.b.ck")),
            ("b.ck", None),
            ("www.ck", Some("www.ck")),
            ("a.www.ck", Some("www.ck")),
            ("www.unlisted-suffix", Some("www.unlisted-suffix")),
            ("xn--85x722f.xn--55qx5d.cn", Some("xn--85x722f.xn--55qx5d.cn")),
            ("127.0.0.1", None),
            ("127.1", None),
            ("0x7f.1", None),
            ("1.0x7f", None),
            ("1.0x", None),
            ("::1", None),
            ("example.com.", None),
            ("a..com", None),
            ("", None),
            ("bücher.example", None),
        ] {
            assert_eq!(registrable_domain(host).as_deref(), site, "{host}");
        }
    }
}
