//! A deliberately narrow equivalence of group tags.
//!
//! KeePassium 2.5.171 splits a group's tags at commas and semicolons, trims whitespace and drops empty
//! tokens. This keeps the order, duplicates, case and every byte of a token, and trims only an ASCII
//! space or tab. KeePassXC 2.7.10 has no group tag consumer: it keeps the raw text. The policy has a name
//! of its own because it is not text identity.

pub const VERIFICATION: &str = "keepassium-2.5.171-sequence-v1";

pub fn sequence(text: Option<&str>) -> Vec<&str> {
    text.unwrap_or("")
        .split([',', ';'])
        .map(|part| part.trim_matches([' ', '\t']))
        .filter(|part| !part.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn order_duplicates_and_other_whitespace_stay() {
        assert_eq!(super::sequence(Some(" b,a;\tb ;;\u{a0}c")), ["b", "a", "b", "\u{a0}c"]);
        assert!(super::sequence(None).is_empty());
    }
}
