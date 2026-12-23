//! A text in quotes, as error messages show it.

use crate::text::category;
use icu_properties::props::GeneralCategory;
use std::fmt::Write;

fn printable(c: char) -> bool {
    use GeneralCategory::*;
    c == ' '
        || !matches!(
            category(c),
            Control
                | Format
                | Surrogate
                | PrivateUse
                | Unassigned
                | LineSeparator
                | ParagraphSeparator
                | SpaceSeparator
        )
}

/// The text in single quotes, or in double quotes when it has a single quote and no double quote. Characters
/// that do not print become escapes.
pub fn repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    let mut shown = String::from(quote);
    for c in text.chars() {
        match c {
            '\\' => shown.push_str("\\\\"),
            '\n' => shown.push_str("\\n"),
            '\r' => shown.push_str("\\r"),
            '\t' => shown.push_str("\\t"),
            c if c == quote => shown.extend(['\\', c]),
            c if printable(c) => shown.push(c),
            c => {
                let _ = match c as u32 {
                    code @ ..=0xff => write!(shown, "\\x{code:02x}"),
                    code @ ..=0xffff => write!(shown, "\\u{code:04x}"),
                    code => write!(shown, "\\U{code:08x}"),
                };
            }
        }
    }
    shown.push(quote);
    shown
}

#[cfg(test)]
mod tests {
    use super::repr;

    #[test]
    fn quotes_and_escapes() {
        assert_eq!(repr("it's"), "\"it's\"");
        assert_eq!(repr("it's \"x\""), "'it\\'s \"x\"'");
        assert_eq!(repr("a\\b\n\u{7f}\u{200b}é\u{10ffff}"), "'a\\\\b\\n\\x7f\\u200bé\\U0010ffff'");
    }
}
