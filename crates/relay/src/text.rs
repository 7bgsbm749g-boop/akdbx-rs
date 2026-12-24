//! Texts and numbers as the settings file and the control API have always accepted them.

use icu_properties::CodePointMapData;
use icu_properties::props::GeneralCategory;

/// White space, with the four separator control characters.
fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

pub fn strip(text: &str) -> &str {
    text.trim_matches(is_space)
}

/// The digits of a number, without the single underscores that may separate them.
fn digits(text: &str, radix: u32) -> Option<String> {
    let whole = !text.is_empty() && text.split('_').all(|part| !part.is_empty());
    let digits = text.replace('_', "");
    (whole && digits.chars().all(|c| c.is_digit(radix))).then_some(digits)
}

/// The longest decimal number that is read.
const MAX_DIGITS: usize = 4300;

/// A whole number: a sign, digits and single underscores between them. A number beyond the range counts as the
/// nearest end of the range.
pub fn integer(text: &str, radix: u32) -> Option<i64> {
    let text = strip(text);
    let (negative, text) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let prefixed = (radix == 16).then(|| text.strip_prefix("0x").or(text.strip_prefix("0X"))).flatten();
    let digits = digits(prefixed.map_or(text, |rest| rest.strip_prefix('_').unwrap_or(rest)), radix)?;
    if radix == 10 && digits.len() > MAX_DIGITS {
        return None;
    }
    let value = i64::from_str_radix(&digits, radix).unwrap_or(i64::MAX);
    Some(if negative { -value } else { value })
}

/// A finite number or an infinity.
pub fn number(text: &str) -> Option<f64> {
    let text = strip(text);
    let digit = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit());
    for (at, _) in text.match_indices('_') {
        if !digit(text[..at].chars().next_back()) || !digit(text[at + 1..].chars().next()) {
            return None;
        }
    }
    text.replace('_', "").parse().ok().filter(|value: &f64| !value.is_nan())
}

/// The text in quotes, for a message about a wrong setting.
pub fn quoted(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    let mut shown = String::from(quote);
    for c in text.chars() {
        match c {
            '\\' => shown.push_str("\\\\"),
            '\n' => shown.push_str("\\n"),
            '\r' => shown.push_str("\\r"),
            '\t' => shown.push_str("\\t"),
            c if c == quote => shown.extend(['\\', c]),
            c if c.is_ascii_control() => shown.push_str(&format!("\\x{:02x}", c as u32)),
            c => shown.push(c),
        }
    }
    shown.push(quote);
    shown
}

/// Whether the character has a visible form or is the plain space.
pub fn is_printable(c: char) -> bool {
    use GeneralCategory as Category;
    let without_form = matches!(
        CodePointMapData::<Category>::new().get(c),
        Category::Control
            | Category::Format
            | Category::Surrogate
            | Category::PrivateUse
            | Category::Unassigned
            | Category::LineSeparator
            | Category::ParagraphSeparator
            | Category::SpaceSeparator
    );
    c == ' ' || !without_form
}

/// Bytes as characters of the same number, as HTTP headers are read.
pub fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&byte| char::from(byte)).collect()
}

/// A wait or limit from the settings. A number of seconds that a `Duration` cannot hold is a wait of 100 years.
pub fn seconds(seconds: f64) -> std::time::Duration {
    const LONGEST: f64 = 100.0 * 365.0 * 86400.0;
    std::time::Duration::from_secs_f64(seconds.clamp(0.0, LONGEST))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_numbers() {
        for (text, value) in [
            ("12", 12),
            (" +5\n", 5),
            ("-3", -3),
            ("1_000", 1000),
            ("007", 7),
            ("99999999999999999999", i64::MAX),
        ] {
            assert_eq!(integer(text, 10), Some(value), "{text}");
        }
        for text in ["", "+", "x", "1__0", "_1", "1_", "1.0", "0x10", "- 1", &"1".repeat(4301)] {
            assert_eq!(integer(text, 10), None, "{text}");
        }
        for (text, value) in [("1f", 31), ("0x1F", 31), ("0x_1f", 31), ("-1", -1), ("a_b", 0xab)] {
            assert_eq!(integer(text, 16), Some(value), "{text}");
        }
        assert_eq!(integer("0x", 16), None);
    }

    #[test]
    fn numbers() {
        for (text, value) in
            [("1", 1.0), (" .5 ", 0.5), ("1e3", 1000.0), ("1_0.5", 10.5), ("inf", f64::INFINITY)]
        {
            assert_eq!(number(text), Some(value), "{text}");
        }
        for text in ["", "x", "nan", "1__0", "_1", "1_", "1_.5"] {
            assert_eq!(number(text), None, "{text}");
        }
    }

    #[test]
    fn printable_characters() {
        assert!("aé \"'\\ß漢😀e\u{301}".chars().all(is_printable));
        for c in ['\n', '\0', '\x7f', '\u{a0}', '\u{ad}', '\u{200b}', '\u{2028}', '\u{e000}', '\u{ffff}'] {
            assert!(!is_printable(c), "{c:?}");
        }
    }

    #[test]
    fn quotes() {
        assert_eq!(quoted("a:b"), "'a:b'");
        assert_eq!(quoted("it's\n"), "\"it's\\n\"");
    }
}
