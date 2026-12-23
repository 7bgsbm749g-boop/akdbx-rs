//! Saved phone numbers in the forms that websites ask for.
//!
//! A number that these rules cannot split safely gives no result, and no message ever holds a part of it.

use crate::text;
use icu_properties::props::GeneralCategory;
use zeroize::Zeroizing;

/// The two-digit country calling codes (ITU-T E.164). Codes that start with 1 or 7 have one digit, and every
/// other code has three. No code is the start of another one, so these rules split any international number.
const TWO_DIGIT_CODES: [&str; 44] = [
    "20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45", "46", "47", "48",
    "49", "51", "52", "53", "54", "55", "56", "57", "58", "60", "61", "62", "63", "64", "65", "66", "81",
    "82", "84", "86", "90", "91", "92", "93", "94", "95", "98",
];

/// The calling codes whose national form is a trunk prefix 0 and then the national significant number, which
/// never begins with 0. So a saved `0...` number of such a country can lose its 0 safely. Each code has the
/// possible lengths of its national significant numbers.
///
/// The source is the metadata of Google libphonenumber (PhoneNumberMetadata.xml, as in phonenumbers 9.0.19).
/// Every other code refuses a `0...` number: in Italy, San Marino and the Vatican the 0 is part of the number;
/// Russia and Kazakhstan have the trunk prefix 8, and Hungary has 06; Argentina, Brazil and Colombia put carrier
/// or mobile digits around the trunk 0; Spain and Greece have no trunk prefix; and in Japan and India some
/// numbers begin with 0.
const TRUNK_ZERO: &[(&str, &[usize])] = &[
    ("20", &[8, 9, 10]),
    ("27", &[5, 6, 7, 8, 9, 10]),
    ("31", &[5, 6, 7, 8, 9, 10, 11]),
    ("32", &[8, 9]),
    ("33", &[9]),
    ("40", &[6, 9]),
    ("41", &[9, 12]),
    ("43", &[4, 5, 6, 7, 8, 9, 10, 11, 12, 13]),
    ("44", &[7, 9, 10]),
    ("46", &[6, 7, 8, 9, 10, 12]),
    ("49", &[4, 5, 6, 7, 8, 9, 10, 11, 12, 13]),
    ("51", &[8, 9]),
    ("53", &[6, 7, 8, 10]),
    ("58", &[10]),
    ("60", &[8, 9, 10]),
    ("61", &[5, 6, 7, 8, 9, 10, 12]),
    ("63", &[6, 8, 9, 10, 11, 12, 13]),
    ("64", &[5, 6, 7, 8, 9, 10]),
    ("84", &[7, 8, 9, 10]),
    ("86", &[7, 8, 9, 10, 11, 12]),
    ("90", &[7, 10, 12, 13]),
    ("92", &[8, 9, 10, 11, 12]),
    ("93", &[9]),
    ("94", &[9]),
    ("95", &[6, 7, 8, 9, 10]),
    ("98", &[4, 5, 6, 7, 10]),
    ("211", &[9]),
    ("212", &[9]),
    ("213", &[8, 9]),
    ("218", &[9]),
    ("231", &[7, 8, 9]),
    ("232", &[8]),
    ("233", &[8, 9]),
    ("234", &[10, 11, 12]),
    ("243", &[7, 8, 9, 10]),
    ("249", &[9]),
    ("251", &[9]),
    ("252", &[6, 7, 8, 9]),
    ("254", &[7, 8, 9, 10]),
    ("255", &[9]),
    ("256", &[9]),
    ("260", &[9]),
    ("261", &[9]),
    ("262", &[9]),
    ("263", &[5, 6, 7, 8, 9, 10]),
    ("264", &[8, 9]),
    ("265", &[7, 9]),
    ("291", &[7]),
    ("353", &[7, 8, 9, 10]),
    ("355", &[6, 7, 8, 9]),
    ("358", &[5, 6, 7, 8, 9, 10, 11, 12]),
    ("373", &[8]),
    ("374", &[8]),
    ("377", &[8, 9]),
    ("380", &[9, 10]),
    ("381", &[6, 7, 8, 9, 10, 11, 12]),
    ("382", &[8, 9]),
    ("383", &[8, 9, 10, 11, 12]),
    ("385", &[7, 8, 9]),
    ("386", &[5, 6, 7, 8]),
    ("387", &[8, 9]),
    ("389", &[8]),
    ("421", &[6, 7, 9]),
    ("423", &[7, 9]),
    ("508", &[6, 9]),
    ("590", &[9]),
    ("593", &[8, 9, 10, 11]),
    ("594", &[9]),
    ("595", &[6, 7, 8, 9, 10, 11]),
    ("596", &[9]),
    ("686", &[5, 8]),
    ("850", &[8, 10]),
    ("855", &[8, 9, 10]),
    ("856", &[8, 9, 10]),
    ("880", &[6, 7, 8, 9, 10]),
    ("886", &[7, 8, 9, 10, 11]),
    ("961", &[7, 8]),
    ("962", &[8, 9]),
    ("963", &[8, 9]),
    ("964", &[8, 9, 10]),
    ("966", &[9, 10]),
    ("967", &[7, 8, 9]),
    ("970", &[8, 9, 10]),
    ("971", &[5, 6, 7, 8, 9, 10, 11, 12]),
    ("976", &[8, 9, 10]),
    ("977", &[8, 10, 11]),
    ("994", &[9]),
    ("995", &[9]),
    ("996", &[9, 10]),
];

fn trunk_zero_lengths(code: &str) -> Option<&'static [usize]> {
    TRUNK_ZERO.iter().find(|(known, _)| *known == code).map(|(_, lengths)| *lengths)
}

/// The country calling code at the start of the digits of an international number.
fn calling_code(digits: &str) -> &str {
    let first = |count: usize| digits.get(..count).unwrap_or(digits);
    if matches!(first(1), "1" | "7") {
        first(1)
    } else if TWO_DIGIT_CODES.contains(&first(2)) {
        first(2)
    } else {
        first(3)
    }
}

/// The number with a plain space for every space character, and none around it.
fn spaced(value: &str) -> Zeroizing<String> {
    let mut plain = Zeroizing::new(String::with_capacity(value.len()));
    plain.extend(
        value.chars().map(|c| if text::category(c) == GeneralCategory::SpaceSeparator { ' ' } else { c }),
    );
    Zeroizing::new(text::strip(&plain).to_owned())
}

/// The digits of a number that has only digits and the usual separators.
fn only_digits(value: &str) -> Option<Zeroizing<String>> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit() || b" ().-/".contains(&b)) {
        return None;
    }
    let mut digits = Zeroizing::new(String::with_capacity(value.len()));
    digits.extend(value.chars().filter(char::is_ascii_digit));
    Some(digits)
}

/// Whether the number has a `(0)`. Some countries drop that zero after the calling code and others dial it, so
/// such a number cannot be split safely.
fn has_optional_zero(value: &str) -> bool {
    let mut packed = Zeroizing::new(String::with_capacity(value.len()));
    packed.extend(value.chars().filter(|c| !text::is_space(*c)));
    packed.contains("(0)")
}

/// The number without its national trunk prefix 0, which can open an area code in brackets.
fn without_trunk_zero(value: &str) -> Option<Zeroizing<String>> {
    let start = value.strip_prefix('(').unwrap_or(value).trim_start_matches(text::is_space);
    if !start.starts_with('0') {
        return None;
    }
    let place = value.len() - start.len();
    Some(Zeroizing::new([&value[..place], &value[place + 1..]].concat()))
}

/// The calling code and the national significant number of a saved phone number.
///
/// The number starts with `+` or `00` and the calling code. With an `expected_code` of a country with a trunk
/// zero, it can also start with that one 0 and then another digit; nothing shows the country of such a number,
/// so `expected_code` is taken for it. `expected_code` must equal the calling code of an international number,
/// because a separate country picker on the page shows it already.
fn split(value: &str, expected_code: Option<&str>) -> Option<(Zeroizing<String>, Zeroizing<String>)> {
    let value = spaced(value);
    if has_optional_zero(&value) {
        return None;
    }
    let mut rest = value.strip_prefix('+').or_else(|| value.strip_prefix("00")).unwrap_or("");
    let national_form;
    let mut trunk = None;
    if rest.is_empty() {
        let code = expected_code?;
        trunk = Some((code, trunk_zero_lengths(code)?));
        national_form = without_trunk_zero(&value)?;
        rest = &national_form;
    }
    if rest.matches('(').count() != rest.matches(')').count() {
        return None;
    }
    let digits = only_digits(rest)?;
    let (code, national) = match trunk {
        Some((code, lengths)) => {
            if digits.starts_with('0') || !lengths.contains(&digits.len()) {
                return None;
            }
            (code, digits.as_str())
        }
        None => {
            let code = calling_code(&digits);
            let national = &digits[code.len()..];
            // `+44 07...` has a trunk zero that nobody dials after the calling code.
            if code.starts_with('0') || trunk_zero_lengths(code).is_some() && national.starts_with('0') {
                return None;
            }
            (code, national)
        }
    };
    let fits = (4..=14).contains(&national.len()) && code.len() + national.len() <= 15;
    if !fits || expected_code.is_some_and(|expected| expected != code) {
        return None;
    }
    Some((Zeroizing::new(code.to_owned()), Zeroizing::new(national.to_owned())))
}

/// The national significant number: digits only, without a calling code or a trunk prefix.
pub fn national_number(value: &str, expected_code: Option<&str>) -> Option<Zeroizing<String>> {
    split(value, expected_code).map(|(_, national)| national)
}

/// `+`, the calling code and the national significant number.
pub fn international_number(value: &str, expected_code: Option<&str>) -> Option<Zeroizing<String>> {
    split(value, expected_code).map(|(code, national)| Zeroizing::new(format!("+{}{}", *code, *national)))
}

/// The last digits of a saved number, for a challenge with one box for each digit. Letters, an extension or
/// other digits give no result, so that the digits never come from the wrong part of the value.
pub fn last_digits(value: &str, count: usize) -> Option<Zeroizing<String>> {
    let value = spaced(value);
    let digits = only_digits(value.strip_prefix('+').unwrap_or(&value))?;
    if !(1..=digits.len()).contains(&count) {
        return None;
    }
    Some(Zeroizing::new(digits[digits.len() - count..].to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_trunk_zero_table_has_real_calling_codes_and_possible_lengths() {
        for code in ["39", "378", "379", "225", "229", "7", "36", "54", "55", "34", "81", "1"] {
            assert_eq!(trunk_zero_lengths(code), None, "{code}");
        }
        assert_eq!(trunk_zero_lengths("44"), Some(&[7, 9, 10][..]));
        for (code, lengths) in TRUNK_ZERO {
            assert_eq!(calling_code(&format!("{code}000000000000")), *code);
            assert!(lengths.iter().all(|length| (4..=14).contains(length) && code.len() + length <= 15));
        }
    }

    #[test]
    fn an_international_number_loses_only_its_calling_code() {
        for (saved, national, code) in [
            ("+44 7000 000000", "7000000000", "44"),
            ("+44 7000-000000", "7000000000", "44"),
            ("0044 20 0000 0000", "2000000000", "44"),
            ("+1 (000) 000-0000", "0000000000", "1"),
            ("+7 900 000 00 00", "9000000000", "7"),
            ("+358 40 0000000", "400000000", "358"),
            ("+49 30 000000", "30000000", "49"),
            ("+39 06 0000 0000", "0600000000", "39"),
            ("+852 0000 0000", "00000000", "852"),
            ("+33\u{202f}6\u{202f}00\u{202f}00\u{202f}00\u{202f}00", "600000000", "33"),
            ("+44\u{a0}7000\u{2009}000000", "7000000000", "44"),
        ] {
            for expected in [None, Some(code)] {
                assert_eq!(national_number(saved, expected).unwrap().as_str(), national);
                let international = international_number(saved, expected).unwrap();
                assert_eq!(*international, format!("+{code}{national}"));
            }
            assert_eq!(national_number(saved, Some("999")), None);
            assert_eq!(international_number(saved, Some("999")), None);
        }
    }

    #[test]
    fn a_national_number_with_its_calling_code_loses_only_the_trunk_zero() {
        for (saved, code, national) in [
            ("07000 000000", "44", "7000000000"),
            ("07000-000-000", "44", "7000000000"),
            ("020 0000 0000", "44", "2000000000"),
            ("0800 000 0000", "44", "8000000000"),
            ("\u{a0}07000\u{2009}000000 ", "44", "7000000000"),
            ("030 000000", "49", "30000000"),
            ("06 00 00 00 00", "33", "600000000"),
            ("04 0000 0000", "61", "400000000"),
            ("020 000 0000", "31", "200000000"),
            ("(020) 0000 0000", "44", "2000000000"),
            ("(07000) 000000", "44", "7000000000"),
            ("( 020 ) 0000-0000", "44", "2000000000"),
            ("(02) 0000 0000", "61", "200000000"),
        ] {
            assert_eq!(national_number(saved, Some(code)).unwrap().as_str(), national, "{saved}");
            assert_eq!(*international_number(saved, Some(code)).unwrap(), format!("+{code}{national}"));
        }
    }

    #[test]
    fn a_number_that_cannot_be_split_safely_gives_nothing() {
        for (saved, code) in [
            ("7000000000", None),
            ("+44 7000 000000 ext 2", None),
            ("+44", None),
            ("+44 7000 (000000", None),
            ("+44 70OO 000000", None),
            ("++44 7000 000000", None),
            ("+44 7000 000000 0000 0000", None),
            ("+44 20 7000 (0)000", None),
            ("+44 (0)20 7000 0000", None),
            ("+39 (0)6 0000 0000", None),
            ("+225 (0)7 00 00 00 00", None),
            ("+0044 20 0000 0000", None),
            ("+44 7000 000000\u{200b}", None),
            ("+44 07000 000000", None),
            ("0044 07000 000000", None),
            ("+49 030 000000", None),
            ("+33 06 00 00 00 00", None),
            // The country is unknown, or its 0 is no plain trunk prefix.
            ("07000 000000", None),
            ("07000 000000", Some("39")),
            ("06 0000 0000", Some("39")),
            ("0549 000000", Some("378")),
            ("07 00 00 00 00", Some("225")),
            ("8 900 000 00 00", Some("7")),
            ("06 1 000 0000", Some("36")),
            ("011 15 0000 0000", Some("54")),
            ("021 0000 0000", Some("55")),
            ("0600 000000", Some("34")),
            ("090 0000 0000", Some("81")),
            ("0 0000 000000", Some("44")),
            ("007000 000000", Some("44")),
            ("07000 0000", Some("44")),
            ("07000 0000000", Some("44")),
            ("(0)7000 000000", Some("44")),
            ("(0) 7000 000000", Some("44")),
            ("(00) 7000 000000", Some("44")),
            ("((07000)) 000000", Some("44")),
            ("(07000 000000", Some("44")),
            ("07000) 000000", Some("44")),
            ("07000 (0)00000", Some("44")),
            ("07000 000000 ext 2", Some("44")),
            ("7000 000000", Some("44")),
            ("", Some("44")),
            ("0", Some("44")),
            ("+", None),
            ("00", Some("44")),
        ] {
            assert_eq!(national_number(saved, code), None, "{saved} {code:?}");
            assert_eq!(international_number(saved, code), None, "{saved} {code:?}");
        }
    }

    #[test]
    fn the_last_digits_come_only_from_a_plain_number() {
        for (saved, count, digits) in [
            ("+1 (555) 010-0128", 4, "0128"),
            ("+44 7700 900 528", 4, "0528"),
            ("0049/30.000-00028", 2, "28"),
            ("5550100128", 8, "50100128"),
        ] {
            assert_eq!(last_digits(saved, count).unwrap().as_str(), digits);
        }
        for saved in [
            "+1 23",
            "128",
            "+1 555 010 0128 ext 12",
            "+1 555 010 0128 x12",
            "+1 555 010 0128 +",
            "+1 555 010 \u{661}\u{662}",
            "+1 555;010 0128",
        ] {
            assert_eq!(last_digits(saved, 4), None, "{saved}");
        }
    }
}
