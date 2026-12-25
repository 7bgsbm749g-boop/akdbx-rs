//! One field-purpose rule and one visibility check for every kind of field.
//!
//! `FIELD_RULES` is a script expression. The password, card, identity and code pin scripts of both routes and the
//! toolbar popup use it, so a field that one route accepts is accepted by the others, and a way to hide a field
//! that one refuses is refused by all. Each check answers `null` or a reason from `reasons::REASONS`; both
//! describe only the page and the field, never a saved value.
//!
//! The purpose rule takes the element type that the detail needs, the standard `autocomplete` token, and without
//! one the purpose that the agent named.

use crate::card_processor::STYLE_GUARD;
use std::sync::LazyLock;

pub const PROTOCOL: i64 = 1;

pub const CARD_FIELDS: [&str; 6] =
    ["cc-name", "cc-number", "cc-exp-month", "cc-exp-year", "cc-exp", "cc-csc"];
pub const IDENTITY_FIELDS: [&str; 15] = [
    "name",
    "given-name",
    "additional-name",
    "family-name",
    "address-line1",
    "address-line2",
    "address-line3",
    "address-level2",
    "address-level1",
    "postal-code",
    "country",
    "country-name",
    "tel",
    "email",
    "street-address",
];
pub const BDAY_FIELDS: [&str; 4] = ["bday", "bday-day", "bday-month", "bday-year"];

fn script_list(names: &[&str]) -> String {
    format!("['{}']", names.join("', '"))
}

pub static FIELD_RULES: LazyLock<String> = LazyLock::new(|| {
    include_str!("../assets/page_scripts/field_rules.js")
        .replace("__CARD_FIELDS__", &script_list(&CARD_FIELDS))
        .replace("__IDENTITY_FIELDS__", &script_list(&IDENTITY_FIELDS))
        .replace("__BDAY_FIELDS__", &script_list(&BDAY_FIELDS))
});

/// The group of single-character boxes around one box of a split phone-digit challenge.
pub const DIGIT_BOXES: &str = include_str!("../assets/page_scripts/digit_boxes.js");

/// Tells why a pin script refused, with the same rules on the same page, before any entry is read. A phone-digit
/// box takes any autocomplete value. A refusal that these checks cannot name stays generic.
pub static DIAGNOSE: LazyLock<String> = LazyLock::new(|| {
    inject(
        &include_str!("../assets/page_scripts/field_diagnosis.js")
            .replace("__STYLE_GUARD__", STYLE_GUARD)
            .replace("__DIGIT_BOXES__", DIGIT_BOXES),
    )
});

/// The script with the shared rules in place of its one `__FIELD_RULES__` marker.
pub fn inject(script: &str) -> String {
    replace_once(script, "__FIELD_RULES__", &FIELD_RULES)
}

/// Replace a text that a script of this program has exactly once.
pub(crate) fn replace_once(script: &str, old: &str, new: &str) -> String {
    assert_eq!(script.matches(old).count(), 1, "a page script changed");
    script.replacen(old, new, 1)
}
