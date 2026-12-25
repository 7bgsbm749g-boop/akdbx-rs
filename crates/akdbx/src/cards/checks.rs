//! The rules for the details of a card. No message here holds any part of a card.

use crate::failure::{Failure, Outcome, refuse};
use crate::text;
use chrono::{DateTime, Datelike};
use std::fmt;
use zeroize::Zeroizing;

const MAX_CHARACTERS: usize = 128;

/// The details of one card.
#[derive(Clone, PartialEq, Eq)]
pub struct Card {
    pub name: Zeroizing<String>,
    pub number: Zeroizing<String>,
    pub month: Zeroizing<String>,
    pub year: Zeroizing<String>,
    /// The security code. It is optional, and empty when it is not saved.
    pub csc: Zeroizing<String>,
}

impl fmt::Debug for Card {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Card")
    }
}

impl Card {
    pub fn details(&self) -> [&str; 5] {
        [&self.name, &self.number, &self.month, &self.year, &self.csc]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Brand {
    Visa,
    Mastercard,
    Amex,
    Other,
}

impl Brand {
    pub const ALL: [Brand; 4] = [Brand::Visa, Brand::Mastercard, Brand::Amex, Brand::Other];

    /// The brand from the first digits of a number.
    pub fn of(number: &str) -> Brand {
        let first = |count: usize| number.get(..count).and_then(|digits| digits.parse::<u32>().ok());
        match (first(1), first(2), first(4)) {
            (_, Some(34 | 37), _) => Brand::Amex,
            (Some(4), _, _) => Brand::Visa,
            (_, Some(51..=55), _) | (_, _, Some(2221..=2720)) => Brand::Mastercard,
            _ => Brand::Other,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Brand::Visa => "visa",
            Brand::Mastercard => "mastercard",
            Brand::Amex => "amex",
            Brand::Other => "other",
        }
    }

    /// How many digits a number of this brand has.
    pub fn lengths(self) -> &'static [usize] {
        match self {
            Brand::Visa => &[13, 16, 19],
            Brand::Mastercard => &[16],
            Brand::Amex => &[15],
            Brand::Other => &[12, 13, 14, 15, 16, 17, 18, 19],
        }
    }

    /// How many digits a security code of this brand has.
    pub fn code_lengths(self) -> &'static [usize] {
        match self {
            Brand::Visa | Brand::Mastercard => &[3],
            Brand::Amex => &[4],
            Brand::Other => &[3, 4],
        }
    }
}

/// The messages by name. The script of the private card page has the same rules and gets this table.
pub const MESSAGES: [(&str, &str); 16] = [
    ("unsupported", "Card details contain unsupported characters or are too long."),
    ("name", "Enter the cardholder name."),
    ("number_empty", "Enter the card number."),
    ("number_digits", "Card number can contain only digits, spaces and hyphens."),
    ("number_visa", "A Visa card number has 13, 16 or 19 digits."),
    ("number_mastercard", "A Mastercard number has 16 digits."),
    ("number_amex", "An American Express card number has 15 digits."),
    ("number_other", "A card number has 12 to 19 digits."),
    ("number_checksum", "This card number is not valid. Check the digits."),
    ("month", "Enter the expiry month as two digits, 01 to 12."),
    ("year", "Enter the expiry year as four digits, for example 2031."),
    ("expiry", "This card has expired. Check the expiry month and year."),
    ("csc_visa", "A Visa security code has 3 digits."),
    ("csc_mastercard", "A Mastercard security code has 3 digits."),
    ("csc_amex", "An American Express security code has 4 digits."),
    ("csc_other", "A security code has 3 or 4 digits."),
];

fn message(name: &str) -> &'static str {
    MESSAGES.iter().find(|(known, _)| *known == name).map_or(MESSAGES[0].1, |(_, message)| message)
}

fn is_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn month_number(value: &str) -> Option<u32> {
    let number = value.parse().ok().filter(|_| value.len() == 2 && is_digits(value))?;
    (1..=12).contains(&number).then_some(number)
}

fn year_number(value: &str) -> Option<i32> {
    if value.len() == 4 && is_digits(value) && value.starts_with("20") { value.parse().ok() } else { None }
}

/// The last month in which the card is valid.
pub(super) fn expiry(card: &Card) -> Option<(i32, u32)> {
    Some((year_number(&card.year)?, month_number(&card.month)?))
}

/// The UTC year and month of a time.
pub(super) fn month_at(timestamp: f64) -> Option<(i32, u32)> {
    let time = DateTime::from_timestamp(timestamp.floor() as i64, 0)?;
    Some((time.year(), time.month()))
}

fn is_supported(value: &str) -> bool {
    !value.chars().any(text::is_other)
}

fn fits(value: &str) -> bool {
    value.chars().count() <= MAX_CHARACTERS
}

fn without_separators(number: &str) -> Zeroizing<String> {
    let mut digits = Zeroizing::new(String::with_capacity(number.len()));
    digits.extend(number.chars().filter(|c| !matches!(c, ' ' | '-')));
    digits
}

pub fn luhn(number: &str) -> bool {
    let sum: u32 = number
        .bytes()
        .rev()
        .enumerate()
        .map(|(place, digit)| {
            let digit = u32::from(digit.wrapping_sub(b'0'));
            if place % 2 == 0 { digit } else { 2 * digit / 10 + 2 * digit % 10 }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Check a stored card. These rules are wide, so that expired cards and cards of other clients stay readable.
/// The result has the number without spaces and hyphens.
pub fn validate(card: &Card) -> Outcome<Card> {
    if !card.details().into_iter().all(|value| fits(value) && is_supported(value)) {
        return refuse("invalid card fields");
    }
    let number = without_separators(&card.number);
    if text::strip(&card.name).is_empty()
        || !is_digits(&number)
        || !(12..=19).contains(&number.len())
        || expiry(card).is_none()
        || !(card.csc.is_empty() || is_digits(&card.csc) && matches!(card.csc.len(), 3 | 4))
    {
        return refuse("invalid card fields; require name, number, two-digit month and four-digit year");
    }
    if !luhn(&number) {
        return refuse("invalid card number checksum");
    }
    Ok(Card { number, ..card.clone() })
}

/// The brand of a card that is saved now, and the message for each field that has to change, in the order of
/// the page. `today` is a year and a month.
pub fn problems(card: &Card, today: (i32, u32)) -> (Option<Brand>, Vec<(&'static str, &'static str)>) {
    let mut found = Vec::new();
    let number = without_separators(&card.number);
    let brand = is_digits(&number).then(|| Brand::of(&number));
    if !card.details().into_iter().all(is_supported) {
        found.push(("name", message("unsupported")));
    } else if text::strip(&card.name).is_empty() {
        found.push(("name", message("name")));
    }
    match brand {
        _ if number.is_empty() => found.push(("number", message("number_empty"))),
        None => found.push(("number", message("number_digits"))),
        Some(brand) if !brand.lengths().contains(&number.len()) => {
            found.push(("number", message(&format!("number_{}", brand.name()))));
        }
        Some(_) if !luhn(&number) => found.push(("number", message("number_checksum"))),
        Some(_) => {}
    }
    if month_number(&card.month).is_none() {
        found.push(("month", message("month")));
    }
    if year_number(&card.year).is_none() {
        found.push(("year", message("year")));
    }
    if expiry(card).is_some_and(|last| last < today) {
        found.push(("month", message("expiry")));
    }
    let rules = brand.unwrap_or(Brand::Other);
    if !card.csc.is_empty() && !(is_digits(&card.csc) && rules.code_lengths().contains(&card.csc.len())) {
        found.push(("csc", message(&format!("csc_{}", rules.name()))));
    }
    (brand, found)
}

/// The strict checks for a card that the user saves now.
///
/// The present month is that of 12 hours ago in UTC. So a card that is still valid in the user's own time zone
/// is never refused.
pub fn check_new(card: &Card, now: f64) -> Outcome<Card> {
    if !card.details().into_iter().all(fits) {
        return refuse(message("unsupported"));
    }
    let today = month_at(now - 12.0 * 3600.0).ok_or(Failure::Other)?;
    match problems(card, today).1.first() {
        Some((_, message)) => refuse(*message),
        None => validate(card),
    }
}

pub(super) const NAME_UNSUPPORTED: &str =
    "invalid cardholder name: Card details contain unsupported characters or are too long.";
pub(super) const NAME_EMPTY: &str = "invalid cardholder name: Enter the cardholder name.";

/// The page's rules for a cardholder name, for a name in a request.
pub(super) fn check_name(name: Option<&str>) -> Outcome<&str> {
    let Some(name) = name.filter(|name| fits(name) && is_supported(name)) else {
        return refuse(NAME_UNSUPPORTED);
    };
    if text::strip(name).is_empty() { refuse(NAME_EMPTY) } else { Ok(name) }
}
