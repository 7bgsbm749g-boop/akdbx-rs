//! The site of a record: a plain domain name with a known public suffix.

use std::collections::HashSet;
use std::sync::LazyLock;

use icu_properties::CodePointMapData;
use icu_properties::CodePointSetData;
use icu_properties::props::{
    BidiClass, DefaultIgnorableCodePoint, GeneralCategory, NoncharacterCodePoint, Script, WhiteSpace,
};
use idna::punycode;
use idna_adapter::Adapter;

use super::RecordError;
use crate::public_suffix::{LIST, RULES, registrable_domain};
use crate::site_url::joiner_allowed;
use crate::text::{casefold, category, nfc, nfkc, strip};

const NOT_A_DOMAIN: &str = "site must be a domain such as example.com";
const LONGEST_NAME: usize = 253;

/// A character that a registered name may hold in any place (RFC 5892).
fn is_valid(c: char) -> bool {
    match c {
        'a'..='z' | '0'..='9' | '-' => return true,
        // Exceptions of the standard.
        '\u{df}' | '\u{3c2}' | '\u{6fd}' | '\u{6fe}' | '\u{f0b}' | '\u{3007}' => return true,
        '\u{640}' | '\u{7fa}' | '\u{302e}' | '\u{302f}' | '\u{3031}'..='\u{3035}' | '\u{303b}' => {
            return false;
        }
        // Conjoining Hangul letters, and combining marks for symbols and music.
        '\u{1100}'..='\u{11ff}' | '\u{a960}'..='\u{a97f}' | '\u{d7b0}'..='\u{d7ff}' => return false,
        '\u{20d0}'..='\u{20ff}' | '\u{1d100}'..='\u{1d24f}' => return false,
        _ if c.is_ascii() || context(c).is_some() || matches!(c, '\u{200c}' | '\u{200d}') => return false,
        _ => {}
    }
    use GeneralCategory::*;
    let letter = matches!(
        category(c),
        LowercaseLetter
            | UppercaseLetter
            | OtherLetter
            | DecimalNumber
            | ModifierLetter
            | NonspacingMark
            | SpacingMark
    );
    let ignored = CodePointSetData::new::<DefaultIgnorableCodePoint>().contains(c)
        || CodePointSetData::new::<WhiteSpace>().contains(c)
        || CodePointSetData::new::<NoncharacterCodePoint>().contains(c);
    // A character that folding or normalisation changes has another spelling.
    letter && !ignored && nfkc(&casefold(&nfkc(c.encode_utf8(&mut [0; 4])))).chars().eq([c])
}

/// Characters that may stand only next to certain others.
#[derive(Clone, Copy)]
enum Context {
    MiddleDot,
    GreekSign,
    HebrewPunctuation,
    KatakanaDot,
    ArabicDigit,
    ExtendedArabicDigit,
}

fn context(c: char) -> Option<Context> {
    Some(match c {
        '\u{b7}' => Context::MiddleDot,
        '\u{375}' => Context::GreekSign,
        '\u{5f3}' | '\u{5f4}' => Context::HebrewPunctuation,
        '\u{30fb}' => Context::KatakanaDot,
        '\u{660}'..='\u{669}' => Context::ArabicDigit,
        '\u{6f0}'..='\u{6f9}' => Context::ExtendedArabicDigit,
        _ => return None,
    })
}

fn script(c: char) -> Script {
    CodePointMapData::<Script>::new().get(c)
}

fn context_allows(context: Context, label: &[char], place: usize) -> bool {
    let before = place.checked_sub(1).and_then(|place| label.get(place));
    let after = label.get(place + 1);
    match context {
        Context::MiddleDot => before == Some(&'l') && after == Some(&'l'),
        Context::GreekSign => after.is_some_and(|c| script(*c) == Script::Greek),
        Context::HebrewPunctuation => before.is_some_and(|c| script(*c) == Script::Hebrew),
        Context::KatakanaDot => label.iter().any(|c| {
            *c != '\u{30fb}' && matches!(script(*c), Script::Hiragana | Script::Katakana | Script::Han)
        }),
        Context::ArabicDigit => !label.iter().any(|c| matches!(c, '\u{6f0}'..='\u{6f9}')),
        Context::ExtendedArabicDigit => !label.iter().any(|c| matches!(c, '\u{660}'..='\u{669}')),
    }
}

fn direction(c: char) -> BidiClass {
    CodePointMapData::<BidiClass>::new().get(c)
}

fn has_right_to_left(label: &str) -> bool {
    use BidiClass as Class;
    let is = |class| [Class::RightToLeft, Class::ArabicLetter, Class::ArabicNumber].contains(&class);
    label.chars().any(|c| is(direction(c)))
}

/// The rule for each label of a name with a right-to-left character (RFC 5893).
fn directions_allowed(label: &str) -> bool {
    let classes: Vec<BidiClass> = label.chars().map(direction).collect();
    let is = |class: &BidiClass, set: &[BidiClass]| set.contains(class);
    let rtl = [BidiClass::RightToLeft, BidiClass::ArabicLetter];
    let (arabic, european) = (BidiClass::ArabicNumber, BidiClass::EuropeanNumber);
    let neutral = [
        european,
        BidiClass::EuropeanSeparator,
        BidiClass::CommonSeparator,
        BidiClass::EuropeanTerminator,
        BidiClass::OtherNeutral,
        BidiClass::BoundaryNeutral,
        BidiClass::NonspacingMark,
    ];
    let last = classes.iter().rev().find(|class| **class != BidiClass::NonspacingMark);
    let Some((first, last)) = classes.first().zip(last) else { return false };
    if is(first, &rtl) {
        classes.iter().all(|class| is(class, &rtl) || *class == arabic || is(class, &neutral))
            && (is(last, &rtl) || *last == arabic || *last == european)
            && !(classes.contains(&arabic) && classes.contains(&european))
    } else {
        *first == BidiClass::LeftToRight
            && classes.iter().all(|class| *class == BidiClass::LeftToRight || is(class, &neutral))
            && (*last == BidiClass::LeftToRight || *last == european)
    }
}

/// A label that a registry can hold: every character valid in its place.
fn is_registrable_label(adapter: &Adapter, label: &str) -> bool {
    let chars: Vec<char> = label.chars().collect();
    let hyphens = chars.get(2..4) == Some(&['-', '-']) || label.starts_with('-') || label.ends_with('-');
    let mark = |c: &char| {
        use GeneralCategory::*;
        matches!(category(*c), NonspacingMark | SpacingMark | EnclosingMark)
    };
    let in_place = |(place, c): (usize, &char)| match (context(*c), c) {
        (Some(rule), _) => context_allows(rule, &chars, place),
        (None, '\u{200c}' | '\u{200d}') => joiner_allowed(adapter, &chars, place),
        _ => is_valid(*c),
    };
    !chars.is_empty()
        && chars.len() <= LONGEST_NAME + 1
        && nfc(label) == label
        && !hyphens
        && !chars.first().is_some_and(mark)
        && chars.iter().enumerate().all(in_place)
}

/// One mapped label in its ASCII form.
fn ascii_label(adapter: &Adapter, label: &str) -> Option<String> {
    let ascii = if !label.is_ascii() {
        is_registrable_label(adapter, label)
            .then(|| punycode::encode_str(label))?
            .map(|code| format!("xn--{code}"))?
    } else if let Some(code) = label.strip_prefix("xn--") {
        // The code must be the one spelling of its label.
        let decoded =
            punycode::decode_to_string(code).filter(|_| !code.is_empty() && !code.ends_with('-'))?;
        if punycode::encode_str(&decoded)? != code || !is_registrable_label(adapter, &decoded) {
            return None;
        }
        label.to_owned()
    } else {
        is_registrable_label(adapter, label).then(|| label.to_owned())?
    };
    (ascii.len() <= 63).then_some(ascii)
}

/// The ASCII form of a domain name that follows the registration rules.
fn ascii_name(name: &str) -> Option<String> {
    let adapter = Adapter::new();
    let mapped: String = if name.is_ascii() {
        name.to_ascii_lowercase()
    } else {
        adapter.map_normalize(name.chars()).collect()
    };
    if mapped.contains('\u{fffd}') {
        return None;
    }
    let labels: Option<Vec<String>> = mapped.split('.').map(|label| ascii_label(&adapter, label)).collect();
    let name = labels?.join(".");
    let shown = |label: &str| match label.strip_prefix("xn--") {
        Some(code) => punycode::decode_to_string(code),
        None => Some(label.to_owned()),
    };
    let shown: Vec<String> = name.split('.').map(shown).collect::<Option<_>>()?;
    let directions = !shown.iter().any(|label| has_right_to_left(label))
        || shown.iter().all(|label| directions_allowed(label));
    (directions && name.len() <= LONGEST_NAME).then_some(name)
}

fn without_scheme(text: &str) -> &str {
    match text.split_once("://") {
        Some((scheme, rest))
            if scheme.starts_with(|c: char| c.is_ascii_lowercase())
                && scheme.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'+' | b'.' | b'-')) =>
        {
            rest
        }
        _ => text,
    }
}

/// The registrable domain of a host, URL or domain.
pub fn normalize_site(value: &str) -> Result<String, RecordError> {
    let refused = || RecordError::new(NOT_A_DOMAIN);
    if value.is_empty() || value.chars().count() > LONGEST_NAME {
        return Err(refused());
    }
    let text = strip(value).to_lowercase();
    let text = without_scheme(&text);
    let text = text.split(['/', '?', '#']).next().unwrap_or_default();
    let text = text.rsplit('@').next().unwrap_or_default();
    let text = text.split(':').next().unwrap_or_default().trim_end_matches('.');
    let name = ascii_name(text).filter(|name| name.contains('.')).ok_or_else(refused)?;
    registrable_domain(&name)
        .ok_or_else(|| RecordError::new("site must be a registrable domain, not a public suffix"))
}

/// Suffixes from the Public Suffix List's private section (github.io, herokuapp.com, ...): under them the first
/// label is often an account or person's name.
static PRIVATE_SUFFIXES: LazyLock<HashSet<String>> = LazyLock::new(|| {
    let mut rules = HashSet::new();
    let mut private = false;
    for line in LIST.lines() {
        if line.contains("===BEGIN PRIVATE DOMAINS===") {
            private = true;
        } else if line.contains("===END PRIVATE DOMAINS===") {
            private = false;
        } else if private && !line.starts_with("//") {
            let Some(rule) = line.split_whitespace().next().map(str::to_lowercase) else { continue };
            let name = rule.trim_start_matches('!');
            let label = |label: &str| if label == "*" { Some(label.to_owned()) } else { ascii_name(label) };
            // The ASCII spelling, as `normalize_site` gives it.
            let labels: Option<Vec<String>> = name.split('.').map(label).collect();
            if let Some(labels) = labels {
                rules.insert(format!("{}{}", if rule.starts_with('!') { "!" } else { "" }, labels.join(".")));
            }
        }
    }
    rules
});

/// True when the registrable domain's suffix comes from a private rule, exact or wildcard.
fn is_under_private_suffix(site: &str) -> bool {
    let mut suffix = site;
    while let Some((_, rest)) = suffix.split_once('.') {
        suffix = rest;
        let wildcard = suffix.split_once('.').is_some_and(|(_, rest)| {
            PRIVATE_SUFFIXES.contains(&format!("*.{rest}"))
                && !PRIVATE_SUFFIXES.contains(&format!("!{suffix}"))
        });
        if wildcard || PRIVATE_SUFFIXES.contains(suffix) {
            return true;
        }
    }
    false
}

/// The suffix is a rule in the Public Suffix List (not only the implicit `*` rule).
fn is_known_suffix(suffix: &str) -> bool {
    RULES.rules.contains(suffix)
        || suffix.split_once('.').is_some_and(|(_, rest)| RULES.rules.contains(&format!("*.{rest}")))
}

/// [`normalize_site`] for a public record: a plain domain name that cannot name a person or carry a sentence.
///
/// A site under a shared private suffix (an account's own github.io page) is refused, because its first label
/// can name a person or an account.
pub fn public_site(value: &str) -> Result<String, RecordError> {
    let site = normalize_site(value)?;
    let refused = |why: &str| Err(RecordError::new(format!("{site}{why}")));
    if is_under_private_suffix(&site) {
        return refused(
            " is an account-scoped name under a shared suffix; it can name a person, so it is not recorded. Record the sign-in provider's own site instead.",
        );
    }
    let (label, suffix) = site.split_once('.').unwrap_or((&site, ""));
    if suffix.rsplit('.').next() == Some("name") {
        return refused(": the .name domain is for personal names, so it is not recorded");
    }
    if !is_known_suffix(suffix) {
        return refused(" has no known public suffix");
    }
    let hyphens = label.bytes().filter(|b| *b == b'-').count();
    if label.len() > 32 || hyphens > 3 && !label.starts_with("xn--") {
        return refused(
            " does not look like a site name (at most 32 characters and 3 hyphens before the suffix)",
        );
    }
    Ok(site)
}
