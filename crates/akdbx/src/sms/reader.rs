//! Reads one phone text: the verification code it gives, why, and a preview that is safe to show.
//!
//! One reader serves the code choice and the preview, so the two can never disagree about what a word is.
//! It keeps no list of link forms and no list of things that are not a code (card, reference, year, ZIP,
//! currency). It works the other way round, from what is known to be safe:
//!
//! * A *word* is what stands between spaces and line breaks; no link, in any notation, can cross a space.
//!   The preview shows a word only when it is plain: letters only, with ordinary punctuation at its ends,
//!   and nothing else in its spaced word (a tab, an odd space or a pictograph does not cut a link). A number
//!   shows as bullets, the chosen code as "[code]", every other word as a placeholder.
//! * A *candidate* is a number written the way codes are written: one group of 4 to 8 digits, or 3+3 / 4+4,
//!   alone in its word or glued to one word ("Code:482913", "G-482913"). A text whose only candidate it is
//!   gives that code. With several candidates, one of them must stand in a strict label position ("code is
//!   N", "N is your ... code", "Use N to", "Your code for ... is N") and no other may stand in any label
//!   position, however loose. Everything else is dropped.
//! * A label's *value position* holds the code. When it holds something else that is not known to be
//!   ordinary ("HXKQWP", "AB12CD", "123", "12 34 56"), the text has a code that cannot be typed: the text is
//!   dropped, and that word is never shown.

use std::collections::HashSet;
use std::sync::LazyLock;

use icu_properties::props::GeneralCategory as Category;
use regex::Regex;
use zeroize::Zeroizing;

use super::words::*;
use super::{MAX_PREVIEW, MAX_SENDER, MAX_TEXT, PREVIEW_BYTES, SENDER_BYTES};
use crate::json;
use crate::text::{casefold, category, nfkc, strip};

const OPEN: &str = "([{<\"'“‘«¿¡【（「『《〈";
const CLOSE: &str = ".,;:!?)]}>\"'”’»。，！？：；、】）」』》〉";
/// Inside a plain word: one-time, don't, H&M.
const JOIN: &str = "-‐'’&";
/// Ends a sentence.
const STOP: &str = ".!?;|。！？；";
/// Ends a clause.
const END: &str = ".!?;|。！？；,，、";
const LINK: &str = "/@?=&%\\";
/// A tab and other gaps inside a word.
const CUTS: [char; 8] = ['\t', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{1f}', '\u{85}'];
/// They reverse what a screen shows.
const OVERRIDES: [char; 2] = ['\u{202d}', '\u{202e}'];
/// A longer "word" is not shown.
const MAX_WORD: usize = 40;
/// Nor is one with a longer run of letters.
const MAX_LETTERS: usize = 24;
/// "Your code for ... is N" spans at most this many words.
const MAX_CLAUSE: isize = 40;

/// What a text gives.
pub struct Reading {
    /// The one verification code.
    pub code: Option<Zeroizing<String>>,
    /// One of [`super::RESULTS`]; never text content.
    pub result: &'static str,
    /// Safe to show the agent.
    pub preview: String,
}

/// Patterns over a word's shape: `L` letter, `M` mark, `0` digit, `9` other numeral, and each punctuation
/// character as itself.
struct Shapes {
    plain: Regex,
    /// One digit group, or two joined by a hyphen, with at most one word glued to each side: "482913",
    /// "(482913)", "G-482913", "Code:482913", "OTP482913", "482913.Do", "5512-9983".
    bare: Regex,
    linkish: Regex,
    /// "out.Use": a full stop without its space.
    glued: Regex,
}

static SHAPES: LazyLock<Shapes> = LazyLock::new(|| {
    let [open, close, join, link] = [OPEN, CLOSE, JOIN, LINK].map(regex::escape);
    let word = "L[LM]*";
    let gap = "[^LM09]";
    let pattern = |text: String| Regex::new(&text).expect("a fixed pattern");
    Shapes {
        plain: pattern(format!(r"\A([{open}]*)({word}(?:[{join}]{word})*)([{close}]*)\z")),
        bare: pattern(format!(
            r"\A(?:(?:([{open}]*)({word})({gap}{{0,3}})|({gap}*))(0+)(?:-(0+))?(?:({gap}{{1,3}})({word})([{close}]*)|({gap}*)))\z"
        )),
        linkish: pattern(format!("[{link}]|[LM09][.:#][LM09]")),
        glued: pattern(format!(r"\A[{open}]*({word})[.!?;,]({word})([{close}]*)\z")),
    }
});

/// Words that mark a verification text, in the languages most services use. They are matched against the
/// spelling that `spelled` makes.
static KEYWORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"code|codice|c[oO]digo|kod|otp|pin(?-u:\b)|passcode|password|verif|confirm|authenticat|sign[ -]?in|log[ -]?in|one[ -]time|security|2fa|token|best[aA]tigung|verifica|v[eE]rification|pr[uU]f|(?-u:\b)(?:m|sms-?|push|chip|photo)tan(?-u:\b)",
    )
    .expect("a fixed pattern")
});

/// Folded text in ASCII for `KEYWORDS`: the four accented letters of the patterns as capitals, any other
/// letter or numeral as `Q`, anything else as a control character. Word edges are then ASCII word edges, at
/// which a combining mark is no part of a word.
fn spelled(words: &str) -> String {
    let spell = |c: char| match c {
        'ı' => 'i',
        'ó' => 'O',
        'ä' => 'A',
        'é' => 'E',
        'ü' => 'U',
        _ if c.is_ascii() => c,
        _ if is_letter(c) || is_numeral(c) => 'Q',
        _ => '\u{1}',
    };
    words.chars().map(spell).collect()
}

fn is_letter(c: char) -> bool {
    use Category::*;
    matches!(category(c), UppercaseLetter | LowercaseLetter | TitlecaseLetter | ModifierLetter | OtherLetter)
}

fn is_mark(c: char) -> bool {
    matches!(category(c), Category::NonspacingMark | Category::SpacingMark | Category::EnclosingMark)
}

fn is_numeral(c: char) -> bool {
    matches!(category(c), Category::DecimalNumber | Category::LetterNumber | Category::OtherNumber)
}

/// Some characters have case, and all of those are capitals.
fn is_capitals(text: &str) -> bool {
    let mut cased = false;
    for c in text.chars() {
        if c.is_lowercase() || category(c) == Category::TitlecaseLetter {
            return false;
        }
        cased |= c.is_uppercase();
    }
    cased
}

fn has_any(text: &str, set: &str) -> bool {
    text.chars().any(|c| set.contains(c))
}

fn last_in(text: &str, set: &str) -> bool {
    text.chars().next_back().is_some_and(|c| set.contains(c))
}

fn unwrapped(text: &str) -> &str {
    text.trim_matches(|c| OPEN.contains(c) || CLOSE.contains(c))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Plain,
    Punct,
    Bare,
    Number,
    Hidden,
}

struct Word {
    kind: Kind,
    /// Cleaned characters; shown only through `shown`.
    text: Zeroizing<String>,
    /// What the preview shows when the word is not the code.
    shown: String,
    /// Plain: its letters, case-folded.
    core: String,
    /// Bare: punctuation before the digits, or between "Code" and the digits.
    front: String,
    /// Bare: "Code" in "Code:482913".
    lead: String,
    /// Bare: its one or two digit groups.
    groups: Vec<Zeroizing<String>>,
    /// Bare: punctuation after the digits.
    close: String,
    /// Bare: "Do" in "482913.Do".
    trail: String,
    /// Punctuation at the end of the word.
    after: String,
    /// Holds a numeral.
    digits: bool,
    /// Set on a number that may be a code that cannot be read: it is never chosen.
    doubt: Option<&'static str>,
    /// A candidate's digits (on its first word).
    value: Option<Zeroizing<String>>,
    /// The second word of a split candidate.
    part: bool,
}

impl Word {
    fn new(kind: Kind, text: &str, shown: impl Into<String>) -> Self {
        Word {
            kind,
            text: Zeroizing::new(text.to_owned()),
            shown: shown.into(),
            core: String::new(),
            front: String::new(),
            lead: String::new(),
            groups: Vec::new(),
            close: String::new(),
            trail: String::new(),
            after: String::new(),
            digits: false,
            doubt: None,
            value: None,
            part: false,
        }
    }

    /// The word is a candidate or a number in doubt.
    fn rival(&self) -> bool {
        self.value.is_some() || self.doubt.is_some()
    }
}

/// One spaced word, NFKC, cut at tabs, odd spaces and pictographs; invisible characters are removed, never
/// made gaps.
///
/// Each part has a flag: an invisible character stood between two digits, or the word holds a direction
/// override. A number in such a part may not read on a screen as its characters say.
fn clean(raw: &str) -> Vec<(Zeroizing<String>, bool)> {
    use Category::*;
    let reversed = raw.contains(OVERRIDES);
    let mut parts = Vec::new();
    let mut part = Zeroizing::new(String::new());
    let (mut odd, mut gap) = (false, false);
    for c in Zeroizing::new(nfkc(raw)).chars() {
        let cut = matches!(
            category(c),
            SpaceSeparator | LineSeparator | ParagraphSeparator | OtherSymbol | ModifierSymbol
        );
        if cut || CUTS.contains(&c) {
            if !part.is_empty() {
                parts.push((std::mem::take(&mut part), odd || reversed));
            }
            (odd, gap) = (false, false);
        } else if crate::text::is_other(c) {
            gap = part.ends_with(|last: char| last.is_ascii_digit());
        } else {
            odd |= gap && c.is_ascii_digit();
            gap = false;
            part.push(c);
        }
    }
    if !part.is_empty() {
        parts.push((part, odd || reversed));
    }
    parts
}

fn shape(text: &str) -> String {
    let class = |c: char| match c {
        '0'..='9' => '0',
        _ if is_letter(c) => 'L',
        _ if is_mark(c) => 'M',
        _ if is_numeral(c) => '9',
        _ => c, // punctuation, a currency sign or a mathematical sign
    };
    text.chars().map(class).collect()
}

/// The part of a text at a byte range of its shape.
fn at<'a>(text: &'a str, shape: &str, range: std::ops::Range<usize>) -> &'a str {
    let offset = |end: usize| {
        let count = shape[..end].chars().count();
        text.char_indices().nth(count).map_or(text.len(), |(byte, _)| byte)
    };
    &text[offset(range.start)..offset(range.end)]
}

/// The final character of a word when it is closing punctuation.
fn closing(text: &str) -> String {
    text.chars().next_back().filter(|&c| CLOSE.contains(c)).map(String::from).unwrap_or_default()
}

/// One free code-sized group of digits: "active.G-482913", a missing space.
fn stands_alone(shape: &str) -> bool {
    let (Some(start), Some(end)) = (shape.find('0'), shape.rfind('0')) else { return false };
    let run = &shape[start..=end];
    let free = |c: Option<char>| !c.is_some_and(|c| matches!(c, 'L' | 'M' | '9'));
    (4..=8).contains(&run.len())
        && run.bytes().all(|b| b == b'0')
        && free(shape[..start].chars().next_back())
        && free(shape[end + 1..].chars().next())
}

/// A word the preview never shows. Its digits are no candidate; if they may be a code, the word is in doubt.
fn hidden(text: &str, shape: &str) -> Word {
    let doubt = shape.contains('9') || shape.contains("0M") || stands_alone(shape) && !has_any(shape, LINK);
    let shown = if SHAPES.linkish.is_match(shape) { "[link]" } else { "[hidden]" };
    Word {
        digits: shape.contains(['0', '9']),
        after: closing(text),
        doubt: doubt.then_some("no-code"),
        ..Word::new(Kind::Hidden, text, shown)
    }
}

fn classify(text: &str) -> Word {
    let shape = shape(text);
    if text.chars().count() > MAX_WORD {
        return hidden(text, &shape);
    }
    if let Some(found) = SHAPES.plain.captures(&shape) {
        let letters = at(text, &shape, found.get(2).map_or(0..0, |part| part.range()));
        if letters.split(|c| JOIN.contains(c)).any(|run| run.chars().count() > MAX_LETTERS) {
            return hidden(text, &shape);
        }
        return Word {
            core: casefold(letters).replace('‐', "-").replace('’', "'"),
            after: found.get(3).map_or("", |part| part.as_str()).to_owned(),
            ..Word::new(Kind::Plain, text, text)
        };
    }
    if !shape.contains(['L', 'M', '0', '9']) {
        return Word { after: text.to_owned(), ..Word::new(Kind::Punct, text, text) };
    }
    let bullets: String = shape
        .chars()
        .zip(text.chars())
        .map(|(class, c)| if matches!(class, '0' | '9') { '•' } else { c })
        .collect();
    if let Some(found) = SHAPES.bare.captures(&shape) {
        let part = |n: usize| found.get(n).map_or("", |part| at(text, &shape, part.range()));
        let (lead, glue, first, second, trail) = (part(2), part(3), part(5), part(6), part(8));
        let before = part(4);
        let close = if part(7).is_empty() { part(10) } else { part(7) };
        let hyphen = matches!(glue, "-" | "‐" | "-‐");
        if !lead.is_empty()
            && tier(&casefold(lead)).is_none()
            && (glue.is_empty() || hyphen && lead.chars().count() > 3)
        {
            // "Visa1234", "INR2500", "ABCD-482913": only a code noun may touch its number ("OTP482913"), and
            // only a short prefix may take a hyphen ("G-482913").
            return hidden(text, &shape);
        }
        let alone = lead.is_empty() && trail.is_empty();
        let money = |c: char| category(c) == Category::CurrencySymbol;
        if alone
            && (before.ends_with('+')
                || close.contains('%')
                || before.contains(money)
                || close.contains(money))
        {
            // A phone number or an amount by its sign.
            return Word { digits: true, after: close.to_owned(), ..Word::new(Kind::Number, text, bullets) };
        }
        let shown = match (alone, second.len()) {
            (true, _) => bullets,
            (false, 0) => "•".repeat(first.len()),
            (false, more) => format!("{}-{}", "•".repeat(first.len()), "•".repeat(more)),
        };
        let groups = [first, second].into_iter().filter(|group| !group.is_empty());
        return Word {
            front: if glue.is_empty() { before } else { glue }.to_owned(),
            lead: casefold(lead),
            groups: groups.map(|group| Zeroizing::new(group.to_owned())).collect(),
            close: close.to_owned(),
            trail: casefold(trail),
            after: if trail.is_empty() { close } else { part(9) }.to_owned(),
            digits: true,
            ..Word::new(Kind::Bare, text, shown)
        };
    }
    if !shape.contains(['L', 'M']) {
        // Numerals that are not typed as a code, or digits in other punctuation.
        let foreign = shape.contains('9');
        return Word {
            digits: true,
            after: if foreign { String::new() } else { closing(text) },
            doubt: foreign.then_some("no-code"),
            ..Word::new(Kind::Number, text, bullets)
        };
    }
    hidden(text, &shape)
}

/// The text as lines of words.
///
/// Only a space ends a spaced word. A tab, an odd space or a pictograph inside it cuts it into parts, which
/// are read one by one; but its plain parts show only when every part is plain. So nothing glued to a link, a
/// number or loose punctuation is ever shown. A link can also run on across a line break (programs that open
/// links drop tabs and line breaks), so the word that starts the line after a link is not shown.
fn split(text: &str) -> Vec<Vec<Word>> {
    let mut lines = Vec::new();
    for line in text.split(['\n', '\r']) {
        let mut words = Vec::new();
        for raw in line.split(' ') {
            let mut parts: Vec<Word> = Vec::new();
            for (part, odd) in clean(raw) {
                let mut word = classify(&part);
                if odd && word.digits {
                    word.doubt = Some("no-code");
                }
                parts.push(word);
            }
            if parts.len() > 1 && parts.iter().any(|part| part.kind == Kind::Hidden) {
                parts = vec![joined(&parts)];
            } else if parts.len() > 1 && parts.iter().any(|part| part.kind != Kind::Plain) {
                for part in parts.iter_mut().filter(|part| part.kind == Kind::Plain) {
                    part.shown = "[hidden]".to_owned();
                }
            }
            words.append(&mut parts);
        }
        if !words.is_empty() {
            lines.push(words);
        }
    }
    let mut runs_on = false;
    for index in 1..lines.len() {
        // After a link, or a link sign, at the end of a line; and on through a line that is one such word.
        let upper = &lines[index - 1];
        runs_on = upper.last().is_some_and(|last| {
            last.shown == "[link]"
                || last.kind != Kind::Plain && (last_in(&last.text, LINK) || last_in(&last.text, "#:"))
                || runs_on && upper.len() == 1 && last.kind == Kind::Plain
        });
        if let Some(first) = lines[index].first_mut().filter(|first| runs_on && first.kind == Kind::Plain) {
            first.shown = "[hidden]".to_owned();
        }
    }
    lines
}

/// The parts of one spaced word, one of them hidden, as one hidden word.
fn joined(parts: &[Word]) -> Word {
    let text = Zeroizing::new(parts.iter().map(|part| part.text.as_str()).collect::<String>());
    let link = parts.iter().any(|part| part.shown == "[link]");
    let number =
        parts.iter().any(|part| matches!(part.kind, Kind::Bare | Kind::Number) || part.doubt.is_some());
    Word {
        after: parts.last().map(|part| part.after.clone()).unwrap_or_default(),
        digits: parts.iter().any(|part| part.digits),
        doubt: number.then_some("no-code"),
        ..Word::new(Kind::Hidden, &text, if link { "[link]" } else { "[hidden]" })
    }
}

/// A number that can run on into the next word: "+44", "482913", "123-456".
fn is_phone(text: &str) -> bool {
    let groups = text.strip_prefix('+').unwrap_or(text);
    groups.split('-').all(|group| !group.is_empty() && group.bytes().all(|b| b.is_ascii_digit()))
}

/// Mark the candidates of one line. Digit groups that touch are judged together, never one by one.
fn mark_numbers(line: &mut [Word]) {
    // "12.50", "18:30" and "2025-11-24:" are complete in themselves.
    let joins = |word: &Word| {
        word.doubt.is_none() && (word.kind == Kind::Bare || word.kind == Kind::Number && is_phone(&word.text))
    };
    let mut start = 0;
    while start < line.len() {
        let mut end = start + 1;
        if joins(&line[start]) {
            while end < line.len()
                && line[end - 1].text.ends_with(|c: char| c.is_ascii_digit())
                && joins(&line[end])
                && line[end].text.starts_with(|c: char| c.is_ascii_digit())
            {
                end += 1;
            }
            mark_run(&mut line[start..end]);
        }
        start = end;
    }
}

fn mark_run(run: &mut [Word]) {
    let sizes: Vec<usize> = run
        .iter()
        .flat_map(|word| word.text.split(|c: char| !c.is_ascii_digit()).map(str::len))
        .filter(|&size| size > 0)
        .collect();
    let bare = run.iter().all(|word| word.kind == Kind::Bare);
    let candidate = matches!(sizes[..], [4..=8] | [3, 3] | [4, 4]);
    match run {
        [word] if bare && candidate => {
            word.value = Some(Zeroizing::new(word.groups.iter().map(|group| group.as_str()).collect()));
        }
        [first, second] if bare && sizes == [3, 3] => {
            let groups = first.groups.iter().chain(&second.groups);
            first.value = Some(Zeroizing::new(groups.map(|group| group.as_str()).collect()));
            second.part = true;
        }
        [first, _, ..]
            if !first.text.contains('+')
                && sizes.iter().sum::<usize>() <= 8
                && sizes.iter().any(|&size| size >= 4) =>
        {
            // "1234 5678", "1234 567": one code or two numbers? That is not guessed.
            first.doubt = Some("several-codes");
        }
        _ => {}
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Stop,
    Comma,
    Line,
}

/// A label grammar token. The numbers are places in the list of words.
#[derive(PartialEq, Eq)]
enum Token {
    /// A word that is read, and the plain word it comes from.
    Word(String, Option<usize>),
    /// A number.
    Number(usize),
    /// A word that is not read.
    Unread(usize),
    /// "Label: N".
    Colon,
    /// A clause ends.
    End(End),
    /// Other punctuation.
    Other,
}

/// The words as label grammar tokens. `lines` counts the words of each line.
fn stream(words: &[Word], lines: &[usize]) -> Vec<Token> {
    fn marks(out: &mut Vec<Token>, punctuation: &str) {
        if punctuation.contains([':', '：']) {
            out.push(Token::Colon);
        }
        if has_any(punctuation, END) {
            out.push(Token::End(if has_any(punctuation, STOP) { End::Stop } else { End::Comma }));
        }
    }
    let mut out = Vec::new();
    let mut numbered = words.iter().enumerate();
    for &count in lines {
        for (index, word) in numbered.by_ref().take(count) {
            match word.kind {
                Kind::Plain => {
                    // "TAN" in capitals is the German code noun; "tan" is a Spanish word.
                    let noun = word.core == "tan" && is_capitals(&word.text);
                    let core = if noun { "mtan" } else { &word.core };
                    out.push(Token::Word(core.to_owned(), Some(index)));
                    marks(&mut out, &word.after);
                }
                Kind::Punct => out.push(if word.text.chars().all(|c| ":-‐–—=>".contains(c)) {
                    Token::Colon
                } else if has_any(&word.text, END) {
                    Token::End(End::Stop)
                } else {
                    Token::Other
                }),
                Kind::Bare => {
                    if word.lead.is_empty() {
                        marks(&mut out, &word.front);
                    } else if word.value.is_some() || tier(&word.lead).is_some() {
                        out.push(Token::Word(word.lead.clone(), None));
                        if has_any(&word.front, END) {
                            out.push(Token::End(End::Stop));
                        } else if !unwrapped(&word.front).is_empty() {
                            out.push(Token::Colon); // "Code:482913", "G-482913", "code=482913"
                        }
                    } // else "XK-48": one written word, and no number that is typed
                    if !word.part {
                        out.push(Token::Number(index));
                    }
                    marks(&mut out, &word.close);
                    if !word.trail.is_empty() {
                        out.push(Token::Word(word.trail.clone(), None));
                        marks(&mut out, &word.after);
                    }
                }
                Kind::Number | Kind::Hidden => {
                    let folded = Zeroizing::new(casefold(&word.text));
                    let shape = shape(&word.text);
                    if STRONG_MIXED.contains(&unwrapped(&folded)) {
                        out.push(Token::Word(unwrapped(&folded).to_owned(), None));
                        marks(&mut out, &word.after);
                    } else if let Some(found) = SHAPES.glued.captures(&shape) {
                        let part = |n: usize| {
                            casefold(found.get(n).map_or("", |part| at(&word.text, &shape, part.range())))
                        };
                        out.push(Token::Word(part(1), None));
                        out.push(Token::End(End::Stop));
                        out.push(Token::Word(part(2), None));
                        marks(&mut out, &part(3));
                    } else {
                        out.push(if word.digits { Token::Number(index) } else { Token::Unread(index) });
                        marks(&mut out, &word.after);
                    }
                }
            }
        }
        out.push(Token::End(End::Line));
    }
    out
}

fn strong(core: &str) -> bool {
    STRONG.iter().any(|start| core.starts_with(start))
}

fn strong_pair(first: &str, second: &str) -> bool {
    STRONG_PAIRS.contains(&(first, second))
}

/// What kind of label noun a word is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tier {
    /// A verification code, whatever stands before it.
    Own,
    Code,
    Weak,
}

/// The kind of a label noun; `None` for any other word, "postcode" and "zip-code" included.
fn tier(core: &str) -> Option<Tier> {
    let (modifiers, head) = match core.rsplit_once('-') {
        Some((modifiers, head)) => (Some(modifiers), head),
        None => (None, core),
    };
    let found = if SELF.has(head) {
        Tier::Own
    } else if CODE.has(head) {
        Tier::Code
    } else if WEAK.has(head) {
        Tier::Weak
    } else {
        let start =
            COMPOUND.iter().find_map(|end| head.strip_suffix(end).filter(|start| !start.is_empty()))?;
        strong(start).then_some(Tier::Own)?
    };
    match modifiers {
        None => Some(found),
        Some(modifiers) => (strong(modifiers) || modifiers.split('-').all(strong)).then_some(Tier::Own),
    }
}

/// A word that texts put next to a code noun without it being the code: "valid", "with", "expires".
///
/// After "password is" (`secret`) only the closed classes and a few words count: a password can be any word.
fn ordinary(core: &str, secret: bool) -> bool {
    let mut parts = core.split('-').map(|part| part.trim_matches('\'')).filter(|part| !part.is_empty());
    let Some(first) = parts.next() else { return false };
    ordinary_part(first, secret) && parts.all(|part| ordinary_part(part, secret))
}

fn ordinary_part(core: &str, secret: bool) -> bool {
    if CLOSED.has(core) || SAID_OF_SECRET.has(core) {
        return true;
    }
    if secret {
        return false;
    }
    if SAID.has(core) || UNITS.has(core) || tier(core).is_some() {
        return true;
    }
    // "expires", "shared", "entering"
    ["ing", "ed", "es", "s", "d"].iter().filter_map(|ending| core.strip_suffix(ending)).any(|base| {
        base.chars().count() > 2
            && (SAID.has(base)
                || SAID.has(&format!("{base}e"))
                || base.strip_suffix('i').is_some_and(|stem| SAID.has(&format!("{stem}y"))))
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The noun is a verification code noun that no unknown word modifies, in a fixed sentence form. Only a
    /// strict label can select a code among several numbers.
    Strict,
    /// Any code noun or secret noun in the same forms ("ZIP code 90210", "Your PIN is", "Your Lyft code
    /// is"). What stands in such a position is taken for the code that the text gives.
    Named,
    /// Also a code noun anywhere before "is N" in the clause, a verification word or an unreadable word right
    /// before the number, a number listed after another number and a number alone in its sentence. A named or
    /// loose label never selects a code. It stops another number from being selected.
    Loose,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Before,
    After,
    Predicate,
    NextLine,
    Order,
    It,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Strength {
    Weak,
    Strong,
    Order,
}

/// A label's value position.
#[derive(Clone, Copy)]
struct Slot {
    form: Form,
    strength: Strength,
    noun: Option<isize>,
}

static LINE: Token = Token::End(End::Line);

/// Where the labels of a token stream point.
///
/// A label is a code noun with what goes with it ("Your Google verification code is", "OTP:"), or an order
/// ("Use ... to", "verify with ..."). `slot` tells whether a token stands in a label's value position. A place
/// before or after the stream reads as the end of a line.
struct Labels<'a> {
    words: &'a [Word],
    stream: &'a [Token],
    mode: Mode,
}

impl<'a> Labels<'a> {
    fn token(&self, i: isize) -> &'a Token {
        usize::try_from(i).ok().and_then(|i| self.stream.get(i)).unwrap_or(&LINE)
    }

    fn word(&self, i: isize) -> &'a str {
        match self.token(i) {
            Token::Word(word, _) => word,
            _ => "",
        }
    }

    fn is_word(&self, i: isize) -> bool {
        matches!(self.token(i), Token::Word(..))
    }

    fn is_number(&self, i: isize) -> bool {
        matches!(self.token(i), Token::Number(_))
    }

    fn is_colon(&self, i: isize) -> bool {
        *self.token(i) == Token::Colon
    }

    fn is_end(&self, i: isize) -> bool {
        matches!(self.token(i), Token::End(_))
    }

    fn is_line(&self, i: isize) -> bool {
        *self.token(i) == LINE
    }

    /// Token `i` is a candidate or a number in doubt.
    fn rival(&self, i: isize) -> bool {
        matches!(self.token(i), Token::Number(word) if self.words[*word].rival())
    }

    /// Token `i` ends a sentence or a line (or the text).
    fn edge(&self, i: isize) -> bool {
        matches!(self.token(i), Token::End(End::Stop | End::Line))
    }

    /// The token that ends the sentence of token `p`.
    fn end(&self, mut p: isize) -> isize {
        while !self.edge(p) {
            p += 1;
        }
        p
    }

    /// The token before `i`. A line break or a comma is no new start: "postal" still modifies "code".
    fn back(&self, i: isize) -> isize {
        if matches!(self.token(i - 1), Token::End(End::Line | End::Comma)) { i - 2 } else { i - 1 }
    }

    /// 0 for a function word, 2 for a verification word, 1 for any other word (a name).
    fn stage(&self, i: isize) -> u8 {
        let word = self.word(i);
        if strong(word) || strong_pair(word, self.word(i + 1)) || strong_pair(self.word(i - 1), word) {
            2
        } else {
            u8::from(!FUNCTION.has(word))
        }
    }

    /// A verification word right before token `i` ("verification", "one time").
    fn strong_before(&self, i: isize) -> bool {
        let j = self.back(i);
        let word = self.word(j);
        self.is_word(j)
            && (strong(word) || tier(word) == Some(Tier::Own) || strong_pair(self.word(self.back(j)), word))
    }

    /// Token `i` is a label noun; in strict mode one that an unknown word does not modify ("ZIP code").
    fn is_noun(&self, i: isize) -> bool {
        let Some(tier) = tier(self.word(i)) else { return false };
        if self.mode != Mode::Strict || tier == Tier::Own || self.strong_before(i) {
            return true;
        }
        let j = self.back(i);
        tier == Tier::Code && (self.is_end(j) || self.is_colon(j) || FUNCTION.has(self.word(j)))
    }

    /// The last token of the noun phrase that starts with noun `i` ("código de verificación").
    fn phrase(&self, i: isize) -> isize {
        if OF.has(self.word(i + 1)) && strong(self.word(i + 2)) { i + 2 } else { i }
    }

    /// The noun of the label phrase that ends at token `i`.
    fn head(&self, i: isize) -> Option<isize> {
        if self.is_noun(i) {
            return Some(i);
        }
        let verification = strong(self.word(i));
        if verification && OF.has(self.word(i - 1)) && tier(self.word(i - 2)).is_some() {
            return Some(i - 2);
        }
        if self.mode != Mode::Strict && self.is_named(i) {
            return Some(i - 1); // "Votre code Example est 482913": the name stands after the noun
        }
        (self.mode == Mode::Loose && verification).then_some(i) // "Verification: 482913"
    }

    /// Token `i` is one unknown word right after a label noun, such as a service name.
    fn is_named(&self, i: isize) -> bool {
        self.is_word(i)
            && !ordinary(self.word(i), false)
            && tier(self.word(i - 1)).is_some()
            && self.stage(i) == 1
    }

    /// The label that ends right before token `p`.
    ///
    /// Weak: "code 482913". Strong: "code is 482913", "code: 482913", and the same with the value on the next
    /// line. Ordinary words can stand between the noun and the colon or "is": "code is in this message:
    /// 482913", "the code you requested is 482913".
    fn before(&self, p: isize) -> Option<(Strength, Option<isize>)> {
        let (mut i, mut strong_form, mut colon) = (p - 1, false, false);
        if i > 0 && self.is_line(i) && (self.is_colon(i - 1) || COPULA.has(self.word(i - 1))) {
            i -= 1; // "Your code is:" and the code on the next line
        }
        if self.is_colon(i) {
            (i, strong_form, colon) = (i - 1, true, true);
        }
        let listed =
            || self.rival(i - 1) && (AND.has(self.word(i)) || *self.token(i) == Token::End(End::Comma));
        if self.mode == Mode::Loose
            && (matches!(self.token(i), Token::Unread(_)) || self.rival(i) || listed())
        {
            return Some((Strength::Weak, None)); // after an unreadable word, or listed after another number
        }
        if colon && self.mode == Mode::Named && strong(self.word(i)) && self.head(i).is_none() {
            return Some((Strength::Strong, Some(i))); // "Verification: HXKQWP"
        }
        // Outside strict mode one unknown word may stand between.
        let (mut reach, mut far, mut name) = (0, 6, self.mode != Mode::Strict);
        if !colon && COPULA.has(self.word(i)) {
            (i, strong_form, far) = (i - 1, true, 3);
        }
        while strong_form && reach < far && self.is_word(i) && self.head(i).is_none() {
            let known = ordinary(self.word(i), false);
            if !(known || name) || !colon && (AND.has(self.word(i)) || BUT.has(self.word(i))) {
                break;
            }
            (i, reach, name) = (i - 1, reach + 1, name && known);
        }
        let noun = self.head(i)?;
        Some((if strong_form { Strength::Strong } else { Strength::Weak }, Some(noun)))
    }

    /// Token `p` stands right after "<label> is" or "<label>:", with no word between.
    fn direct(&self, p: isize) -> bool {
        if self.is_colon(p - 1) {
            let i = p - 2;
            let label = i - isize::from(COPULA.has(self.word(i)));
            if self.head(label).is_some() {
                return true;
            }
        }
        COPULA.has(self.word(p - 1)) && self.head(p - 2).is_some()
    }

    /// The word at `i` is the noun of a label, and not the first half of one ("verification code").
    fn names_code(&self, i: isize) -> bool {
        tier(self.word(i)).is_some() && !(strong(self.word(i)) && tier(self.word(i + 1)).is_some())
    }

    /// The noun when token `p` is the subject of "... is your Google verification code".
    ///
    /// Also "482913 - your Example verification code" when the noun ends the sentence.
    fn after(&self, p: isize) -> Option<isize> {
        let dash = self.is_colon(p + 1) && self.mode != Mode::Loose;
        if !COPULA.has(self.word(p + 1)) && !dash {
            return None;
        }
        // The words up to the noun, in this order: function words, one name, verification words.
        let mut stage = 0;
        for i in p + 2..p + 8 {
            if !self.is_word(i) || NEGATION.has(self.word(i)) {
                return None;
            }
            if self.names_code(i) {
                if self.mode == Mode::Loose {
                    return Some(i);
                }
                let rest = self.phrase(i) + 1;
                if dash && !(self.edge(rest) && !self.rival(rest + 1)) {
                    // "Example: your code is 482913", "EXAMPLE - your code" and the code on the next line
                    return None;
                }
                let complete = !self.is_word(rest) || FUNCTION.has(self.word(rest));
                return (self.is_noun(i) && complete).then_some(i);
            }
            let now = self.stage(i);
            if self.mode != Mode::Loose && (now < stage || now == 1 && stage == 1) {
                return None;
            }
            stage = now;
        }
        None
    }

    /// "Use 482913 to sign in", "Enter 482913.", "Verify with 482913".
    fn order(&self, p: isize) -> bool {
        let (mut first, mut last) = (p, p);
        if self.is_number(p) {
            // "Use 12 34 56 to verify": the order has the whole run of numbers as its object.
            while self.is_number(first - 1) {
                first -= 1;
            }
            while self.is_number(last + 1) {
                last += 1;
            }
        }
        let i = if self.is_colon(first - 1) { first - 2 } else { first - 1 };
        if IMPERATIVE.has(self.word(i)) {
            return self.mode == Mode::Loose || self.is_end(last + 1) || PARTICLE.has(self.word(last + 1));
        }
        WITH.has(self.word(i))
            && (VERIFY.has(self.word(i - 1)) || strong_pair(self.word(i - 2), self.word(i - 1)))
    }

    /// Tokens `k` to `end` are prepositional phrases and nothing else: "for card ending 4321".
    fn phrases(&self, mut k: isize, end: isize) -> bool {
        if k >= end {
            return false;
        }
        while k < end {
            if !PREPOSITION.has(self.word(k)) {
                return false;
            }
            k += 1;
            while k < end && DETERMINER.has(self.word(k)) {
                k += 1;
            }
            let mut content = 0;
            while k < end && !PREPOSITION.has(self.word(k)) {
                let word = self.word(k);
                if DETERMINER.has(word) || BREAK.has(word) || UNITS.has(word) {
                    return false; // "... and your reference is 1234", "expires in five minutes": a new clause
                }
                (k, content) = (k + 1, content + 1);
            }
            if !(1..=6).contains(&content) {
                return false;
            }
        }
        true
    }

    /// The noun when the clause is "<label> for ... is <p>" ("Your OTP for card ending 4321 is 482913").
    fn predicate(&self, p: isize) -> Option<isize> {
        let i = if self.is_colon(p - 1) { p - 2 } else { p - 1 };
        if !COPULA.has(self.word(i)) {
            return None;
        }
        let mut start = i;
        while !self.is_end(start - 1) && !self.is_colon(start - 1) {
            start -= 1;
            if i - start > MAX_CLAUSE {
                return None; // no label reaches that far; and the reading time stays linear
            }
        }
        if self.mode == Mode::Loose {
            return (start..i).find(|&j| tier(self.word(j)).is_some());
        }
        let mut stage = 0;
        for j in start..i {
            if !self.is_word(j) || NEGATION.has(self.word(j)) {
                return None;
            }
            if self.names_code(j) {
                return (self.is_noun(j) && self.phrases(self.phrase(j) + 1, i)).then_some(j);
            }
            let now = self.stage(j);
            if now < stage || now == 1 && stage == 1 {
                return None;
            }
            stage = now;
        }
        None
    }

    /// The noun when token `p` starts a line and the line before it is a label and nothing else.
    fn next_line(&self, p: isize) -> Option<isize> {
        if !self.is_line(p - 1) {
            return None;
        }
        let noun = self.head(p - 2)?;
        let (mut k, mut stage) = (noun - 1, 2);
        while self.is_word(k) {
            let now = self.stage(k);
            if NEGATION.has(self.word(k)) || now > stage || now == 1 && stage == 1 {
                return None;
            }
            (k, stage) = (k - 1, now);
        }
        self.is_end(k).then_some(noun)
    }

    /// The label whose value position holds token `p`.
    fn slot(&self, p: isize) -> Option<Slot> {
        if let Some((strength, noun)) = self.before(p) {
            return Some(Slot { form: Form::Before, strength, noun });
        }
        let named = |form, noun: Option<isize>| {
            noun.map(|noun| Slot { form, strength: Strength::Strong, noun: Some(noun) })
        };
        named(Form::After, self.after(p))
            .or_else(|| named(Form::Predicate, self.predicate(p)))
            .or_else(|| named(Form::NextLine, self.next_line(p)))
            .or_else(|| {
                self.order(p).then_some(Slot { form: Form::Order, strength: Strength::Order, noun: None })
            })
    }

    /// Number `p` has a label of this mode.
    fn labelled(&self, p: isize) -> bool {
        // Loose also: the only thing in its sentence, or what "It is ..." gives.
        self.slot(p).is_some()
            || self.mode == Mode::Loose && (self.edge(p - 1) && self.edge(p + 1) || self.anaphor(p))
    }

    /// "It is <p>", in a text that names a code elsewhere.
    fn anaphor(&self, p: isize) -> bool {
        COPULA.has(self.word(p - 1)) && self.word(p - 2) == "it" || self.word(p - 1) == "it's"
    }

    /// Candidate `p` stands in a known place that is not a code's place.
    fn explained(&self, p: isize, value: &str) -> bool {
        let (before, earlier) = (self.word(p - 1), self.word(p - 2));
        if TO.has(before) && (OPT_OUT.has(earlier) || earlier == "all" && OPT_OUT.has(self.word(p - 3))) {
            return true; // "Reply STOP to 89203"
        }
        let sign = match self.token(p - 1) {
            Token::Word(_, Some(word)) => casefold(&self.words[*word].text) == "(c)",
            _ => true,
        };
        let four = value.len() == 4;
        if (before == "copyright" || before == "c" && sign)
            && four
            && (value.starts_with("19") || value.starts_with("20"))
        {
            return true; // "(c) 2026 Example Ltd"
        }
        // "Expires at 1845"
        UNTIL.has(before)
            && EXPIRY.has(earlier)
            && four
            && matches!(
                value.as_bytes(),
                [b'0' | b'1', _, b'0'..=b'5', _] | [b'2', b'0'..=b'3', b'0'..=b'5', _]
            )
    }

    /// An unread word that holds a link sign and does not stand right after a label.
    fn is_link(&self, p: isize, word: usize) -> bool {
        has_any(&self.words[word].text, LINK) && !self.direct(p)
    }
}

/// `text` cut to `characters` and to `encoded` bytes of JSON with ASCII escapes, with an ellipsis.
fn fit(text: &str, characters: usize, encoded: usize) -> String {
    let size = |text: &str| json::compact(&json::Value::from(text)).len();
    if text.chars().count() <= characters && size(text) <= encoded {
        return text.to_owned();
    }
    let mut cut = crate::text::truncate(text, characters - 1).to_owned();
    let mut room = size(&cut) + size("…") - 2;
    while room > encoded {
        let Some(last) = cut.pop() else { break };
        room -= size(last.encode_utf8(&mut [0; 4])) - 2;
    }
    cut.push('…');
    cut
}

fn preview(words: &[Word], code: Option<&str>) -> String {
    let mut shown: Vec<String> = Vec::with_capacity(words.len());
    for word in words {
        match shown.last_mut() {
            _ if code.is_some() && word.value.as_ref().map(|value| value.as_str()) == code => {
                shown.push(format!("[code]{}", word.close));
            }
            Some(last) if code.is_some() && word.part && last == "[code]" => last.push_str(&word.close),
            _ => shown.push(word.shown.clone()),
        }
    }
    let mut text = shown.join(" ");
    if let Some(at) = text.find("[code]") {
        // Keep the chosen code and the words around it in a long text.
        let place = text[..at].chars().count();
        if place > MAX_PREVIEW * 2 / 3 {
            let head = crate::text::truncate(&text, place.saturating_sub(MAX_PREVIEW / 2));
            let start = head.rfind(' ').map_or(0, |space| space + 1);
            text = format!("…{}", &text[start..]);
        }
    }
    fit(&text, MAX_PREVIEW, PREVIEW_BYTES)
}

/// Read one text once: its verification code, why (one of [`super::RESULTS`]), and its preview.
///
/// The code is `None` unless the text has a verification word and either one candidate number, or one
/// candidate with a strict label and no other number in any label position. Two labelled numbers, a labelled
/// number of unclear extent ("code is 1234 5678") and an unlabelled code among other numbers give `None`. So
/// does any label, strict or not, whose value position holds something that cannot be typed: "code is
/// HXKQWP", "Your Lyft code is AB12CD", "PIN is 123", "Use AB12CD to verify", "password is MapleRiver". The
/// text is dropped, never guessed.
///
/// The preview holds plain words, bullets, "[code]" where the chosen code stands, and placeholders. It never
/// holds a numeral, nor any character of a spaced word that is more than letters and ordinary punctuation,
/// nor an unknown word in a label's value position.
pub fn read(text: &str) -> Reading {
    if strip(text).is_empty() || text.chars().count() > MAX_TEXT {
        return Reading { code: None, result: "empty", preview: String::new() };
    }
    let text = Zeroizing::new(text.trim_start_matches('\u{feff}').replace('©', " (c) "));
    let mut lines = split(&text);
    lines.iter_mut().for_each(|line| mark_numbers(line));
    let counts: Vec<usize> = lines.iter().map(Vec::len).collect();
    let mut words: Vec<Word> = lines.into_iter().flatten().collect();
    let stream = stream(&words, &counts);
    let mut hide = Vec::new();
    let (code, result) = match choose(&words, &stream, &mut hide) {
        Ok(code) => (Some(Zeroizing::new(code.to_owned())), "code"),
        Err(reason) => (None, reason),
    };
    for word in hide {
        words[word].shown = "[hidden]".to_owned();
    }
    let preview = preview(&words, code.as_ref().map(|code| code.as_str()));
    Reading { code, result, preview }
}

/// "10min", "5m": a time, not a code.
fn is_span(text: &str) -> bool {
    let folded = Zeroizing::new(casefold(text));
    let text = unwrapped(&folded);
    let unit = text.trim_start_matches(|c: char| c.is_ascii_digit());
    (1..=3).contains(&(text.len() - unit.len()))
        && matches!(unit, "min" | "mins" | "m" | "h" | "hr" | "hrs" | "s" | "sec" | "secs" | "d" | "std")
}

/// Number `p` stands in a value position but is clearly no code: a link, a time span, a menu choice.
fn harmless(labels: &Labels, p: isize, strength: Strength) -> bool {
    let Token::Number(index) = labels.token(p) else { return false };
    let word = &labels.words[*index];
    if word.kind == Kind::Hidden {
        return labels.is_link(p, *index) || is_span(&word.text); // "Your code: https://...": no code
    }
    let [group] = word.groups.as_slice() else { return false };
    if word.kind != Kind::Bare || !word.lead.is_empty() || !word.trail.is_empty() {
        return false;
    }
    group.len() <= 3 && UNITS.has(labels.word(p + 1))
        || strength == Strength::Order && group.len() <= 2 && !labels.is_number(p + 1) // "Enter 1 to confirm"
}

/// What a word in a value position may be.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Grade {
    /// An ordinary word ("valid", "with"): the label gives no value there.
    Ordinary,
    /// Right after the noun or an order ("code hxkqwp expires"); a number with no label does not stand
    /// against it.
    Soft,
    /// After "is" or a colon ("code is hxkqwp"); only a number with a strict label stands against it.
    Firm,
    /// Written as a value ("HXKQWP", "MapleRiver"); the text gives it as the code.
    Marked,
}

/// Grade the word in value position `p`, and hide it unless it is ordinary.
///
/// After "password is" a value can be a phrase ("the quick brown fox"), so the first word that is not a
/// function word counts.
fn letters(labels: &Labels, p: isize, slot: Slot, lower: bool, hide: &mut Vec<usize>) -> Grade {
    let noun = slot.noun.map_or("", |noun| labels.word(noun));
    let secret = slot.strength == Strength::Strong && tier(noun) == Some(Tier::Weak);
    // A PIN and a token are one word; the other secrets can be several words.
    let phrased = secret
        && noun.rsplit('-').next().is_some_and(|head| WEAK.has(head) && !matches!(head, "pin" | "token"));
    let end = labels.end(p);
    let mut found = None;
    for q in p..if phrased { end } else { p + 1 } {
        match labels.token(q) {
            // A link after other words is not a code; any other unread word may be one.
            Token::Unread(index) if !labels.is_link(q, *index) => {
                found = Some((q, labels.words[*index].text.as_str()));
                break;
            }
            Token::Word(word, source) => {
                if !ordinary(word, secret) {
                    found =
                        Some((q, source.map_or(word.as_str(), |source| labels.words[source].text.as_str())));
                    break;
                }
                if !CLOSED.has(word) {
                    // "password is valid ...": the text says something about it and does not give it.
                    return Grade::Ordinary;
                }
            }
            _ => {}
        }
    }
    let Some((q, raw)) = found else { return Grade::Ordinary };
    if q == p && labels.is_word(q) && slot.form == Form::Before {
        let mut k = p + 1 + isize::from(COPULA.has(labels.word(p + 1)));
        k += isize::from(labels.is_colon(k));
        if labels.rival(k) && (slot.strength == Strength::Weak || k > p + 1) {
            // "Votre code Example est 482913", "OTP HDFC 482913", "Votre code est prêt : 482913": a name or a
            // word that the lists lack, inside the label; the number that follows is the value.
            return Grade::Ordinary;
        }
    }
    let capitals = is_capitals(raw) && raw.chars().filter(|&c| is_letter(c)).count() > 1;
    let inner = raw.trim_start_matches(|c| OPEN.contains(c)).chars().skip(1).any(char::is_uppercase);
    let marked = lower && (capitals || slot.form != Form::Order && inner);
    if q == p && slot.form == Form::After && !marked && !labels.is_end(p - 1) && !labels.is_colon(p - 1) {
        return Grade::Ordinary; // "The following number is your code": the end of a longer subject
    }
    let grade = match slot.strength {
        _ if marked => Grade::Marked,
        Strength::Strong => Grade::Firm,
        _ => Grade::Soft,
    };
    // The value may be several words: none of them is shown.
    hide.extend((q..if grade == Grade::Soft { q + 1 } else { end }).filter_map(|k| match labels.token(k) {
        Token::Word(_, source) => *source,
        _ => None,
    }));
    grade
}

/// A number that could be the code: its digits, or the place of a word in doubt.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Value<'a> {
    Code(&'a str),
    Doubt(usize),
}

/// The code of the text, or why there is none. `hide` gets the words that may be a code in letters.
fn choose<'a>(words: &'a [Word], stream: &[Token], hide: &mut Vec<usize>) -> Result<&'a str, &'static str> {
    let labels = |mode| Labels { words, stream, mode };
    let (strict, named, loose) = (labels(Mode::Strict), labels(Mode::Named), labels(Mode::Loose));
    let lower = stream.iter().any(|token| match token {
        Token::Word(_, Some(word)) => *words[*word].text != words[*word].text.to_uppercase(),
        _ => false,
    });
    // Each different number that could be the code, those with a strict label, and those with any label.
    let (mut values, mut selected, mut claimed) = (HashSet::new(), HashSet::new(), HashSet::new());
    // What stands in value positions and is not a number that can be typed.
    let mut grades = HashSet::new();
    // Grades that count only when no number has a label.
    let mut late = HashSet::new();
    // Nouns that already give a number ("123456 is your Facebook code"): a word right after such a noun is an
    // app hash or a signature ("... code H29Q+Fsn4Sr"), not the code's value.
    let places = || (0isize..).zip(stream);
    let mut giving = HashSet::new();
    for (p, token) in places() {
        if matches!(token, Token::Number(word) if words[*word].value.is_some()) {
            for labels in [&named, &loose] {
                giving.extend([labels.after(p), labels.predicate(p)].into_iter().flatten());
            }
        }
    }
    for (p, token) in places() {
        let number = match token {
            Token::Number(word) => Some(*word),
            Token::Word(..) | Token::Unread(_) => None,
            _ => continue,
        };
        let value = number.and_then(|word| words[word].value.as_ref());
        let mut place = named.slot(p);
        if let Some(slot) = place.filter(|_| value.is_none()) {
            if slot.form == Form::Before && slot.noun.is_some_and(|noun| giving.contains(&noun)) {
                place = None;
            } else if slot.form == Form::NextLine && !named.is_colon(p - 2) && !COPULA.has(named.word(p - 2))
            {
                // "Enter this code\nExample" after a labelled code: a signature line, unless no number is
                // labelled. "Your code:\nHXKQWP" (a colon or "is" before the line break) is a value and is
                // graded at once.
                late.insert(if number.is_some() {
                    Grade::Marked
                } else {
                    letters(&named, p, slot, lower, hide)
                });
                continue;
            }
        }
        match number {
            Some(word) if words[word].rival() => {
                let claim = place.is_some() || loose.labelled(p);
                if !claim && value.is_some_and(|value| named.explained(p, value)) {
                    continue; // an opt-out number, a copyright year, an expiry time
                }
                // A number in doubt ("1234 5678", foreign numerals) competes like a candidate but can never be
                // chosen.
                let value = value.map_or(Value::Doubt(word), |value| Value::Code(value));
                values.insert(value);
                if strict.slot(p).is_some() {
                    selected.insert(value);
                }
                if claim {
                    claimed.insert(value);
                }
            }
            // "code is AB12CD", "PIN is 123", "Use AB12CD to verify", "code is 12 34 56": not typed.
            Some(_) => match place {
                Some(slot) if !harmless(&named, p, slot.strength) => {
                    grades.insert(Grade::Marked);
                }
                None if named.anaphor(p) && !harmless(&named, p, Strength::Weak) => {
                    grades.insert(Grade::Soft); // "It is AB12CD"
                }
                _ => {}
            },
            None => {
                let it = Slot { form: Form::It, strength: Strength::Weak, noun: None };
                if let Some(slot) = place.or_else(|| named.anaphor(p).then_some(it)) {
                    grades.insert(letters(&named, p, slot, lower, hide));
                }
            }
        }
    }
    // The gate reads the words the labels read: plain words, "Code" in "Code:482913", "2FA". Never a link.
    let read: Vec<&str> = stream
        .iter()
        .filter_map(|token| match token {
            Token::Word(word, _) => Some(word.as_str()),
            _ => None,
        })
        .collect();
    if !KEYWORDS.is_match(&spelled(&read.join(" "))) {
        return Err("no-code-word");
    }
    let code = |value: &Value<'a>| match value {
        Value::Code(code) => Some(*code),
        Value::Doubt(_) => None,
    };
    if !claimed.iter().any(|value| code(value).is_some()) {
        grades.extend(late);
    }
    let chosen = selected.iter().any(|value| code(value).is_some());
    if grades.contains(&Grade::Marked) || grades.contains(&Grade::Firm) && !chosen {
        return Err("no-code");
    }
    let Some(any) = values.iter().find_map(code) else {
        return Err(words.iter().find_map(|word| word.doubt).unwrap_or("no-code"));
    };
    if values.len() == 1 {
        return if grades.contains(&Grade::Soft) && claimed.is_empty() { Err("no-code") } else { Ok(any) };
    }
    // Several numbers: one must carry a strict label, and no other may stand in any label position.
    let mut strictly = selected.iter();
    match (strictly.next(), strictly.next()) {
        (Some(Value::Code(code)), None) if claimed.is_subset(&selected) => Ok(code),
        _ => Err("several-codes"),
    }
}

/// The one verification code in a text, or why there is none. The reasons hold no text content.
pub fn extract(text: &str) -> Result<Zeroizing<String>, &'static str> {
    let reading = read(text);
    reading.code.ok_or(reading.result)
}

/// A preview that is safe to show the agent; "[code]" marks the chosen code. See [`read`].
pub fn mask(text: &str) -> String {
    read(text).preview
}

/// The sender for the agent: a phone number or short code as it is, any other sender masked like a text.
///
/// A sender that is not only a number (a name, or the whole message after a miswired "from") shows plain
/// words, bullets and placeholders. So does a number that holds `code`.
pub fn clean_sender(value: &str, code: Option<&str>) -> String {
    if value.chars().count() > MAX_TEXT {
        return String::new();
    }
    let words: Vec<Word> = split(value).into_iter().flatten().collect();
    let digits: Zeroizing<String> = Zeroizing::new(
        words.iter().flat_map(|word| word.text.chars()).filter(char::is_ascii_digit).collect(),
    );
    let number = words.iter().all(|word| {
        matches!(word.kind, Kind::Bare | Kind::Number)
            && word.lead.is_empty()
            && word.trail.is_empty()
            && word.doubt.is_none()
    }) && (3..=15).contains(&digits.len())
        && !code.is_some_and(|code| !code.is_empty() && digits.contains(code));
    let shown: Vec<&str> =
        words.iter().map(|word| if number { word.text.as_str() } else { word.shown.as_str() }).collect();
    fit(&shown.join(" "), MAX_SENDER, SENDER_BYTES)
}
