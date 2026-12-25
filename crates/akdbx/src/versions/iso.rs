//! ISO 8601 times in every form that existing vaults may hold.
//!
//! A merge orders records by these times, so a text that another reader refuses must be refused here too,
//! and a text that it accepts must give the same instant.

use chrono::{Datelike, Days, NaiveDate, NaiveDateTime, NaiveTime, Timelike, Weekday};

const SECOND: i64 = 1_000_000;
const DAY: i64 = 86_400 * SECOND;

/// A time as written, with its offset from UTC in microseconds when it has one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stamp {
    local: NaiveDateTime,
    offset: Option<i64>,
}

impl Stamp {
    pub fn utc(time: NaiveDateTime) -> Stamp {
        Stamp { local: time, offset: Some(0) }
    }

    pub fn has_offset(&self) -> bool {
        self.offset.is_some()
    }

    pub fn microsecond(&self) -> u32 {
        self.local.nanosecond() / 1000
    }

    /// The instant in UTC. A time without an offset is UTC. `None` outside of the years 1 to 9999.
    pub fn instant(&self) -> Option<NaiveDateTime> {
        let shift = chrono::TimeDelta::microseconds(self.offset.unwrap_or(0));
        self.local.checked_sub_signed(shift).filter(|time| (1..=9999).contains(&time.year()))
    }

    /// `YYYY-MM-DDTHH:MM:SS[.ffffff][+HH:MM[:SS[.ffffff]]]`.
    pub fn text(&self) -> String {
        let mut text = self.local.format("%Y-%m-%dT%H:%M:%S").to_string();
        let fraction = |micros: i64, text: &mut String| {
            if micros != 0 {
                text.push_str(&format!(".{micros:06}"));
            }
        };
        fraction(i64::from(self.microsecond()), &mut text);
        if let Some(offset) = self.offset {
            let size = offset.abs();
            let (seconds, micros) = (size / SECOND, size % SECOND);
            text.push(if offset < 0 { '-' } else { '+' });
            text.push_str(&format!("{:02}:{:02}", seconds / 3600, seconds / 60 % 60));
            if seconds % 60 != 0 || micros != 0 {
                text.push_str(&format!(":{:02}", seconds % 60));
                fraction(micros, &mut text);
            }
        }
        text
    }
}

fn digits(text: &[u8], at: usize, size: usize) -> Option<u32> {
    let part = text.get(at..at + size)?;
    part.iter()
        .try_fold(0, |value, digit| digit.is_ascii_digit().then(|| value * 10 + u32::from(digit - b'0')))
}

/// Where the date ends. The character there separates it from the time.
fn date_length(text: &[u8]) -> Option<usize> {
    if text.len() == 7 {
        return Some(7);
    }
    let digit = |at: usize| text.get(at).is_some_and(u8::is_ascii_digit);
    match (text[4], text[5]) {
        (b'-', b'W') => {
            if text.len() > 8 && text[8] == b'-' {
                if text.len() == 9 {
                    return None;
                }
                // `YYYY-Www-dd`: the hyphen at 8 is the separator, and an hour follows.
                return Some(if digit(10) { 8 } else { 10 });
            }
            Some(8)
        }
        (b'-', _) => Some(10),
        (b'W', _) => {
            let end = (7..text.len()).find(|at| !digit(*at)).unwrap_or(text.len());
            Some(if end < 9 {
                end
            } else if end % 2 == 0 {
                7
            } else {
                8
            })
        }
        _ => Some(8),
    }
}

/// Year, month and day; the day can be outside of its month.
fn date(text: &[u8]) -> Option<(u32, u32, u32)> {
    let year = digits(text, 0, 4)?;
    let dash = usize::from(*text.get(4)? == b'-');
    let mut at = 4 + dash;
    if *text.get(at)? == b'W' {
        let week = digits(text, at + 1, 2)?;
        at += 3;
        let mut day = 1;
        if at < text.len() {
            if dash == 1 && text[at] != b'-' {
                return None;
            }
            day = digits(text, at + dash, 1)?;
        }
        let day = Weekday::try_from(u8::try_from(day.checked_sub(1)?).ok()?).ok()?;
        let date = NaiveDate::from_isoywd_opt(i32::try_from(year).ok()?, week, day).filter(|_| year > 0)?;
        return Some((u32::try_from(date.year()).ok()?, date.month(), date.day()));
    }
    let month = digits(text, at, 2)?;
    if dash == 1 && *text.get(at + 2)? != b'-' {
        return None;
    }
    Some((year, month, digits(text, at + 2 + dash, 2)?))
}

/// `HH[:?MM[:?SS[[{.,}]f+]]]` as hours, minutes, seconds and microseconds, and whether that was all.
///
/// Existing readers leave out one last character before a time zone, and read digits after the seconds as a
/// fraction. The order of records must be the same for them and here.
fn clock(text: &[u8]) -> Option<([u32; 4], bool)> {
    let mut parts = [0; 4];
    let mut at = 0;
    let mut colons = false;
    for part in 0..3 {
        parts[part] = digits(text, at, 2)?;
        at += 2;
        let Some(next) = text.get(at) else { return Some((parts, true)) };
        if part == 0 {
            colons = *next == b':';
        }
        if at + 1 == text.len() {
            return Some((parts, false));
        }
        match next {
            b':' if colons && part < 2 => at += 1,
            b':' if colons => return None,
            b'.' | b',' if part < 2 => return None,
            b'.' | b',' => at += 1,
            _ if colons => return None,
            _ => {}
        }
    }
    let kept = (text.len() - at).min(6);
    parts[3] = digits(text, at, kept)? * 10_u32.pow(6 - kept as u32);
    Some((parts, text[at + kept..].iter().all(u8::is_ascii_digit)))
}

fn micros([hours, minutes, seconds, micros]: [u32; 4]) -> i64 {
    (i64::from(hours) * 3600 + i64::from(minutes) * 60 + i64::from(seconds)) * SECOND + i64::from(micros)
}

/// Read a time. `Z` is not accepted here: the callers replace it with `+00:00`.
pub fn parse(text: &str) -> Option<Stamp> {
    let bytes = text.as_bytes();
    if bytes.len() < 7 {
        return None;
    }
    let length = date_length(bytes)?;
    let (year, month, day) = date(bytes.get(..length)?)?;
    let mut parts = [0; 4];
    let mut offset = None;
    if bytes.len() > length + 1 {
        // The separator can be any character.
        let separator = text.get(length..)?.chars().next()?.len_utf8();
        let time = &bytes[length + separator..];
        let sign = time.iter().position(|b| matches!(b, b'+' | b'-'));
        let complete;
        (parts, complete) = clock(&time[..sign.unwrap_or(time.len())])?;
        if sign.is_none() && !complete {
            return None;
        }
        if let Some(sign) = sign {
            let (zone, _) = clock(&time[sign + 1..]).filter(|zone| zone.1)?;
            let size = Some(micros(zone)).filter(|size| *size < DAY)?;
            offset = Some(if time[sign] == b'-' { -size } else { size });
        }
    }
    let mut date = NaiveDate::from_ymd_opt(i32::try_from(year).ok()?, month, day)
        .filter(|_| (1..=9999).contains(&year))?;
    if parts[0] == 24 {
        // The end of a day is the start of the next one.
        if parts != [24, 0, 0, 0] {
            return None;
        }
        parts[0] = 0;
        date = date.checked_add_days(Days::new(1)).filter(|date| date.year() <= 9999)?;
    }
    let time = NaiveTime::from_hms_micro_opt(parts[0], parts[1], parts[2], parts[3])?;
    Some(Stamp { local: date.and_time(time), offset })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(value: &str) -> Option<String> {
        parse(value).map(|stamp| stamp.text())
    }

    #[test]
    fn every_form_gives_one_text() {
        for (value, expected) in [
            ("2024-01-02T03:04:05+00:00", "2024-01-02T03:04:05+00:00"),
            ("20240102T030405,5-0130", "2024-01-02T03:04:05.500000-01:30"),
            ("2024-01-02 03:04", "2024-01-02T03:04:00"),
            ("2024-01-02", "2024-01-02T00:00:00"),
            ("2024-W01-2T03", "2024-01-02T03:00:00"),
            ("2024W012", "2024-01-02T00:00:00"),
            ("2024-01-02T03:04:05.1234567+01:02:03.5", "2024-01-02T03:04:05.123456+01:02:03.500000"),
            ("2024-12-31T24:00", "2025-01-01T00:00:00"),
        ] {
            assert_eq!(text(value).as_deref(), Some(expected), "{value}");
        }
    }

    #[test]
    fn a_broken_time_is_refused() {
        for value in [
            "",
            "2024",
            "2024-1-1T0:0:0",
            "2024-01-01T23:59:60",
            "2024-02-30",
            "0000-01-01",
            "2024-01-01T00:00:00+24:00",
            "2024-01-01T00:00:00 ",
            "2024-01-01T0000:00",
            "2024-01-01T24:00:01",
            "9999-12-31T24:00:00",
            "2024-W53-1",
            "synthetic text",
        ] {
            assert_eq!(text(value), None, "{value}");
        }
    }

    #[test]
    fn an_instant_outside_of_the_calendar_has_no_utc_time() {
        assert_eq!(parse("0001-01-01T00:00:00+01:00").unwrap().instant(), None);
        assert!(parse("0001-01-01T00:00:00-01:00").unwrap().instant().is_some());
    }
}
