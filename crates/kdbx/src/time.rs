//! Times in a vault: Base64 seconds since year 1 in KDBX 4, and ISO 8601 text before it.

use crate::{decode64_lenient, encode64};
use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeDelta, Utc};

fn origin() -> DateTime<Utc> {
    NaiveDate::from_ymd_opt(1, 1, 1).and_then(|day| day.and_hms_opt(0, 0, 0)).expect("a valid date").and_utc()
}

pub fn encode(time: DateTime<Utc>, major: u16) -> String {
    if major >= 4 {
        encode64(&time.signed_duration_since(origin()).num_seconds().max(0).to_le_bytes())
    } else {
        isoformat(time)
    }
}

pub fn decode(text: &str, major: u16) -> Option<DateTime<Utc>> {
    if major >= 4
        && let Some(data) = decode64_lenient(text)
        && let Ok(seconds) = <[u8; 8]>::try_from(data)
    {
        return after_origin(u64::from_le_bytes(seconds));
    }
    parse_iso(text)
}

pub fn after_origin(seconds: u64) -> Option<DateTime<Utc>> {
    let time = origin().checked_add_signed(TimeDelta::try_seconds(i64::try_from(seconds).ok()?)?)?;
    (time.format("%Y").to_string().len() == 4).then_some(time)
}

/// ISO 8601 text; a time without a zone is UTC.
pub fn parse_iso(text: &str) -> Option<DateTime<Utc>> {
    if let Ok(time) = DateTime::parse_from_rfc3339(text) {
        return Some(time.to_utc());
    }
    ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"]
        .iter()
        .find_map(|format| NaiveDateTime::parse_from_str(text, format).ok())
        .map(|time| time.and_utc())
}

/// The text of Python's `isoformat()` for a UTC time.
pub fn isoformat(time: DateTime<Utc>) -> String {
    let format = if time.timestamp_subsec_micros() == 0 {
        "%Y-%m-%dT%H:%M:%S+00:00"
    } else {
        "%Y-%m-%dT%H:%M:%S%.6f+00:00"
    };
    time.format(format).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_forms_round_trip() {
        let time = parse_iso("2026-12-23T10:15:47Z").unwrap();
        assert_eq!(encode(time, 3), "2026-12-23T10:15:47+00:00");
        assert_eq!(decode(&encode(time, 3), 3), Some(time));
        assert_eq!(decode(&encode(time, 4), 4), Some(time));
        assert_eq!(decode("2026-12-23T10:15:47Z", 4), Some(time));
        assert_eq!(encode(parse_iso("1970-01-01T00:00:00Z").unwrap(), 4), "APeRdw4AAAA=");
        assert_eq!(decode("//////////8=", 4), None);
    }
}
