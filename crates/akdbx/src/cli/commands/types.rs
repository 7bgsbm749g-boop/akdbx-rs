//! Values of options that need a check of their own.

use super::*;
use crate::writes::PAGE_MINUTES_MAX;
use crate::{text, vault_lock};
use std::ffi::OsStr;

const IDENTITY_FIELDS: [&str; 15] = [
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
    "bday",
];

fn utf8(value: &OsStr) -> Result<&str, Refusal> {
    value.to_str().ok_or(Refusal::Type)
}

/// A whole number of minutes for a private page.
pub fn minutes(value: &OsStr) -> Result<Value, Refusal> {
    let value = utf8(value)?;
    let digits = (1..=3).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit());
    match value.parse::<u64>() {
        Ok(minutes) if digits && (1..=PAGE_MINUTES_MAX).contains(&minutes) => Ok(Value::Int(minutes as i64)),
        _ => Err(Refusal::Text(format!("use a whole number of minutes from 1 to {PAGE_MINUTES_MAX}"))),
    }
}

pub fn timeout_seconds(value: &OsStr) -> Result<Value, Refusal> {
    let Value::Int(seconds) = int(value)? else { return Err(Refusal::Type) };
    vault_lock::timeout_seconds(seconds).map(|_| Value::Int(seconds)).map_err(|_| Refusal::Type)
}

/// The name of an SMS source.
pub fn source_name(value: &OsStr) -> Result<Value, Refusal> {
    let name = utf8(value)?;
    let letter = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    if name.len() <= 32 && name.starts_with(letter) && name.chars().all(|c| letter(c) || c == '-') {
        return Ok(Value::Text(name.to_owned()));
    }
    Err(Refusal::Text("use 1-32 lowercase letters, digits or hyphens".to_owned()))
}

/// Comma-separated identity fields, each once.
pub fn identity_fields(value: &OsStr) -> Result<Value, Refusal> {
    let fields: Vec<&str> = utf8(value)?.split(',').map(text::strip).collect();
    let once = |(index, field): (usize, &&str)| !fields[..index].contains(field);
    if fields.iter().all(|field| IDENTITY_FIELDS.contains(field)) && fields.iter().enumerate().all(once) {
        return Ok(Value::List(fields.into_iter().map(|field| Value::Text(field.to_owned())).collect()));
    }
    Err(Refusal::Text(format!("use comma-separated fields from: {}", IDENTITY_FIELDS.join(", "))))
}

/// The broker's socket or pipe. On Unix it is one absolute path with `~` expanded, because the commands that
/// setup writes run from another folder.
pub fn socket(value: &OsStr) -> Result<Value, Refusal> {
    if cfg!(windows) {
        // The name of a pipe stays as it is.
        return Ok(Value::Path(value.into()));
    }
    Ok(Value::Path(paths::absolute(&paths::expand_user(&paths::clean(value)))))
}
