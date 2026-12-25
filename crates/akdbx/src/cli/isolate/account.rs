//! What the broker account itself answers during `akdbx isolate`.
//!
//! The administrator's command starts the installed program as the broker account with these words, so that the answers come from the rights
//! and the files of that account. They are no commands for users, and no parser shows them.

use super::Fault;
use crate::cli::output;
use crate::persistence::{SaveError, VaultStore};
use crate::relay::{RelayStore, saved_origin};
use std::ffi::{OsStr, OsString};
use std::path::Path;

/// The first word of each question.
pub const COMMAND: &str = "isolated-account";
/// Print the relay origin that the account saved, or an empty line.
pub const RELAY_ORIGIN: &str = "relay-origin";
/// Print why the account could not save the vault, or an empty line: VAULT CLIENT [KEYFILE], where CLIENT is the UID of
/// the desktop user, or on Windows the SID.
pub const LOCATION: &str = "location";

pub fn main(words: &[OsString]) -> i32 {
    let answer = match words {
        [question] if question == RELAY_ORIGIN => {
            Ok(RelayStore::of_account().and_then(|store| saved_origin(&store)).unwrap_or_default())
        }
        [question, vault, client, keyfile @ ..] if question == LOCATION && keyfile.len() < 2 => {
            location(vault.as_ref(), client, keyfile.first().map(Path::new))
        }
        _ => Err("usage: only akdbx isolate asks these questions".to_owned()),
    };
    match answer {
        Ok(text) => {
            output::say(&text);
            0
        }
        Err(problem) => {
            output::warn(&problem);
            1
        }
    }
}

#[cfg(unix)]
fn set_client(client: &OsStr) -> Result<(), String> {
    use crate::args::{Value, int};
    let uid = match int(client) {
        Ok(Value::Int(uid)) => u32::try_from(uid).ok(),
        _ => None,
    };
    let uid = uid.ok_or("ValueError: the client UID is no number")?;
    crate::runtime::set_client_uid(Some(uid)).map_err(|error| format!("ValueError: {error}"))
}

#[cfg(windows)]
fn set_client(client: &OsStr) -> Result<(), String> {
    let client = client.to_str().ok_or("ValueError: the client SID is no text")?;
    crate::runtime::set_client_sid(Some(client)).map_err(|error| format!("ValueError: {error}"))
}

fn location(vault: &Path, client: &OsStr, keyfile: Option<&Path>) -> Result<String, String> {
    set_client(client)?;
    let problem = |error: SaveError| match error {
        SaveError::Io(error) => Fault::from(error).named(),
        SaveError::Refused(message) => format!("SaveError: {message}"),
        SaveError::Format(error) => format!("ValueError: {error}"),
    };
    let store = VaultStore::new(vault).map_err(problem)?;
    let answer = store.check_location().map_err(problem)?;
    if let Some(keyfile) = keyfile {
        store.check_keyfile_location(keyfile).map_err(problem)?;
    }
    Ok(answer.unwrap_or_default().into_owned())
}
