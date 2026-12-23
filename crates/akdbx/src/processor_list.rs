//! The user's own card processor list in the vault, and signed submissions to the built-in list.
//!
//! A card frame on another site may take card fields when its exact HTTPS origin is on the built-in list or on
//! this vault list. The vault list is one dedicated entry: its Notes hold one origin per line, so the user can
//! read and delete them in KeePassXC, and it syncs and stays encrypted with the vault. Only the user's approval
//! on a private page, with the vault passkey or master password, adds a line, so an agent can never approve its
//! own request. One approval is for the processor's whole site: see [`approved_covers`].
//!
//! A trusted user can also send an origin to the built-in list. The submission is signed with a dedicated key
//! in the vault. The broker uses that key only inside an approval: it is not a KeeAgent key, so the SSH agent
//! never offers it, and no other command reads it. The signature is an OpenSSH signature over a fixed text
//! that names only the action, the origin and the time. The repository's submitters file (OpenSSH allowed
//! signers) lists the trusted keys.

use crate::entries::{Fields, PROCESSOR_LIST, SUBMISSION_KEY, append_entry};
use crate::failure::{Failure, Outcome, refuse};
use crate::json::{Object, Value, json};
use crate::processor_records::{self, NAMESPACE};
pub use crate::processor_records::{
    Action, PROCESSOR_ORIGINS, approved_covers, https_origin, is_built_in, processor_origin, site_of,
};
use crate::ssh_keys::wire::{put, strings};
use crate::ssh_keys::{KeyType, PrivateKey, generate_key, read_plain_key};
use crate::text;
use crate::versions::live_entries;
use crate::writes::time_text;
use akdbx_kdbx::{Entry, Vault, encode64};
use sha2::{Digest, Sha512};
use std::collections::HashSet;

pub const LIST_TITLE: &str = "akdbx: approved payment processors";
/// The header line of older lists; an approval replaces it with the second line of [`LIST_HEADER`].
const OLD_HEADER_LINE: &str = "One address per line. Delete a line to withdraw an approval.";
pub const LIST_HEADER: &str = "Payment processor addresses that akdbx may fill card fields into, on any shop.\n\
     One address per line; each covers its company's whole site (an address with a port covers only itself). To \
     withdraw a site, delete every line of that site.";
pub const KEY_TITLE: &str = "akdbx: card processor submission key";
pub const KEY_PRIVATE: &str = "akdbx.submission-key.private";
pub const KEY_PUBLIC: &str = "akdbx.submission-key.public";
const KEY_NOTES: &str = "Signs submissions to akdbx's built-in card processor list. akdbx uses it only after you \
     approve on a private page with the vault passkey or master password. It is not an SSH key for logins.";
pub const MAX_VAULT_ORIGINS: usize = 256;
pub const SUBMITTERS_FILE: &str = "card_processor_submitters";
/// The submitters that this release trusts.
pub const SUBMITTERS: &str = include_str!("../assets/card_processor_submitters");
pub const APPROVAL_PROTOCOL: i64 = 1;
pub const SUBMISSION_PROTOCOL: i64 = 1;

pub fn capabilities() -> Value {
    json!({"card_processor_approval_protocol": APPROVAL_PROTOCOL,
           "card_processor_approval": "private-page-master-password-v1",
           "card_processor_submission_protocol": SUBMISSION_PROTOCOL})
}

fn marked(vault: &Vault, marker: &str) -> Vec<Entry> {
    live_entries(vault).into_iter().filter(|entry| entry.field(vault, marker) == Some("v1")).collect()
}

/// The lines of a text. Every Unicode line end counts, and a last line end starts no new line.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    let ends = ['\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}'];
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let (line, after) = match rest.find(ends) {
            None => (rest, ""),
            Some(place) => {
                let (line, after) = rest.split_at(place);
                let end = after.chars().next().map_or(0, char::len_utf8);
                (line, after.strip_prefix("\r\n").unwrap_or(&after[end..]))
            }
        };
        rest = after;
        Some(line)
    })
}

// ----- the vault list -----

/// Every live list entry, oldest first. Two can exist when two brokers approved before a sync.
pub fn list_entries(vault: &Vault) -> Vec<Entry> {
    let mut found = marked(vault, PROCESSOR_LIST);
    found.sort_by_cached_key(|entry| {
        let created = entry.time(vault, "CreationTime").unwrap_or_default();
        (created, entry.uuid(vault))
    });
    found
}

/// The list entry that new approvals extend: the oldest one.
pub fn list_entry(vault: &Vault) -> Option<Entry> {
    list_entries(vault).first().copied()
}

/// The origins in a list entry's Notes: the first word of each line, when it is an exact origin.
pub fn parse_notes(notes: &str) -> Vec<String> {
    let mut origins: Vec<String> = Vec::new();
    for line in lines(notes).take(4 * MAX_VAULT_ORIGINS) {
        let origin = text::words(line).next().and_then(processor_origin);
        if let Some(origin) = origin
            && origins.len() < MAX_VAULT_ORIGINS
            && !origins.iter().any(|known| known == origin)
        {
            origins.push(origin.to_owned());
        }
    }
    origins
}

/// The user's approved processor origins, from every list entry. Every line was approved on the private page
/// or written by the user in KeePassXC, so two entries after a sync both count.
pub fn vault_origins(vault: &Vault) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for entry in list_entries(vault) {
        for origin in parse_notes(entry.notes(vault).unwrap_or("")) {
            if !found.contains(&origin) {
                found.push(origin);
            }
        }
    }
    found
}

pub fn add_line(origin: &str, shop: &str, when: &str) -> String {
    format!("{origin}  (approved {}, first seen on {shop})", text::truncate(when, 10))
}

fn own_entry(vault: &mut Vault, title: &str, notes: &str) -> Outcome<Entry> {
    let root = vault.root_group().ok_or(Failure::Other)?;
    let values = Fields::from_iter([("title".to_owned(), title.to_owned())]);
    Ok(append_entry(vault, root, &values, "", Some(notes)))
}

/// Add one origin line to the vault list, and create the list entry when there is none.
pub fn append_origin(vault: &mut Vault, origin: &str, shop: &str, when: &str) -> Outcome<Entry> {
    if vault_origins(vault).iter().any(|known| known == origin) {
        return refuse("this processor is already on your approved list");
    }
    let entry = match list_entry(vault) {
        None => {
            let entry = own_entry(vault, LIST_TITLE, LIST_HEADER)?;
            entry.set_field(vault, PROCESSOR_LIST, "v1", Some(false));
            entry
        }
        Some(entry) if parse_notes(entry.notes(vault).unwrap_or("")).len() >= MAX_VAULT_ORIGINS => {
            return refuse("your approved processor list is full");
        }
        Some(entry) => {
            entry.save_history(vault);
            entry
        }
    };
    // Only the old header line changes; every other line stays as the user left it.
    let header = LIST_HEADER.split('\n').nth(1).unwrap_or("");
    let notes = entry.notes(vault).unwrap_or("").trim_end_matches('\n').split('\n');
    let mut notes =
        notes.map(|line| if line == OLD_HEADER_LINE { header } else { line }).collect::<Vec<_>>().join("\n");
    if !notes.is_empty() {
        notes.push('\n');
    }
    notes.push_str(&add_line(origin, shop, when));
    entry.set_field(vault, "Notes", &notes, None);
    Ok(entry)
}

// ----- the submission key -----

pub fn key_entry(vault: &Vault) -> Outcome<Option<Entry>> {
    match marked(vault, SUBMISSION_KEY)[..] {
        [] => Ok(None),
        [entry] => Ok(Some(entry)),
        _ => refuse(format!("the vault has two \"{KEY_TITLE}\" entries; keep one in KeePassXC")),
    }
}

fn private_key(vault: &Vault, entry: Entry) -> Outcome<PrivateKey> {
    match read_plain_key(entry.field(vault, KEY_PRIVATE).unwrap_or("").as_bytes()) {
        None => refuse("the submission key in the vault cannot be read"),
        Some(Some(key @ PrivateKey::Ed25519(_))) => Ok(key),
        Some(_) => refuse("the submission key in the vault is not an Ed25519 key"),
    }
}

/// The OpenSSH public key of the vault's submission key.
pub fn public_line(vault: &Vault) -> Outcome<Option<String>> {
    key_entry(vault)?.map(|entry| Ok(private_key(vault, entry)?.public_line())).transpose()
}

/// The type and the Base64 text of each key that a submitters file allows for the namespace.
pub fn trusted_keys(submitters: &str) -> HashSet<(&str, &str)> {
    let mut keys = HashSet::new();
    for line in lines(submitters).map(text::strip).filter(|line| !line.is_empty() && !line.starts_with('#')) {
        // The principal, then options or the key. An option of this file holds no blanks.
        let mut words = text::words(line).skip(1).peekable();
        let is_key = |word: &str| ["ssh-", "ecdsa-", "sk-"].iter().any(|start| word.starts_with(start));
        if let Some(options) = words.next_if(|word| !is_key(word))
            && namespaces(options).is_some_and(|names| !names.split(',').any(|name| name == NAMESPACE))
        {
            continue;
        }
        if let (Some(kind), Some(key)) = (words.next(), words.next()) {
            keys.insert((kind, key));
        }
    }
    keys
}

/// The namespaces that the options of a submitter name.
fn namespaces(options: &str) -> Option<&str> {
    const START: &str = "namespaces=\"";
    options
        .match_indices(START)
        .filter(|(place, _)| *place == 0 || options.as_bytes()[place - 1] == b',')
        .find_map(|(place, _)| Some(options[place + START.len()..].split_once('"')?.0))
}

/// Whether the vault holds a submission key that the submitters file trusts.
pub fn is_trusted(vault: &Vault, submitters: &str) -> bool {
    let Ok(Some(line)) = public_line(vault) else { return false };
    line.split_once(' ').is_some_and(|key| trusted_keys(submitters).contains(&key))
}

/// Make the entry with the submission key.
pub fn create_key(vault: &mut Vault) -> Outcome<()> {
    if key_entry(vault)?.is_some() {
        return refuse("the vault already has a submission key");
    }
    let (key, file) = generate_key(KeyType::Ed25519).ok_or(Failure::Other)?;
    let entry = own_entry(vault, KEY_TITLE, KEY_NOTES)?;
    entry.set_field(vault, SUBMISSION_KEY, "v1", Some(false));
    entry.set_field(vault, KEY_PRIVATE, &file, Some(true));
    let public = format!("{} akdbx card processor submission key", key.public_line());
    entry.set_field(vault, KEY_PUBLIC, &public, Some(false));
    Ok(())
}

// ----- signatures -----

/// An armored OpenSSH signature of `data` in the namespace of the list, with SHA-512.
pub fn sshsig(key: &PrivateKey, data: &[u8]) -> Option<String> {
    const MAGIC: &[u8] = b"SSHSIG";
    let namespace = NAMESPACE.as_bytes();
    let mut signed = MAGIC.to_vec();
    signed.extend(strings(&[namespace, b"", b"sha512", &Sha512::digest(data)]));
    let mut blob = MAGIC.to_vec();
    blob.extend_from_slice(&1u32.to_be_bytes());
    blob.extend(strings(&[&key.blob(), namespace, b"", b"sha512"]));
    put(&mut blob, &key.sign(&signed, 0)?);
    let mut armored = "-----BEGIN SSH SIGNATURE-----\n".to_owned();
    for (place, c) in encode64(&blob).chars().enumerate() {
        if place > 0 && place % 70 == 0 {
            armored.push('\n');
        }
        armored.push(c);
    }
    armored.push_str("\n-----END SSH SIGNATURE-----");
    Some(armored)
}

/// A signed submission record. Call it only after the user's approval.
pub fn sign_submission(vault: &Vault, action: Action, origin: &str, timestamp: f64) -> Outcome<Value> {
    let entry = key_entry(vault)?.ok_or(Failure::from("the vault has no submission key"))?;
    let when = time_text(timestamp);
    let key = private_key(vault, entry)?;
    let message =
        processor_records::message(action, origin, &when).map_err(|error| Failure::from(error.0))?;
    let signature = sshsig(&key, &message).ok_or(Failure::Other)?;
    let mut submission = Object::from_iter([("action".to_owned(), json!(action.name()))]);
    submission.extend(processor_records::record(action, origin, &when, &signature));
    Ok(Value::Object(submission))
}

/// Refuse a submission that cannot pass the repository's checks.
pub fn submission_action(
    vault: &Vault,
    submitters: &str,
    origin: Option<&str>,
    remove: bool,
) -> Outcome<Action> {
    let Some(origin) = origin.and_then(processor_origin) else {
        return refuse(
            "processor must be an exact HTTPS origin on a registrable domain, such as https://pay.example.com",
        );
    };
    if !is_trusted(vault, submitters) {
        return refuse(
            "this vault has no trusted submission key; a trusted user's key must be in akdbx's \
             card_processor_submitters file",
        );
    }
    if remove {
        // The repository's list decides: an addition that was merged after this release can be withdrawn
        // before it ships.
        return Ok(Action::Remove);
    }
    if is_built_in(origin) {
        return refuse("this processor is already on the built-in list");
    }
    // The built-in list stays exact; any origin that the user's list covers may be sent.
    if !approved_covers(origin, &vault_origins(vault)) {
        return refuse("send only a processor that is on your approved list in the vault");
    }
    Ok(Action::Add)
}

#[cfg(test)]
mod tests;
