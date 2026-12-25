//! The search answer: metadata and one-use handles, never a secret.

use super::{Broker, EntryRef};
use crate::entries::{
    self, ANDROID_APP_SCHEME, PASSKEY_PENDING, TOTP_PENDING, additional_urls, allowed_apps, is_card,
    is_identity, is_secret_record, passwordless_method,
};
use crate::json::{self, Object, Value, json, refused};
use crate::text::casefold;
use crate::totp;
use crate::versions::active_entries;
use akdbx_kdbx::{Entry, Vault};

const MAX_METADATA_BYTES: usize = 4 * 1024;
const MAX_SEARCH_RESPONSE: usize = 48 * 1024;
const MAX_MATCHES: usize = 20;
const MAX_QUERY: usize = 500;

/// What a search shows of an entry. `None` when the entry does not match, or cannot be shown.
fn candidate(vault: &Vault, entry: Entry, needle: &str) -> Option<Result<Value, ()>> {
    if is_card(vault, entry) || is_identity(vault, entry) {
        return None;
    }
    let mut group = entry.path(vault).into_iter().collect::<Option<Vec<String>>>()?;
    group.pop();
    let group = group.join("/");
    let title = entry.title(vault).unwrap_or("");
    let username = entry.username(vault).unwrap_or("");
    let url = entry.url(vault).unwrap_or("");
    let extra = additional_urls(vault, entry);
    // An app approval is no web address, so it has its own list.
    let apps: Vec<(String, String)> = allowed_apps(vault, entry)
        .into_iter()
        .map(|(package, signer)| (format!("{ANDROID_APP_SCHEME}{package}"), signer))
        .collect();
    let mut texts = vec![title, username, url, &group];
    texts.extend(extra.iter().map(String::as_str));
    texts.extend(apps.iter().map(|(origin, _)| origin.as_str()));
    if !needle.is_empty() && !texts.iter().any(|value| casefold(value).contains(needle)) {
        return None;
    }
    if texts.iter().any(|value| value.len() > MAX_METADATA_BYTES) {
        return Some(Err(()));
    }
    let mut found = json!({"handle": "0".repeat(64), "title": title, "username": username, "url": url,
                           "group": group});
    if !extra.is_empty() {
        found["additional_urls"] = json!(extra);
    }
    if !apps.is_empty() {
        found["android_app_approvals"] =
            apps.iter().map(|(origin, signer)| json!({"origin": origin, "signer_sha256": signer})).collect();
    }
    if let Some(method) = passwordless_method(vault, entry) {
        found["passwordless"] = json!(true);
        found["auth_method"] = json!(method);
    }
    let marks = [
        ("totp_configured", totp::configured(vault, entry)),
        ("totp_pending", entry.has_field(vault, TOTP_PENDING)),
        ("passkey_configured", entries::has_passkey(vault, entry)),
        ("passkey_pending", entry.has_field(vault, PASSKEY_PENDING)),
        ("secret_record", is_secret_record(vault, entry)),
    ];
    for (key, _) in marks.into_iter().filter(|(_, set)| *set) {
        found[key] = json!(true);
    }
    let captured = entries::captured_fields(vault, entry);
    if !captured.is_empty() {
        found["captured_fields"] = json!(captured);
    }
    Some(Ok(found))
}

impl Broker {
    pub(super) fn search(&self, request: &Object) -> Value {
        let query = request.get("query").map_or(Some(""), Value::as_str);
        let Some(query) = query.filter(|query| query.chars().count() <= MAX_QUERY) else {
            return refused("invalid query");
        };
        let needle = casefold(query);
        let Some(open) = self.vault() else { return refused("search failed") };
        let mut matches: Vec<(Value, Entry)> = Vec::new();
        let mut size = json::compact(&json!({"ok": true, "entries": []})).len();
        for entry in active_entries(&open.vault) {
            let found = match candidate(&open.vault, entry, &needle) {
                None => continue,
                Some(Ok(found)) => found,
                Some(Err(())) => return refused("search failed"),
            };
            size += json::compact(&found).len() + usize::from(!matches.is_empty());
            if size > MAX_SEARCH_RESPONSE {
                return refused("search failed");
            }
            matches.push((found, entry));
            if matches.len() == MAX_MATCHES {
                break;
            }
        }
        let (mut entries, found): (Vec<Value>, Vec<Entry>) = matches.into_iter().unzip();
        let handles = found.into_iter().map(|entry| EntryRef { open: open.clone(), entry }).collect();
        for (entry, handle) in entries.iter_mut().zip(self.new_handles(handles)) {
            entry["handle"] = handle.into();
        }
        json!({"ok": true, "entries": entries})
    }
}
