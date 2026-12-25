//! The search answer: metadata and one-use handles, never a secret.

use super::{Broker, EntryRef};
use crate::entries::{
    self, ANDROID_APP_SCHEME, PASSKEY_PENDING, TOTP_PENDING, additional_place, additional_urls, allowed_apps,
    is_card, is_identity, is_secret_record, passwordless_method,
};
use crate::json::{self, Object, Value, json, refused};
use crate::text::casefold;
use crate::totp;
use crate::versions::active_entries;
use akdbx_kdbx::{Entry, NodeId, Vault};
use std::collections::HashMap;

const MAX_METADATA_BYTES: usize = 4 * 1024;
const MAX_SEARCH_RESPONSE: usize = 48 * 1024;
const MAX_MATCHES: usize = 20;
const MAX_QUERY: usize = 500;

/// Whether a text has the needle, which is in folded case.
fn has(text: &str, needle: &str) -> bool {
    if !text.is_ascii() {
        return casefold(text).contains(needle);
    }
    needle.is_empty()
        || text.as_bytes().windows(needle.len()).any(|part| part.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Finds the entries that a closer look is worth.
struct Filter<'a> {
    vault: &'a Vault,
    needle: &'a str,
    /// The groups that were seen, and whether the needle is in their paths.
    groups: HashMap<Option<NodeId>, bool>,
}

impl Filter<'_> {
    /// False only for an entry that has the needle in none of the texts of [`candidate`].
    fn accepts(&mut self, entry: Entry) -> bool {
        let doc = self.vault.doc();
        let text = |node, tag| doc.child(node, tag).and_then(|child| doc.text(child));
        let in_field = doc.children_named(entry.0, "String").any(|node| match text(node, "Key") {
            Some("Title" | "UserName" | "URL") => has(text(node, "Value").unwrap_or(""), self.needle),
            // The answer has these in another form.
            Some(key) => additional_place(key).is_some(),
            None => false,
        });
        in_field
            || *self.groups.entry(doc.parent(entry.0)).or_insert_with(|| {
                let mut path = entry.path(self.vault);
                path.pop();
                let path: Vec<String> = path.into_iter().flatten().collect();
                has(&path.join("/"), self.needle)
            })
    }
}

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
    if !needle.is_empty() && !texts.iter().any(|value| has(value, needle)) {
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
        let mut filter = Filter { vault: &open.vault, needle: &needle, groups: HashMap::new() };
        for entry in active_entries(&open.vault) {
            if !filter.accepts(entry) {
                continue;
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Bench;
    use akdbx_kdbx::NewEntry;

    #[test]
    fn the_filter_and_the_closer_look_find_the_same_entries() {
        let words = ["Köln", "STRASSE", "Straße", "ann", "K\u{212a}", "a/b", "İx", "", "web", "ǅ"];
        let bench = Bench::with(|vault| {
            let root = vault.root_group().unwrap();
            let mut group = root;
            for (index, word) in words.iter().enumerate() {
                let other = words[(index * 7 + 3) % words.len()];
                let url = format!("https://{index}.example/{other}");
                let new = NewEntry { title: word, username: other, url: Some(&url), ..Default::default() };
                let entry = vault.add_entry(group, new);
                match index % 4 {
                    0 => entry.set_field(vault, "KP2A_URL_1", "https://Extra.example:443/", None),
                    1 => entry.set_field(vault, "Other", "only here", None),
                    2 => _ = entry.remove_field(vault, "Title"),
                    _ => group = vault.add_group(if index == 3 { root } else { group }, word),
                }
            }
        });
        let open = bench.broker.vault().unwrap();
        let entries = active_entries(&open.vault);
        let mut needles: Vec<String> = words.iter().map(|word| casefold(word)).collect();
        needles.extend(
            ["extra.example", "443", "only here", "/", "example", "s", "ss", "0", "ann/"].map(str::to_owned),
        );
        let mut found = 0;
        for needle in &needles {
            let mut filter = Filter { vault: &open.vault, needle, groups: HashMap::new() };
            for entry in &entries {
                let shown = candidate(&open.vault, *entry, needle).is_some();
                found += usize::from(shown);
                assert!(filter.accepts(*entry) || !shown, "{needle} {:?}", entry.title(&open.vault));
            }
        }
        assert!(found > 40 && found < needles.len() * entries.len(), "{found}");
        for text in words.iter().chain(&["Ann", "xAnN", "GROSSE STRASSE"]) {
            for needle in &needles {
                assert_eq!(has(text, needle), casefold(text).contains(needle.as_str()), "{text} {needle}");
            }
        }
    }
}
