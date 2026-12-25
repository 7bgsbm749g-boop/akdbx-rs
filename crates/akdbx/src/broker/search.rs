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
use memchr::memmem::Finder;
use std::collections::HashMap;

const MAX_METADATA_BYTES: usize = 4 * 1024;
const MAX_SEARCH_RESPONSE: usize = 48 * 1024;
const MAX_MATCHES: usize = 20;
const MAX_QUERY: usize = 500;

/// A searched text in folded case.
struct Needle<'a>(Finder<'a>);

impl<'a> Needle<'a> {
    fn new(folded: &'a str) -> Self {
        Needle(Finder::new(folded))
    }

    fn is_empty(&self) -> bool {
        self.0.needle().is_empty()
    }

    fn is_in(&self, text: &str) -> bool {
        // Most texts are short and need no memory of their own.
        let mut buffer = [0; 256];
        match buffer.get_mut(..text.len()) {
            Some(folded) if text.is_ascii() => {
                folded.copy_from_slice(text.as_bytes());
                folded.make_ascii_lowercase();
                self.0.find(folded).is_some()
            }
            _ => self.0.find(casefold(text).as_bytes()).is_some(),
        }
    }
}

/// Finds the entries that a closer look is worth.
struct Filter<'a> {
    vault: &'a Vault,
    needle: &'a Needle<'a>,
    /// The groups that were seen, and whether the needle is in their paths.
    groups: HashMap<Option<NodeId>, bool>,
}

impl Filter<'_> {
    /// False only for an entry that has the needle in none of the texts of [`candidate`].
    fn accepts(&mut self, entry: Entry) -> bool {
        let doc = self.vault.doc();
        let text = |node, tag| doc.child(node, tag).and_then(|child| doc.text(child));
        let in_field = doc.children_named(entry.0, "String").any(|node| match text(node, "Key") {
            Some("Title" | "UserName" | "URL") => self.needle.is_in(text(node, "Value").unwrap_or("")),
            // The answer has these in another form.
            Some(key) => additional_place(key).is_some(),
            None => false,
        });
        in_field
            || *self.groups.entry(doc.parent(entry.0)).or_insert_with(|| {
                let mut path = entry.path(self.vault);
                path.pop();
                let path: Vec<String> = path.into_iter().flatten().collect();
                self.needle.is_in(&path.join("/"))
            })
    }
}

/// What a search shows of an entry. `None` when the entry does not match, or cannot be shown.
fn candidate(vault: &Vault, entry: Entry, needle: &Needle) -> Option<Result<Value, ()>> {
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
    if !needle.is_empty() && !texts.iter().any(|value| needle.is_in(value)) {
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
        let folded = casefold(query);
        let needle = Needle::new(&folded);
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
            // Each of these texts is in one place only.
            let outer = vault.add_group(root, "Outer");
            let inner = vault.add_group(outer, "Inner");
            for group in [root, outer, inner] {
                let new = NewEntry { title: "only-title", username: "only-user", ..Default::default() };
                vault.add_entry(group, NewEntry { url: Some("ftp:only-url"), ..new });
            }
        });
        let open = bench.broker.vault().unwrap();
        let entries = active_entries(&open.vault);
        let mut needles: Vec<String> = words.iter().map(|word| casefold(word)).collect();
        let others = ["extra.example", "443", "only here", "/", "example", "s", "ss", "0", "ann/"];
        needles.extend(others.map(str::to_owned));
        let single = [("only-title", 3), ("only-user", 3), ("only-url", 3), ("outer", 2), ("outer/inner", 1)];
        needles.extend(single.map(|(needle, _)| needle.to_owned()));
        let mut found = HashMap::new();
        for text in &needles {
            let needle = &Needle::new(text);
            let mut filter = Filter { vault: &open.vault, needle, groups: HashMap::new() };
            for entry in &entries {
                let shown = candidate(&open.vault, *entry, needle).is_some();
                *found.entry(text.as_str()).or_insert(0) += usize::from(shown);
                assert!(filter.accepts(*entry) || !shown, "{text} {:?}", entry.title(&open.vault));
            }
        }
        for (needle, count) in single {
            assert_eq!(found[needle], count, "{needle}");
        }
        let long = format!("{}Köln", "x".repeat(300));
        let texts =
            ["Ann", "xAnN", "GROSSE STRASSE", &"x".repeat(400), &long, &format!("{}ANN", "x".repeat(253))];
        for text in words.iter().chain(&texts) {
            for needle in &needles {
                let expected = casefold(text).contains(needle.as_str());
                assert_eq!(Needle::new(needle).is_in(text), expected, "{text} {needle}");
            }
        }
    }

    #[test]
    fn each_handle_belongs_to_the_entry_beside_it_and_the_oldest_go_first() {
        let bench = Bench::with(|vault| {
            let root = vault.root_group().unwrap();
            for index in 0..MAX_MATCHES {
                let title = format!("Numbered {index}");
                vault.add_entry(root, NewEntry { title: &title, username: "user", ..Default::default() });
            }
        });
        let search = || {
            let answer = bench.ask(json!({"action": "search", "query": "numbered"}));
            let entries = answer["entries"].as_array().unwrap().clone();
            assert_eq!(entries.len(), MAX_MATCHES, "{answer}");
            entries
        };
        let title = |found: &Value| {
            let entry = bench.broker.peek(Some(&found["handle"]))?;
            Some(entry.entry.title(entry.vault()).unwrap().to_owned())
        };
        let first = search();
        for found in &first {
            assert_eq!(title(found).as_deref(), found["title"].as_str());
        }
        // The last search that has room for all handles, then one more.
        let room = super::super::MAX_OUTSTANDING_HANDLES;
        for _ in 1..room / MAX_MATCHES {
            search();
        }
        assert!(first.iter().all(|found| title(found).is_some()));
        let last = search();
        let gone = MAX_MATCHES - room % MAX_MATCHES;
        assert!(first[..gone].iter().all(|found| title(found).is_none()));
        assert!(first[gone..].iter().chain(&last).all(|found| title(found).is_some()));
    }
}
