//! What an entry is and where its secrets may go: metadata, record kinds, exact origins and groups.

use crate::clock::Clock;
use crate::failure::{Failure, Outcome, refuse};
use crate::json::{Object, Value};
use crate::site_url::{self, Origin, canonical_origin, https_origin, is_ip, site_origin};
use crate::versions::{active_entries, is_archive_group};
use crate::{public_suffix, text};
use akdbx_kdbx::xml::valid_text;
use akdbx_kdbx::{Entry, Group, NewEntry, Vault, encode64};
use chrono::{DateTime, Timelike, Utc};
use indexmap::IndexMap;
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Named texts of a record or a private page, in their order.
pub type Fields = IndexMap<String, String>;

pub const METADATA: [&str; 4] = ["title", "username", "url", "group"];
pub const MAX_TITLE_BYTES: usize = 256;

pub const CARD: &str = "akdbx.card";
pub const IDENTITY: &str = "akdbx.identity";
pub const SECRET_RECORD: &str = "akdbx.secret-record";
pub const PROCESSOR_LIST: &str = "akdbx.approved-processors";
pub const SUBMISSION_KEY: &str = "akdbx.submission-key";

pub const SSO: &str = "akdbx.passwordless-sso";
pub const PASSWORDLESS: &str = "akdbx.passwordless";
pub const AUTH_METHOD: &str = "akdbx.auth-method";
pub const SSO_METHODS: [&str; 3] = ["google", "github", "apple"];
pub const PASSWORDLESS_METHODS: [&str; 2] = ["email_code", "passkey"];

/// akdbx's own trust records widen what may receive a secret, so an agent never moves, restores or edits them.
pub const TRUST_ENTRY_REFUSAL: &str = "this is akdbx's approved-processor list or submission key: only the \
                                       private approval page or KeePassXC changes it";

/// The names of the groups around an entry, from below the root.
pub fn group_name(vault: &Vault, entry: Entry) -> String {
    let mut path = entry.path(vault);
    path.pop();
    path.into_iter().flatten().collect::<Vec<_>>().join("/")
}

pub fn metadata(vault: &Vault, entry: Entry) -> Fields {
    let group = group_name(vault, entry);
    let text = |value: Option<&str>| value.unwrap_or("").to_owned();
    METADATA
        .into_iter()
        .map(str::to_owned)
        .zip([text(entry.title(vault)), text(entry.username(vault)), text(entry.url(vault)), group])
        .collect()
}

/// Read named texts from a request; `None` when a value is not a text.
pub fn fields(value: Option<&Value>) -> Option<Fields> {
    let object = value?.as_object()?;
    object.iter().map(|(key, value)| Some((key.clone(), value.as_str()?.to_owned()))).collect()
}

pub fn to_json(fields: &Fields) -> Value {
    Value::Object(fields.iter().map(|(key, value)| (key.clone(), value.as_str().into())).collect::<Object>())
}

/// Every active entry with exactly this metadata.
pub fn count_with(vault: &Vault, values: &Fields) -> usize {
    active_entries(vault).into_iter().filter(|entry| metadata(vault, *entry) == *values).count()
}

pub fn with_uuid(vault: &Vault, uuid: Uuid) -> Vec<Entry> {
    active_entries(vault).into_iter().filter(|entry| entry.uuid(vault) == Some(uuid)).collect()
}

/// The one active entry with this identifier, if it still has the metadata that the caller saw.
pub fn selected(vault: &Vault, uuid: Uuid, values: &Fields) -> Outcome<Entry> {
    match with_uuid(vault, uuid)[..] {
        [entry] if metadata(vault, entry) == *values => Ok(entry),
        _ => refuse("entry changed; search again"),
    }
}

// ----- record kinds -----

pub fn is_card(vault: &Vault, entry: Entry) -> bool {
    entry.has_field(vault, CARD)
}

pub fn is_identity(vault: &Vault, entry: Entry) -> bool {
    entry.has_field(vault, IDENTITY)
}

/// A record of a captured secret has no site password.
pub fn is_secret_record(vault: &Vault, entry: Entry) -> bool {
    entry.has_field(vault, SECRET_RECORD)
}

pub fn is_trust_entry(vault: &Vault, entry: Entry) -> bool {
    [PROCESSOR_LIST, SUBMISSION_KEY].iter().any(|marker| entry.field(vault, marker) == Some("v1"))
}

/// The sign-in method of an entry without a password. Any marker counts, also an empty or damaged one: it
/// must not allow a password delivery again. An unknown method is `unknown`.
pub fn passwordless_method(vault: &Vault, entry: Entry) -> Option<&'static str> {
    if ![SSO, PASSWORDLESS, AUTH_METHOD].iter().any(|marker| entry.has_field(vault, marker)) {
        return None;
    }
    let method = entry.field(vault, AUTH_METHOD);
    let known = SSO_METHODS.into_iter().chain(PASSWORDLESS_METHODS).find(|known| method == Some(known));
    Some(known.unwrap_or("unknown"))
}

/// The provider of an entry that was made for single sign-on, and only of such an entry.
pub fn sso_method(vault: &Vault, entry: Entry) -> Option<&'static str> {
    if entry.field(vault, SSO) != Some("v1") || entry.field(vault, PASSWORDLESS).is_some() {
        return None;
    }
    SSO_METHODS.into_iter().find(|known| entry.field(vault, AUTH_METHOD) == Some(known))
}

/// A captured authenticator that waits until the site accepted a code.
pub const TOTP_PENDING: &str = "akdbx.pending-otp";
/// A new passkey that waits until the site accepted it.
pub const PASSKEY_PENDING: &str = "akdbx.pending-passkey";

/// Whether the entry has a complete passkey in KeePassXC's form. StrongBox names the credential differently.
pub fn has_passkey(vault: &Vault, entry: Entry) -> bool {
    let set = |key: &str| entry.field(vault, key).is_some_and(|value| !value.is_empty());
    (set("KPEX_PASSKEY_GENERATED_USER_ID") || set("KPEX_PASSKEY_CREDENTIAL_ID"))
        && set("KPEX_PASSKEY_PRIVATE_KEY_PEM")
        && set("KPEX_PASSKEY_RELYING_PARTY")
}

/// The names of the captured secrets of an entry.
pub const CAPTURED_FIELDS: &str = "akdbx.captured-fields";

/// Whether a capture may write this custom field: not a standard, authenticator, URL or akdbx field.
pub fn is_capture_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !["title", "username", "password", "url", "notes", "otp"].contains(&lower.as_str())
        && !["akdbx", "kp2a_url", "totp"].iter().any(|prefix| lower.starts_with(prefix))
}

/// The captured fields that exist. A protected marker is never read.
pub fn captured_fields(vault: &Vault, entry: Entry) -> Vec<String> {
    if entry.is_protected(vault, CAPTURED_FIELDS) {
        return Vec::new();
    }
    let names = entry.field(vault, CAPTURED_FIELDS).unwrap_or("");
    let found: BTreeSet<&str> = names
        .split(',')
        .filter(|name| {
            is_capture_field(name) && entry.field(vault, name).is_some() && entry.is_protected(vault, name)
        })
        .collect();
    found.into_iter().map(str::to_owned).collect()
}

// ----- origins -----

pub const MAX_ADDITIONAL_URLS: usize = 32;
/// Keepass2Android's form of an app binding.
pub const ANDROID_APP_SCHEME: &str = "androidapp://";
/// The app's signing certificate, which that form lacks. A fill needs both fields.
pub const ANDROID_APP_SIGNER: &str = "akdbx.android-app-signer.";

/// The place of an additional URL field, `KP2A_URL` or `KP2A_URL_1` to `KP2A_URL_9999`.
pub(crate) fn additional_place(key: &str) -> Option<u32> {
    let rest = key.strip_prefix("KP2A_URL")?;
    if rest.is_empty() {
        return Some(0);
    }
    let number = rest.strip_prefix('_')?;
    let plain = (1..=4).contains(&number.len()) && number.bytes().all(|b| b.is_ascii_digit());
    if plain && !number.starts_with('0') { number.parse().ok() } else { None }
}

/// The additional URL fields of KeePassXC and Keepass2Android, in key order.
pub fn additional_fields(vault: &Vault, entry: Entry) -> Vec<(&str, &str)> {
    let doc = vault.doc();
    let text = |node, tag| doc.child(node, tag).and_then(|child| doc.text(child));
    let mut found: Vec<(u32, &str, &str)> = doc
        .children_named(entry.0, "String")
        .filter_map(|node| {
            let key = text(node, "Key")?;
            Some((additional_place(key)?, key, text(node, "Value").unwrap_or("")))
        })
        .collect();
    found.sort_by_key(|field| field.0);
    found.into_iter().map(|(_, key, value)| (key, value)).collect()
}

/// The first unused additional URL field.
pub fn free_additional_key(vault: &Vault, entry: Entry) -> String {
    let used = additional_fields(vault, entry);
    std::iter::once("KP2A_URL".to_owned())
        .chain((1..).map(|number| format!("KP2A_URL_{number}")))
        .find(|key| used.iter().all(|(other, _)| other != key))
        .expect("an endless list has a free key")
}

/// An exact HTTPS origin. Other programs read `*` as a wildcard, so it is no origin here.
pub fn exact_origin(url: &str) -> Option<Origin> {
    https_origin(url).ok().filter(|origin| !origin.host.contains('*'))
}

pub fn additional_origins(vault: &Vault, entry: Entry) -> Vec<Origin> {
    let mut origins = Vec::new();
    for (_, value) in additional_fields(vault, entry).into_iter().take(MAX_ADDITIONAL_URLS) {
        if let Some(origin) = exact_origin(value)
            && !origins.contains(&origin)
        {
            origins.push(origin);
        }
    }
    origins
}

pub fn additional_urls(vault: &Vault, entry: Entry) -> Vec<String> {
    additional_origins(vault, entry).iter().map(Origin::to_string).collect()
}

/// The exact HTTPS origins that may receive the credential: the main URL and the additional URLs.
pub fn allowed_origins(vault: &Vault, entry: Entry) -> Vec<Origin> {
    let mut origins = additional_origins(vault, entry);
    if let Some(main) = exact_origin(entry.url(vault).unwrap_or(""))
        && !origins.contains(&main)
    {
        origins.insert(0, main);
    }
    origins
}

pub fn is_android_package(value: &str) -> bool {
    let part = |part: &str| {
        part.starts_with(|c: char| c.is_ascii_alphabetic())
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    value.len() <= 255 && value.contains('.') && value.split('.').all(part)
}

pub fn is_android_signer(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// The apps, by package and signing certificate, that the user approved for this login; sorted.
pub fn allowed_apps(vault: &Vault, entry: Entry) -> Vec<(String, String)> {
    let mut apps = Vec::new();
    for (_, value) in additional_fields(vault, entry).into_iter().take(MAX_ADDITIONAL_URLS) {
        if let Some(package) = value.strip_prefix(ANDROID_APP_SCHEME)
            && is_android_package(package)
            && let Some(signer) = entry.field(vault, &format!("{ANDROID_APP_SIGNER}{package}"))
            && is_android_signer(signer)
        {
            apps.push((package.to_owned(), signer.to_owned()));
        }
    }
    apps.sort();
    apps.dedup();
    apps
}

const ORIGIN_NEEDED: &str = "additional URL must be an exact HTTPS origin such as https://login.example.com/";

/// An exact HTTPS origin from a request, with at most one `/` at the end.
pub fn requested_origin(value: Option<&Value>) -> Outcome<Origin> {
    let value = value.and_then(Value::as_str).filter(|value| value.chars().count() <= 512);
    let value = value.ok_or(Failure::from(ORIGIN_NEEDED))?;
    canonical_origin(value.strip_suffix('/').unwrap_or(value))
        .ok()
        .filter(|origin| !origin.host.contains('*'))
        .ok_or(Failure::from(ORIGIN_NEEDED))
}

/// Whether two hosts are on one site: the same registrable domain, with the private suffixes such as
/// `github.io`. An address, or a host that is itself a suffix, is only its own site.
pub fn same_site(main: &str, other: &str) -> bool {
    if main == other {
        return true;
    }
    if is_ip(main) {
        return false;
    }
    let site = public_suffix::registrable_domain(main);
    site.is_some() && public_suffix::registrable_domain(other) == site
}

/// A DNS name on a registrable domain: not an address and not a public suffix.
fn has_site(host: &str) -> bool {
    !is_ip(host) && !site_url::ends_in_number(host) && public_suffix::registrable_domain(host).is_some()
}

/// The approval page names the entry by its four texts, so they must select one entry.
pub fn check_unique(vault: &Vault, values: &Fields) -> Outcome<()> {
    if count_with(vault, values) != 1 {
        return refuse(
            "another entry has the same title, username, URL and group; make them different before a \
             cross-site request",
        );
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UrlChange {
    Add,
    /// Only the user can approve an origin on another site.
    AddCrossSite,
    Remove,
}

/// Apply the rules for the additional URLs of one entry. The result is the fields that hold the origin.
pub fn check_url_change(
    vault: &Vault,
    entry: Entry,
    origin: &Origin,
    change: UrlChange,
) -> Outcome<Vec<String>> {
    let adding = change != UrlChange::Remove;
    let cross_site = change == UrlChange::AddCrossSite;
    let url = entry.url(vault).unwrap_or("");
    let Some(main) = exact_origin(url) else {
        if cross_site && text::strip(url).is_empty() {
            // The user's approval gives an entry without a site its first one. That may be an address,
            // such as the page of a router.
            if !has_site(&origin.host) && !is_ip(&origin.host) {
                return refuse(
                    "the site must be an IP address or a DNS host on a registrable domain, not a public suffix",
                );
            }
            return Ok(Vec::new());
        }
        return refuse("entry needs an HTTPS site URL before additional URLs can be changed");
    };
    let all = additional_fields(vault, entry);
    let present: Vec<String> = all
        .iter()
        .filter(|(_, value)| exact_origin(value).as_ref() == Some(origin))
        .map(|(key, _)| (*key).to_owned())
        .collect();
    if !adding {
        return if present.is_empty() {
            refuse("additional URL not found on this entry")
        } else {
            Ok(present)
        };
    }
    if *origin == main || !present.is_empty() {
        return refuse("duplicate URL; origin already allowed for this entry");
    }
    match (same_site(&main.host, &origin.host), cross_site) {
        (true, true) => {
            return refuse("origin is on the same site as the saved URL; use add-url without --cross-site");
        }
        (false, false) => {
            return refuse(
                "additional URL must be on the same site as the saved URL; for another site use add-url \
                 --cross-site, which asks the user to approve",
            );
        }
        _ => {}
    }
    if cross_site && !has_site(&origin.host) {
        return refuse(
            "cross-site URL must have a DNS host on a registrable domain, not an IP address or a public suffix",
        );
    }
    if all.len() >= MAX_ADDITIONAL_URLS {
        return refuse("too many additional URLs on this entry");
    }
    Ok(present)
}

// ----- metadata of a new or selected entry -----

pub fn validate_metadata(values: &Fields, optional_url: bool) -> Outcome<()> {
    let expected = values.len() == METADATA.len() && METADATA.iter().all(|key| values.contains_key(*key));
    let safe = |value: &String| {
        value.len() <= 4096 && value.chars().all(|c| c >= ' ' && c != '\x7f') && valid_text(value)
    };
    if !expected || !values.values().all(safe) || values["username"].chars().any(text::is_control) {
        return refuse("invalid destination metadata");
    }
    if text::strip(&values["title"]).is_empty() || text::strip(&values["username"]).is_empty() {
        return refuse(if optional_url {
            "title and account are required"
        } else {
            "title, account and a site URL are required"
        });
    }
    if optional_url && values["url"].is_empty() {
        return Ok(());
    }
    site_origin(&values["url"])?;
    Ok(())
}

/// The stricter rules for a record without a password: an account without spaces, and one plain HTTPS URL.
pub fn validate_identity_metadata(values: Option<&Value>, kind: &str) -> Outcome<Fields> {
    let check = || -> Option<Fields> {
        let values = fields(values)?;
        if values.values().any(|value| value.chars().any(text::is_other)) {
            return None;
        }
        validate_metadata(&values, false).ok()?;
        if values["username"].chars().any(text::is_space) {
            return None;
        }
        plain_site_url(&values["url"]).then_some(values)
    };
    check().ok_or_else(|| {
        format!(
            "invalid {kind} metadata; require title, account, existing group and an ASCII HTTPS site URL \
             without query or fragment"
        )
        .into()
    })
}

fn plain_site_url(url: &str) -> bool {
    if !url.is_ascii() || url.contains(['\\', '?', '#']) || url.chars().any(text::is_space) {
        return false;
    }
    let bytes = url.as_bytes();
    let escaped = |place: usize| {
        bytes.get(place + 1..place + 3).is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    };
    if url.match_indices('%').any(|(place, _)| !escaped(place)) {
        return false;
    }
    let Ok(parts) = site_url::UrlParts::parse(url) else { return false };
    let Some(host) = parts.hostname().filter(|_| parts.scheme == "https") else { return false };
    let authority = if host.contains(':') { format!("[{host}]") } else { host.clone() };
    let port = parts.netloc.to_lowercase().strip_prefix(&authority).map(str::to_owned);
    let digits = |port: &str| {
        port.strip_prefix(':')
            .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
    };
    if !port.is_some_and(|port| port.is_empty() || digits(&port)) {
        return false;
    }
    if host.contains(':') {
        return is_ip(&host) && !host.contains('%');
    }
    let last = host.rsplit('.').next().unwrap_or("");
    let hex = last.strip_prefix("0x").is_some_and(|rest| {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if hex || !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
        // Programs read short, hexadecimal and octal addresses in different ways: take only the full form.
        return is_ip(&host);
    }
    host.len() <= 253 && host.split('.').all(is_dns_label)
}

/// A label of letters, digits and inner hyphens, at most 63 characters.
pub fn is_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    let outer = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    bytes.len() <= 63
        && outer(bytes.first())
        && outer(bytes.last())
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Whether the vault already has this account on this site. The comparison is broad: another title, path or
/// group does not make another account.
pub fn duplicate(vault: &Vault, values: &Fields) -> bool {
    let wanted = site_origin(&values["url"]).ok();
    active_entries(vault).into_iter().any(|entry| {
        let folded = |value: Option<&str>| text::casefold(value.unwrap_or(""));
        if folded(entry.username(vault)) != text::casefold(&values["username"]) {
            return false;
        }
        let url = entry.url(vault).unwrap_or("");
        if values["url"].is_empty() {
            // There is no site to compare: the same account under the same title, also without a site.
            return url.is_empty() && folded(entry.title(vault)) == text::casefold(&values["title"]);
        }
        wanted.is_some() && site_origin(url).ok() == wanted
    })
}

/// A new entry with checked metadata.
pub fn append_entry(
    vault: &mut Vault,
    group: Group,
    values: &Fields,
    password: &str,
    notes: Option<&str>,
) -> Entry {
    let text = |key: &str| values.get(key).map_or("", String::as_str);
    let fields = NewEntry {
        title: text("title"),
        username: text("username"),
        password,
        url: Some(text("url")),
        notes,
        otp: None,
    };
    vault.add_entry(group, fields)
}

// ----- groups -----

/// The names from below the root to a writable group. `None` for the archive, and for a group below one
/// without a name: its path would look like the path of another group.
pub fn group_path(vault: &Vault, group: Group) -> Option<String> {
    let mut parts = Vec::new();
    let mut current = Some(group);
    while let Some(group) = current {
        if is_archive_group(vault, group) {
            return None;
        }
        if !group.is_root(vault) {
            parts.push(group.name(vault).filter(|name| !name.is_empty())?);
        }
        current = group.parent(vault);
    }
    parts.reverse();
    Some(parts.join("/"))
}

/// The recycle bin of the vault, and whether the vault uses it.
pub fn recycle_bin(vault: &Vault) -> (Option<Group>, bool) {
    let enabled = vault.meta("RecycleBinEnabled").and_then(|node| vault.doc().text(node));
    let enabled = enabled.is_some_and(|text| text::casefold(text::strip(text)) == "true");
    match vault.recycle_bin().filter(|group| !group.is_root(vault)) {
        Some(group) => (Some(group), enabled),
        None => (None, false),
    }
}

fn same_group(vault: &Vault, left: Group, right: Group) -> bool {
    left.uuid(vault) == right.uuid(vault)
}

pub fn entry_inside(vault: &Vault, entry: Entry, group: Group) -> bool {
    entry.parent(vault).is_some_and(|parent| inside_or_same(vault, parent, group))
}

pub fn inside_or_same(vault: &Vault, group: Group, outer: Group) -> bool {
    let mut current = Some(group);
    while let Some(group) = current {
        if same_group(vault, group, outer) {
            return true;
        }
        current = group.parent(vault);
    }
    false
}

/// Whether a group is the recycle bin or in it.
pub fn recycled(vault: &Vault, group: Group, bin: Option<Group>) -> bool {
    bin.is_some_and(|bin| inside_or_same(vault, group, bin))
}

pub fn group_for(vault: &Vault, path: &str, exclude_recycle_bin: bool) -> Outcome<Group> {
    let found: Vec<Group> = vault
        .groups()
        .into_iter()
        .filter(|group| group_path(vault, *group).as_deref() == Some(path))
        .collect();
    let [group] = found[..] else { return refuse("destination group is missing or ambiguous") };
    if exclude_recycle_bin && recycled(vault, group, recycle_bin(vault).0) {
        return refuse("choose a destination outside the recycle bin");
    }
    Ok(group)
}

/// The group with this identifier, while it is a writable group outside the recycle bin.
pub fn group_by_uuid(vault: &Vault, uuid: Uuid) -> Outcome<Group> {
    let found: Vec<Group> =
        vault.groups().into_iter().filter(|group| group.uuid(vault) == Some(uuid)).collect();
    match found[..] {
        [group] if group_path(vault, group).is_some() && !recycled(vault, group, recycle_bin(vault).0) => {
            Ok(group)
        }
        _ => refuse("destination group is missing or in the recycle bin"),
    }
}

/// The paths that select one group, in the order of the vault. The empty path is the top level.
pub fn group_paths(vault: &Vault, exclude_recycle_bin: bool) -> Vec<String> {
    let paths: Vec<(String, Group)> =
        vault.groups().into_iter().filter_map(|group| Some((group_path(vault, group)?, group))).collect();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for (path, _) in &paths {
        *counts.entry(path).or_default() += 1;
    }
    let bin = if exclude_recycle_bin { recycle_bin(vault).0 } else { None };
    paths
        .iter()
        .filter(|(path, group)| counts[path.as_str()] == 1 && !recycled(vault, *group, bin))
        .map(|(path, _)| path.clone())
        .collect()
}

// ----- times -----

const MODIFIED: &str = "LastModificationTime";
const MOVED: &str = "LocationChanged";

pub fn modified(vault: &Vault, entry: Entry) -> Option<DateTime<Utc>> {
    entry.time(vault, MODIFIED)
}

pub fn set_modified(vault: &mut Vault, entry: Entry, at: DateTime<Utc>) {
    entry.set_time(vault, MODIFIED, at);
}

fn whole_second(time: DateTime<Utc>) -> DateTime<Utc> {
    time.with_nanosecond(0).unwrap_or(time)
}

pub fn location_changed(vault: &Vault, entry: Entry) -> Option<DateTime<Utc>> {
    entry.time(vault, MOVED).map(whole_second)
}

/// Record a move as KeePassXC does: the time, and in KDBX 4.1 the group before.
pub fn set_location(vault: &mut Vault, entry: Entry, previous: Uuid, at: DateTime<Utc>) {
    let stamp = vault.encode_time(at);
    let previous_group = (vault.version() >= (4, 1)).then(|| encode64(previous.as_bytes()));
    let doc = vault.doc_mut();
    let times = doc.child(entry.0, "Times").unwrap_or_else(|| doc.add(entry.0, "Times", None));
    let node = doc.child(times, MOVED).unwrap_or_else(|| doc.add(times, MOVED, None));
    doc.set_text(node, Some(&stamp));
    if let Some(group) = previous_group {
        const PREVIOUS: &str = "PreviousParentGroup";
        let node = doc.child(entry.0, PREVIOUS).unwrap_or_else(|| doc.add(entry.0, PREVIOUS, None));
        doc.set_text(node, Some(&group));
    }
}

/// The newest time in an entry and its history.
fn latest_version(vault: &Vault, entry: Entry) -> Outcome<DateTime<Utc>> {
    let mut latest = modified(vault, entry);
    for version in entry.history(vault) {
        latest = match (latest, modified(vault, version)) {
            (Some(left), Some(right)) => Some(left.max(right)),
            _ => None,
        };
    }
    latest.map(whole_second).ok_or("entry timestamps could not be verified; entry not saved".into())
}

fn now_second(clock: &Clock) -> Outcome<DateTime<Utc>> {
    let now = clock.now();
    // The years 1 to 9999, which the vault format can hold.
    if !(-62_135_596_800.0..253_402_300_800.0).contains(&now) {
        return refuse("invalid write clock; entry not saved");
    }
    DateTime::from_timestamp(now.floor() as i64, 0).ok_or("invalid write clock; entry not saved".into())
}

fn check_not_future(latest: DateTime<Utc>, now: DateTime<Utc>) -> Outcome<()> {
    if latest > now {
        return refuse("entry or history is future-dated; synchronize the clock before updating the entry");
    }
    Ok(())
}

/// Refuse an entry with a version from the future, without waiting. The result is its newest time.
pub fn check_write_clock(vault: &Vault, entry: Entry, clock: &Clock) -> Outcome<DateTime<Utc>> {
    let latest = latest_version(vault, entry)?;
    check_not_future(latest, now_second(clock)?)?;
    Ok(latest)
}

/// Check again that a time that was read before is not in the future.
pub fn check_time(latest: DateTime<Utc>, clock: &Clock) -> Outcome<()> {
    check_not_future(latest, now_second(clock)?)
}

/// The time for a new version. Merges compare whole seconds, so it must be a real second after every
/// earlier version: wait for one, and never write a time from the future.
pub fn next_version_time(
    vault: &Vault,
    entry: Entry,
    clock: &Clock,
    after: Option<DateTime<Utc>>,
) -> Outcome<DateTime<Utc>> {
    let latest = match after {
        Some(after) => after.max(latest_version(vault, entry)?),
        None => latest_version(vault, entry)?,
    };
    let deadline = Instant::now() + Duration::from_millis(1250);
    loop {
        let now = now_second(clock)?;
        check_not_future(latest, now)?;
        if latest < now {
            return Ok(now);
        }
        if Instant::now() >= deadline {
            return refuse("clock did not advance beyond the entry timestamp; retry the update later");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
