//! Identities: names, addresses, phone numbers and birth dates, their search, and the fill of one field.
//!
//! The values enter only through the private page (`writes/identity.rs`) and leave only into a pinned field. An
//! answer names an identity by its title and group.

mod phone;
#[cfg(test)]
mod tests;

pub use phone::{international_number, last_digits, national_number};

use crate::broker::{Broker, EntryRef};
use crate::cards::{Delivery, Route, failure, start_deadline};
use crate::entries::{self, Fields, IDENTITY, group_for, group_name, is_identity};
use crate::failure::{Failure, Outcome, refuse};
use crate::json::{self, Object, Value, json, refused};
use crate::protocol::MAX_MESSAGE;
use crate::text::{self, casefold};
use crate::versions::active_entries;
use crate::writes::{Kind, has_keys, is_protocol};
use akdbx_kdbx::{Entry, Vault};
use chrono::{Datelike, Local, NaiveDate};
use indexmap::IndexMap;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Every field that a page can save, with its label. The birth date comes last, because a page shows it only
/// when the request names it.
pub const SAVE_FIELDS: [(&str, &str); 15] = [
    ("name", "Full name"),
    ("given-name", "Given name"),
    ("additional-name", "Additional name"),
    ("family-name", "Family name"),
    ("address-line1", "Address line 1"),
    ("address-line2", "Address line 2"),
    ("address-line3", "Address line 3"),
    ("address-level2", "City or locality"),
    ("address-level1", "State, province or region"),
    ("postal-code", "Postcode"),
    ("country", "Two-letter country code (for example DE)"),
    ("country-name", "Country name"),
    ("tel", "Phone number"),
    ("email", "Email address"),
    ("bday", "Date of birth"),
];
/// The fields of a page when the request names none.
pub const FIELDS: &[(&str, &str)] = SAVE_FIELDS.split_at(14).0;
pub const BDAY_FIELDS: [&str; 4] = ["bday", "bday-day", "bday-month", "bday-year"];
/// The details that a web page can take. `tel-national` needs a pin that can check that token.
pub const WEB_FILL_FIELDS: [&str; 20] = [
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
    "street-address",
    "tel-national",
    "bday",
    "bday-day",
    "bday-month",
    "bday-year",
];
pub const ANDROID_FILL_FIELDS: &[&str] = WEB_FILL_FIELDS.split_at(16).0;
/// The details that every route can fill, also one from a popup.
pub const FILL_FIELDS: &[&str] = WEB_FILL_FIELDS.split_at(15).0;

/// The longest field, in characters.
pub const FIELD_LIMIT: usize = 256;
/// The requests of this component.
pub const COMMANDS: [&str; 5] =
    ["create-identity", "update-identity", "search-identities", "pin-identity-target", "fill-identity"];
pub const REFUSED: &str = "identity operation refused; check label, group and vault readiness";
pub const FAILED: &str = "identity operation failed";

/// `fields` of `create-identity`: the page shows and accepts only these.
pub const FIELDS_PROTOCOL: i64 = 1;
/// `update-identity` adds or changes chosen fields of one selected identity.
pub const UPDATE_PROTOCOL: i64 = 1;
/// `field_purpose` and `allow_autocomplete_off` of a pin: the agent checked the purpose of a field without a
/// matching autocomplete token.
pub const FIELD_PURPOSE_PROTOCOL: i64 = 1;
pub const TEL_NATIONAL_PROTOCOL: i64 = 1;
pub const BDAY_PROTOCOL: i64 = 1;
/// `phone_digit` and `of_last` of a pin: one box of a challenge for the last digits of the saved number.
pub const PHONE_DIGIT_PROTOCOL: i64 = 1;
/// The lowest and the highest `of_last`, which is the number of boxes.
pub const PHONE_DIGIT_BOXES: (u64, u64) = (2, 8);
/// The forms of a phone number that a fill can ask for.
pub const TEL_FORMATS: [&str; 2] = ["national", "international"];

const MAX_LABEL: usize = 4096;
const MAX_QUERY: usize = 500;
const MAX_MATCHES: usize = 20;

/// Fields by name, in the order of the page.
pub type Values = IndexMap<String, Zeroizing<String>>;

pub fn capabilities() -> Value {
    json!({
        "identity_fields_protocol": FIELDS_PROTOCOL,
        "identity_update_protocol": UPDATE_PROTOCOL,
        "identity_field_purpose_protocol": FIELD_PURPOSE_PROTOCOL,
        "identity_tel_formats": TEL_FORMATS,
        "identity_tel_national_protocol": TEL_NATIONAL_PROTOCOL,
        "identity_bday_protocol": BDAY_PROTOCOL,
        "identity_notify_page": true,
        "identity_phone_digit_protocol": PHONE_DIGIT_PROTOCOL,
    })
}

pub fn supports_tel_national(capabilities: &Object) -> bool {
    is_protocol(capabilities, "identity_tel_national_protocol", TEL_NATIONAL_PROTOCOL)
}

pub fn supports_bday(capabilities: &Object) -> bool {
    is_protocol(capabilities, "identity_bday_protocol", BDAY_PROTOCOL)
}

// ----- texts -----

/// A text without line breaks and control characters, of at most `limit` characters. `joiners` allows the two
/// zero-width characters that some scripts need between letters.
pub fn is_text(value: &str, limit: usize, joiners: bool) -> bool {
    let joins = |c| joiners && matches!(c, '\u{200c}' | '\u{200d}');
    let safe = |c| joins(c) || !text::is_other(c) && !matches!(c, '\u{2028}' | '\u{2029}');
    value.chars().count() <= limit && value.chars().all(safe)
}

fn is_label(value: &str) -> bool {
    value.len() <= MAX_LABEL && is_text(value, MAX_LABEL, false)
}

pub(crate) fn is_title(title: &str) -> bool {
    is_label(title) && !text::strip(title).is_empty()
}

/// One whole calendar date that is not in the future, also when a page needs only a part of it.
pub fn is_valid_birth_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    let form = bytes.len() == 10
        && bytes.iter().enumerate().all(|(place, b)| match place {
            4 | 7 => *b == b'-',
            _ => b.is_ascii_digit(),
        });
    let date = NaiveDate::parse_from_str(value, "%Y-%m-%d").ok().filter(|_| form);
    date.is_some_and(|date| date.year() >= 1 && date <= Local::now().date_naive())
}

fn is_country_code(value: &str) -> bool {
    value.len() == 2 && value.bytes().all(|b| b.is_ascii_uppercase())
}

// ----- the record -----

pub fn property_key(field: &str) -> String {
    format!("{IDENTITY}.{field}")
}

fn is_readable(vault: &Vault, entry: Entry) -> bool {
    entry.field(vault, IDENTITY) == Some("v1")
}

fn has_label(vault: &Vault, entry: Entry, title: &str, group: &str) -> bool {
    entry.title(vault).unwrap_or("") == title && group_name(vault, entry) == group
}

/// The active identity with this identifier, title and group, if no other one has the same title and group.
pub(crate) fn selected(vault: &Vault, uuid: Uuid, title: &str, group: &str) -> Option<Entry> {
    let mut same = active_entries(vault);
    same.retain(|entry| is_identity(vault, *entry) && has_label(vault, *entry, title, group));
    match same[..] {
        [entry] if entry.uuid(vault) == Some(uuid) && is_readable(vault, entry) => Some(entry),
        _ => None,
    }
}

/// Another identity has this title in this group.
pub(crate) fn is_taken(vault: &Vault, title: &str, group: &str, except: Option<Uuid>) -> bool {
    active_entries(vault).into_iter().any(|entry| {
        is_identity(vault, entry)
            && (except.is_none() || entry.uuid(vault) != except)
            && has_label(vault, entry, title, group)
    })
}

/// A saved field, empty when the identity does not have it. `None` for a value that no page can have saved.
fn saved_field<'v>(vault: &'v Vault, entry: Entry, field: &str) -> Option<&'v str> {
    let value = entry.field(vault, &property_key(field)).unwrap_or("");
    let usable = is_text(value, FIELD_LIMIT, true)
        && (field != "country" || value.is_empty() || is_country_code(value));
    usable.then_some(value)
}

/// The text of one detail. `None` when the identity does not have it or it cannot be used.
pub fn value_for(vault: &Vault, entry: Entry, field: &str) -> Option<Zeroizing<String>> {
    if !is_readable(vault, entry) {
        return None;
    }
    let value = if BDAY_FIELDS.contains(&field) {
        let day = saved_field(vault, entry, "bday").filter(|day| is_valid_birth_date(day))?;
        // Only the selected part leaves the broker, also for a form with three fields.
        let part = match field {
            "bday-day" => &day[8..],
            "bday-month" => &day[5..7],
            "bday-year" => &day[..4],
            _ => day,
        };
        Zeroizing::new(part.to_owned())
    } else if field == "street-address" {
        let mut lines = Vec::new();
        for line in ["address-line1", "address-line2", "address-line3"] {
            lines.extend(Some(saved_field(vault, entry, line)?).filter(|line| !line.is_empty()));
        }
        Zeroizing::new(lines.join("\n"))
    } else if FILL_FIELDS.contains(&field) {
        Zeroizing::new(saved_field(vault, entry, field)?.to_owned())
    } else {
        return None;
    };
    (!value.is_empty()).then_some(value)
}

/// The number of boxes of a pin for one phone digit; `Some(None)` for any other pin, `None` for a bad one.
fn digit_boxes(request: Option<&Object>) -> Option<Option<usize>> {
    let Some(request) = request.filter(|request| request.contains_key("phone_digit")) else {
        return Some(None);
    };
    let boxes = request.get("of_last")?.as_u64()?;
    (PHONE_DIGIT_BOXES.0..=PHONE_DIGIT_BOXES.1).contains(&boxes).then_some(Some(boxes as usize))
}

/// The fields of the page, in its order. `None` when the request names no fields, or unknown ones.
fn requested_fields(request: &Object) -> Option<Vec<String>> {
    let Some(fields) = request.get("fields") else {
        return Some(FIELDS.iter().map(|(field, _)| (*field).to_owned()).collect());
    };
    let named: Vec<&str> = fields.as_array()?.iter().map(Value::as_str).collect::<Option<_>>()?;
    let found: Vec<String> = SAVE_FIELDS
        .iter()
        .filter(|(field, _)| named.contains(field))
        .map(|(field, _)| (*field).to_owned())
        .collect();
    // A repeated or unknown name makes the lists differ in length.
    (!named.is_empty() && found.len() == named.len()).then_some(found)
}

// ----- the requests -----

/// The identity requests of the broker. Each runs under the vault lock.
#[derive(Default)]
pub struct Identities {
    pub targets: Route,
}

impl Identities {
    pub fn dispatch(&self, broker: &Broker, request: &Object, ready: &dyn Fn() -> bool) -> Value {
        let action = request.get("action").and_then(Value::as_str).unwrap_or("");
        if action == "fill-identity" {
            return self.fill(broker, request, ready).unwrap_or_else(|| failure("identity", false));
        }
        let pinning = action == "pin-identity-target";
        if !is_protocol(request, "identity_protocol", 1) {
            if action == "update-identity" {
                // A handle is good for one use, also in a refused request.
                let _ = broker.resolve(request.get("handle"));
            }
            return if pinning { failure("identity", false) } else { refused(REFUSED) };
        }
        let answer = match action {
            "pin-identity-target" => return self.targets.pin(broker, request, "identity"),
            "create-identity" => self.begin(broker, request, false),
            "update-identity" => self.begin(broker, request, true),
            _ => self.search(broker, request),
        };
        answer.unwrap_or_else(|error| match error {
            Failure::Refused(_) => refused(REFUSED),
            _ => refused(FAILED),
        })
    }

    /// Write one detail into a pinned field. `None` when nothing was delivered.
    fn fill(&self, broker: &Broker, request: &Object, ready: &dyn Fn() -> bool) -> Option<Value> {
        // Both references are good for one use, also when the other one is not valid.
        let entry = broker.resolve(request.get("handle"));
        let mut pin = self.targets.consume(broker, request.get("target"))?;
        let found = entry.ok()?;
        const KEYS: [&str; 6] =
            ["action", "identity_protocol", "handle", "target", "field", "start_deadline"];
        const OPTIONAL: [&str; 3] = ["format", "calling_code", "notify_page"];
        if !is_protocol(request, "identity_protocol", 1) || !has_keys(request, &KEYS, &OPTIONAL) {
            return None;
        }
        let notify_page = match request.get("notify_page") {
            None => false,
            Some(Value::Bool(true)) => true,
            Some(_) => return None,
        };
        let text = |key: &str| request.get(key).map(Value::as_str);
        let format = match text("format") {
            None => None,
            Some(format) => Some(TEL_FORMATS.into_iter().find(|known| format == Some(known))?),
        };
        let calling_code = match text("calling_code") {
            None => None,
            Some(code) => Some(code.filter(|code| format.is_some() && is_calling_code(code))?),
        };
        let deadline = start_deadline(broker, request)?;
        let field = text("field")??;
        if field != pin.field() || !ready() {
            return None;
        }
        let saved = |field| value_for(found.vault(), found.entry, field);
        let value = match (digit_boxes(pin.request())?, field, format) {
            // The country picker of the page shows the calling code, so the request must name it.
            (None, "tel-national", Some("national")) => national_number(&saved("tel")?, Some(calling_code?))?,
            (_, "tel-national", _) => return None,
            // The script of the pinned box writes only its own digit of these.
            (Some(boxes), "tel", None) => last_digits(&saved("tel")?, boxes)?,
            (Some(_), ..) => return None,
            (None, "tel", Some("national")) => national_number(&saved("tel")?, calling_code)?,
            (None, "tel", Some(_)) => international_number(&saved("tel")?, calling_code)?,
            (None, _, Some(_)) => return None,
            (None, field, None) => saved(field)?,
        };
        let ready = || ready() && broker.clock.now() < deadline;
        Some(pin.fill(broker, Delivery { value: &value, field, ready: &ready, deadline, notify_page }))
    }

    fn search(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        let exact = request.get("exact").map_or(Some(false), Value::as_bool);
        let query = request.get("query").map_or(Some(""), Value::as_str);
        let (Some(exact), Some(query)) = (exact, query) else { return refuse(REFUSED) };
        let group = match request.get("group") {
            None => None,
            Some(group) => {
                Some(group.as_str().filter(|group| is_label(group)).ok_or(Failure::from(REFUSED))?)
            }
        };
        if !has_keys(request, &["action", "identity_protocol"], &["query", "group", "exact"])
            || !is_text(query, if exact { MAX_LABEL } else { MAX_QUERY }, false)
        {
            return refuse(REFUSED);
        }
        let open = broker.vault().ok_or(Failure::Other)?;
        let vault = &open.vault;
        let needle = casefold(query);
        // An entry for each label, or `None` when two identities have it: nobody could tell them apart.
        let mut found: IndexMap<(String, String), Option<Entry>> = IndexMap::new();
        for entry in active_entries(vault).into_iter().filter(|entry| is_readable(vault, *entry)) {
            let label = (entry.title(vault).unwrap_or("").to_owned(), group_name(vault, entry));
            let matches = if exact { label.0 == query } else { casefold(&label.0).contains(&needle) };
            if matches
                && group.is_none_or(|group| label.1 == group)
                && label.0.len().max(label.1.len()) <= MAX_LABEL
            {
                found.entry(label).and_modify(|entry| *entry = None).or_insert(Some(entry));
            }
        }
        let mut entries: Vec<Value> = Vec::new();
        let mut room = MAX_MESSAGE - json::compact(&json!({"ok": true, "entries": []})).len();
        for ((title, group), entry) in found {
            let Some(entry) = entry else { continue };
            // Know the size before a handle exists.
            let mut item = json!({"title": title, "group": group, "handle": "0".repeat(64)});
            let size = json::compact(&item).len() + usize::from(!entries.is_empty());
            if size > room {
                continue;
            }
            item["handle"] = json!(broker.new_handle(EntryRef { open: open.clone(), entry }));
            entries.push(item);
            room -= size;
            if entries.len() == MAX_MATCHES {
                break;
            }
        }
        Ok(json!({"ok": true, "entries": entries}))
    }

    /// Prepare the private page for a new identity, or for chosen fields of a saved one.
    fn begin(&self, broker: &Broker, request: &Object, update: bool) -> Outcome<Value> {
        // A handle is good for one use, also in a refused request.
        let found = if update { Some(broker.resolve(request.get("handle"))?) } else { None };
        const CREATE: [&str; 3] = ["action", "identity_protocol", "metadata"];
        const UPDATE: [&str; 5] = ["action", "identity_protocol", "metadata", "handle", "fields"];
        let known = if update {
            has_keys(request, &UPDATE, &["valid_minutes"])
        } else {
            has_keys(request, &CREATE, &["fields", "valid_minutes"])
        };
        let values = entries::fields(request.get("metadata")).filter(|values: &Fields| {
            known
                && values.len() == 2
                && values.get("title").is_some_and(|title| is_title(title))
                && values.get("group").is_some_and(|group| is_label(group))
        });
        let values = values.ok_or(Failure::from(REFUSED))?;
        let fields = requested_fields(request).ok_or(Failure::from(REFUSED))?;
        broker.writes.require_available(broker)?;
        let open = broker.vault().ok_or(Failure::Other)?;
        let mut uuid = None;
        if let Some(found) = found {
            // The identifier selects the entry, so a group path of two groups does no harm here.
            let id = found.uuid().ok_or(Failure::Other)?;
            selected(&open.vault, id, &values["title"], &values["group"]).ok_or(Failure::from(REFUSED))?;
            uuid = Some(id);
        } else {
            group_for(&open.vault, &values["group"], false)?;
        }
        broker.writes.prepared_page(broker, Kind::Identity, request, values, uuid, |write| {
            write.fields = fields;
        })
    }
}

fn is_calling_code(code: &str) -> bool {
    (1..=3).contains(&code.len()) && !code.starts_with('0') && code.bytes().all(|b| b.is_ascii_digit())
}
