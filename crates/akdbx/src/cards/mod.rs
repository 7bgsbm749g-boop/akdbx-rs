//! Payment cards: the record in the vault, the search, the change of a cardholder name, and the fill.
//!
//! The number and the security code enter only through the private page (`writes/card.rs`) and leave only into a
//! pinned field. An answer names a card by its title, group, brand and last four digits.

mod checks;
mod targets;
#[cfg(test)]
mod tests;

pub use checks::{Brand, Card, MESSAGES, check_new, luhn, problems, validate};
pub(crate) use targets::start_deadline;
pub use targets::{Delivery, Pin, PinRefusal, Route, Targets, failure, pin_failure};

use crate::broker::{Broker, EntryRef};
use crate::entries::{self, CARD, Fields, group_for, group_name, is_card, next_version_time, with_uuid};
use crate::failure::{Failure, Outcome, refuse};
use crate::json::{self, Object, Value, json, refused};
use crate::text::{self, casefold};
use crate::versions::active_entries;
use crate::writes::{Kind, has_keys, is_protocol};
use akdbx_kdbx::{Entry, Vault};
use checks::{NAME_EMPTY, NAME_UNSUPPORTED, check_name, expiry, month_at};
use zeroize::Zeroizing;

/// The protected fields of the record, in the order of `Card::details`.
pub const FIELDS: [&str; 5] =
    ["akdbx.card.name", "akdbx.card.number", "akdbx.card.month", "akdbx.card.year", "akdbx.card.csc"];
/// The details that a fill can write.
pub const FILL_FIELDS: [&str; 6] =
    ["cc-name", "cc-number", "cc-exp-month", "cc-exp-year", "cc-exp", "cc-csc"];
/// The requests of this component.
pub const COMMANDS: [&str; 6] =
    ["create-card", "update-card", "edit-card", "search-cards", "pin-card-target", "fill-card"];
pub const CARD_EDIT_PROTOCOL: i64 = 1;

const NAME: &str = FIELDS[0];
const MAX_METADATA_BYTES: usize = 4096;
const MAX_QUERY: usize = 500;
const MAX_MATCHES: usize = 20;
const MAX_SEARCH_RESPONSE: usize = 45_000;

pub const REFUSED: &str = "card operation refused; check selection and destination";
pub const FAILED: &str = "card operation failed";
const INVALID_RECORD: &str = "invalid or unsupported card record";

const EDIT_REQUEST: &str =
    "edit-card accepts only a fresh handle, the exact title and group, and a new cardholder name";
const EDIT_HANDLE: &str = "unknown or expired handle; search again";
const EDIT_MISMATCH: &str = "card metadata mismatch; search again";
const EDIT_SAME: &str = "card already has that cardholder name";
const EDIT_UNAVAILABLE: &str =
    "private writes unavailable; check activation, vault/key changes and path safety";
const EDIT_CHANGED: &str = "card changed; search again";
const EDIT_FAILED: &str = "card edit failed; vault update not confirmed";
/// Every refusal of `edit-card`. None holds a submitted or saved value.
pub const EDIT_ERRORS: [&str; 13] = [
    EDIT_REQUEST,
    EDIT_HANDLE,
    NAME_UNSUPPORTED,
    NAME_EMPTY,
    EDIT_MISMATCH,
    INVALID_RECORD,
    EDIT_SAME,
    EDIT_UNAVAILABLE,
    EDIT_CHANGED,
    EDIT_FAILED,
    "invalid write clock; entry not saved",
    "entry or history is future-dated; synchronize the clock before updating the entry",
    "clock did not advance beyond the entry timestamp; retry the update later",
];

/// `edit-card` changes only the cardholder name of a saved card.
pub fn edit_capabilities() -> Value {
    json!({"card_edit_protocol": CARD_EDIT_PROTOCOL})
}

// ----- the record -----

/// What an agent may see of a card.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Metadata {
    pub title: String,
    pub group: String,
    pub brand: Brand,
    pub last_four: String,
}

impl Metadata {
    fn texts(&self) -> [&str; 4] {
        [&self.title, &self.group, self.brand.name(), &self.last_four]
    }

    fn to_json(&self) -> Value {
        json!({"title": self.title, "group": self.group, "brand": self.brand.name(),
               "last_four": self.last_four})
    }

    fn is_at(&self, destination: &Fields) -> bool {
        destination["title"] == self.title && destination["group"] == self.group
    }
}

pub fn read_card(vault: &Vault, entry: Entry) -> Outcome<Card> {
    if entry.field(vault, CARD) != Some("v1") {
        return refuse(INVALID_RECORD);
    }
    let [name, number, month, year, csc] =
        FIELDS.map(|key| Zeroizing::new(entry.field(vault, key).unwrap_or("").to_owned()));
    validate(&Card { name, number, month, year, csc })
}

pub fn metadata(vault: &Vault, entry: Entry) -> Outcome<Metadata> {
    let card = read_card(vault, entry)?;
    Ok(Metadata {
        title: entry.title(vault).unwrap_or("").to_owned(),
        group: group_name(vault, entry),
        brand: Brand::of(&card.number),
        // The checks allow only numbers of 12 digits or more.
        last_four: card.number[card.number.len() - 4..].to_owned(),
    })
}

/// Which card fields the entry has. `None` when one of them is not protected. A card of another client can be
/// without the optional security code.
fn protected_fields(vault: &Vault, entry: Entry) -> Option<[bool; 5]> {
    let present = FIELDS.map(|key| entry.has_field(vault, key));
    let protected = |(key, present): (&&str, bool)| !present || entry.is_protected(vault, key);
    FIELDS.iter().zip(present).all(protected).then_some(present)
}

/// The rules for the title and group of a card, in a request and on the page.
pub fn check_destination(values: Option<Fields>) -> Outcome<Fields> {
    let safe = |value: &String| value.len() <= MAX_METADATA_BYTES && !value.chars().any(text::is_other);
    values
        .filter(|values| {
            values.len() == 2
                && ["title", "group"].iter().all(|key| values.get(*key).is_some_and(safe))
                && !text::strip(&values["title"]).is_empty()
        })
        .ok_or("invalid card destination metadata".into())
}

/// Another card has this title in this group.
pub(crate) fn is_taken(vault: &Vault, destination: &Fields, except: Option<uuid::Uuid>) -> bool {
    active_entries(vault).into_iter().any(|entry| {
        is_card(vault, entry)
            && (except.is_none() || entry.uuid(vault) != except)
            && is_at(vault, entry, destination)
    })
}

pub(crate) fn is_at(vault: &Vault, entry: Entry, destination: &Fields) -> bool {
    entry.title(vault) == Some(destination["title"].as_str())
        && group_name(vault, entry) == destination["group"]
}

/// The text for one field. A field without a fixed form needs an explicit `format`.
pub fn value_for(
    vault: &Vault,
    entry: Entry,
    field: &str,
    format: Option<&str>,
    now: f64,
) -> Outcome<Zeroizing<String>> {
    let card = read_card(vault, entry)?;
    let today = month_at(now).ok_or(Failure::Other)?;
    if expiry(&card).is_none_or(|last| last < today) {
        return refuse("card has expired");
    }
    // The checks allow only years of four digits.
    let short_year = &card.year[2..];
    let value = match (field, format) {
        ("cc-exp", Some("MM/YY")) => return Ok(Zeroizing::new(format!("{}/{short_year}", *card.month))),
        ("cc-exp", Some("MM/YYYY")) => {
            return Ok(Zeroizing::new(format!("{}/{}", *card.month, *card.year)));
        }
        ("cc-exp", _) => return refuse("explicit expiry format required"),
        ("cc-exp-year", Some("YY")) => short_year,
        ("cc-exp-year", Some("YYYY")) => &card.year,
        ("cc-exp-year", _) => return refuse("explicit year format required"),
        (field, Some(_)) if FILL_FIELDS.contains(&field) => {
            return refuse("format is only supported for expiry or year");
        }
        ("cc-name", _) => &card.name,
        ("cc-number", _) => &card.number,
        ("cc-exp-month", _) => &card.month,
        ("cc-csc", _) => &card.csc,
        _ => return refuse("unsupported card field"),
    };
    if value.is_empty() {
        return refuse("requested card field is empty");
    }
    Ok(Zeroizing::new(value.to_owned()))
}

// ----- the requests -----

/// The card requests of the broker. Each runs under the vault lock.
#[derive(Default)]
pub struct Cards {
    pub targets: Route,
}

impl Cards {
    pub fn dispatch(&self, broker: &Broker, request: &Object, ready: &dyn Fn() -> bool) -> Value {
        let action = request.get("action").and_then(Value::as_str).unwrap_or("");
        if action == "edit-card" {
            return self.edit_name(broker, request).unwrap_or_else(|error| {
                let known = EDIT_ERRORS.into_iter().find(|known| *known == error.text(EDIT_FAILED));
                refused(known.unwrap_or(EDIT_FAILED))
            });
        }
        if action == "fill-card" {
            return self.fill(broker, request, ready).unwrap_or_else(|| failure("card", false));
        }
        let pinning = action == "pin-card-target";
        if !is_protocol(request, "card_protocol", 1) {
            return if pinning { failure("card", false) } else { refused(REFUSED) };
        }
        if pinning {
            return self.targets.pin(broker, request, "card");
        }
        let answer = match action {
            "create-card" => self.begin(broker, request, false),
            "update-card" => self.begin(broker, request, true),
            _ => self.search(broker, request),
        };
        answer.unwrap_or_else(|error| match error {
            Failure::Refused(_) | Failure::Invalid => refused(REFUSED),
            Failure::Other => refused(FAILED),
        })
    }

    /// Write one detail into a pinned field. `None` when nothing was delivered.
    fn fill(&self, broker: &Broker, request: &Object, ready: &dyn Fn() -> bool) -> Option<Value> {
        // Both references are good for one use, also in a malformed request.
        let entry = broker.resolve(request.get("handle"));
        let mut pin = self.targets.consume(broker, request.get("target"))?;
        let found = entry.ok()?;
        const OPTIONAL: [&str; 6] =
            ["card_protocol", "handle", "target", "field", "format", "start_deadline"];
        if !is_protocol(request, "card_protocol", 1) || !has_keys(request, &["action"], &OPTIONAL) {
            return None;
        }
        let deadline = start_deadline(broker, request)?;
        let field = request.get("field")?.as_str()?;
        let format = match request.get("format") {
            None | Some(Value::Null) => None,
            Some(format) => Some(format.as_str()?),
        };
        let value = value_for(found.vault(), found.entry, field, format, broker.wall_clock.now()).ok()?;
        let ready = || ready() && broker.clock.now() < deadline;
        let delivery = Delivery { value: &value, field, ready: &ready, deadline, notify_page: false };
        Some(pin.fill(broker, delivery))
    }

    fn search(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        let query = request.get("query").map_or(Some(""), Value::as_str);
        let query = query.filter(|query| {
            has_keys(request, &["action", "card_protocol"], &["query"]) && query.chars().count() <= MAX_QUERY
        });
        let needle = casefold(query.ok_or(Failure::from("invalid card search"))?);
        let open = broker.vault().ok_or(Failure::Other)?;
        let mut found: Vec<(Value, Entry)> = Vec::new();
        for entry in active_entries(&open.vault) {
            let Ok(card) = metadata(&open.vault, entry) else { continue };
            let texts = card.texts();
            if texts.iter().any(|value| value.len() > MAX_METADATA_BYTES)
                || !texts.iter().any(|value| casefold(value).contains(&needle))
            {
                continue;
            }
            found.push((card.to_json(), entry));
            if found.len() == MAX_MATCHES {
                break;
            }
        }
        // Check the size before any handle exists.
        let shown: Value = found.iter().map(|(card, _)| card.clone()).collect();
        if json::spaced(&shown).len() > MAX_SEARCH_RESPONSE {
            return refuse("card search exceeds response budget");
        }
        let entries: Vec<Value> = found
            .into_iter()
            .map(|(mut card, entry)| {
                card["handle"] = json!(broker.new_handle(EntryRef { open: open.clone(), entry }));
                card
            })
            .collect();
        Ok(json!({"ok": true, "entries": entries}))
    }

    /// Prepare the private page for a new card, or for new details of a saved one.
    fn begin(&self, broker: &Broker, request: &Object, update: bool) -> Outcome<Value> {
        let found = if update { Some(broker.resolve(request.get("handle"))?) } else { None };
        const CREATE: [&str; 3] = ["action", "card_protocol", "metadata"];
        const UPDATE: [&str; 4] = ["action", "card_protocol", "metadata", "handle"];
        if !has_keys(request, if update { &UPDATE } else { &CREATE }, &["valid_minutes"]) {
            return refuse("card save accepts destination metadata and a page lifetime only");
        }
        let destination = check_destination(entries::fields(request.get("metadata")))?;
        if !broker.writes.available(broker, false) {
            return refuse("private card writes unavailable");
        }
        let open = broker.vault().ok_or(Failure::Other)?;
        group_for(&open.vault, &destination["group"], false)?;
        let mut uuid = None;
        if let Some(found) = found {
            if !metadata(found.vault(), found.entry)?.is_at(&destination) {
                return refuse("card metadata mismatch");
            }
            uuid = Some(found.uuid().ok_or(Failure::Invalid)?);
        }
        broker.writes.prepared_page(broker, Kind::Card, request, destination, uuid, |_| {})
    }

    /// Change only the cardholder name of the selected card.
    ///
    /// The name is printed on the card, so it may come from the agent, but no answer repeats it. The handle is
    /// used up first, also by a refusal.
    fn edit_name(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        let found = broker.resolve(request.get("handle"));
        const KEYS: [&str; 6] =
            ["action", "card_protocol", "card_edit_protocol", "handle", "metadata", "name"];
        if !has_keys(request, &KEYS, &[])
            || !is_protocol(request, "card_protocol", 1)
            || !is_protocol(request, "card_edit_protocol", CARD_EDIT_PROTOCOL)
        {
            return refuse(EDIT_REQUEST);
        }
        let found = found.map_err(|_| Failure::from(EDIT_HANDLE))?;
        let (vault, entry) = (found.vault(), found.entry);
        let destination = check_destination(entries::fields(request.get("metadata")))
            .map_err(|_| Failure::from(EDIT_REQUEST))?;
        let name = check_name(request.get("name").and_then(Value::as_str))?;
        if !is_card(vault, entry) {
            return refuse(EDIT_MISMATCH);
        }
        let record = |_| Failure::from(INVALID_RECORD);
        let saved = metadata(vault, entry).map_err(record)?;
        let card = read_card(vault, entry).map_err(record)?;
        let present = protected_fields(vault, entry).filter(|present| present[0]);
        let present = present.ok_or(Failure::from(INVALID_RECORD))?;
        if !saved.is_at(&destination) {
            return refuse(EDIT_MISMATCH);
        }
        if *card.name == name {
            return refuse(EDIT_SAME);
        }
        broker.writes.require_available(broker).map_err(|_| Failure::from(EDIT_UNAVAILABLE))?;
        let uuid = found.uuid().ok_or(Failure::Other)?;
        let open = broker.vault().ok_or(Failure::Other)?;
        if with_uuid(&open.vault, uuid).len() != 1 {
            return refuse(EDIT_MISMATCH);
        }
        let updated = Card { name: Zeroizing::new(name.to_owned()), ..card.clone() };
        let changed = next_version_time(vault, entry, &broker.wall_clock, None)?;
        // The one entry with this identifier, if it is this card with these details.
        let holds = |candidate: &Vault, details: &Card| match with_uuid(candidate, uuid)[..] {
            [entry]
                if metadata(candidate, entry).as_ref() == Ok(&saved)
                    && read_card(candidate, entry).as_ref() == Ok(details) =>
            {
                Some(entry)
            }
            _ => None,
        };
        broker
            .commit(
                |candidate| {
                    let entry = holds(candidate, &card).ok_or(Failure::from(EDIT_CHANGED))?;
                    entry.save_history(candidate);
                    entry.set_field(candidate, NAME, name, Some(true));
                    entries::set_modified(candidate, entry, changed);
                    Ok(())
                },
                |candidate| match holds(candidate, &updated) {
                    Some(entry)
                        if entries::modified(candidate, entry) == Some(changed)
                            && protected_fields(candidate, entry) == Some(present) =>
                    {
                        Ok(())
                    }
                    _ => refuse("card edit verification failed"),
                },
            )
            .map_err(|_| Failure::from(EDIT_FAILED))?;
        broker.writes.invalidate_revision(broker, None);
        Ok(json!({"ok": true, "state": "saved", "title": saved.title, "group": saved.group,
                  "name_changed": true}))
    }
}
