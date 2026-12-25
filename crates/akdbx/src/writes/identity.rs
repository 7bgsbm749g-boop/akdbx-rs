//! The save of the private identity page.

use super::*;
use crate::entries::{self, IDENTITY, group_for, is_identity, next_version_time};
use crate::identities::{
    FIELD_LIMIT, Values, is_taken, is_text, is_title, is_valid_birth_date, property_key, selected,
};
use crate::json::refused;
use crate::text;
use crate::versions::active_entries;
use akdbx_kdbx::{Entry, Group, NewEntry, Vault};

const IDENTITY_NOT_CONFIRMED: &str = "identity save failed; vault update not confirmed";

/// The identities with this title directly in this group.
fn in_group(vault: &Vault, group: Group, title: &str) -> Vec<Entry> {
    let mut found = active_entries(vault);
    found.retain(|entry| {
        is_identity(vault, *entry)
            && entry.title(vault) == Some(title)
            && entry.parent(vault).is_some_and(|parent| parent.uuid(vault) == group.uuid(vault))
    });
    found
}

/// The checked fields of the page, without white space around them, or the message for the user.
fn check_values(write: &Write, values: &Values, confirmed: bool) -> Outcome<Values> {
    if !confirmed
        || write.fields.is_empty()
        || values.len() != write.fields.len()
        || !write.fields.iter().all(|field| values.contains_key(field))
        || !values.values().all(|value| is_text(value, FIELD_LIMIT, true))
    {
        return refuse("invalid or expired identity save");
    }
    if values.get("bday").is_some_and(|day| !day.is_empty() && !is_valid_birth_date(day)) {
        return refuse("Enter a valid date of birth that is not in the future.");
    }
    let mut values: Values = values
        .iter()
        .map(|(field, value)| (field.clone(), Zeroizing::new(text::strip(value).to_owned())))
        .collect();
    let country = values.get("country").map_or("", |country| country.as_str());
    let is_code = country.len() == 2 && country.bytes().all(|b| b.is_ascii_alphabetic());
    if values.values().all(|value| value.is_empty()) || !country.is_empty() && !is_code {
        return refuse("enter at least one field and use a two-letter country code if provided");
    }
    if let Some(country) = values.get_mut("country") {
        country.make_ascii_uppercase();
    }
    Ok(values)
}

impl Writes {
    /// Save the fields of the private identity page, and the title that the user chose there. Without a title
    /// the prepared one stays. A mistake keeps the page open, and a save that started is the only one.
    pub fn save_identity(
        &self,
        broker: &Broker,
        handle: &str,
        values: &Values,
        confirmed: bool,
        title: Option<&str>,
    ) -> Value {
        const INVALID: &str = "invalid or expired identity save";
        let live = self.live(broker, handle, Kind::Identity);
        let Some(write) = live.filter(|write| write.revision == self.revision()) else {
            return refused(INVALID);
        };
        let values = match check_values(&write, values, confirmed) {
            Ok(values) => values,
            Err(error) => return error.answer(INVALID),
        };
        let title = title.filter(|title| !text::strip(title).is_empty()).unwrap_or(&write.values["title"]);
        if !is_title(title) {
            return refused("Enter a title without line breaks or control characters, up to 4096 bytes.");
        }
        let Some(open) = broker.vault() else { return refused(INVALID) };
        if is_taken(&open.vault, title, &write.values["group"], write.uuid) {
            return refused(
                "An identity with this title already exists in this group. Choose another title.",
            );
        }
        // The page stays pending while the save runs, so that a second press of its button waits for the result.
        let result = self.store_identity(broker, &write, title, &values).map_err(|_| Failure::Other);
        let mut answer =
            self.conclude(broker, handle, IDENTITY_NOT_CONFIRMED, IDENTITY_NOT_CONFIRMED, result);
        if answer["ok"] == true {
            extend(&mut answer, json!({"title": title, "group": write.values["group"]}));
        }
        answer
    }

    /// A new identity gets every field with a value. A saved one keeps the fields that the user left empty.
    fn store_identity(&self, broker: &Broker, write: &Write, title: &str, values: &Values) -> Outcome<()> {
        const GONE: &str = "identity changed; search again";
        let group = write.values["group"].as_str();
        let filled = || values.iter().filter(|(_, value)| !value.is_empty());
        broker.commit(
            |candidate| {
                let (entry, changed) = match write.uuid {
                    Some(uuid) => {
                        let entry = selected(candidate, uuid, &write.values["title"], group)
                            .ok_or(Failure::from(GONE))?;
                        if is_taken(candidate, title, group, write.uuid) {
                            return refuse(GONE);
                        }
                        let changed = next_version_time(candidate, entry, &broker.wall_clock, None)?;
                        entry.save_history(candidate);
                        entry.set_field(candidate, "Title", title, None);
                        (entry, Some(changed))
                    }
                    None => {
                        let group = group_for(candidate, group, false)?;
                        if !in_group(candidate, group, title).is_empty() {
                            return refuse(GONE);
                        }
                        let entry = candidate.add_entry(group, NewEntry { title, ..Default::default() });
                        entry.set_field(candidate, IDENTITY, "v1", Some(false));
                        (entry, None)
                    }
                };
                for (field, value) in filled() {
                    entry.set_field(candidate, &property_key(field), value, Some(true));
                }
                if let Some(changed) = changed {
                    entries::set_modified(candidate, entry, changed);
                }
                Ok(())
            },
            |candidate| {
                let entry = match write.uuid {
                    Some(uuid) => selected(candidate, uuid, title, group),
                    None => match in_group(candidate, group_for(candidate, group, false)?, title)[..] {
                        [entry] if entry.field(candidate, IDENTITY) == Some("v1") => Some(entry),
                        _ => None,
                    },
                };
                let entry = entry.ok_or(Failure::from(GONE))?;
                let is_stored = |(field, value): (&String, &Zeroizing<String>)| {
                    let key = property_key(field);
                    entry.field(candidate, &key) == Some(value.as_str())
                        && entry.is_protected(candidate, &key)
                };
                if filled().all(is_stored) { Ok(()) } else { refuse("identity verification failed") }
            },
        )?;
        // A status request reports the title that was saved.
        self.update(&write.handle, |write| write.values.insert("title".to_owned(), title.to_owned()));
        self.invalidate_revision(broker, Some(&write.handle));
        Ok(())
    }
}
