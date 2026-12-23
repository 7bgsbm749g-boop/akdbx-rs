//! The save of the private card page.

use super::*;
use crate::cards::{self, Card, check_destination, check_new, read_card};
use crate::entries::{self, CARD, group_for, is_card, next_version_time, with_uuid};
use crate::versions::active_entries;
use akdbx_kdbx::NewEntry;

pub const EXPIRED_CARD: &str = "This card page has expired or is no longer valid. Ask for a new card page.";
pub const STALE_CARD: &str =
    "The vault changed after this page opened, so the card was not saved. Ask for a new card page.";
/// The store may have replaced the vault before the confirmation failed: never say that the card was not written.
pub const FAILED_CARD: &str = "The card save could not be confirmed. Ask for a new card page, and check the \
                               saved cards before you save this card again.";
const CARD_NOT_CONFIRMED: &str = "card save failed; vault update not confirmed";

/// An answer for the page. `reason` is the state that the save reached: `saved`, `rejected` (the page can try
/// again), `expired`, `stale` or `failed`.
fn unsaved(reason: &str, message: &str) -> Value {
    json!({"ok": false, "reason": reason, "error": message})
}

impl Writes {
    /// Save the card from the private page. `title` and `group` are what the user chose there; without them the
    /// prepared ones stay. A mistake keeps the page open, and a save that started is the only one.
    pub fn save_card(
        &self,
        broker: &Broker,
        handle: &str,
        card: &Card,
        confirmed: bool,
        title: Option<&str>,
        group: Option<&str>,
    ) -> Value {
        let Some(write) = self.live(broker, handle, Kind::Card) else {
            return unsaved("expired", EXPIRED_CARD);
        };
        if write.revision != self.revision() {
            return unsaved("stale", STALE_CARD);
        }
        let (destination, card) = match self.check_card(broker, &write, card, confirmed, title, group) {
            Ok(checked) => checked,
            Err(error) => return unsaved("rejected", &error.text(FAILED_CARD)),
        };
        // The page stays pending while the save runs, so that a second press of its button waits for the result.
        let result = self.store_card(broker, &write, &destination, &card).map_err(|_| Failure::Other);
        let mut answer = self.conclude(broker, handle, CARD_NOT_CONFIRMED, CARD_NOT_CONFIRMED, result);
        if answer["ok"] != true {
            return unsaved("failed", FAILED_CARD);
        }
        extend(&mut answer, json!({"reason": "saved"}));
        extend(&mut answer, entries::to_json(&destination));
        answer
    }

    /// What the user can correct on the open page.
    fn check_card(
        &self,
        broker: &Broker,
        write: &Write,
        card: &Card,
        confirmed: bool,
        title: Option<&str>,
        group: Option<&str>,
    ) -> Outcome<(Fields, Card)> {
        if !confirmed {
            return refuse("Confirm this card and destination before saving.");
        }
        let mut destination = write.values.clone();
        for (key, chosen) in [("title", title), ("group", group)] {
            if let Some(chosen) = chosen {
                destination.insert(key.to_owned(), chosen.to_owned());
            }
        }
        let destination = check_destination(Some(destination))
            .map_err(|_| Failure::from("Enter a title without control characters, up to 4096 bytes."))?;
        // The page of a saved card has no group to choose.
        if write.uuid.is_some() && destination["group"] != write.values["group"] {
            return refuse("An updated card stays in its current group.");
        }
        let open = broker.vault().ok_or(Failure::Other)?;
        group_for(&open.vault, &destination["group"], false)
            .map_err(|_| Failure::from("Choose a group from the list."))?;
        if cards::is_taken(&open.vault, &destination, write.uuid) {
            return refuse("A card with this title already exists in this group. Choose another title.");
        }
        Ok((destination, check_new(card, broker.wall_clock.now())?))
    }

    fn store_card(&self, broker: &Broker, write: &Write, destination: &Fields, card: &Card) -> Outcome<()> {
        let title = destination["title"].as_str();
        broker.commit(
            |candidate| {
                let group = group_for(candidate, &destination["group"], false)?;
                if cards::is_taken(candidate, destination, write.uuid) {
                    return refuse("duplicate card title in destination group");
                }
                let (entry, changed) = match write.uuid {
                    None => (candidate.add_entry(group, NewEntry { title, ..Default::default() }), None),
                    Some(uuid) => {
                        let entry = match with_uuid(candidate, uuid)[..] {
                            [entry] if is_card(candidate, entry) => entry,
                            _ => return refuse("card no longer available"),
                        };
                        let changed = next_version_time(candidate, entry, &broker.wall_clock, None)?;
                        entry.save_history(candidate);
                        entry.set_field(candidate, "Title", title, None);
                        (entry, Some(changed))
                    }
                };
                entry.set_field(candidate, CARD, "v1", Some(false));
                for (key, value) in cards::FIELDS.into_iter().zip(card.details()) {
                    entry.set_field(candidate, key, value, Some(true));
                }
                match changed {
                    Some(changed) => entries::set_modified(candidate, entry, changed),
                    None => entry.touch(candidate, true),
                }
                Ok(())
            },
            |candidate| {
                let mut found = active_entries(candidate);
                found.retain(|entry| {
                    is_card(candidate, *entry) && cards::is_at(candidate, *entry, destination)
                });
                match found[..] {
                    [entry]
                        if read_card(candidate, entry).as_ref() == Ok(card)
                            && cards::FIELDS.iter().all(|key| entry.is_protected(candidate, key)) =>
                    {
                        Ok(())
                    }
                    _ => refuse("card persistence verification failed"),
                }
            },
        )?;
        // A status request reports the title and group that were saved.
        self.update(&write.handle, |write| write.values = destination.clone());
        self.invalidate_revision(broker, Some(&write.handle));
        Ok(())
    }
}
