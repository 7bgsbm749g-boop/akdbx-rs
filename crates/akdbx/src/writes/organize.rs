//! Changes of a login's place and names: move, recycle, edit, and new groups. None of them touches a password.

use super::passwordless::choices;
use super::*;
use crate::broker::EntryRef;
use crate::entries::{
    self, AUTH_METHOD, MAX_TITLE_BYTES, SSO_METHODS, TRUST_ENTRY_REFUSAL, check_write_clock, entry_inside,
    exact_origin, group_for, group_path, inside_or_same, is_card, is_identity, is_trust_entry,
    location_changed, metadata, modified, next_version_time, recycle_bin, recycled, same_site, selected,
    sso_method, with_uuid,
};
use crate::text;
use crate::versions::active_entries;
use akdbx_kdbx::xml::valid_text;
use akdbx_kdbx::{Entry, Group, Vault};

const ENTRY_ORGANIZE_PROTOCOL: i64 = 1;
const ENTRY_EDIT_PROTOCOL: i64 = 1;
const GROUP_CREATE_PROTOCOL: i64 = 1;

pub fn entry_organize_capabilities() -> Value {
    json!({"entry_organize_protocol": ENTRY_ORGANIZE_PROTOCOL})
}

pub fn entry_edit_capabilities() -> Value {
    json!({"entry_edit_protocol": ENTRY_EDIT_PROTOCOL, "group_create_protocol": GROUP_CREATE_PROTOCOL})
}

/// Where a request sends an entry.
enum Place<'a> {
    Group(&'a str),
    RecycleBin,
}

impl Place<'_> {
    /// The destination group, checked against where the entry is now.
    fn find(&self, vault: &Vault, entry: Entry) -> Outcome<Group> {
        let (bin, recycling) = recycle_bin(vault);
        match self {
            Place::Group(path) => {
                let group = group_for(vault, path, false)?;
                if recycled(vault, group, bin) {
                    return refuse("use delete-entry to move an entry into the recycle bin");
                }
                if entry.parent(vault).is_some_and(|parent| parent.uuid(vault) == group.uuid(vault)) {
                    return refuse("entry is already in that group");
                }
                Ok(group)
            }
            Place::RecycleBin => {
                let Some(bin) = bin.filter(|_| recycling) else {
                    return refuse(
                        "vault recycle bin is off or not created yet; delete this entry in KeePassXC",
                    );
                };
                if entry_inside(vault, entry, bin) {
                    return refuse("entry is already in the recycle bin; empty it in KeePassXC");
                }
                Ok(bin)
            }
        }
    }
}

fn selected_login(broker: &Broker, handle: Option<&Value>, refusal: &'static str) -> Outcome<EntryRef> {
    let found = broker.resolve(handle).map_err(|_| Failure::from(UNKNOWN_HANDLE))?;
    if is_card(found.vault(), found.entry) || is_identity(found.vault(), found.entry) {
        return refuse(refusal);
    }
    if is_trust_entry(found.vault(), found.entry) {
        return refuse(TRUST_ENTRY_REFUSAL);
    }
    Ok(found)
}

fn valid_name(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value == text::strip(value)
        && value.len() <= limit
        && !value.chars().any(text::is_control)
}

impl Writes {
    /// Move one entry to an existing group, or into the existing recycle bin. The entry keeps its fields and
    /// history. The new time of the move lets a later merge keep the newer place.
    pub fn organize_entry(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        let moving = request.get("action").and_then(Value::as_str) == Some("move-entry");
        let to_group = request.get("to_group").and_then(Value::as_str);
        let keys: &[&str] = if moving {
            &["action", "handle", "entry_organize_protocol", "to_group"]
        } else {
            &["action", "handle", "entry_organize_protocol"]
        };
        let place = match to_group {
            Some(path) if moving => Place::Group(path),
            _ => Place::RecycleBin,
        };
        if !has_keys(request, keys, &[])
            || !is_protocol(request, "entry_organize_protocol", ENTRY_ORGANIZE_PROTOCOL)
            || moving && to_group.is_none()
        {
            return refuse("entry moves accept only a fresh handle and a destination");
        }
        let found = selected_login(
            broker,
            request.get("handle"),
            "only login entries can be moved or deleted here; use KeePassXC for cards and identities",
        )?;
        let (vault, entry) = (found.vault(), found.entry);
        let values = metadata(vault, entry);
        self.require_available(broker)?;
        let uuid = found.uuid().ok_or(Failure::Other)?;
        if with_uuid(vault, uuid).len() != 1 {
            return refuse("entry metadata mismatch; search again");
        }
        let target = place.find(vault, entry)?;
        // A move is a new version, because merges order versions by their time.
        check_write_clock(vault, entry, &broker.wall_clock)?;
        let moved = location_changed(vault, entry);
        let changed = next_version_time(vault, entry, &broker.wall_clock, moved)?;
        let group =
            target.path(vault).into_iter().map(Option::unwrap_or_default).collect::<Vec<_>>().join("/");
        let password = entry.password(vault);
        let mut after = values.clone();
        after["group"] = group.clone();
        broker
            .commit(
                |candidate| {
                    let entry = selected(candidate, uuid, &values)?;
                    let group = place.find(candidate, entry)?;
                    let previous = entry.parent(candidate).and_then(|parent| parent.uuid(candidate));
                    let previous = previous.ok_or(Failure::Other)?;
                    entry.save_history(candidate);
                    entry.move_to(candidate, group);
                    entries::set_location(candidate, entry, previous, changed);
                    entries::set_modified(candidate, entry, changed);
                    Ok(())
                },
                |candidate| match with_uuid(candidate, uuid)[..] {
                    [entry]
                        if entry.password(candidate) == password
                            && metadata(candidate, entry) == after
                            && location_changed(candidate, entry) == Some(changed)
                            && modified(candidate, entry) == Some(changed) =>
                    {
                        Ok(())
                    }
                    _ => refuse("entry move verification failed; vault update not confirmed"),
                },
            )
            .map_err(|error| error.or(NOT_CONFIRMED))?;
        self.invalidate_revision(broker, None);
        Ok(json!({"ok": true, "state": "saved", "changed": if moving { "moved" } else { "deleted" },
                  "metadata": entries::to_json(&values), "group": group}))
    }

    /// Change the title, user name or main URL of a login, or the provider of a single sign-on record.
    ///
    /// A new URL must stay on the saved site, because fills trust the entry's origins. The method never turns
    /// another record into a single sign-on record.
    pub fn edit_entry(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        let wanted = request.get("auth_method");
        let changes = entries::fields(request.get("changes")).filter(|changes| {
            (!changes.is_empty() || wanted.is_some())
                && changes.keys().all(|key| matches!(key.as_str(), "title" | "username" | "url"))
        });
        let shape =
            has_keys(request, &["action", "handle", "changes", "entry_edit_protocol"], &["auth_method"])
                && is_protocol(request, "entry_edit_protocol", ENTRY_EDIT_PROTOCOL);
        let Some(changes) = changes.filter(|_| shape) else {
            return refuse(
                "entry edits accept only a fresh handle and a new title, username, URL or SSO auth_method",
            );
        };
        let method = match wanted {
            None => None,
            Some(value) => {
                let known = SSO_METHODS.into_iter().find(|known| value.as_str() == Some(known));
                let message = || Failure::from(format!("SSO auth_method must be {}", choices(&SSO_METHODS)));
                Some(known.ok_or_else(message)?)
            }
        };
        let found = selected_login(
            broker,
            request.get("handle"),
            "only login entries can be edited here; use KeePassXC for cards and identities",
        )?;
        let (vault, entry) = (found.vault(), found.entry);
        let values = metadata(vault, entry);
        let mut updated = values.clone();
        updated.extend(changes.clone());
        let previous = sso_method(vault, entry).filter(|_| method.is_some());
        if method.is_some() && previous.is_none() {
            return refuse("only an SSO entry saved by create-sso-entry can change its SSO method");
        }
        if updated == values && method == previous {
            return refuse("entry already has those values");
        }
        // Check only the new values: the saved ones stay as they are.
        let limit = |key: &str| if key == "title" { MAX_TITLE_BYTES } else { 4096 };
        if !changes.iter().all(|(key, value)| valid_name(value, limit(key)) && valid_text(value)) {
            return refuse("invalid title, username or URL");
        }
        if updated["url"] != values["url"] {
            let Some(old) = exact_origin(&values["url"]) else {
                return refuse("entry has no HTTPS site URL to keep; change its URL in KeePassXC");
            };
            if !exact_origin(&updated["url"]).is_some_and(|new| same_site(&old.host, &new.host)) {
                return refuse(
                    "new URL must be HTTPS on the same site as the saved URL; change other sites in KeePassXC",
                );
            }
        }
        self.require_available(broker)?;
        let uuid = found.uuid().ok_or(Failure::Other)?;
        if with_uuid(vault, uuid).len() != 1 {
            return refuse("entry metadata mismatch; search again");
        }
        // Password writes select an entry by its four texts, so they must stay distinct.
        let check_distinct = |vault: &Vault| {
            let same = |entry: &Entry| entry.uuid(vault) != Some(uuid) && metadata(vault, *entry) == updated;
            if updated != values && active_entries(vault).iter().any(same) {
                return refuse("another entry already has that title, username, URL and group");
            }
            Ok(())
        };
        check_distinct(vault)?;
        let changed = next_version_time(vault, entry, &broker.wall_clock, None)?;
        let password = entry.password(vault);
        broker
            .commit(
                |candidate| {
                    let entry = selected(candidate, uuid, &values)?;
                    if method.is_some() && sso_method(candidate, entry) != previous {
                        return refuse("entry changed; search again");
                    }
                    check_distinct(candidate)?;
                    entry.save_history(candidate);
                    for (key, value) in &changes {
                        let field = match key.as_str() {
                            "title" => "Title",
                            "username" => "UserName",
                            _ => "URL",
                        };
                        entry.set_field(candidate, field, value, None);
                    }
                    if let (Some(method), Some(previous)) = (method, previous)
                        && method != previous
                    {
                        entry.set_field(candidate, AUTH_METHOD, method, Some(false));
                        if entry.notes(candidate) == Some(&sso_note(previous)) {
                            entry.set_field(candidate, "Notes", &sso_note(method), None);
                        }
                    }
                    entries::set_modified(candidate, entry, changed);
                    Ok(())
                },
                |candidate| match with_uuid(candidate, uuid)[..] {
                    [entry]
                        if entry.password(candidate) == password
                            && modified(candidate, entry) == Some(changed)
                            && metadata(candidate, entry) == updated
                            && (method.is_none() || sso_method(candidate, entry) == method) =>
                    {
                        Ok(())
                    }
                    _ => refuse("entry edit verification failed; vault update not confirmed"),
                },
            )
            .map_err(|error| error.or(NOT_CONFIRMED))?;
        self.invalidate_revision(broker, None);
        let mut answer = json!({"ok": true, "state": "saved", "changed": "edited",
                                "previous": entries::to_json(&values), "metadata": entries::to_json(&updated)});
        if method.is_some() {
            answer["previous_auth_method"] = json!(previous);
            answer["auth_method"] = json!(method);
        }
        Ok(answer)
    }

    /// Create one empty group in an existing group.
    pub fn create_group(&self, broker: &Broker, request: &Object) -> Outcome<Value> {
        let text = |key: &str| request.get(key).and_then(Value::as_str);
        let shape = has_keys(request, &["action", "parent", "name", "group_create_protocol"], &[])
            && is_protocol(request, "group_create_protocol", GROUP_CREATE_PROTOCOL);
        let (Some(above), Some(name)) = (text("parent"), text("name").filter(|_| shape)) else {
            return refuse("group creation accepts only an existing parent path and a new name");
        };
        if !valid_name(name, MAX_TITLE_BYTES) || name.contains('/') {
            return refuse("invalid group name");
        }
        self.require_available(broker)?;
        let open = broker.vault().ok_or(Failure::Other)?;
        let path = if above.is_empty() { name.to_owned() } else { format!("{above}/{name}") };
        let parent = |vault: &Vault| {
            let group = group_for(vault, above, false)?;
            if recycle_bin(vault).0.is_some_and(|bin| inside_or_same(vault, group, bin)) {
                return refuse("cannot create a group inside the recycle bin");
            }
            let same = |other: &Group| {
                group_path(vault, *other).as_deref() == Some(&path)
                    || text::casefold(other.name(vault).unwrap_or("")) == text::casefold(name)
            };
            if group.subgroups(vault).iter().any(same) {
                return refuse("a group with that name already exists there");
            }
            Ok(group)
        };
        parent(&open.vault)?;
        broker
            .commit(
                |candidate| {
                    let group = parent(candidate)?;
                    candidate.add_group(group, name);
                    Ok(())
                },
                |candidate| group_for(candidate, &path, false).map(|_| ()),
            )
            .map_err(|error| error.or(NOT_CONFIRMED))?;
        self.invalidate_revision(broker, None);
        Ok(json!({"ok": true, "state": "saved", "changed": "created", "group": path}))
    }
}
