//! The passkey window: a person at the browser approves a page's WebAuthn call.
//!
//! An agent uses a pin for one call of one document (`passkeys`), and an armed pin always answers first. Without
//! one, the call comes here, sealed by the extension with the browser's facts for the document.
//!
//! * Options that the broker cannot answer, and a registration that asks for a roaming security key, go to the
//!   browser unchanged. That depends only on what the page sent, and never on the vault.
//! * Otherwise the extension always opens its window, whether or not the vault has something for the site. The page
//!   cannot learn the content of the vault from a window, its focus or its timing.
//! * For a sign-in the window lists the entries whose passkey has this relying party and that the site allows. For a
//!   registration it lists the logins of this site without a passkey, and a new entry. A credential that the site
//!   excluded is checked only after the person chose.
//! * The person chooses an entry, the browser's own window, or to cancel. Nothing is signed or saved before that
//!   click, and no command of an agent can make it.
//!
//! A registration here is saved at once, as KeePassXC does. The entry's earlier values stay in its history.

#[cfg(test)]
mod tests;

use crate::broker::{Broker, EntryRef};
use crate::entries::{
    self, Fields, append_entry, group_by_uuid, group_for, is_card, is_identity, is_secret_record, metadata,
};
use crate::extension_route::Channel;
use crate::extension_route::facts::document_origin;
use crate::extension_route::refusals::{ExtensionError, Result as RouteResult, require};
use crate::extension_route::versions::{self, Version};
use crate::failure::{Failure, refuse};
use crate::json::{Object, SecretObject, Value, has_only, json, refused};
use crate::passkeys::{
    Attachment, CreateOptions, GetOptions, MAX_REQUEST, NewPasskey, PasskeyError, Refusal, Registration,
    Result, change_entry, configured, credential_bytes, has_parts, not_verified, on_origin, page_options,
    pending, stored,
};
use crate::random;
use crate::site_url::Origin;
use crate::text::{strip, truncate};
use crate::versions::{in_groups, live_entries};
use akdbx_kdbx::{Entry, Vault};
use indexmap::IndexMap;
use parking_lot::{Condvar, Mutex};
use std::cell::Cell;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const PROTOCOL: i64 = 1;
/// The first extension with this window.
pub const EXTENSION_VERSION: Version = (0, 23, 0);
/// The script in the page gives up after 90 seconds, and the window ends before that.
const REQUEST_TTL: f64 = 85.0;
const MAX_PENDING: usize = 8;
const MAX_CANDIDATES: usize = 16;
const MAX_NAME: usize = 256;
const MAX_DOCUMENT_ID: usize = 128;

pub fn capabilities() -> Value {
    json!({"passkey_window_protocol": PROTOCOL,
           "extension_passkey_window_min_version": versions::text(EXTENSION_VERSION)})
}

/// Whether an entry can have a passkey: it is no card, identity or secret record.
pub fn usable(vault: &Vault, entry: Entry) -> bool {
    !(is_card(vault, entry) || is_identity(vault, entry) || is_secret_record(vault, entry))
}

/// The options of the page.
enum Asked {
    Get(GetOptions),
    Create(CreateOptions),
}

impl Asked {
    fn kind(&self) -> &'static str {
        match self {
            Asked::Get(_) => "get",
            Asked::Create(_) => "create",
        }
    }

    fn rp_id(&self) -> &str {
        match self {
            Asked::Get(options) => &options.rp_id,
            Asked::Create(options) => &options.rp_id,
        }
    }
}

/// Where a new passkey goes.
#[derive(Clone)]
pub enum Destination {
    /// A new entry with this title.
    New { title: String },
    /// A login that must still have this metadata.
    Existing { uuid: Uuid, metadata: Fields },
}

#[derive(Clone)]
enum Choice {
    /// Sign in with the passkey of this entry, which must still be this credential.
    Sign {
        uuid: Uuid,
        credential_id: String,
    },
    Save(Destination),
}

struct Candidate {
    /// What the window shows.
    label: Object,
    choice: Choice,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Decision {
    /// The number of the candidate.
    Use(usize),
    Cancel,
    /// The browser's own window answers the page.
    Fallback,
    Expired,
    Replaced,
    Locked,
}

#[derive(Default)]
struct Progress {
    /// Read when the open window asks, and never before: the page could measure the time.
    candidates: Option<Arc<Vec<Candidate>>>,
    decision: Option<Decision>,
    waiting: bool,
}

/// One call of a page that waits for a person.
struct WindowRequest {
    id: String,
    origin: Origin,
    channel: String,
    tab_id: i64,
    document_id: String,
    asked: Asked,
    expires: f64,
    rp_name: String,
    progress: Mutex<Progress>,
    decided: Condvar,
}

impl WindowRequest {
    /// Set the decision once. False when there is one already.
    fn finish(&self, decision: Decision) -> bool {
        let mut progress = self.progress.lock();
        if progress.decision.is_some() {
            return false;
        }
        progress.decision = Some(decision);
        self.decided.notify_all();
        true
    }

    fn summary(&self, now: f64) -> Value {
        let candidates = self.progress.lock().candidates.clone();
        let candidates = candidates.iter().flat_map(|candidates| candidates.iter()).enumerate();
        let candidates: Vec<Value> = candidates
            .map(|(index, candidate)| {
                let mut label = candidate.label.clone();
                label.insert("index".into(), json!(index));
                Value::Object(label)
            })
            .collect();
        let user = match &self.asked {
            Asked::Create(options) => options.username.as_str(),
            Asked::Get(_) => "",
        };
        json!({"request_id": self.id, "kind": self.asked.kind(), "origin": self.origin.to_string(),
               "rp_id": self.asked.rp_id(), "rp_name": self.rp_name, "user_name": user,
               "candidates": candidates, "expires_in": (self.expires - now).max(0.0) as i64})
    }
}

/// The calls that wait for a choice in the extension's window.
///
/// Lock order: the vault, the table, then the progress of one request.
#[derive(Default)]
pub struct PasskeyWindow {
    pending: Mutex<IndexMap<String, Arc<WindowRequest>>>,
}

fn label(vault: &Vault, entry: Entry) -> Object {
    let text = |value: Option<&str>| json!(truncate(value.unwrap_or_default(), MAX_NAME));
    let mut label = Object::new();
    label.insert("title".into(), text(entry.title(vault)));
    label.insert("username".into(), text(entry.username(vault)));
    label
}

fn fallback() -> Value {
    json!({"ok": true, "fallback": true})
}

impl PasskeyWindow {
    pub fn capabilities(&self) -> Value {
        capabilities()
    }

    /// End every waiting call at a lock. Nothing is signed or saved.
    pub fn clear(&self) {
        let pending = std::mem::take(&mut *self.pending.lock());
        for request in pending.values() {
            request.finish(Decision::Locked);
        }
    }

    // ----- the call of the page -----

    /// Take a page's call without an agent's pin. The answer opens the window or lets the browser answer.
    pub fn offer(&self, broker: &Broker, channel: &Channel, sealed: &Value) -> RouteResult<Value> {
        let payload = channel.open(Some(sealed), "passkey-offer").ok_or(ExtensionError::Refused)?;
        let text = payload.get("value").and_then(Value::as_str);
        let text = text.filter(|text| text.chars().count() <= MAX_REQUEST && payload.len() == 2);
        let text = text.ok_or(ExtensionError::Refused)?;
        let facts = payload.get("facts").and_then(Value::as_object).ok_or(ExtensionError::Refused)?;
        require(has_only(facts, &["tab_id", "document_id", "kind", "url"]))?;
        let tab_id = facts["tab_id"].as_i64().ok_or(ExtensionError::Refused)?;
        let document_id = facts["document_id"].as_str().ok_or(ExtensionError::Refused)?;
        require((1..=MAX_DOCUMENT_ID).contains(&document_id.chars().count()))?;
        let kind = match &facts["kind"] {
            Value::String(kind) if ["get", "create"].contains(&kind.as_str()) => kind.as_str(),
            Value::Array(_) | Value::Object(_) => return Err(ExtensionError::Failed),
            _ => return Err(ExtensionError::Refused),
        };
        let origin = facts["url"].as_str().and_then(|url| document_origin(url).ok());
        let (Some(origin), Some(options)) = (origin, page_options(text, kind)) else {
            return Ok(fallback());
        };
        // Only what the page sent decides whether the broker can answer. The vault decides nothing before the click.
        let asked = if kind == "get" {
            GetOptions::parse(&options, &origin).map(Asked::Get)
        } else {
            CreateOptions::parse(&options, &origin).map(Asked::Create)
        };
        let asked = match asked {
            Ok(asked) => asked,
            Err(PasskeyError::Refused(_)) => return Ok(fallback()),
            Err(PasskeyError::Failed) => return Err(ExtensionError::Failed),
        };
        if matches!(&asked, Asked::Create(options) if options.attachment == Attachment::CrossPlatform) {
            return Ok(fallback());
        }
        let rp_name = options.get("rp").filter(|_| kind == "create").and_then(|rp| rp["name"].as_str());
        let now = broker.clock.now();
        let request = Arc::new(WindowRequest {
            id: random::hex(16),
            origin,
            channel: channel.id.clone(),
            tab_id,
            document_id: document_id.to_owned(),
            asked,
            expires: now + REQUEST_TTL,
            rp_name: truncate(rp_name.unwrap_or_default(), MAX_NAME).to_owned(),
            progress: Mutex::default(),
            decided: Condvar::new(),
        });
        {
            let mut pending = self.pending.lock();
            prune(&mut pending, now);
            // One call for each tab: a newer one replaces an older one.
            pending.retain(|_, other| {
                let same = other.channel == channel.id && other.tab_id == tab_id;
                if same {
                    other.finish(Decision::Replaced);
                }
                !same
            });
            if pending.len() >= MAX_PENDING {
                return Ok(fallback());
            }
            pending.insert(request.id.clone(), request.clone());
        }
        let facts = json!({"request_id": request.id, "tab_id": tab_id});
        let values = SecretObject::of(&request.summary(now));
        let sealed = channel.seal(values, &facts, &format!("passkey-offer:{}", request.id));
        Ok(json!({"ok": true, "request_id": request.id, "sealed": sealed}))
    }

    fn find(&self, channel: &Channel, id: &Value) -> Option<Arc<WindowRequest>> {
        let request = self.pending.lock().get(id.as_str()?)?.clone();
        (request.channel == channel.id).then_some(request)
    }

    /// What the open window shows. The candidates are read from the vault now, once for each call.
    pub fn details(&self, broker: &Broker, channel: &Channel, id: &Value) -> RouteResult<Value> {
        let request = self.find(channel, id).ok_or(ExtensionError::Refused)?;
        if request.progress.lock().candidates.is_none() {
            let candidates = {
                let _vault = broker.lock_vault();
                match &request.asked {
                    Asked::Get(options) => sign_in_candidates(broker, options),
                    Asked::Create(options) => new_candidates(broker, options, &request),
                }
            };
            request.progress.lock().candidates.get_or_insert(Arc::new(candidates));
        }
        let values = SecretObject::of(&request.summary(broker.clock.now()));
        let context = format!("passkey-details:{}", request.id);
        let sealed = channel.seal(values, &json!({"request_id": request.id}), &context);
        Ok(json!({"ok": true, "sealed": sealed}))
    }

    // ----- the click -----

    pub fn decide(
        &self,
        broker: &Broker,
        channel: &Channel,
        id: &Value,
        sealed: &Value,
    ) -> RouteResult<Value> {
        let id = id.as_str().ok_or(ExtensionError::Refused)?;
        let payload = channel.open(Some(sealed), &format!("passkey-decide:{id}"));
        let payload = payload.ok_or(ExtensionError::Refused)?;
        let value = payload.get("value").and_then(Value::as_object).ok_or(ExtensionError::Refused)?;
        let known = value.keys().all(|key| key == "choice" || key == "index");
        require(known && payload.get("facts") == Some(&json!({"request_id": id})))?;
        let choice = match value.get("choice") {
            Some(Value::String(choice)) if ["use", "cancel", "fallback"].contains(&choice.as_str()) => {
                choice.as_str()
            }
            Some(Value::Array(_) | Value::Object(_)) => return Err(ExtensionError::Failed),
            _ => return Err(ExtensionError::Refused),
        };
        let mut pending = self.pending.lock();
        prune(&mut pending, broker.clock.now());
        let request = pending.get(id).filter(|request| request.channel == channel.id).cloned();
        let Some(request) = request else { return Ok(refused("This request ended.")) };
        let decision = match choice {
            "use" => {
                let count = request.progress.lock().candidates.as_ref().map_or(0, |found| found.len());
                let index = value.get("index").and_then(Value::as_u64);
                let index =
                    index.and_then(|index| usize::try_from(index).ok()).filter(|index| *index < count);
                let Some(index) = index else { return Ok(refused("invalid choice")) };
                Decision::Use(index)
            }
            "cancel" => Decision::Cancel,
            _ => Decision::Fallback,
        };
        if !request.finish(decision) {
            return Ok(refused("This request was already answered."));
        }
        if decision == Decision::Cancel && !request.progress.lock().waiting {
            // The page ended its call during the offer, or no window could open. No wait follows, so the call must
            // not hold its place until its time is over. Any other early choice stays for the wait that follows.
            pending.shift_remove(id);
        }
        Ok(json!({"ok": true}))
    }

    // ----- the answer for the page -----

    /// Wait for the choice, then sign or save. The answer is sealed to the extension.
    pub fn wait(&self, broker: &Broker, channel: &Channel, id: &Value) -> RouteResult<Value> {
        let request = self.find(channel, id).ok_or(ExtensionError::Refused)?;
        {
            let mut progress = request.progress.lock();
            require(!progress.waiting)?;
            progress.waiting = true;
        }
        /// Take the call out of the table at the end, in any way.
        struct Ended<'a>(&'a PasskeyWindow, &'a str);
        impl Drop for Ended<'_> {
            fn drop(&mut self) {
                let request = self.0.pending.lock().shift_remove(self.1);
                drop(request);
            }
        }
        let _ended = Ended(self, &request.id);

        let decision = {
            let left = Duration::try_from_secs_f64((request.expires - broker.clock.now()).max(0.0));
            let deadline = Instant::now() + left.unwrap_or_default();
            let mut progress = request.progress.lock();
            while progress.decision.is_none()
                && !request.decided.wait_until(&mut progress, deadline).timed_out()
            {}
            *progress.decision.get_or_insert(Decision::Expired)
        };
        let index = match decision {
            Decision::Fallback => return Ok(fallback()),
            Decision::Use(index) => index,
            _ => return Ok(refused("NotAllowedError")),
        };
        // A locked or closing broker answers instead of the operation, with no credential.
        let credential = Cell::new(None);
        let done = broker.answer_with_vault(true, || {
            Ok::<_, ExtensionError>(match self.complete(broker, &request, index) {
                Ok(response) => {
                    credential.set(Some(response));
                    json!({"ok": true})
                }
                Err(PasskeyError::Refused(refusal)) => refused(refusal.name),
                Err(PasskeyError::Failed) => refused("NotAllowedError"),
            })
        })?;
        let Some(credential) = credential.take() else {
            const NAMES: [&str; 5] =
                ["NotAllowedError", "InvalidStateError", "NotSupportedError", "SecurityError", "TypeError"];
            let name = done["error"].as_str().filter(|name| NAMES.contains(name));
            return Ok(refused(name.unwrap_or("NotAllowedError")));
        };
        let facts = json!({"request_id": request.id, "tab_id": request.tab_id, "document_id": request.document_id,
                           "kind": request.asked.kind()});
        let context = format!("passkey-window:{}", request.id);
        let sealed = channel.seal(SecretObject::of(&credential), &facts, &context);
        Ok(json!({"ok": true, "sealed": sealed}))
    }

    /// The credential for the page. The caller holds the vault lock.
    fn complete(&self, broker: &Broker, request: &WindowRequest, index: usize) -> Result<Value> {
        let candidates = request.progress.lock().candidates.clone().ok_or(PasskeyError::Failed)?;
        let choice = &candidates.get(index).ok_or(PasskeyError::Failed)?.choice;
        let origin = request.origin.to_string();
        match (&request.asked, choice) {
            (Asked::Get(options), Choice::Sign { uuid, credential_id }) => {
                let open = broker.vault().ok_or(PasskeyError::Failed)?;
                let current = live_entry(&open.vault, *uuid).and_then(|entry| stored(&open.vault, entry));
                let current = current
                    .filter(|stored| stored.credential_id == *credential_id && stored.rp_id == options.rp_id);
                let current = current.ok_or_else(|| Refusal::new("the passkey changed; try again"))?;
                current.sign(&origin, &options.challenge)
            }
            (Asked::Create(options), Choice::Save(destination)) => {
                self.save(broker, options, &origin, destination, None)
            }
            _ => Err(PasskeyError::Failed),
        }
    }

    /// Make a credential and save it at once. The caller holds the vault lock.
    ///
    /// `phone` limits the registration of a paired phone: the site of a new entry, and the groups that the phone may
    /// use. The first group gets the new passkey.
    pub fn save(
        &self,
        broker: &Broker,
        options: &CreateOptions,
        origin: &str,
        destination: &Destination,
        phone: Option<(&str, &[Uuid])>,
    ) -> Result<Value> {
        let (entry_url, groups) = phone.unwrap_or((origin, &[]));
        broker.writes.require_available(broker)?;
        let open = broker.vault().ok_or(PasskeyError::Failed)?;
        let vault = &open.vault;
        // The account of the site has a credential of this vault already, so a new one is not made. That is asked only
        // after the choice, as an authenticator does. A phone with groups has only the credentials in them.
        let visible = |entry: &Entry| groups.is_empty() || in_groups(vault, *entry, groups);
        let excluded = live_entries(vault).into_iter().filter(visible).any(|entry| {
            let stored = stored(vault, entry).filter(|stored| stored.rp_id == options.rp_id);
            let id = stored.and_then(|stored| credential_bytes(&stored.credential_id));
            id.is_some_and(|id| options.exclude.contains(&id))
        });
        if excluded {
            const EXCLUDED: &str = "the vault already holds a passkey that the site excluded";
            return Err(Refusal::with_name(EXCLUDED, "InvalidStateError").into());
        }
        // The key of a phone is eligible for a backup, but not backed up yet.
        let backed_up = phone.is_none();
        let registration = Registration {
            rp_id: &options.rp_id,
            origin,
            challenge: &options.challenge,
            attachment: options.attachment.name(),
            cred_props: options.cred_props,
            backed_up,
        };
        let (passkey, response) = NewPasskey::new(registration.create(), options, backed_up);
        match destination {
            Destination::New { title } => {
                let values: Fields =
                    [("title", title.as_str()), ("username", &options.username), ("url", entry_url)]
                        .map(|(key, value)| (key.to_owned(), value.to_owned()))
                        .into();
                save_new(broker, &passkey, &values, groups)?;
            }
            Destination::Existing { uuid, metadata } => {
                let entry = live_entry(vault, *uuid)
                    .filter(|entry| !configured(vault, *entry) && !pending(vault, *entry))
                    .ok_or_else(|| Refusal::new("the entry changed; try again"))?;
                let found = EntryRef { open: open.clone(), entry };
                save_in(broker, &passkey, &found, *uuid, metadata)?;
            }
        }
        Ok(response)
    }
}

/// End the calls whose time is over, except one that a thread waits for: that ends by itself.
fn prune(pending: &mut IndexMap<String, Arc<WindowRequest>>, now: f64) {
    pending.retain(|_, request| {
        let ended = request.expires <= now && !request.progress.lock().waiting;
        if ended {
            request.finish(Decision::Expired);
        }
        !ended
    });
}

fn live_entry(vault: &Vault, uuid: Uuid) -> Option<Entry> {
    let mut found = live_entries(vault).into_iter().filter(|entry| entry.uuid(vault) == Some(uuid));
    found.next().filter(|_| found.next().is_none())
}

/// The entries whose passkey is for this relying party and that the site allows.
fn sign_in_candidates(broker: &Broker, options: &GetOptions) -> Vec<Candidate> {
    let Some(open) = broker.vault() else { return Vec::new() };
    let vault = &open.vault;
    let candidate = |entry: Entry| {
        let stored = stored(vault, entry).filter(|stored| stored.rp_id == options.rp_id)?;
        let credential = credential_bytes(&stored.credential_id)?;
        if !options.allow.is_empty() && !options.allow.contains(&credential) {
            return None;
        }
        let mut label = label(vault, entry);
        if !stored.username.is_empty() {
            label.insert("username".into(), json!(truncate(&stored.username, MAX_NAME)));
        }
        let choice = Choice::Sign { uuid: entry.uuid(vault)?, credential_id: stored.credential_id };
        Some(Candidate { label, choice })
    };
    let usable = live_entries(vault).into_iter().filter(|entry| usable(vault, *entry));
    usable.filter_map(candidate).take(MAX_CANDIDATES).collect()
}

/// The logins of this site without any part of a passkey, and a new entry. With no candidate the window says that
/// the broker cannot save now.
fn new_candidates(broker: &Broker, options: &CreateOptions, request: &WindowRequest) -> Vec<Candidate> {
    let Some(open) = broker.vault().filter(|_| broker.writes.require_available(broker).is_ok()) else {
        return Vec::new();
    };
    let vault = &open.vault;
    let candidate = |entry: Entry| {
        let free = usable(vault, entry) && !has_parts(vault, entry) && !pending(vault, entry);
        if !free || !on_origin(vault, entry, &request.origin) {
            return None;
        }
        let destination =
            Destination::Existing { uuid: entry.uuid(vault)?, metadata: metadata(vault, entry) };
        Some(Candidate { label: label(vault, entry), choice: Choice::Save(destination) })
    };
    let mut found: Vec<_> =
        live_entries(vault).into_iter().filter_map(candidate).take(MAX_CANDIDATES - 1).collect();
    let name = strip(&request.rp_name);
    let title = truncate(if name.is_empty() { &options.rp_id } else { name }, MAX_NAME).to_owned();
    let label = json!({"title": title, "username": truncate(&options.username, MAX_NAME), "new": true});
    if let Value::Object(label) = label {
        found.push(Candidate { label, choice: Choice::Save(Destination::New { title }) });
    }
    found
}

fn save_new(
    broker: &Broker,
    passkey: &NewPasskey,
    values: &Fields,
    groups: &[Uuid],
) -> std::result::Result<(), Failure> {
    let created = Cell::new(None);
    broker.commit(
        |candidate| {
            let group = match groups.first() {
                Some(group) => group_by_uuid(candidate, *group)?,
                None => group_for(candidate, "", false)?,
            };
            let entry = append_entry(candidate, group, values, "", None);
            passkey.write(candidate, entry);
            created.set(entry.uuid(candidate));
            Ok(())
        },
        |candidate| {
            let entry = created.get().and_then(|uuid| live_entry(candidate, uuid));
            match entry {
                Some(entry) if passkey.is_saved(candidate, entry) => Ok(()),
                _ => Err(not_verified()),
            }
        },
    )?;
    broker.writes.invalidate_revision(broker, None);
    Ok(())
}

fn save_in(
    broker: &Broker,
    passkey: &NewPasskey,
    found: &EntryRef,
    uuid: Uuid,
    values: &Fields,
) -> std::result::Result<(), Failure> {
    change_entry(
        broker,
        found,
        uuid,
        values,
        |vault, entry| {
            if configured(vault, entry) || pending(vault, entry) {
                return refuse("entry changed; search again");
            }
            let changed = entries::next_version_time(vault, entry, &broker.wall_clock, None)?;
            entry.save_history(vault);
            passkey.write(vault, entry);
            entries::set_modified(vault, entry, changed);
            Ok(())
        },
        |vault, entry| passkey.is_saved(vault, entry),
    )
}
