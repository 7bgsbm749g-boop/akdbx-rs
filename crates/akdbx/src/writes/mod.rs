//! Private writes: what an agent may prepare, and what only the user's own page may save.
//!
//! A write starts as a pending record that is bound to the vault revision. A private page or a generated
//! password finishes it, or it ends unused. The record never leaves the broker; an agent sees its handle and
//! its state. Every operation here runs under the vault lock, and the record store has a short lock of its
//! own, so that a page can ask whether its token is live while a save runs.

mod approvals;
mod card;
mod generated;
mod identity;
mod login;
mod organize;
mod passwordless;
mod processors;
mod totp;
mod urls;

pub use approvals::{App, app_approval_capabilities};
pub use card::{EXPIRED_CARD, FAILED_CARD, STALE_CARD};
pub use generated::generated_capabilities;
pub use organize::{entry_edit_capabilities, entry_organize_capabilities};
pub use passwordless::{passwordless_capabilities, sso_capabilities, sso_note};
pub use urls::{additional_urls_capabilities, cross_site_url_capabilities};

use crate::broker::Broker;
use crate::entries::Fields;
use crate::failure::{Failure, Outcome, refuse};
use crate::json::{Object, Value, json};
use crate::processor_list::SUBMITTERS;
use crate::random;
use crate::totp::Configuration;
use chrono::DateTime;
use indexmap::IndexMap;
use parking_lot::{Mutex, RwLock};
use std::collections::BTreeSet;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const BLANK_ENTRY_PROTOCOL: i64 = 1;
pub const PAGE_LIFETIME_PROTOCOL: i64 = 1;
pub const SECRET_SAVE_PROTOCOL: i64 = 1;
const MAX_WRITES: usize = 64;
/// The lifetime of a private save page, in whole minutes.
pub const PAGE_MINUTES: u64 = 5;
pub const PAGE_MINUTES_MAX: u64 = 30;
/// A person types a whole login on this page, often on a phone, so it stays open longer.
pub const BLANK_ENTRY_MINUTES: u64 = 15;
/// A signed submission stays readable this long after its approval, in seconds.
const SUBMISSION_KEEP: f64 = 30.0 * 60.0;

pub const STALE: &str = "stale write; search and start again";
const NOT_CONFIRMED: &str = "save failed; vault update not confirmed";
const UNKNOWN_HANDLE: &str = "unknown or expired handle; search again";
const DUPLICATE: &str = "duplicate site/account; select an existing entry";
const UNAVAILABLE: &str = "private writes unavailable; check activation, vault/key changes and path safety";
const NO_PASSWORD: &str = "passwordless record has no separate password; use its sign-in method";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Password,
    Totp,
    Card,
    Identity,
    /// These pages widen what may receive a secret: approve with the master password, or decline.
    Url,
    Processor,
    App,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Password => "password",
            Kind::Totp => "totp",
            Kind::Card => "card",
            Kind::Identity => "identity",
            Kind::Url => "url",
            Kind::Processor => "processor",
            Kind::App => "app",
        }
    }

    pub fn is_approval(self) -> bool {
        matches!(self, Kind::Url | Kind::Processor | Kind::App)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Pending,
    Saved,
    Failed,
    Cancelled,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Saved => "saved",
            State::Failed => "failed",
            State::Cancelled => "cancelled",
        }
    }
}

/// The two new-password fields of a site's form.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum GeneratedField {
    Password,
    Confirmation,
}

impl GeneratedField {
    pub fn name(self) -> &'static str {
        match self {
            GeneratedField::Password => "password",
            GeneratedField::Confirmation => "confirmation",
        }
    }

    fn needed(single_field: bool) -> &'static [GeneratedField] {
        if single_field {
            &[GeneratedField::Password]
        } else {
            &[GeneratedField::Password, GeneratedField::Confirmation]
        }
    }
}

#[derive(Clone)]
pub struct Write {
    pub handle: String,
    pub kind: Kind,
    /// The page's secret. Only the private URL holds it.
    pub token: String,
    pub expires: f64,
    /// The time that the page shows as its end.
    pub expires_at: Option<f64>,
    pub revision: u64,
    pub values: Fields,
    /// The entry to change; `None` for a new one.
    pub uuid: Option<Uuid>,
    pub state: State,
    pub error: Option<String>,
    /// A generated password has no page: the agent commits it after the site accepted it.
    pub private_page: bool,
    password: Option<Zeroizing<String>>,
    filled: BTreeSet<GeneratedField>,
    fill_refs: IndexMap<String, GeneratedField>,
    /// The site's form has one new-password field. It is set once, when the write starts.
    single_field: bool,
    /// Replace a TOTP configuration that the entry has already.
    replace: bool,
    pub import_candidates: Vec<Configuration>,
    pub import_nonce: Option<String>,
    pub import_source: String,
    /// The fields that an identity page shows and accepts.
    pub fields: Vec<String>,
    /// The origin that a page asks the user to approve, with a `/` at the end.
    pub url: Option<String>,
    /// The unlock link when the page was made. A new link or a block ends the page.
    pub link_generation: u64,
    pub app: Option<App>,
    submission: Option<Value>,
    submission_error: Option<String>,
}

impl Write {
    fn new(kind: Kind, expires: f64, revision: u64, values: Fields, uuid: Option<Uuid>) -> Write {
        Write {
            handle: random::hex(32),
            kind,
            token: random::url_safe(32),
            expires,
            expires_at: None,
            revision,
            values,
            uuid,
            state: State::Pending,
            error: None,
            private_page: true,
            password: None,
            filled: BTreeSet::new(),
            fill_refs: IndexMap::new(),
            single_field: false,
            replace: false,
            import_candidates: Vec::new(),
            import_nonce: None,
            import_source: String::new(),
            fields: Vec::new(),
            url: None,
            link_generation: 0,
            app: None,
            submission: None,
            submission_error: None,
        }
    }

    /// A new login gets all its metadata from the private form.
    pub fn needs_destination(&self) -> bool {
        self.kind == Kind::Password && self.uuid.is_none() && self.values.is_empty()
    }

    pub fn is_generated(&self) -> bool {
        self.password.is_some()
    }

    /// The new authenticator key takes the place of a saved one.
    pub fn replaces_totp(&self) -> bool {
        self.replace
    }

    fn clear_secrets(&mut self) {
        self.password = None;
        self.fill_refs.clear();
        self.clear_import();
    }

    fn clear_import(&mut self) {
        self.import_candidates.clear();
        self.import_nonce = None;
    }

    fn has_token(&self, token: &str) -> bool {
        self.token.as_bytes().ct_eq(token.as_bytes()).into()
    }
}

#[derive(Default)]
struct Store {
    operations: IndexMap<String, Write>,
    /// It changes with every change of the vault, and makes every earlier write stale.
    revision: u64,
}

pub struct Writes {
    store: Mutex<Store>,
    public_base: RwLock<Option<String>>,
    /// The allowed signers of submissions to the built-in card processor list.
    pub submitters: RwLock<&'static str>,
}

impl Default for Writes {
    fn default() -> Writes {
        Writes {
            store: Mutex::default(),
            public_base: RwLock::default(),
            submitters: RwLock::new(SUBMITTERS),
        }
    }
}

pub fn page_lifetime_capabilities() -> Value {
    json!({"save_page_lifetime_protocol": PAGE_LIFETIME_PROTOCOL, "save_page_max_minutes": PAGE_MINUTES_MAX})
}

/// The operator can pipe a secret to the CLI; it goes to the protected password field.
pub fn secret_save_capabilities() -> Value {
    json!({"secret_save_protocol": SECRET_SAVE_PROTOCOL, "secret_save_field": "password"})
}

/// Whether a request has every key of `required` and no other key than those and `optional`.
pub fn has_keys(request: &Object, required: &[&str], optional: &[&str]) -> bool {
    required.iter().all(|key| request.contains_key(*key))
        && request.keys().all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str()))
}

pub fn is_protocol(request: &Object, key: &str, version: i64) -> bool {
    request.get(key).and_then(Value::as_i64) == Some(version)
}

/// The seconds that a prepared page stays valid.
///
/// `valid_minutes` is optional. A page stops when the vault locks, and an open page is no use of the vault,
/// so the lifetime is never longer than the idle timeout: the reported end is then the latest time at which
/// the page can work.
pub fn page_lifetime(request: &Object, lock_timeout: u64, default_minutes: u64) -> Outcome<u64> {
    let Some(minutes) = request.get("valid_minutes") else {
        return Ok((default_minutes * 60).min(lock_timeout));
    };
    let minutes = match minutes.as_u64() {
        Some(minutes) if (1..=PAGE_MINUTES_MAX).contains(&minutes) => minutes,
        _ => return refuse(format!("valid_minutes must be a whole number from 1 to {PAGE_MINUTES_MAX}")),
    };
    if minutes * 60 > lock_timeout {
        return refuse("valid_minutes is longer than the vault lock timeout");
    }
    Ok(minutes * 60)
}

/// An ISO 8601 UTC time to the second, for example `2026-11-26T12:30:00Z`.
pub fn time_text(timestamp: f64) -> String {
    DateTime::from_timestamp(timestamp as i64, 0)
        .map(|time| time.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default()
}

/// Add keys to a JSON object.
fn extend(answer: &mut Value, more: Value) {
    if let (Value::Object(answer), Value::Object(more)) = (answer, more) {
        answer.extend(more);
    }
}

impl Writes {
    pub fn public_base(&self) -> Option<String> {
        self.public_base.read().clone()
    }

    pub fn set_public_base(&self, base: Option<String>) {
        *self.public_base.write() = base;
    }

    pub fn revision(&self) -> u64 {
        self.store.lock().revision
    }

    /// The address of a private page.
    fn page_url(&self, route: &str, token: &str) -> String {
        let base = self.public_base().unwrap_or_default();
        format!("{}/{route}?token={token}", base.trim_end_matches('/'))
    }

    /// Whether writes can start. `refresh` reads a changed key file again; a check during a delivery does not.
    pub fn available(&self, broker: &Broker, refresh: bool) -> bool {
        let Some(open) = broker.vault() else { return false };
        let Some(store) = open.store.as_ref().filter(|store| !store.recovery_required()) else {
            return false;
        };
        self.public_base().is_some()
            && if refresh { store.check_write_inputs().unwrap_or(false) } else { store.writable() }
    }

    pub fn require_available(&self, broker: &Broker) -> Outcome<()> {
        if self.available(broker, true) { Ok(()) } else { refuse(UNAVAILABLE) }
    }

    fn require_pages(&self) -> Outcome<()> {
        match self.public_base() {
            Some(_) => Ok(()),
            None => refuse("private pages unavailable; check activation"),
        }
    }

    /// Remove the writes whose time is over, and tell the pages' subscriptions.
    pub fn prune(&self, broker: &Broker) {
        let now = broker.clock.now();
        let mut ended = Vec::new();
        self.store.lock().operations.retain(|_, write| {
            if write.expires <= now && write.state == State::Pending {
                ended.push((write.handle.clone(), write.kind, write.private_page));
            }
            write.expires > now
        });
        for (handle, kind, page) in ended {
            broker.publish_write(&handle, kind, page, "expired");
        }
    }

    /// Something is here that [`Writes::prune`] ends later.
    pub fn is_holding(&self) -> bool {
        !self.store.lock().operations.is_empty()
    }

    pub fn get(&self, broker: &Broker, handle: Option<&Value>) -> Option<Write> {
        self.prune(broker);
        self.store.lock().operations.get(handle?.as_str()?).cloned()
    }

    /// The state of a write that ended or not, without a look at its time.
    pub fn state_of(&self, handle: &str) -> Option<State> {
        self.store.lock().operations.get(handle).map(|write| write.state)
    }

    fn insert(&self, write: Write) {
        self.store.lock().operations.insert(write.handle.clone(), write);
    }

    pub fn update<T>(&self, handle: &str, change: impl FnOnce(&mut Write) -> T) -> Option<T> {
        self.store.lock().operations.get_mut(handle).map(change)
    }

    fn check_room(&self, message: &'static str) -> Outcome<()> {
        if self.store.lock().operations.len() >= MAX_WRITES { refuse(message) } else { Ok(()) }
    }

    /// Tell the subscriptions the result of a write that ended.
    pub fn notify_result(&self, broker: &Broker, handle: &str) {
        let ended = self.update(handle, |write| (write.kind, write.private_page, write.state));
        if let Some((kind, page, state)) = ended.filter(|(_, _, state)| *state != State::Pending) {
            broker.publish_write(handle, kind, page, state.name());
        }
    }

    /// The vault changed. Every other pending write is stale now: fail it at once, so that a page's
    /// subscription gets its result, and drop every handle that an agent holds.
    pub fn invalidate_revision(&self, broker: &Broker, current: Option<&str>) {
        broker.clear_selections();
        let mut ended = Vec::new();
        {
            let mut store = self.store.lock();
            store.revision += 1;
            for write in store.operations.values_mut().filter(|write| Some(write.handle.as_str()) != current)
            {
                write.clear_import();
                if write.state == State::Pending {
                    write.state = State::Failed;
                    write.error = Some(STALE.to_owned());
                    write.clear_secrets();
                    ended.push(write.handle.clone());
                }
            }
        }
        for handle in ended {
            self.notify_result(broker, &handle);
        }
        broker.clear_handles();
    }

    /// After a lock, keep only what a status request needs.
    pub fn keep_receipts(&self) {
        for write in self.store.lock().operations.values_mut() {
            write.token = random::url_safe(32);
            let named = matches!(write.kind, Kind::Card | Kind::Identity) && write.state == State::Saved;
            write.values.retain(|key, _| named && matches!(key.as_str(), "title" | "group"));
            write.uuid = None;
            write.filled.clear();
            write.clear_secrets();
            write.import_source.clear();
        }
    }

    /// Whether a page with this token can still save. It takes no vault lock, because a save holds that lock
    /// while it works, and a form must not wait for it.
    pub fn issued(&self, token: &str, kind: Kind) -> bool {
        let store = self.store.lock();
        store
            .operations
            .values()
            .any(|write| write.kind == kind && write.state == State::Pending && write.has_token(token))
    }

    /// The pending write of a private page, for the present revision of an open vault.
    pub fn by_token(&self, broker: &Broker, token: &str, kind: Kind) -> Option<Write> {
        {
            let session = broker.session.state();
            if session.closing || session.due() {
                return None;
            }
        }
        self.prune(broker);
        let store = self.store.lock();
        let live = |write: &&Write| {
            write.revision == store.revision
                && write.has_token(token)
                && write.state == State::Pending
                && write.password.is_none()
                && write.kind == kind
        };
        store.operations.values().find(live).cloned()
    }

    /// Why a page's token opens no form any more, and the message of a failed save.
    pub fn page_state(&self, broker: &Broker, token: &str, kind: Kind) -> (&'static str, Option<String>) {
        self.prune(broker);
        let store = self.store.lock();
        let Some(write) =
            store.operations.values().find(|write| write.kind == kind && write.has_token(token))
        else {
            return ("expired", None);
        };
        match write.state {
            State::Saved => ("saved", None),
            State::Cancelled => ("cancelled", None),
            _ if write.revision != store.revision || write.error.as_deref() == Some(STALE) => ("stale", None),
            State::Failed => ("failed", write.error.clone()),
            State::Pending => ("expired", None),
        }
    }

    /// Prepare a private page and return its receipt. `adjust` sets what is special for this kind of page.
    pub fn prepared_page(
        &self,
        broker: &Broker,
        kind: Kind,
        request: &Object,
        values: Fields,
        uuid: Option<Uuid>,
        adjust: impl FnOnce(&mut Write),
    ) -> Outcome<Value> {
        let lifetime = page_lifetime(request, broker.session.timeout, PAGE_MINUTES)?;
        self.prune(broker);
        self.check_room("too many pending writes")?;
        let mut write = Write::new(kind, broker.clock.now() + lifetime as f64, self.revision(), values, uuid);
        let ends = broker.wall_clock.now() + lifetime as f64;
        write.expires_at = Some(ends);
        adjust(&mut write);
        let receipt = json!({"ok": true, "state": "pending", "write_handle": write.handle,
                             "private_url": self.page_url(kind.name(), &write.token),
                             "expires_in": lifetime, "expires_at": time_text(ends)});
        self.insert(write);
        Ok(receipt)
    }

    /// The write that a page or a commit acts on, while it can still be saved.
    fn live(&self, broker: &Broker, handle: &str, kind: Kind) -> Option<Write> {
        let store = self.store.lock();
        let write = store.operations.get(handle)?;
        (write.kind == kind && write.state == State::Pending && write.expires > broker.clock.now())
            .then(|| write.clone())
    }

    /// One attempt uses up a private authorization, also when it fails.
    fn attempt(
        &self,
        broker: &Broker,
        write: &Write,
        invalid: &'static str,
        other: &'static str,
        save: impl FnOnce() -> Outcome<()>,
    ) -> Value {
        self.update(&write.handle, |write| {
            write.state = State::Failed;
            write.clear_import();
        });
        self.conclude(broker, &write.handle, invalid, other, save())
    }

    /// Record how a save ended, tell the subscriptions, and make the answer for the page.
    fn conclude(
        &self,
        broker: &Broker,
        handle: &str,
        invalid: &'static str,
        other: &'static str,
        result: Outcome<()>,
    ) -> Value {
        let answer = match result {
            Ok(()) => {
                self.update(handle, |write| {
                    write.state = State::Saved;
                    write.clear_secrets();
                });
                json!({"ok": true, "state": "saved"})
            }
            Err(error) => {
                let error = error.text(if error == Failure::Invalid { invalid } else { other });
                self.update(handle, |write| {
                    write.state = State::Failed;
                    write.error = Some(error.clone());
                    write.clear_secrets();
                });
                json!({"ok": false, "error": error})
            }
        };
        self.notify_result(broker, handle);
        answer
    }

    /// The state of a write. A pending write of an earlier revision is reported as failed, also to a cancel.
    pub fn status(&self, broker: &Broker, handle: Option<&Value>, cancel: bool) -> Value {
        self.prune(broker);
        let mut store = self.store.lock();
        let revision = store.revision;
        let write = handle.and_then(Value::as_str).and_then(|handle| store.operations.get_mut(handle));
        let Some(write) = write else {
            return json!({"ok": false, "error": "unknown or expired write; start again"});
        };
        if write.state == State::Pending && write.revision != revision {
            write.state = State::Failed;
            write.error = Some(STALE.to_owned());
            write.clear_secrets();
        }
        if cancel && write.state == State::Pending {
            write.state = State::Cancelled;
            write.clear_secrets();
        }
        let write = write.clone();
        drop(store);
        self.notify_result(broker, &write.handle);
        let mut answer = json!({"ok": true, "state": write.state.name()});
        if let Some(error) = &write.error {
            answer["error"] = json!(error);
        }
        if matches!(write.kind, Kind::Card | Kind::Identity) && write.state == State::Saved {
            // The page can change the title, and the group of a card: report what was saved.
            answer["title"] = json!(write.values.get("title"));
            answer["group"] = json!(write.values.get("group"));
        }
        if let Some(submission) = write.submission {
            answer["submission"] = submission;
        }
        if let Some(error) = write.submission_error {
            answer["submission_error"] = json!(error);
        }
        answer
    }

    /// The user declined an approval page: nothing is written, and the page is used up.
    pub fn decline_approval(&self, broker: &Broker, handle: &str) -> bool {
        let declined = self.update(handle, |write| {
            let open = write.kind.is_approval() && write.state == State::Pending;
            if open {
                write.state = State::Cancelled;
                write.error = Some("declined on the approval page".to_owned());
            }
            open
        });
        if declined == Some(true) {
            self.notify_result(broker, handle);
        }
        declined == Some(true)
    }

    /// End a page because its unlock link ended.
    pub fn fail(&self, broker: &Broker, handle: &str, error: &str) {
        self.update(handle, |write| {
            write.state = State::Failed;
            write.error = Some(error.to_owned());
        });
        self.notify_result(broker, handle);
    }

    /// End the approval pages that an earlier unlock link made, after a block or a new link.
    pub fn end_old_pages(&self, broker: &Broker, generation: u64, error: &str) {
        let old: Vec<String> = {
            let store = self.store.lock();
            let old = |write: &&Write| {
                write.kind.is_approval()
                    && write.state == State::Pending
                    && write.link_generation != generation
            };
            store.operations.values().filter(old).map(|write| write.handle.clone()).collect()
        };
        for handle in old {
            self.fail(broker, &handle, error);
        }
    }

    /// The page server ended: no page can finish a write any more.
    pub fn close(&self) {
        self.set_public_base(None);
        for write in self.store.lock().operations.values_mut() {
            write.clear_secrets();
            if write.state == State::Pending {
                write.state = State::Cancelled;
            }
        }
    }

    fn check_revision(&self, write: &Write, stale: &'static str) -> Outcome<()> {
        if write.revision == self.revision() { Ok(()) } else { refuse(stale) }
    }
}
