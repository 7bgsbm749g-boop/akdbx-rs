//! The fill budget, and passkey approvals for the fills above it.
//!
//! There is no budget until the user sets up an approval passkey: a private page that needs the master password,
//! then the passkey of a phone or a security key. From then on, a fill of a vault secret runs without a question
//! when its entry was filled in the last 30 days, or when fewer than three new entries were filled in the last 24
//! hours. Any other fill is refused until the user approves its entry on a private page that names the entries. The
//! broker checks the passkey's signature over its own one-time challenge, so a program that can only reach the
//! broker's socket cannot approve.
//!
//! The budget stops a misused socket from reading the whole vault one fill at a time. It protects only when nothing
//! else of the user's account can change the broker. Its state (the public key of the passkey, and which entries
//! were filled when) is in the broker's private state folder. A delivery to a paired phone counts as a use, but it
//! is never refused: each one needs the user's biometric on the phone.

use crate::broker::link::rp_id;
use crate::broker::{Broker, EntryRef};
use crate::cards;
use crate::clock::Clock;
use crate::entries::{is_card, is_identity};
use crate::json::{Object, Value, json, refused};
use crate::notifications::UnlockNotifications;
use crate::page_html;
use crate::quick_unlock::{Assertion, PublicKey, b64u, page_origin, unb64u};
use crate::random;
use crate::writes::has_keys;
use indexmap::IndexMap;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::sync::Arc;

/// A fill of an entry that was filled within this time is not new.
const RECENT: f64 = 30.0 * 86400.0;
const WINDOW: f64 = 86400.0;
const NEW_PER_WINDOW: usize = 3;
/// The uses in all vaults together: one file holds the record of every vault.
const MAX_USED: usize = 4000;
pub const MAX_APPROVERS: usize = 4;
pub const LINK_LIFETIME: f64 = 600.0;
pub const DEFAULT_MINUTES: i64 = 60;
pub const MAX_MINUTES: i64 = 24 * 60;
pub const MAX_ENTRIES: usize = 32;
pub const MAX_LABEL: usize = 80;
const MAX_PENDING: usize = 16;
const MAX_FAILURES: u32 = 3;
const MAX_CHALLENGES: usize = 8;
/// The approvals that one status answer lists.
pub const MAX_LISTED: usize = 32;
/// The fills of vault secrets. Each names the handle of an entry.
pub const ACTIONS: [&str; 6] =
    ["fill", "fill-totp", "fill-card", "fill-identity", "namecheap-domains", "android-google-sign-in"];
pub const CONTROL: [&str; 4] = ["approver-enroll", "approver-remove", "approver-status", "approve"];
pub const APPROVER_ROUTE: &str = "/approver";
pub const SETUP_ROUTE: &str = "/approver/setup";
pub const APPROVE_ROUTE: &str = "/approve";
pub const REFUSED: &str = "fill budget reached: this entry was not filled in the last 30 days, and 3 new entries were \
                           filled in the last 24 hours. Run akdbx approve --handle with the same handle, give the \
                           user the private link to approve it with their passkey, then fill again";
pub const UNREADABLE: &str = "the fill budget state cannot be read; nothing was filled";
/// Every refusal of a fill by the budget.
pub const REFUSALS: [&str; 2] = [REFUSED, UNREADABLE];
/// The answer to an approval page whose link was used or is over.
pub const GONE: &str = "this approval link was used or has expired";

pub fn capabilities() -> Value {
    json!({"fill_budget_protocol": 1})
}

/// The saved state is damaged or cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Unreadable;

/// What an approval page shows of an entry, never a secret. An approval covers only an entry that still looks so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub kind: &'static str,
    pub title: String,
    pub group: String,
    /// The account of a login, or the brand and last digits of a card.
    pub detail: String,
}

pub fn describe(entry: &EntryRef) -> Shown {
    let (vault, item) = (entry.vault(), entry.entry);
    let mut path: Vec<String> = item.path(vault).into_iter().map(Option::unwrap_or_default).collect();
    path.pop();
    let (kind, detail) = if is_card(vault, item) {
        let shown = cards::metadata(vault, item)
            .map(|card| format!("{} ending {}", card.brand.name(), card.last_four));
        ("Card", shown.unwrap_or_default())
    } else if is_identity(vault, item) {
        ("Identity", String::new())
    } else {
        let texts = [item.username(vault), item.url(vault)];
        let texts: Vec<&str> = texts.into_iter().flatten().filter(|text| !text.is_empty()).collect();
        ("Login", texts.join(" "))
    };
    Shown { kind, title: item.title(vault).unwrap_or_default().to_owned(), group: path.join("/"), detail }
}

/// The saved record of one vault.
#[derive(Clone, Default)]
struct Record {
    approvers: Vec<Object>,
    /// The time of the last fill of each entry.
    used: IndexMap<String, f64>,
    /// When new entries were filled.
    new: Vec<f64>,
}

type State = IndexMap<String, Record>;

fn text<'a>(object: &'a Object, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}

fn is_approver(item: &Object) -> bool {
    ["rp_id", "credential", "public_key"].iter().all(|key| text(item, key).is_some())
        && item.get("alg").and_then(Value::as_i64).is_some_and(|alg| [-7, -8, -257].contains(&alg))
        && item.get("count").is_some_and(|count| count.is_i64() || count.is_u64())
}

fn read_record(data: &Object) -> Option<Record> {
    let mut record = Record::default();
    if let Some(approvers) = data.get("approvers") {
        for item in approvers.as_array()? {
            record.approvers.push(item.as_object().filter(|item| is_approver(item))?.clone());
        }
    }
    if let Some(used) = data.get("used") {
        for (key, time) in used.as_object()? {
            record.used.insert(key.clone(), time.as_f64()?);
        }
    }
    if let Some(new) = data.get("new") {
        record.new = new.as_array()?.iter().map(Value::as_f64).collect::<Option<_>>()?;
    }
    Some(record)
}

fn read_state(data: Option<Object>) -> Option<State> {
    let Some(vaults) = data.and_then(|mut data| data.remove("vaults")) else { return Some(State::new()) };
    let vaults = vaults.as_object()?.iter();
    vaults.map(|(key, record)| Some((key.clone(), read_record(record.as_object()?)?))).collect()
}

/// A time as it is saved: whole seconds.
fn saved_time(time: f64) -> Value {
    if time.fract() == 0.0 && time.abs() < 9e15 { json!(time as i64) } else { json!(time) }
}

fn write_state(state: &State) -> Object {
    let mut vaults = Object::new();
    for (key, record) in state {
        let used: Object = record.used.iter().map(|(key, time)| (key.clone(), saved_time(*time))).collect();
        let new: Vec<Value> = record.new.iter().map(|time| saved_time(*time)).collect();
        vaults.insert(key.clone(), json!({"approvers": record.approvers, "used": used, "new": new}));
    }
    Object::from_iter([("v".to_owned(), json!(1)), ("vaults".to_owned(), Value::Object(vaults))])
}

/// The times of the last 24 hours. A time ahead of the clock, which was set back, still counts.
fn window(times: &[f64], now: f64) -> Vec<f64> {
    times.iter().copied().filter(|time| *time > now - WINDOW).collect()
}

/// Record a fill of an entry. Above the limit for all vaults together, the uses older than 30 days go first, then
/// the oldest.
fn note_used(state: &mut State, vault: &str, key: &str, now: f64) {
    state.entry(vault.to_owned()).or_default().used.insert(key.to_owned(), now.trunc());
    let count = |state: &State| state.values().map(|record| record.used.len()).sum::<usize>();
    if count(state) <= MAX_USED {
        return;
    }
    for record in state.values_mut() {
        record.used.retain(|_, time| *time > now - RECENT);
    }
    let excess = count(state).saturating_sub(MAX_USED);
    let mut uses: Vec<(f64, usize, String)> = Vec::new();
    for (index, record) in state.values().enumerate() {
        uses.extend(record.used.iter().map(|(key, time)| (*time, index, key.clone())));
    }
    uses.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| (a.1, &a.2).cmp(&(b.1, &b.2))));
    for (_, index, key) in uses.into_iter().take(excess) {
        state[index].used.shift_remove(&key);
    }
}

/// Check a passkey's signed answer for this page, and return its sign count. `challenge` says whether the text is a
/// live one-time challenge of the page, and ends it.
fn verify_assertion(
    record: &Object,
    page: (&str, &str),
    challenge: impl FnOnce(&str) -> bool,
    answer: &Assertion<'_>,
) -> Option<u32> {
    let (rp_id, origin) = page;
    let data: Value = serde_json::from_slice(answer.client_data).ok()?;
    let data = data.as_object()?;
    let authenticator = answer.authenticator_data;
    if text(data, "type") != Some("webauthn.get")
        || page_origin(text(data, "origin")?).ok()? != page_origin(origin).ok()?
        || data.get("crossOrigin") == Some(&Value::Bool(true))
        || authenticator.len() < 37
        || authenticator[..32] != Sha256::digest(rp_id)[..]
        // The user was present and verified: a biometric or the PIN.
        || authenticator[32] & 0x05 != 0x05
        || !challenge(text(data, "challenge")?)
    {
        return None;
    }
    let key = unb64u(text(record, "public_key")?, 4096)?;
    let key = PublicKey::parse(&key, record.get("alg")?.as_i64()?)?;
    let mut message = authenticator.to_vec();
    message.extend_from_slice(&Sha256::digest(answer.client_data));
    if !key.verify(&message, answer.signature) {
        return None;
    }
    let count = u32::from_be_bytes(authenticator[33..37].try_into().ok()?);
    let last = record.get("count")?.as_i64()?;
    // A count that goes back tells that a copy of the passkey may exist.
    let ahead = i64::from(count) > last || count == 0 && last == 0;
    ahead.then_some(count)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HoldKind {
    Recent,
    Approved,
    New,
}

/// A fill that may run. [`FillApprovals::settle`] ends it.
#[derive(Debug)]
pub struct Hold {
    key: String,
    kind: HoldKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Enroll,
    Remove,
}

struct Pending {
    entries: IndexMap<String, Shown>,
    minutes: i64,
    label: String,
    until: f64,
    challenges: IndexMap<String, f64>,
    failures: u32,
}

struct Grant {
    entries: IndexMap<String, Shown>,
    until: f64,
    label: String,
}

/// The approval page of one link.
pub struct ApprovalPage {
    pub entries: Vec<Shown>,
    pub minutes: i64,
    pub label: String,
    pub challenge: String,
    pub credentials: Vec<String>,
}

/// What a private page shows after the master password was right.
pub enum Approved {
    /// The link was used or is over.
    Gone,
    Failed(&'static str),
    Page {
        title: &'static str,
        body: String,
    },
}

#[derive(Default)]
struct Inner {
    vault: String,
    /// Kept after the first read.
    saved: Option<State>,
    links: HashMap<String, (Change, f64)>,
    setups: HashMap<String, (String, f64)>,
    pending: IndexMap<String, Pending>,
    grants: Vec<Grant>,
    /// The fills of each new entry that run now and hold a place.
    held_new: HashMap<String, usize>,
}

pub struct FillApprovals {
    store: Arc<UnlockNotifications>,
    clock: Clock,
    inner: Mutex<Inner>,
}

impl Inner {
    fn load(&mut self, store: &UnlockNotifications) -> Result<&mut State, Unreadable> {
        if self.saved.is_none() {
            let data = store.load_fill_approvals().map_err(|_| Unreadable)?;
            self.saved = Some(read_state(data).ok_or(Unreadable)?);
        }
        Ok(self.saved.get_or_insert_default())
    }

    /// The record of this vault, an empty one when it has none.
    fn mine(&self) -> Record {
        self.saved.as_ref().and_then(|state| state.get(&self.vault)).cloned().unwrap_or_default()
    }

    fn has_approver(&self) -> bool {
        self.saved
            .as_ref()
            .and_then(|state| state.get(&self.vault))
            .is_some_and(|mine| !mine.approvers.is_empty())
    }
}

impl FillApprovals {
    pub fn new(store: Arc<UnlockNotifications>, clock: Clock) -> Self {
        FillApprovals { store, clock, inner: Mutex::default() }
    }

    /// The vault file that the budget belongs to (`quick_unlock::vault_id`).
    pub fn set_vault(&self, vault: &str) {
        self.inner.lock().vault = vault.to_owned();
    }

    fn save(&self, state: &State) -> io::Result<()> {
        self.store.save_fill_approvals(&write_state(state))
    }

    /// Keep a changed budget. The state in memory still holds when a write fails, so a fill does not fail with it.
    fn save_use(&self, state: &State) {
        if self.store.fill_approvals_available() {
            let _ = self.save(state);
        }
    }

    // ----- the budget -----

    /// Ask for a place for a fill before it uses up its handle or pin. An error is the answer that refuses it.
    pub fn hold(&self, action: &str, entry: Option<EntryRef>) -> Result<Option<Hold>, Value> {
        let Some(entry) = entry.filter(|_| ACTIONS.contains(&action)) else { return Ok(None) };
        let mut inner = self.inner.lock();
        inner.load(&self.store).map_err(|_| refused(UNREADABLE))?;
        if !inner.has_approver() {
            return Ok(None);
        }
        let mine = inner.mine();
        let (now, key) = (self.clock.now(), key_of(&entry).ok_or_else(|| refused(UNREADABLE))?);
        let covers = |grant: &Grant| {
            // An approval covers the entry as its page showed it, not the entry after a change.
            grant.until > now && grant.entries.get(&key) == Some(&describe(&entry))
        };
        let kind = if mine.used.get(&key).is_some_and(|last| *last > now - RECENT) {
            HoldKind::Recent
        } else if inner.grants.iter().any(covers) {
            HoldKind::Approved
        } else if inner.held_new.contains_key(&key)
            || window(&mine.new, now).len() + inner.held_new.len() < NEW_PER_WINDOW
        {
            // The running fills hold their places. Another fill of the same entry shares its place.
            *inner.held_new.entry(key.clone()).or_default() += 1;
            HoldKind::New
        } else {
            return Err(refused(REFUSED));
        };
        Ok(Some(Hold { key, kind }))
    }

    /// End a fill. Only one that delivered a secret, or may have, is recorded.
    pub fn settle(&self, hold: Option<Hold>, delivered: bool) {
        let Some(hold) = hold else { return };
        let mut inner = self.inner.lock();
        let mine = inner.mine();
        let has_approver = !mine.approvers.is_empty();
        let now = self.clock.now();
        let is_old = mine.used.get(&hold.key).is_none_or(|last| *last <= now - RECENT);
        // The first fill of a new entry that delivered takes its place for good.
        let first = delivered && has_approver && hold.kind == HoldKind::New && is_old;
        if hold.kind == HoldKind::New {
            // The held place ends with it: the other running fills of the entry count as recent ones now.
            let left = inner.held_new.get(&hold.key).map_or(0, |count| count.saturating_sub(1));
            if first || left == 0 {
                inner.held_new.remove(&hold.key);
            } else {
                inner.held_new.insert(hold.key.clone(), left);
            }
        }
        if !delivered || !has_approver {
            return;
        }
        let vault = inner.vault.clone();
        let Some(state) = inner.saved.as_mut() else { return };
        if first {
            let record = state.entry(vault.clone()).or_default();
            record.new = window(&record.new, now);
            record.new.push(now.trunc());
        }
        note_used(state, &vault, &hold.key, now);
        self.save_use(state);
    }

    /// A delivery to a paired phone: the entry counts as filled now.
    pub fn note_use(&self, entry: &EntryRef) {
        let mut inner = self.inner.lock();
        if inner.load(&self.store).is_err() || !inner.has_approver() {
            return;
        }
        let vault = inner.vault.clone();
        if let (Some(state), Some(key)) = (inner.saved.as_mut(), key_of(entry)) {
            note_used(state, &vault, &key, self.clock.now());
            self.save_use(state);
        }
    }

    // ----- requests of the command line -----

    pub fn control(&self, broker: &Broker, request: &Object) -> Value {
        let action = text(request, "action").unwrap_or_default();
        let mine = {
            let mut inner = self.inner.lock();
            if inner.load(&self.store).is_err() {
                return refused("the fill budget state cannot be read");
            }
            inner.mine()
        };
        let base = broker.writes.public_base();
        if action == "approver-status" {
            return self.status(&mine, base.as_deref());
        }
        let Some(base) = base.filter(|_| !broker.unlock_blocked()) else {
            return refused("an unblocked broker HTTPS listener is required for fill approvals");
        };
        if !self.store.fill_approvals_available() {
            return refused("fill approvals need the private state folder of a broker with an unlock link");
        }
        let rp_id = rp_id(&base);
        let change = match action {
            "approver-enroll" => Change::Enroll,
            "approver-remove" => Change::Remove,
            _ => return self.request_approval(broker, request, &mine, &base, rp_id.as_deref()),
        };
        if request.len() != 1 {
            return refused("invalid approver request");
        }
        if change == Change::Enroll && rp_id.is_none() {
            return refused("a passkey needs a broker address with a host name, not an IP address");
        }
        if change == Change::Remove && mine.approvers.is_empty() {
            return refused("no approval passkey is set up");
        }
        if change == Change::Enroll && mine.approvers.len() >= MAX_APPROVERS {
            return refused(format!("at most {MAX_APPROVERS} approval passkeys; remove them first"));
        }
        let token = random::url_safe(32);
        let mut inner = self.inner.lock();
        let now = self.clock.now();
        inner.links.retain(|_, link| link.1 > now);
        if inner.links.len() >= MAX_PENDING {
            return refused("too many open approver links");
        }
        inner.links.insert(token.clone(), (change, now + LINK_LIFETIME));
        json!({"ok": true, "private_url": format!("{base}{APPROVER_ROUTE}?token={token}")})
    }

    fn status(&self, mine: &Record, base: Option<&str>) -> Value {
        let now = self.clock.now();
        let here = base.and_then(rp_id).map_or(0, |rp_id| approvers(mine, &rp_id).count());
        let inner = self.inner.lock();
        let grants: Vec<&Grant> = inner.grants.iter().filter(|grant| grant.until > now).collect();
        let listed = grants[grants.len().saturating_sub(MAX_LISTED)..].iter().map(|grant| {
            json!({"label": grant.label, "entries": grant.entries.len(),
                   "minutes_left": ((grant.until - now) / 60.0).ceil() as i64})
        });
        json!({"ok": true, "enrolled": !mine.approvers.is_empty(), "approvers": mine.approvers.len(),
               "approvers_here": here, "recent_days": RECENT as i64 / 86400, "new_per_day": NEW_PER_WINDOW,
               "new_today": window(&mine.new, now).len(), "approvals_total": grants.len(),
               "approvals": listed.collect::<Vec<Value>>()})
    }

    fn request_approval(
        &self,
        broker: &Broker,
        request: &Object,
        mine: &Record,
        base: &str,
        rp_id: Option<&str>,
    ) -> Value {
        let handles = request.get("handles").and_then(Value::as_array);
        let handles = handles.filter(|handles| (1..=MAX_ENTRIES).contains(&handles.len()));
        let minutes = request.get("minutes").map_or(Some(DEFAULT_MINUTES), Value::as_i64);
        let minutes = minutes.filter(|minutes| (1..=MAX_MINUTES).contains(minutes));
        let label = request.get("label").map_or(Some(""), Value::as_str);
        let label = label.filter(|label| label.chars().count() <= MAX_LABEL);
        let known = has_keys(request, &["action"], &["handles", "minutes", "label"]);
        let (Some(handles), Some(minutes), Some(label), true) = (handles, minutes, label, known) else {
            return refused(format!(
                "name 1 to {MAX_ENTRIES} handles, 1 to {MAX_MINUTES} minutes and a label of at most {MAX_LABEL} \
                 characters"
            ));
        };
        if mine.approvers.is_empty() {
            return refused("no approval passkey is set up: fills have no budget");
        }
        if rp_id.is_none_or(|rp_id| approvers(mine, rp_id).next().is_none()) {
            return refused(
                "no approval passkey is set up for this broker address; run akdbx approver enroll again",
            );
        }
        let mut entries = IndexMap::new();
        for handle in handles {
            let Some((key, shown)) =
                broker.peek(Some(handle)).and_then(|entry| Some((key_of(&entry)?, describe(&entry))))
            else {
                return refused("unknown or expired handle; search again");
            };
            entries.insert(key, shown);
        }
        let token = random::url_safe(32);
        let count = entries.len();
        let mut inner = self.inner.lock();
        let now = self.clock.now();
        inner.pending.retain(|_, item| item.until > now);
        if inner.pending.len() >= MAX_PENDING {
            return refused("too many open approval links");
        }
        let item = Pending {
            entries,
            minutes,
            label: label.to_owned(),
            until: now + LINK_LIFETIME,
            challenges: IndexMap::new(),
            failures: 0,
        };
        inner.pending.insert(token.clone(), item);
        json!({"ok": true, "private_url": format!("{base}{APPROVE_ROUTE}?token={token}"), "entries": count,
               "minutes": minutes})
    }

    // ----- the page with the master password -----

    /// What the page asks the user to confirm. `None` for a link that is over.
    pub fn pairing_code(&self, token: &str) -> Option<&'static str> {
        let inner = self.inner.lock();
        let (change, until) = inner.links.get(token)?;
        (*until > self.clock.now()).then_some(match change {
            Change::Enroll => {
                "set up the passkey that approves fills of entries that were not filled recently"
            }
            Change::Remove => "remove every approval passkey: fills then have no budget",
        })
    }

    /// After the master password: a page with the setup button, or the removal.
    pub fn approve(&self, base: Option<&str>, token: &str) -> Approved {
        let mut inner = self.inner.lock();
        let now = self.clock.now();
        let Some((change, _)) = inner.links.remove(token).filter(|link| link.1 > now) else {
            return Approved::Gone;
        };
        if change == Change::Remove {
            // A damaged file is replaced.
            let mut state = inner.load(&self.store).map(|state| state.clone()).unwrap_or_default();
            state.shift_remove(&inner.vault);
            if self.save(&state).is_err() {
                return Approved::Failed("the change could not be saved");
            }
            inner.saved = Some(state);
            inner.grants.clear();
            inner.pending.clear();
            return Approved::Page {
                title: "Approval passkey removed",
                body:
                    "<p>Every approval passkey is removed. Fills have no budget now. Set one up again with \
                       <code>akdbx approver enroll</code>.</p>"
                        .to_owned(),
            };
        }
        let Some(rp_id) = base.and_then(rp_id) else {
            return Approved::Failed("a passkey needs a broker address with a host name");
        };
        let setup = random::url_safe(32);
        inner.setups.retain(|_, setup| setup.1 > now);
        inner.setups.insert(setup.clone(), (rp_id.clone(), now + LINK_LIFETIME));
        let body = format!(
            "<p>Use the passkey of your phone or a security key. Do not save it in akdbx or in this vault: a \
             passkey that the broker holds cannot approve its own fills.</p>\
             <p><button type=\"button\" data-approver-setup data-action=\"{SETUP_ROUTE}\" data-token=\"{}\" \
             data-rp=\"{}\">Create the approval passkey</button></p>\
             <p id=\"approval-status\" class=\"portal-status\" role=\"status\" aria-live=\"polite\"></p>",
            page_html::escape(&setup),
            page_html::escape(&rp_id),
        );
        Approved::Page { title: "Set up the approval passkey", body }
    }

    /// The unlock link was blocked or replaced: its approver links end.
    pub fn revoke_pairings(&self) {
        let mut inner = self.inner.lock();
        inner.links.clear();
        inner.setups.clear();
    }

    /// Whether a token is a live link of this page.
    pub fn issued(&self, route: &str, token: &str) -> bool {
        let inner = self.inner.lock();
        let until = match route {
            APPROVER_ROUTE => inner.links.get(token).map(|link| link.1),
            SETUP_ROUTE => inner.setups.get(token).map(|setup| setup.1),
            _ => inner.pending.get(token).map(|item| item.until),
        };
        until.is_some_and(|until| until > self.clock.now())
    }

    pub fn take_setup(&self, token: &str, rp_id: &str) -> bool {
        let setup = self.inner.lock().setups.remove(token);
        setup.is_some_and(|setup| setup.0 == rp_id && setup.1 > self.clock.now())
    }

    /// Save a new approval passkey. One that the vault holds is refused, because the broker could sign with it.
    pub fn enroll(
        &self,
        rp_id: &str,
        credential: &[u8],
        public_key: &[u8],
        alg: i64,
        is_in_vault: bool,
    ) -> Result<(), EnrollError> {
        PublicKey::parse(public_key, alg).ok_or(EnrollError::Invalid)?;
        if is_in_vault {
            return Err(EnrollError::Refused(
                "this passkey is saved in the vault, so the broker could approve its own fills; use the passkey of \
                 your phone or a security key"
                    .to_owned(),
            ));
        }
        let mut inner = self.inner.lock();
        let mut state = inner.load(&self.store).map_err(|_| EnrollError::Invalid)?.clone();
        let mine = state.entry(inner.vault.clone()).or_default();
        if mine.approvers.len() >= MAX_APPROVERS {
            return Err(EnrollError::Refused(format!("at most {MAX_APPROVERS} approval passkeys")));
        }
        let credential = b64u(credential);
        mine.approvers.retain(|item| {
            (text(item, "rp_id"), text(item, "credential")) != (Some(rp_id), Some(&credential))
        });
        let item = json!({"rp_id": rp_id, "credential": credential, "public_key": b64u(public_key), "alg": alg,
                          "count": 0, "added": self.clock.now() as i64});
        mine.approvers.extend(item.as_object().cloned());
        self.save(&state).map_err(EnrollError::Io)?;
        inner.saved = Some(state);
        Ok(())
    }

    // ----- the approval page -----

    /// The approval that waits, with a new one-time challenge.
    pub fn page(&self, token: &str, rp_id: &str) -> Option<ApprovalPage> {
        let mut inner = self.inner.lock();
        let now = self.clock.now();
        inner.load(&self.store).ok()?;
        let mine = inner.mine();
        let credentials = approvers(&mine, rp_id).filter_map(|item| text(item, "credential"));
        let credentials = credentials.map(str::to_owned).collect();
        let item = inner.pending.get_mut(token).filter(|item| item.until > now)?;
        item.challenges.retain(|_, until| *until > now);
        if item.challenges.len() >= MAX_CHALLENGES {
            item.challenges.shift_remove_index(0);
        }
        let challenge = b64u(&random::bytes::<32>());
        item.challenges.insert(challenge.clone(), now + LINK_LIFETIME);
        Some(ApprovalPage {
            entries: item.entries.values().cloned().collect(),
            minutes: item.minutes,
            label: item.label.clone(),
            challenge,
            credentials,
        })
    }

    /// Check the passkey's answer and start the approval. An error is the text for the page.
    pub fn grant(
        &self,
        token: &str,
        rp_id: &str,
        origin: &str,
        answer: &Assertion<'_>,
    ) -> Result<(), &'static str> {
        const INVALID: &str = "the passkey answer is not valid for this approval";
        let mut guard = self.inner.lock();
        let inner = &mut *guard;
        let now = self.clock.now();
        if inner.pending.get(token).is_none_or(|item| item.until <= now) {
            return Err(GONE);
        }
        let vault = inner.vault.clone();
        let credential = b64u(answer.credential);
        inner.load(&self.store).map_err(|_| INVALID)?;
        let state = inner.saved.get_or_insert_default();
        let record = state.get_mut(&vault).and_then(|mine| {
            let same = |item: &&mut Object| {
                text(item, "rp_id") == Some(rp_id) && text(item, "credential") == Some(&credential)
            };
            mine.approvers.iter_mut().find(same)
        });
        let Some(item) = inner.pending.get_mut(token) else { return Err(GONE) };
        let live = |challenge: &str| item.challenges.shift_remove(challenge).is_some_and(|until| until > now);
        let count =
            record.as_deref().and_then(|record| verify_assertion(record, (rp_id, origin), live, answer));
        let (Some(record), Some(count)) = (record, count) else {
            item.failures += 1;
            if item.failures >= MAX_FAILURES {
                inner.pending.shift_remove(token);
            }
            return Err(INVALID);
        };
        record.insert("count".into(), json!(count));
        // Each approval needs the user's passkey, so the user limits their number.
        inner.grants.retain(|grant| grant.until > now);
        if let Some(item) = inner.pending.shift_remove(token) {
            let until = now + item.minutes as f64 * 60.0;
            inner.grants.push(Grant { entries: item.entries, until, label: item.label });
        }
        self.save_use(state);
        Ok(())
    }
}

/// Why an approval passkey was not saved.
#[derive(Debug)]
pub enum EnrollError {
    Invalid,
    Refused(String),
    Io(io::Error),
}

fn key_of(entry: &EntryRef) -> Option<String> {
    entry.uuid().map(|uuid| uuid.simple().to_string())
}

fn approvers<'a>(mine: &'a Record, rp_id: &'a str) -> impl Iterator<Item = &'a Object> {
    mine.approvers.iter().filter(move |item| text(item, "rp_id") == Some(rp_id))
}

#[cfg(test)]
mod tests;
