//! Sources (durable, with hashed tokens) and received codes (memory only).

use std::collections::HashMap;
use std::fmt;
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use indexmap::IndexMap;
use parking_lot::{Condvar, Mutex, MutexGuard};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::state::{self, Saved, StateError, StateFile};
use super::{
    DUPLICATE_WINDOW, FILTER_WORDS, KINDS, MAX_MESSAGES, MAX_SOURCES, MAX_TEXT, MAX_WAIT, MAX_WAITERS,
    MESSAGE_TTL, PROTOCOL, RATE_LIMIT, SETUP_TTL, clean_sender, is_hash, is_message_id, is_name, is_token,
    read,
};
use crate::clock::Clock;
use crate::json::{Object, Value, json};
use crate::random;
use crate::text::casefold;
use crate::versions::sha256_hex;

/// A refused SMS request; the message is safe to return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmsError(pub(super) String);

impl fmt::Display for SmsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SmsError {}

pub(super) fn refused<T>(message: impl Into<String>) -> Result<T, SmsError> {
    Err(SmsError(message.into()))
}

fn iso(seconds: f64) -> String {
    let time = chrono::DateTime::from_timestamp(seconds.floor() as i64, 0).unwrap_or_default();
    time.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn same(left: &str, right: &str) -> bool {
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

/// One phone number that forwards its texts.
#[derive(Clone)]
pub struct Source {
    pub name: String,
    /// One of [`KINDS`].
    pub kind: &'static str,
    /// The only trace of the webhook token.
    pub token_sha256: String,
    pub created: String,
    pub last_received: Option<String>,
    /// Why the last text was kept or dropped. In memory only. A rejected request can explain a failed test
    /// without a change of this result and without a wake of a subscription.
    pub last_result: Option<&'static str>,
    /// Arrival times on the monotonic clock, last minute only.
    received: Vec<f64>,
    /// Wall clock and fixed result.
    last_request: Option<(f64, &'static str)>,
    count: u64,
    /// Which iPhone filter words the last text held (a setup page's live test checks each Shortcuts automation
    /// with it); never the text itself.
    last_words: Vec<&'static str>,
    /// Latest matching request number for each filter and for a test of any code. A later error must not hide a
    /// success while the page is in the background.
    last_matches: HashMap<&'static str, u64>,
}

impl Source {
    fn new(name: &str, kind: &'static str, token_sha256: String, created: String) -> Self {
        Source {
            name: name.to_owned(),
            kind,
            token_sha256,
            created,
            last_received: None,
            last_result: None,
            received: Vec::new(),
            last_request: None,
            count: 0,
            last_words: Vec::new(),
            last_matches: HashMap::new(),
        }
    }

    fn record(&mut self, when: f64, result: &'static str, words: Vec<&'static str>) {
        self.last_request = Some((when, result));
        self.count += 1;
        if self.kind == "shortcut" && result == "code" {
            self.last_matches.insert("any", self.count);
            if let [word] = words[..] {
                self.last_matches.insert(word, self.count);
            }
        }
        self.last_words = words;
    }
}

/// A received text with its code.
pub struct Message {
    pub id: String,
    pub source: String,
    pub sender: String,
    pub preview: String,
    pub code: Zeroizing<String>,
    /// On the monotonic clock.
    arrived: f64,
    /// On the wall clock.
    received_at: f64,
}

impl Message {
    fn metadata(&self, now: f64) -> Value {
        json!({
            "id": self.id,
            "source": self.source,
            "sender": self.sender,
            "preview": self.preview,
            "code_length": self.code.len(),
            "received_at": iso(self.received_at),
            "age_seconds": (now - self.arrived).max(0.0) as i64,
        })
    }
}

/// A private setup page.
#[derive(Clone)]
pub struct Setup {
    pub source: String,
    pub kind: &'static str,
    /// `None`: a test page, which never shows the webhook URL.
    pub token: Option<Zeroizing<String>>,
    token_sha256: String,
    expires: f64,
    start_count: u64,
}

/// What became of one forwarded text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received {
    Kept,
    Dropped,
    Limited,
    /// No source has this token.
    Unknown,
}

/// Which texts to wait for.
#[derive(Default)]
pub struct Wait<'a> {
    /// Received at or after this time, in seconds since 1970.
    pub since: Option<f64>,
    pub source: Option<&'a str>,
    /// Seconds to wait for the first one.
    pub timeout: u32,
    /// Also tell what the last request of an iPhone source gave, when no text matches.
    pub diagnostics: bool,
}

#[derive(Default)]
struct State {
    sources: IndexMap<String, Source>,
    messages: Vec<Message>,
    /// Texts that both iPhone automations forward ("code" and "OTP" in one text): a hash of the source, the
    /// code and the preview, with the arrival, the message id and the source. Kept for `DUPLICATE_WINDOW`
    /// seconds, also after the code was used.
    copies: HashMap<String, (f64, String, String)>,
    setups: HashMap<String, Setup>,
    waiters: usize,
}

type OnText = Box<dyn Fn(&str, &str) + Send + Sync>;
type OnAnyText = Box<dyn Fn(&str, Option<&str>, &str) + Send + Sync>;

pub struct SmsInbox {
    file: Option<StateFile>,
    clock: Clock,
    wall_clock: Clock,
    state: Mutex<State>,
    changed: Condvar,
    on_text: OnceLock<OnText>,
    on_any_text: OnceLock<OnAnyText>,
}

impl SmsInbox {
    /// Read the saved sources. Without a state file no source can be added.
    pub fn open(path: Option<&Path>, clock: Clock, wall_clock: Clock) -> Result<Self, StateError> {
        let file = path.map(StateFile::new);
        let mut state = State::default();
        if let Some(raw) = file.as_ref().map(StateFile::read).transpose()?.flatten() {
            state.sources = saved_sources(&raw)?;
        }
        Ok(SmsInbox {
            file,
            clock,
            wall_clock,
            state: Mutex::new(state),
            changed: Condvar::new(),
            on_text: OnceLock::new(),
            on_any_text: OnceLock::new(),
        })
    }

    /// Set what runs with (source, message id) after a text with a code is kept.
    pub fn on_text(&self, call: impl Fn(&str, &str) + Send + Sync + 'static) {
        let _ = self.on_text.set(Box::new(call));
    }

    /// Set what runs with (source, message id, result) after any accepted text, kept or dropped. It runs under
    /// the inbox lock, which a new subscription also holds, so a text that came before a registration never
    /// wakes it. The call must not use the inbox.
    pub fn on_any_text(&self, call: impl Fn(&str, Option<&str>, &str) + Send + Sync + 'static) {
        let _ = self.on_any_text.set(Box::new(call));
    }

    /// Hold the inbox: no text arrives until the result is dropped.
    pub fn lock(&self) -> LockedInbox<'_> {
        LockedInbox { inbox: self, state: self.state.lock() }
    }

    /// Forget every text and setup page.
    pub fn clear(&self) {
        let mut state = self.state.lock();
        state.messages.clear();
        state.setups.clear();
    }

    #[cfg(all(test, unix))]
    pub(super) fn state_file(&self) -> &StateFile {
        self.file.as_ref().expect("a state file")
    }

    pub fn capabilities(&self) -> Object {
        capabilities(self.state.lock().sources.len())
    }

    /// Drop expired texts and setup pages; the private server calls it when idle.
    pub fn prune(&self) {
        self.state.lock().prune(self.clock.now());
    }

    /// Something is here that [`SmsInbox::prune`] drops later.
    pub fn is_holding(&self) -> bool {
        let state = self.state.lock();
        !(state.messages.is_empty() && state.copies.is_empty() && state.setups.is_empty())
    }

    // Sources ---------------------------------------------------------------

    /// Create (or with `replace` rotate) a source; return its new webhook token.
    pub fn add_source(&self, name: &str, kind: &str, replace: bool) -> Result<Zeroizing<String>, SmsError> {
        if !is_name(name) {
            return refused("source name must be 1-32 lowercase letters, digits or hyphens");
        }
        let Some(kind) = KINDS.into_iter().find(|known| *known == kind) else {
            return refused(format!("source kind must be one of: {}", KINDS.join(", ")));
        };
        if self.file.is_none() {
            return refused("this broker has no SMS source state file");
        }
        let token = Zeroizing::new(random::url_safe(32));
        let mut state = self.state.lock();
        if state.sources.contains_key(name) && !replace {
            return refused("source exists; use replace to issue a new webhook URL");
        }
        if !state.sources.contains_key(name) && state.sources.len() >= MAX_SOURCES {
            return refused(format!("at most {MAX_SOURCES} SMS sources"));
        }
        let source = Source::new(name, kind, sha256_hex(token.as_bytes()), iso(self.wall_clock.now()));
        let previous = state.sources.insert(name.to_owned(), source);
        if self.save(&state.sources, name, previous.as_ref()).is_err() {
            match previous {
                None => state.sources.shift_remove(name),
                Some(previous) => state.sources.insert(name.to_owned(), previous),
            };
            return refused("SMS source not saved; nothing changed");
        }
        // A rotated source invalidates its earlier setup pages.
        state.setups.retain(|_, setup| setup.source != name);
        Ok(token)
    }

    /// Whether there was such a source.
    pub fn remove_source(&self, name: &str) -> Result<bool, SmsError> {
        let mut state = self.state.lock();
        let Some(previous) = state.sources.shift_remove(name) else { return Ok(false) };
        if self.save(&state.sources, name, Some(&previous)).is_err() {
            state.sources.insert(name.to_owned(), previous);
            return refused("SMS source not removed; nothing changed");
        }
        state.messages.retain(|message| message.source != name);
        state.copies.retain(|_, copy| copy.2 != name);
        state.setups.retain(|_, setup| setup.source != name);
        Ok(true)
    }

    pub fn list_sources(&self) -> Vec<Value> {
        let row = |source: &Source| {
            let mut row = json!({"name": source.name, "kind": source.kind, "created": source.created});
            if let Some(last) = &source.last_received {
                row["last_received"] = json!(last);
            }
            if let Some(last) = source.last_result {
                row["last_result"] = json!(last);
            }
            row
        };
        self.state.lock().sources.values().map(row).collect()
    }

    /// The source that has this webhook token.
    pub fn source_for(&self, token: &str) -> Option<Source> {
        self.state.lock().source_for(token).cloned()
    }

    /// Apply one change of `name` after a check of the saved registration.
    fn save(
        &self,
        sources: &IndexMap<String, Source>,
        name: &str,
        previous: Option<&Source>,
    ) -> Result<(), StateError> {
        let Some(file) = &self.file else { return Ok(()) };
        let saved = file.update(|raw| {
            let mut state = registry(raw)?;
            let rows = state::rows(&mut state)?;
            let place = find(rows, name)?;
            check_registration(rows, place, previous)?;
            match (sources.get(name), place) {
                (None, Some(place)) => {
                    rows.remove(place);
                }
                (None, None) => {}
                (Some(source), place) => {
                    let row = json!({
                        "name": name,
                        "kind": source.kind,
                        "token_sha256": source.token_sha256,
                        "created": source.created,
                    });
                    match place {
                        Some(place) => rows[place] = row,
                        None => rows.push(row),
                    }
                }
            }
            // A change of the sources also writes receipt times that a failed save left out. A newer time
            // that another broker wrote stays.
            for row in rows.iter_mut() {
                let Value::Object(row) = row else { return Err(StateError::invalid()) };
                let known = row.get("name").ok_or_else(StateError::invalid)?.as_str();
                let Some(source) = known.and_then(|known| sources.get(known)) else { continue };
                if row.get("token_sha256").and_then(Value::as_str) == Some(&source.token_sha256) {
                    set_received(row, source)?;
                }
            }
            Ok(Some(Value::Object(state)))
        })?;
        if saved == Saved::Visible {
            // The change cannot be undone, so the same registration stays in memory.
            let message = "SMS source change is active but may not survive a system crash.";
            let _ = writeln!(std::io::stderr(), "{message}");
        }
        Ok(())
    }

    /// Save only the receipt time of one registration that did not change. Best effort.
    fn save_receipt(&self, source: &Source) -> Result<(), StateError> {
        let Some(file) = &self.file else { return Ok(()) };
        file.update(|raw| {
            let mut state = registry(raw)?;
            let rows = state::rows(&mut state)?;
            let place = find(rows, &source.name)?;
            check_registration(rows, place, Some(source))?;
            let row = place.and_then(|place| rows[place].as_object_mut()).ok_or_else(StateError::invalid)?;
            Ok(if set_received(row, source)? { Some(Value::Object(state)) } else { None })
        })?;
        Ok(())
    }

    // Setup pages -----------------------------------------------------------

    /// A private setup-page token that shows this source's webhook URL until it expires.
    pub fn new_setup(&self, name: &str, token: &str) -> Result<String, SmsError> {
        self.new_page(name, Some(token))
    }

    /// A private page with only the live test step for a source; it never shows the webhook URL.
    pub fn new_test_page(&self, name: &str) -> Result<String, SmsError> {
        self.new_page(name, None)
    }

    fn new_page(&self, name: &str, token: Option<&str>) -> Result<String, SmsError> {
        let key = random::url_safe(32);
        let now = self.clock.now();
        let mut state = self.state.lock();
        state.prune(now);
        let known = |source: &&Source| {
            token.is_none_or(|token| same(&source.token_sha256, &sha256_hex(token.as_bytes())))
        };
        let Some(source) = state.sources.get(name).filter(known) else {
            return refused("unknown SMS source");
        };
        let setup = Setup {
            source: name.to_owned(),
            kind: source.kind,
            token: token.map(|token| Zeroizing::new(token.to_owned())),
            token_sha256: source.token_sha256.clone(),
            expires: now + SETUP_TTL,
            start_count: source.count,
        };
        state.setups.insert(key.clone(), setup);
        Ok(key)
    }

    pub fn setup(&self, key: &str) -> Option<Setup> {
        if !is_token(key) {
            return None;
        }
        let mut state = self.state.lock();
        state.prune(self.clock.now());
        state.page(key).map(|(setup, _)| setup.clone())
    }

    /// For a setup page's live test: the source's request count and last result.
    ///
    /// Waits up to `timeout` seconds for a request after count `after`. `None` when the setup page is not valid
    /// or `test` is no test. It never returns text content.
    pub fn setup_status(
        &self,
        key: &str,
        after: Option<u64>,
        timeout: f64,
        test: Option<&str>,
    ) -> Option<Object> {
        self.setup(key)?;
        if test.is_some_and(|test| test != "any" && !FILTER_WORDS.contains(&test)) {
            return None;
        }
        let deadline = self.clock.now() + timeout.clamp(0.0, 10.0);
        let mut state = self.state.lock();
        loop {
            let (setup, source) = state.page(key)?;
            if setup.expires <= self.clock.now() {
                return None;
            }
            let mut status = Object::new();
            status.insert("count".into(), json!(source.count));
            status.insert("result".into(), json!(source.last_request.map(|(_, result)| result)));
            status.insert("words".into(), json!(source.last_words));
            let Some(after) = after else { return Some(status) };
            if let Some(test) = test.filter(|_| source.kind == "shortcut") {
                let matched =
                    source.last_matches.get(test).copied().unwrap_or(0) > setup.start_count.max(after);
                status.insert("matched".into(), json!(matched));
            }
            let remaining = deadline - self.clock.now();
            if source.count > after || remaining <= 0.0 {
                return Some(status);
            }
            self.changed.wait_for(&mut state, Duration::from_secs_f64(remaining));
        }
    }

    // Messages --------------------------------------------------------------

    /// An authenticated Shortcut POST failed before it could supply a text.
    pub fn rejected_request(&self, source: &Source, missing_text: bool) {
        let mut state = self.state.lock();
        let current = state.sources.get_mut(&source.name).filter(|current| {
            current.kind == "shortcut" && same(&current.token_sha256, &source.token_sha256)
        });
        if let Some(current) = current {
            let result = if missing_text { "missing-text" } else { "invalid-request" };
            current.record(self.wall_clock.now(), result, Vec::new());
            self.changed.notify_all();
        }
    }

    /// Accept one forwarded text.
    pub fn receive(&self, token: &str, sender: &str, text: &str) -> Received {
        let mut state = self.state.lock();
        // A source may have been replaced while the HTTP body was in flight.
        let Some(name) = state.source_for(token).map(|source| source.name.clone()) else {
            return Received::Unknown;
        };
        let State { sources, messages, copies, .. } = &mut *state;
        let Some(source) = sources.get_mut(&name) else { return Received::Unknown };
        let (now, when) = (self.clock.now(), self.wall_clock.now());
        source.received.retain(|time| now - time < 60.0);
        if source.received.len() >= RATE_LIMIT {
            if source.kind == "shortcut" {
                source.record(when, "limited", Vec::new());
                self.changed.notify_all();
            }
            return Received::Limited;
        }
        source.received.push(now);
        let stamp = Some(iso(when));
        let changed = stamp != source.last_received;
        source.last_received = stamp;
        if source.kind == "shortcut" && changed {
            // Save only the existing timestamp, at most once per second. A state write failure must not lose a
            // received code.
            let _ = self.save_receipt(source);
        }
        let reading = read(text);
        source.last_result = Some(reading.result);
        let too_long = source.kind == "shortcut" && text.chars().count() > MAX_TEXT;
        let folded = Zeroizing::new(if too_long { String::new() } else { casefold(text) });
        let words: Vec<_> = FILTER_WORDS.into_iter().filter(|word| folded.contains(word)).collect();
        let both = source.kind == "shortcut" && words.len() == FILTER_WORDS.len();
        source.record(when, if too_long { "too-long" } else { reading.result }, words);
        self.changed.notify_all();
        let mut kept = None;
        if let Some(code) = reading.code {
            prune_messages(messages, now);
            copies.retain(|_, copy| now - copy.0 < DUPLICATE_WINDOW);
            let message = Message {
                id: random::hex(16),
                source: name.clone(),
                sender: clean_sender(sender, Some(&code)),
                preview: reading.preview,
                code,
                arrived: now,
                received_at: when,
            };
            // A hash, so the record never holds the code itself.
            let content = Zeroizing::new([name.as_str(), &message.code, &message.preview].join("\0"));
            let key = sha256_hex(content.as_bytes());
            let id = match copies.get(&key).filter(|_| both) {
                // The second automation's copy of one text: offer the code once. A copy still in the inbox takes
                // this arrival (it moves to the end, in arrival order) and a sender that only this copy has; one
                // already used is not offered again.
                Some((_, first, _)) => {
                    messages.iter().position(|message| message.id == *first).map(|place| {
                        let mut first = messages.remove(place);
                        (first.arrived, first.received_at) = (now, when);
                        if first.sender.is_empty() {
                            first.sender = message.sender;
                        }
                        let id = first.id.clone();
                        messages.push(first);
                        id
                    })
                }
                None => {
                    let id = message.id.clone();
                    if both {
                        copies.insert(key, (now, id.clone(), name.clone()));
                    }
                    messages.push(message);
                    let old = messages.len().saturating_sub(MAX_MESSAGES);
                    messages.drain(..old);
                    Some(id)
                }
            };
            kept = id;
        }
        if let Some(call) = self.on_any_text.get() {
            call(&name, kept.as_deref(), reading.result);
        }
        drop(state);
        let Some(id) = kept else { return Received::Dropped };
        if let Some(call) = self.on_text.get() {
            call(&name, &id);
        }
        Received::Kept
    }

    /// Codes received at or after `since`, newest first.
    ///
    /// With a timeout, wait up to that many seconds for the first one, as long as `ready` holds. This is an
    /// event wait on the inbox, not a poll of any outside service.
    pub fn wait_receipt(&self, wait: &Wait<'_>, ready: &dyn Fn() -> bool) -> Result<Object, SmsError> {
        if wait.diagnostics && (wait.since.is_none() || wait.source.is_none()) {
            return refused("SMS diagnostics require a source and start time");
        }
        if wait.since.is_some_and(|since| !since.is_finite()) {
            return refused("since must be a Unix time in seconds");
        }
        if wait.source.is_some_and(|source| !is_name(source)) {
            return refused("unknown SMS source");
        }
        if wait.timeout > MAX_WAIT {
            return refused(format!("timeout must be 0-{MAX_WAIT} seconds"));
        }
        let deadline = self.clock.now() + f64::from(wait.timeout);
        let mut state = self.state.lock();
        if wait.source.is_some_and(|source| !state.sources.contains_key(source)) {
            return refused("unknown SMS source");
        }
        if wait.timeout > 0 && state.waiters >= MAX_WAITERS {
            return refused("too many SMS waits; try again later");
        }
        state.waiters += 1;
        loop {
            state.prune(self.clock.now());
            let remaining = deadline - self.clock.now();
            if state.matching(wait.since, wait.source).next().is_some() || remaining <= 0.0 || !ready() {
                break;
            }
            self.changed.wait_for(&mut state, Duration::from_secs_f64(remaining.min(1.0)));
        }
        state.waiters -= 1;
        let now = self.clock.now();
        let mut found: Vec<&Message> = state.matching(wait.since, wait.source).collect();
        found.sort_by(|left, right| right.arrived.total_cmp(&left.arrived));
        let rows: Vec<Value> = found.iter().map(|message| message.metadata(now)).collect();
        let mut receipt = Object::new();
        receipt.insert("ok".into(), Value::Bool(true));
        // Read the result under the same lock as the empty inbox. A whole-second timestamp from a previous run
        // cannot label this wait.
        let source = wait.source.and_then(|source| state.sources.get(source));
        let diagnosed =
            source.filter(|source| wait.diagnostics && rows.is_empty() && source.kind == "shortcut");
        receipt.insert("messages".into(), Value::Array(rows));
        if let Some(source) = diagnosed {
            let recent =
                source.last_request.filter(|(when, _)| wait.since.is_some_and(|since| *when >= since));
            receipt
                .insert("last_request".into(), json!(recent.map_or("none-observed", |(_, result)| result)));
        }
        Ok(receipt)
    }

    /// Put back a message whose fill never started, unless it has expired.
    pub fn restore(&self, message: Message) {
        let mut state = self.state.lock();
        if self.clock.now() - message.arrived < MESSAGE_TTL
            && state.messages.iter().all(|other| other.id != message.id)
        {
            state.messages.push(message);
            state.messages.sort_by(|left, right| left.arrived.total_cmp(&right.arrived));
        }
    }

    /// Remove and return one unexpired message; each code is used once.
    pub fn take(&self, id: &str) -> Result<Message, SmsError> {
        if is_message_id(id) {
            let mut state = self.state.lock();
            state.prune(self.clock.now());
            if let Some(place) = state.messages.iter().position(|message| message.id == id) {
                return Ok(state.messages.remove(place));
            }
        }
        refused("unknown or expired SMS message")
    }
}

/// The inbox while no text can arrive.
pub struct LockedInbox<'a> {
    inbox: &'a SmsInbox,
    state: MutexGuard<'a, State>,
}

impl LockedInbox<'_> {
    /// The newest kept text received at or after `since`: its source and message id.
    pub fn newest(&mut self, source: Option<&str>, since: f64) -> Option<(String, String)> {
        self.state.prune(self.inbox.clock.now());
        let found = self.state.matching(Some(since), source).last()?;
        Some((found.source.clone(), found.id.clone()))
    }
}

impl State {
    fn prune(&mut self, now: f64) {
        prune_messages(&mut self.messages, now);
        self.copies.retain(|_, copy| now - copy.0 < DUPLICATE_WINDOW);
        self.setups.retain(|_, setup| setup.expires > now);
    }

    fn source_for(&self, token: &str) -> Option<&Source> {
        if !is_token(token) {
            return None;
        }
        let hash = sha256_hex(token.as_bytes());
        // Every source is compared, so the time does not tell which one matches.
        self.sources
            .values()
            .fold(None, |found, source| if same(&source.token_sha256, &hash) { Some(source) } else { found })
    }

    /// A setup page whose source still has the token of the page.
    fn page(&self, key: &str) -> Option<(&Setup, &Source)> {
        let setup = self.setups.get(key)?;
        let source = self.sources.get(&setup.source)?;
        (source.token_sha256 == setup.token_sha256).then_some((setup, source))
    }

    fn matching(
        &self,
        since: Option<f64>,
        source: Option<&str>,
    ) -> impl DoubleEndedIterator<Item = &Message> {
        self.messages.iter().filter(move |message| {
            since.is_none_or(|since| message.received_at >= since)
                && source.is_none_or(|source| message.source == source)
        })
    }
}

fn prune_messages(messages: &mut Vec<Message>, now: f64) {
    messages.retain(|message| now - message.arrived < MESSAGE_TTL);
}

pub(super) fn capabilities(configured: usize) -> Object {
    let fields = [
        ("sms_protocol", json!(PROTOCOL)),
        ("sms_source_kinds", json!(KINDS)),
        ("sms_sources_configured", json!(configured)),
        ("sms_message_ttl", json!(MESSAGE_TTL as u64)),
        ("sms_wait_diagnostics", json!(true)),
    ];
    fields.into_iter().map(|(name, value)| (name.to_owned(), value)).collect()
}

fn saved_sources(raw: &[u8]) -> Result<IndexMap<String, Source>, StateError> {
    let mut state = state::parse(raw)?;
    let mut sources = IndexMap::new();
    for row in state::rows(&mut state)?.iter().take(MAX_SOURCES) {
        let text = |name: &str| row.get(name).and_then(Value::as_str);
        let short = |text: &&str| text.chars().count() <= 32;
        let name = text("name").filter(|name| is_name(name) && !sources.contains_key(*name));
        let kind = text("kind").and_then(|kind| KINDS.into_iter().find(|known| *known == kind));
        let hash = text("token_sha256").filter(|hash| is_hash(hash));
        let created = text("created").filter(short);
        let last = match row.get("last_received") {
            None | Some(Value::Null) => None,
            Some(last) => Some(last.as_str().filter(short).ok_or_else(StateError::invalid)?.to_owned()),
        };
        let (Some(name), Some(kind), Some(hash), Some(created)) = (name, kind, hash, created) else {
            return Err(StateError::invalid());
        };
        let source = Source {
            last_received: last.filter(|last| !last.is_empty()),
            ..Source::new(name, kind, hash.to_owned(), created.to_owned())
        };
        sources.insert(name.to_owned(), source);
    }
    Ok(sources)
}

/// The registry in a state file, or an empty one before the first save.
fn registry(raw: Option<&[u8]>) -> Result<Object, StateError> {
    let empty = || Object::from_iter([("version".into(), json!(1)), ("sources".into(), json!([]))]);
    raw.map_or_else(|| Ok(empty()), state::parse)
}

/// The place of the row with this name.
fn find(rows: &[Value], name: &str) -> Result<Option<usize>, StateError> {
    for (place, row) in rows.iter().enumerate() {
        if row.get("name").ok_or_else(StateError::invalid)?.as_str() == Some(name) {
            return Ok(Some(place));
        }
    }
    Ok(None)
}

/// The saved registration must be the one that this broker knows: another broker may have changed it.
fn check_registration(
    rows: &[Value],
    place: Option<usize>,
    previous: Option<&Source>,
) -> Result<(), StateError> {
    let Some(previous) = previous else {
        if place.is_some() || rows.len() >= MAX_SOURCES {
            return Err(StateError::new("SMS source list changed"));
        }
        return Ok(());
    };
    let is = |row: &Value, name: &str, value: &str| row.get(name).and_then(Value::as_str) == Some(value);
    let same = place.is_some_and(|place| {
        is(&rows[place], "kind", previous.kind) && is(&rows[place], "token_sha256", &previous.token_sha256)
    });
    if same { Ok(()) } else { Err(StateError::new("SMS source registration changed")) }
}

/// Write a source's receipt time to its row unless the row has a newer one. Returns whether the row changed.
fn set_received(row: &mut Object, source: &Source) -> Result<bool, StateError> {
    let saved = match row.get("last_received") {
        None | Some(Value::Null) => "",
        Some(saved) => saved.as_str().ok_or_else(StateError::invalid)?,
    };
    match &source.last_received {
        Some(last) if last.as_str() > saved => {
            row.insert("last_received".into(), json!(last));
            Ok(true)
        }
        _ => Ok(false),
    }
}
