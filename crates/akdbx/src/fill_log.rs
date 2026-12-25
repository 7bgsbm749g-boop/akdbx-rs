//! A record of the broker's secret deliveries, kept only in the broker's memory.
//!
//! Each fill that an agent asks for over the broker socket adds one line: when, which entry and site, the
//! route, and whether it was filled. A line never holds a secret. An agent opens a fill session at the start
//! of a task and names it on its fills; at the end it reads the session's fills and the fills that named no
//! session, and tells the user about any fill it did not ask for.
//!
//! The log is only in memory, which the memory block protects from other programs of the same user. No
//! request can change or delete a line. A broker restart starts a new, empty log with a new log ID, so a
//! review can see that the earlier lines are gone.

use crate::clock::Clock;
use crate::json::{self, Object, Value, json};
use crate::{random, site_url, text};
use akdbx_kdbx::{Entry, Vault};
use icu_properties::props::GeneralCategory;
use indexmap::IndexMap;
use parking_lot::Mutex;
use std::collections::VecDeque;

pub const PROTOCOL: i64 = 1;
pub const LOGGED: [&str; 9] = [
    "fill",
    "fill-totp",
    "fill-generated",
    "fill-card",
    "fill-identity",
    "fill-sms-code",
    "deliver-secret",
    "namecheap-domains",
    "android-google-sign-in",
];
pub const COMMANDS: [&str; 3] = ["fill-session-start", "fill-session-end", "fill-log"];
pub const MAX_LINES: usize = 2000;
pub const MAX_SESSIONS: usize = 200;
const MAX_DROPPED: usize = 1000;
pub const MAX_LABEL: usize = 80;
const MAX_TEXT: usize = 100;
/// One page of an answer stays well inside [`crate::protocol::MAX_MESSAGE`].
const PAGE_BYTES: usize = 48 * 1024;
/// Fixed error texts of handlers whose value may have been delivered.
const UNCERTAIN: [&str; 4] = ["outcome uncertain", "unconfirmed", "check the sink", "nothing confirmed"];
pub const SESSION_DROPPED: &str = "fill session dropped at the limit of 200 sessions; the fills since it started \
                                   cannot all be checked";
pub const SESSION_UNKNOWN: &str = "unknown fill session: the broker restarted, or dropped the session at its \
                                   limit; the fills since it started cannot be checked";

/// The mode of a fill whose request names none.
fn default_mode(action: &str) -> Option<&'static str> {
    Some(match action {
        "fill" => "login",
        "fill-totp" => "totp",
        "fill-sms-code" => "one-time-code",
        "sms-add-source" => "webhook-url",
        "android-google-sign-in" => "sign-in",
        "namecheap-domains" => "domains.getList",
        _ => return None,
    })
}

/// True for a request that can deliver a secret, and so gets a line.
pub fn logged(request: &Object) -> bool {
    match request.get("action").and_then(Value::as_str) {
        // This action fills its webhook URL only into a pinned target.
        Some("sms-add-source") => request.contains_key("target"),
        Some(action) => LOGGED.contains(&action),
        None => false,
    }
}

pub fn capabilities() -> Value {
    json!({"fill_log_protocol": PROTOCOL})
}

/// What the handlers of a fill learned about it. A field that is set wins over the entry and the request.
#[derive(Clone, Default)]
pub struct Note {
    entry: Option<(Option<String>, Option<String>)>,
    pub title: Option<Option<String>>,
    pub site: Option<Option<String>>,
    pub mode: Option<String>,
}

impl Note {
    /// Remember the entry that a fill uses. The first one names the line.
    pub fn add_entry(&mut self, vault: &Vault, entry: Entry) {
        self.entry.get_or_insert_with(|| {
            (entry.title(vault).map(str::to_owned), entry.url(vault).map(str::to_owned))
        });
    }

    fn title(&self) -> Option<&str> {
        let entry = self.entry.as_ref().and_then(|entry| entry.0.as_deref());
        self.title.as_ref().map_or(entry, |title| title.as_deref())
    }

    fn site(&self) -> Option<&str> {
        let entry = self.entry.as_ref().and_then(|entry| entry.1.as_deref());
        self.site.as_ref().map_or(entry, |site| site.as_deref())
    }
}

/// A character that a terminal shows, or a space.
fn is_printable(c: char) -> bool {
    use GeneralCategory::{LineSeparator, ParagraphSeparator, SpaceSeparator};
    let separator = matches!(text::category(c), LineSeparator | ParagraphSeparator | SpaceSeparator);
    c == ' ' || !text::is_other(c) && !separator
}

/// Short text for one line of a terminal, or `None` when nothing is left.
fn shown(value: Option<&str>, limit: usize) -> Option<String> {
    let value: String = value?.chars().map(|c| if is_printable(c) { c } else { ' ' }).collect();
    let value = text::truncate(value.trim_matches(' '), limit);
    (!value.is_empty()).then(|| value.to_owned())
}

fn origin(value: Option<&str>) -> Option<String> {
    site_url::https_origin(value?).ok().map(|origin| origin.to_string())
}

fn route(action: &str, response: &Object) -> Option<String> {
    if action == "namecheap-domains" {
        return Some("https://api.namecheap.com".into());
    }
    let mut routes: Vec<_> = response
        .iter()
        .filter(|(key, _)| key.ends_with("_delivery"))
        .filter_map(|(key, value)| Some((key, value.as_str()?)))
        .filter(|(_, value)| value.chars().count() <= 60)
        .collect();
    routes.sort();
    if let Some((_, value)) = routes.first() {
        return Some((*value).to_owned());
    }
    let sink = response.get("sink").and_then(Value::as_str).filter(|_| action == "deliver-secret")?;
    Some(format!("sink:{}", text::truncate(sink, 64)))
}

fn outcome(response: &Object) -> Option<&'static str> {
    if response.get("ok") == Some(&Value::Bool(true)) {
        // An Android sign-in that stopped before its first field filled nothing.
        let nothing = response.get("filled").and_then(Value::as_array).is_some_and(Vec::is_empty);
        return (!nothing).then_some("filled");
    }
    let error = response.get("error").and_then(Value::as_str).unwrap_or_default();
    let uncertain = response.get("delivery").and_then(Value::as_str) == Some("uncertain")
        || UNCERTAIN.iter().any(|text| error.contains(text));
    uncertain.then_some("uncertain")
}

/// True when a fill's answer says that a secret was, or may have been, delivered.
pub fn delivered(response: &Value) -> bool {
    response.as_object().is_some_and(|response| outcome(response).is_some())
}

fn mode(action: &str, request: &Object, response: &Object, note: &Note) -> Option<String> {
    let given = request.get("mode").or_else(|| request.get("field")).filter(|mode| !mode.is_null());
    let filled = response.get("filled").filter(|filled| !filled.is_null());
    let mode = match (&note.mode, given.or(filled)) {
        (Some(mode), _) => mode.clone(),
        (None, None) => default_mode(action)?.to_owned(),
        (None, Some(Value::String(mode))) => mode.clone(),
        // Several filled fields make one mode; another value has no text.
        (None, Some(Value::Array(fields))) if given.is_none() => {
            fields.iter().map(Value::as_str).collect::<Option<Vec<_>>>()?.join("+")
        }
        _ => return None,
    };
    shown(Some(&mode), 40)
}

struct Line {
    id: u64,
    session: Option<String>,
    value: Value,
}

/// Lines with an ID above `after`, up to one page, and whether more follow.
fn page<'a>(lines: impl Iterator<Item = &'a Line>, after: u64) -> (Vec<Value>, bool) {
    let (mut page, mut size) = (Vec::new(), 0);
    for line in lines.filter(|line| line.id > after) {
        size += json::compact(&line.value).len() + 1;
        if !page.is_empty() && size > PAGE_BYTES {
            return (page, true);
        }
        page.push(line.value.clone());
    }
    (page, false)
}

/// The end of a session: the lines without a session that its review takes.
#[derive(Clone)]
struct Ended {
    time: f64,
    outside_from: u64,
    outside_to: u64,
    unnamed: u64,
    unnamed_running: i64,
}

#[derive(Clone)]
struct Session {
    label: Option<String>,
    started: f64,
    ended: Option<Ended>,
    first_id: u64,
    in_progress: i64,
    named: u64,
    unnamed_at_start: u64,
}

struct State {
    lines: VecDeque<Line>,
    next_id: u64,
    sessions: IndexMap<String, Session>,
    dropped: VecDeque<String>,
    /// Fills that named no session, up to this line, were in a review already.
    reviewed_upto: u64,
    unnamed_in_progress: i64,
    /// Lines without a session ever added, and how many of them were up to `reviewed_upto`.
    unnamed_total: u64,
    reviewed_unnamed: u64,
}

pub struct FillLog {
    clock: Clock,
    log_id: String,
    started: f64,
    max_lines: usize,
    max_sessions: usize,
    state: Mutex<State>,
}

/// A time to the millisecond.
fn rounded(time: f64) -> f64 {
    format!("{time:.3}").parse().unwrap_or(time)
}

fn only(request: &Object, keys: &[&str]) -> bool {
    request.keys().all(|key| keys.contains(&key.as_str()))
}

fn cursor(request: &Object) -> Result<u64, Value> {
    match request.get("after") {
        None => Ok(0),
        Some(after) => after.as_u64().ok_or_else(|| json::refused("after must be a line ID")),
    }
}

impl FillLog {
    pub fn new(clock: Clock) -> Self {
        Self::with_limits(clock, MAX_LINES, MAX_SESSIONS)
    }

    fn with_limits(clock: Clock, max_lines: usize, max_sessions: usize) -> Self {
        let started = rounded(clock.now());
        let state = State {
            lines: VecDeque::new(),
            next_id: 1,
            sessions: IndexMap::new(),
            dropped: VecDeque::new(),
            reviewed_upto: 0,
            unnamed_in_progress: 0,
            unnamed_total: 0,
            reviewed_unnamed: 0,
        };
        FillLog { clock, log_id: random::hex(8), started, max_lines, max_sessions, state: Mutex::new(state) }
    }

    /// The open fill session that a fill request names, or `None`. A fill that names an unknown or ended
    /// session (for example after a broker restart) still runs, and its line counts as outside any session.
    /// Every call needs one later [`FillLog::record`].
    pub fn begin(&self, request: &Object) -> Option<String> {
        let mut state = self.state.lock();
        let open = request
            .get("fill_session")
            .and_then(Value::as_str)
            .and_then(|name| state.sessions.get_mut(name).map(|session| (name, session)))
            .filter(|(_, session)| session.ended.is_none());
        match open {
            Some((name, session)) => {
                session.in_progress += 1;
                Some(name.to_owned())
            }
            None => {
                state.unnamed_in_progress += 1;
                None
            }
        }
    }

    /// End one fill and add its line. `response` is `None` when the fill failed without an answer.
    pub fn record(
        &self,
        action: &str,
        request: &Object,
        response: Option<&Value>,
        note: &Note,
        session: Option<&str>,
    ) {
        let response = response.and_then(Value::as_object);
        let line = response.and_then(|response| {
            let outcome = outcome(response)?;
            let (title, site) = (note.title(), note.site());
            let entry = (title.is_some() || site.is_some())
                .then(|| json!({"title": shown(title, MAX_TEXT), "site": origin(site)}));
            Some(json!({"time": rounded(self.clock.now()), "action": action, "outcome": outcome,
                        "session": session, "mode": mode(action, request, response, note),
                        "route": route(action, response), "entry": entry,
                        "target_site": origin(request.get("target_url").and_then(Value::as_str))}))
        });
        let mut state = self.state.lock();
        let state = &mut *state;
        let mut info = session.and_then(|session| state.sessions.get_mut(session));
        match (&mut info, session) {
            (Some(info), _) => info.in_progress -= 1,
            (None, None) => state.unnamed_in_progress -= 1,
            (None, Some(_)) => {}
        }
        let Some(mut line) = line else { return };
        line["id"] = json!(state.next_id);
        state.lines.push_back(Line { id: state.next_id, session: session.map(str::to_owned), value: line });
        state.next_id += 1;
        if state.lines.len() > self.max_lines {
            state.lines.pop_front();
        }
        match (info, session) {
            (Some(info), _) => info.named += 1,
            (None, None) => state.unnamed_total += 1,
            (None, Some(_)) => {}
        }
    }

    /// Answer one of [`COMMANDS`].
    pub fn dispatch(&self, request: &Object) -> Value {
        let answer = match request.get("action").and_then(Value::as_str) {
            Some("fill-session-start") => self.start(request),
            Some("fill-session-end") => self.end(request),
            Some("fill-log") => self.read(request),
            _ => Err(json::refused("unknown action")),
        };
        answer.unwrap_or_else(|refusal| refusal)
    }

    fn start(&self, request: &Object) -> Result<Value, Value> {
        if !only(request, &["action", "label"]) {
            return Err(json::refused("invalid fill session request"));
        }
        let label = request.get("label").map_or(Some(""), Value::as_str);
        let label = label
            .filter(|label| label.chars().count() <= MAX_LABEL)
            .ok_or_else(|| json::refused(format!("label must be text of at most {MAX_LABEL} characters")))?;
        let name = format!("fs-{}", random::hex(8));
        let mut state = self.state.lock();
        if state.sessions.len() >= self.max_sessions {
            // The oldest ended session goes first, then the oldest one.
            let oldest = state.sessions.values().position(|session| session.ended.is_some()).unwrap_or(0);
            if let Some((oldest, _)) = state.sessions.shift_remove_index(oldest) {
                state.dropped.push_back(oldest);
            }
            if state.dropped.len() > MAX_DROPPED {
                state.dropped.pop_front();
            }
        }
        let session = Session {
            label: shown(Some(label), MAX_LABEL),
            started: rounded(self.clock.now()),
            ended: None,
            first_id: state.next_id,
            in_progress: 0,
            named: 0,
            unnamed_at_start: state.unnamed_total,
        };
        state.sessions.insert(name.clone(), session);
        Ok(json!({"ok": true, "fill_session": name, "log_id": self.log_id}))
    }

    fn end(&self, request: &Object) -> Result<Value, Value> {
        let name = request.get("fill_session").and_then(Value::as_str);
        let name = name
            .filter(|_| only(request, &["action", "fill_session", "after"]))
            .ok_or_else(|| json::refused("invalid fill session request"))?;
        let mut after = cursor(request)?;
        let mut state = self.state.lock();
        let state = &mut *state;
        let Some(session) = state.sessions.get_mut(name) else {
            let dropped = state.dropped.iter().any(|dropped| dropped == name);
            return Err(
                json!({"ok": false, "error": if dropped { SESSION_DROPPED } else { SESSION_UNKNOWN },
                              "log_id": self.log_id, "log_started": self.started}),
            );
        };
        if session.ended.is_none() {
            // The review takes the fills that named no session while this session was open, and every earlier
            // one that no review took yet, so a fill between two sessions is in one too. The line counts rise
            // with the line ID, so the smaller one is at the earlier start.
            let before = session.unnamed_at_start.min(state.reviewed_unnamed);
            session.ended = Some(Ended {
                time: rounded(self.clock.now()),
                outside_from: session.first_id.min(state.reviewed_upto + 1),
                outside_to: state.next_id - 1,
                unnamed: state.unnamed_total - before,
                unnamed_running: state.unnamed_in_progress,
            });
            state.reviewed_upto = state.next_id - 1;
            state.reviewed_unnamed = state.unnamed_total;
            // The first page starts at the beginning: later reviews no longer take these lines.
            after = 0;
        }
        let session = session.clone();
        Ok(self.review(name, &session, after, &state.lines))
    }

    /// One page of the session's fills and of the fills without a session that its end took. A fill that
    /// started before the end and finished after it still carries the session, so it is in the session's
    /// lines whenever it finishes. A fill without a session that finishes after the end is in the next review.
    fn review(&self, name: &str, session: &Session, after: u64, lines: &VecDeque<Line>) -> Value {
        let Some(ended) = &session.ended else { return Value::Null };
        let own = |line: &&Line| line.session.as_deref() == Some(name);
        let outside = |line: &&Line| {
            line.session.is_none() && (ended.outside_from..=ended.outside_to).contains(&line.id)
        };
        let kept = lines.iter().filter(|line| own(line) || outside(line)).count() as i64;
        let (page, more) = page(lines.iter().filter(|line| own(line) || outside(line)), after);
        json!({"ok": true, "fill_session": name, "label": session.label, "started": session.started,
               "ended": ended.time, "log_id": self.log_id, "in_progress": session.in_progress,
               "unnamed_in_progress_at_end": ended.unnamed_running, "lines": page, "more": more,
               // Lines of this review that a full log dropped: the review is incomplete.
               "lines_lost": (ended.unnamed + session.named) as i64 - kept})
    }

    fn read(&self, request: &Object) -> Result<Value, Value> {
        if !only(request, &["action", "after"]) {
            return Err(json::refused("invalid fill log request"));
        }
        let after = cursor(request)?;
        let state = self.state.lock();
        let (lines, more) = page(state.lines.iter(), after);
        Ok(json!({"ok": true, "log_id": self.log_id, "log_started": self.started, "next_id": state.next_id,
                  "lines": lines, "more": more}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::MAX_MESSAGE;

    fn object(value: Value) -> Object {
        value.as_object().expect("an object").clone()
    }

    fn small(max_lines: usize, max_sessions: usize) -> FillLog {
        FillLog::with_limits(Clock::new(|| 100.0), max_lines, max_sessions)
    }

    fn log() -> FillLog {
        small(MAX_LINES, MAX_SESSIONS)
    }

    fn start(log: &FillLog) -> String {
        let answer = log.dispatch(&object(json!({"action": "fill-session-start", "label": "task"})));
        answer["fill_session"].as_str().expect("a session").to_owned()
    }

    fn end(log: &FillLog, session: &str) -> Value {
        log.dispatch(&object(json!({"action": "fill-session-end", "fill_session": session})))
    }

    fn put(log: &FillLog, action: &str, request: Value, response: Value, session: Option<&str>) {
        let named = log.begin(&object(session.map_or(json!({}), |name| json!({"fill_session": name}))));
        log.record(action, &object(request), Some(&response), &Note::default(), named.as_deref());
    }

    fn fill(log: &FillLog, session: Option<&str>) {
        put(log, "fill", json!({}), json!({"ok": true}), session);
    }

    /// The IDs of the lines in a review, those of the session first.
    fn ids(review: &Value) -> [Vec<u64>; 2] {
        let ids = |own: bool| {
            let lines = review["lines"].as_array().expect("lines").iter();
            lines
                .filter(|line| line["session"].is_null() != own)
                .filter_map(|line| line["id"].as_u64())
                .collect()
        };
        [ids(true), ids(false)]
    }

    #[test]
    fn a_line_names_the_entry_and_the_sites() {
        let log = log();
        let session = start(&log);
        let note = Note {
            entry: Some((Some(" Ex\u{200b}ample\n".into()), Some("https://EXAMPLE.com/login".into()))),
            ..Default::default()
        };
        let request = object(json!({"mode": "login", "target_url": "https://[2001:db8::1]:8443/login"}));
        let response = json!({"ok": true, "filled": "login", "target_delivery": "chromium-password-dom-v1"});
        let named = log.begin(&object(json!({"fill_session": session})));
        log.record("fill", &request, Some(&response), &note, named.as_deref());
        let review = end(&log, &session);
        assert_eq!(
            review["lines"],
            json!([{"time": 100.0, "action": "fill", "outcome": "filled", "session": session, "mode": "login",
                    "route": "chromium-password-dom-v1",
                    "entry": {"title": "Ex ample", "site": "https://example.com"},
                    "target_site": "https://[2001:db8::1]:8443", "id": 1}])
        );
        assert_eq!((&review["label"], &review["lines_lost"]), (&json!("task"), &json!(0)));
        // The session is closed: a later fill is outside it, and the review does not change.
        fill(&log, Some(&session));
        assert_eq!(end(&log, &session), review);
    }

    #[test]
    fn unknown_and_dropped_sessions_are_told_apart() {
        let log = small(MAX_LINES, 2);
        let first = start(&log);
        let [second, _] = [start(&log), start(&log)];
        assert_eq!(end(&log, &first)["error"], SESSION_DROPPED);
        assert_eq!(end(&log, "fs-0000000000000000")["error"], SESSION_UNKNOWN);
        fill(&log, Some("fs-0000000000000000"));
        assert_eq!(ids(&end(&log, &second)), [vec![], vec![1]]);
    }

    #[test]
    fn a_fill_that_finishes_after_the_end_stays_in_its_session() {
        let log = log();
        let session = start(&log);
        let named = log.begin(&object(json!({"fill_session": session})));
        assert_eq!(end(&log, &session)["in_progress"], 1);
        log.record("fill", &Object::new(), Some(&json!({"ok": true})), &Note::default(), named.as_deref());
        let late = end(&log, &session);
        assert_eq!((ids(&late), &late["in_progress"]), ([vec![1], vec![]], &json!(0)));
        assert_eq!(log.begin(&object(json!({"fill_session": session}))), None);
    }

    #[test]
    fn a_fill_without_an_answer_adds_no_line_and_ends() {
        let log = log();
        let session = start(&log);
        let named = log.begin(&object(json!({"fill_session": session})));
        log.record("fill", &Object::new(), None, &Note::default(), named.as_deref());
        let review = end(&log, &session);
        assert_eq!((ids(&review), &review["in_progress"]), ([vec![], vec![]], &json!(0)));
    }

    #[test]
    fn uncertain_deliveries_are_logged_and_a_full_log_reports_lost_lines() {
        let log = small(3, MAX_SESSIONS);
        let session = start(&log);
        let login = || json!({"mode": "login"});
        put(&log, "fill", login(), json!({"ok": false, "delivery": "uncertain"}), None);
        put(&log, "fill", login(), json!({"ok": false, "delivery": "not-started"}), None);
        let error = "code fill outcome uncertain; do not retry automatically";
        put(&log, "fill-sms-code", json!({}), json!({"ok": false, "error": error}), None);
        let error = "sink helper reply unconfirmed; check the sink before any retry";
        put(&log, "deliver-secret", json!({"field": "password"}), json!({"ok": false, "error": error}), None);
        let review = end(&log, &session);
        assert_eq!(review["lines_lost"], 0);
        let modes: Vec<_> = review["lines"].as_array().unwrap().iter().map(|line| &line["mode"]).collect();
        assert_eq!(modes, ["login", "one-time-code", "password"]);
        for _ in 0..3 {
            fill(&log, None);
        }
        assert_eq!(end(&log, &session)["lines_lost"], 3);
        fill(&log, None);
        assert_eq!(end(&log, &session)["lines_lost"], 3);
    }

    #[test]
    fn modes_and_routes_come_from_the_answer() {
        let log = log();
        let route = "android-accessibility-set-text-v1";
        let sink = "s".repeat(70);
        for (action, request, response) in [
            (
                "android-google-sign-in",
                json!({}),
                json!({"ok": true, "filled": [], "target_delivery": route}),
            ),
            (
                "android-google-sign-in",
                json!({}),
                json!({"ok": true, "filled": ["email", "password"], "target_delivery": route}),
            ),
            ("android-google-sign-in", json!({}), json!({"ok": false, "delivery": "uncertain"})),
            ("deliver-secret", json!({"field": "password"}), json!({"ok": true, "sink": sink})),
            ("deliver-secret", json!({}), json!({"ok": false, "error": "sink failed; check the sink file"})),
            ("namecheap-domains", json!({"mode": null}), json!({"ok": true})),
        ] {
            put(&log, action, request, response, None);
        }
        let answer = log.dispatch(&object(json!({"action": "fill-log"})));
        let lines: Vec<_> =
            answer["lines"].as_array().unwrap().iter().map(|l| (&l["mode"], &l["route"])).collect();
        assert_eq!(
            json!(lines),
            json!([
                ["email+password", route],
                ["sign-in", null],
                ["password", format!("sink:{}", "s".repeat(64))],
                [null, null],
                ["domains.getList", "https://api.namecheap.com"]
            ])
        );
    }

    #[test]
    fn every_fill_without_a_session_is_in_one_review() {
        let log = log();
        let early = start(&log);
        fill(&log, None);
        let first = end(&log, &early);
        fill(&log, None);
        let running = log.begin(&Object::new());
        let (one, two) = (start(&log), start(&log));
        fill(&log, Some(&two));
        let second = end(&log, &one);
        log.record("fill", &Object::new(), Some(&json!({"ok": true})), &Note::default(), running.as_deref());
        let third = end(&log, &two);
        assert_eq!(ids(&first), [vec![], vec![1]]);
        assert_eq!((ids(&second), &second["unnamed_in_progress_at_end"]), ([vec![], vec![2]], &json!(1)));
        assert_eq!((ids(&third), &third["unnamed_in_progress_at_end"]), ([vec![3], vec![4]], &json!(0)));
    }

    #[test]
    fn only_the_sessions_own_lost_lines_count() {
        let log = small(3, MAX_SESSIONS);
        let busy = start(&log);
        for _ in 0..5 {
            fill(&log, Some(&busy));
        }
        let quiet = start(&log);
        fill(&log, Some(&quiet));
        let review = end(&log, &quiet);
        assert_eq!((ids(&review), &review["lines_lost"]), ([vec![6], vec![]], &json!(0)));
        assert_eq!(end(&log, &busy)["lines_lost"], 3);
    }

    #[test]
    fn the_first_end_starts_at_the_first_line_whatever_the_cursor() {
        let log = log();
        let session = start(&log);
        fill(&log, None);
        let request = object(json!({"action": "fill-session-end", "fill_session": session, "after": 1}));
        assert_eq!(ids(&log.dispatch(&request)), [vec![], vec![1]]);
        assert!(ids(&log.dispatch(&request)).concat().is_empty());
    }

    #[test]
    fn every_page_fits_one_message() {
        let log = log();
        let note = Note {
            entry: Some((
                Some("Long title ".to_owned() + &"x".repeat(200)),
                Some(format!("https://{}.example/login", "a".repeat(60))),
            )),
            ..Default::default()
        };
        let response = json!({"ok": true, "filled": "login", "target_delivery": "r".repeat(60)});
        for _ in 0..MAX_LINES {
            log.begin(&Object::new());
            log.record("fill", &Object::new(), Some(&response), &note, None);
        }
        let (mut after, mut count, mut pages) = (0, 0, 0);
        loop {
            let page = log.dispatch(&object(json!({"action": "fill-log", "after": after})));
            assert!(json::compact(&page).len() < MAX_MESSAGE);
            let lines = page["lines"].as_array().unwrap();
            count += lines.len();
            pages += 1;
            after = lines.last().unwrap()["id"].as_u64().unwrap();
            if page["more"] == false {
                break;
            }
        }
        assert!(count == MAX_LINES && pages > 1);
    }

    #[test]
    fn only_requests_that_deliver_are_logged_and_invalid_ones_refused() {
        for (request, expected) in [
            (json!({"action": "fill-card"}), true),
            (json!({"action": "deliver-secret"}), true),
            (json!({"action": "sms-add-source", "target": "token"}), true),
            (json!({"action": "sms-add-source"}), false),
            (json!({"action": "search"}), false),
        ] {
            assert_eq!(logged(&object(request)), expected);
        }
        let log = log();
        for request in [
            json!({"action": "fill-session-start", "label": "x".repeat(81)}),
            json!({"action": "fill-session-start", "label": 3}),
            json!({"action": "fill-session-start", "other": 1}),
            json!({"action": "fill-session-end"}),
            json!({"action": "fill-session-end", "fill_session": "fs-0000000000000000", "after": -1}),
            json!({"action": "fill-log", "after": -1}),
            json!({"action": "fill-log", "after": true}),
            json!({"action": "other"}),
        ] {
            assert_eq!(log.dispatch(&object(request))["ok"], false);
        }
    }
}
