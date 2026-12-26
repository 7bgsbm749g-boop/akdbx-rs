//! The assistance sessions of one paired device, without access to the vault.
//!
//! The user allows a session once, on the phone, for one app or for the whole device. Until it ends the agent can view
//! the screen and act in it with no further question. The phone decides what is in the session. The broker holds one
//! request and one screen at a time, in memory only. The table of phones ([`crate::mobile`]) puts the requests of the
//! command line and of the phone in one order.

use crate::json::{self, Object, Value, json, refused};
use crate::random;
use base64::prelude::{BASE64_STANDARD, Engine};
use zeroize::Zeroizing;

/// The start of every text that the phone's key signs or that names the phone.
pub const DOMAIN: &[u8] = b"akdbx-android-remote-v1\0";
/// The seconds of a session.
const SESSION_LIFETIME: u32 = 60 * 60;
/// A phone that is silent for this long has lost its session. It gives up a little earlier itself.
const CONTACT_LIFETIME: f64 = 30.0;
/// The seconds in which every request gets its final state.
pub const REQUEST_LIFETIME: u32 = 30;
const SCREEN_LIFETIME: f64 = 60.0;
const MAX_RECEIPTS: usize = 64;
/// The longest body of a phone that sends its screen or its apps.
pub const MAX_SCREEN_BODY: usize = 1024 * 1024;
const MAX_IMAGE: usize = 512 * 1024;
/// The largest width, height and position on a screen.
const MAX_EDGE: u64 = 4096;
const MAX_ELEMENTS: usize = 300;
const MAX_APPS: usize = 1000;
/// The longest text of a request and of a text field, in characters.
const MAX_TEXT: usize = 4000;
/// The longest text of another element.
const MAX_LABEL: usize = 200;
const MAX_APP_NAME: usize = 100;
/// A part stays below the message limit of the local socket after JSON escapes its quotes.
const PART: usize = 24_000;

pub const USAGE: &str = "use view, tap REF [anyway], type or add REF TEXT [anyway] (at most 4000 characters), enter REF \
                         [anyway], scroll REF forward|back, back, home, apps, open PACKAGE or status [ID]";

/// What became of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Pending,
    Performed,
    /// Android took a text, but the field does not show it.
    Unseen,
    Unavailable,
    Paused,
    Protected,
    /// The phone did not take the request in time.
    Expired,
    /// The phone took the request but sent no result.
    Uncertain,
}

impl State {
    const ALL: [State; 8] = [
        State::Pending,
        State::Performed,
        State::Unseen,
        State::Unavailable,
        State::Paused,
        State::Protected,
        State::Expired,
        State::Uncertain,
    ];

    pub fn name(self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Performed => "performed",
            State::Unseen => "unseen",
            State::Unavailable => "unavailable",
            State::Paused => "paused",
            State::Protected => "protected",
            State::Expired => "expired",
            State::Uncertain => "uncertain",
        }
    }

    pub fn parse(name: &str) -> Option<State> {
        Self::ALL.into_iter().find(|state| state.name() == name)
    }

    /// The result that a phone sent. The other states are the broker's own.
    fn result(name: &str) -> Option<State> {
        Self::parse(name).filter(|state| !matches!(state, State::Pending | State::Expired | State::Uncertain))
    }
}

/// The name of an Android package.
fn is_package(name: &str) -> bool {
    let is_name = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_');
    (1..=255).contains(&name.len()) && name.bytes().all(is_name)
}

/// The first digits of the ID of a view, then the number of an element: a reference to an older screen cannot match.
fn is_reference(text: &str) -> bool {
    let is_view =
        |view: &str| view.len() == 6 && view.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    let is_number = |number: &str| {
        (1..=3).contains(&number.len())
            && !number.starts_with('0')
            && number.bytes().all(|byte| byte.is_ascii_digit())
    };
    text.split_once('-').is_some_and(|(view, number)| is_view(view) && is_number(number))
}

fn has_at_most(text: &str, characters: usize) -> bool {
    text.len() <= characters || text.chars().nth(characters).is_none()
}

/// The values of a request that the command line sends.
#[derive(Clone, Copy)]
struct Values<'a> {
    value: Option<&'a Value>,
    reference: Option<&'a Value>,
    text: Option<&'a Value>,
}

impl Values<'_> {
    /// Whether an action takes exactly these values.
    fn fit(self, op: &str) -> bool {
        let is_reference = self.reference.and_then(Value::as_str).is_some_and(is_reference);
        let is_alone = self.reference.is_none() && self.text.is_none();
        let is_optional_anyway = self.value.is_none_or(|value| value == "anyway");
        match op {
            "view" | "apps" | "home" | "back" => is_alone && self.value.is_none(),
            "open" => is_alone && self.value.and_then(Value::as_str).is_some_and(is_package),
            "scroll" => {
                is_reference
                    && self.text.is_none()
                    && self.value.is_some_and(|value| value == "forward" || value == "back")
            }
            "tap" | "enter" => is_reference && self.text.is_none() && is_optional_anyway,
            "type" | "add" => {
                let is_text =
                    self.text.and_then(Value::as_str).is_some_and(|text| has_at_most(text, MAX_TEXT));
                is_reference && is_text && is_optional_anyway
            }
            _ => false,
        }
    }
}

/// The list of apps of a phone as text for the command line, with only the known fields.
fn apps_text(apps: &Value) -> Option<String> {
    let apps = apps.as_array().filter(|apps| apps.len() <= MAX_APPS)?;
    let app = |app: &Value| {
        let package = app.get("package")?.as_str().filter(|package| is_package(package))?;
        let name = app.get("name")?.as_str().filter(|name| has_at_most(name, MAX_APP_NAME))?;
        Some(json!({"package": package, "name": name}))
    };
    let apps: Vec<Value> = apps.iter().map(app).collect::<Option<_>>()?;
    Some(json::spaced(&json!({"apps": apps})))
}

/// The screen of a phone as text for the command line, with only the known fields.
fn screen_text(key: &str, screen: &Value) -> Option<String> {
    let size = |name| screen.get(name)?.as_u64().filter(|size| (1..=MAX_EDGE).contains(size));
    let encoded = screen.get("image")?.as_str()?;
    let image = BASE64_STANDARD.decode(encoded).ok()?;
    if image.len() > MAX_IMAGE || !image.starts_with(b"\xff\xd8\xff") {
        return None;
    }
    let elements = screen.get("elements")?.as_array().filter(|elements| elements.len() <= MAX_ELEMENTS)?;
    let element = |(index, item): (usize, &Value)| {
        let flag = |name| item.get(name)?.as_bool();
        let takes_text = flag("type")?;
        let longest = if takes_text { MAX_TEXT } else { MAX_LABEL };
        let text = item.get("text")?.as_str().filter(|text| has_at_most(text, longest))?;
        let area = item.get("box")?.as_array().filter(|area| area.len() == 4)?;
        let area: Vec<u64> =
            area.iter().map(|edge| edge.as_u64().filter(|edge| *edge <= MAX_EDGE)).collect::<Option<_>>()?;
        Some(json!({"ref": format!("{}-{}", &key[..6], index + 1), "text": text, "box": area,
                    "tap": flag("tap")?, "scroll": flag("scroll")?, "type": takes_text,
                    "empty": flag("empty")?, "cut": flag("cut")?}))
    };
    let elements: Vec<Value> = elements.iter().enumerate().map(element).collect::<Option<_>>()?;
    let app = screen.get("app")?.as_str().filter(|app| is_package(app))?;
    Some(json::spaced(&json!({"app": app, "width": size("width")?, "height": size("height")?,
                              "truncated": screen.get("truncated")?.as_bool()?, "elements": elements,
                              "image": encoded})))
}

/// A session that the user allowed on the phone.
struct Session {
    id: String,
    /// For the whole device, and not for one app.
    is_whole: bool,
    expires: f64,
    /// Without a call of the phone before this time the session is over.
    contact: f64,
}

/// The one request that waits for the phone.
struct Pending {
    id: String,
    op: String,
    /// What the phone gets.
    request: Value,
    deadline: f64,
    /// The phone has the request, so it can have acted on it.
    is_sent: bool,
}

impl Pending {
    /// The answer of the phone is as large as a screen or a long list of apps.
    fn is_large(&self) -> bool {
        matches!(self.op.as_str(), "view" | "apps")
    }
}

/// What the phone sent for a view or a list of apps, until the command line has it.
struct Screen {
    id: String,
    data: Zeroizing<String>,
    until: f64,
}

#[derive(Default)]
pub struct Assistance {
    session: Option<Session>,
    pending: Option<Pending>,
    /// The states of the last requests, oldest first.
    receipts: Vec<(String, State)>,
    screen: Option<Screen>,
}

impl Assistance {
    fn receipt(&self, id: &str) -> Option<State> {
        self.receipts.iter().find(|(known, _)| known == id).map(|(_, state)| *state)
    }

    fn settle(&mut self, state: State) {
        let Some(pending) = self.pending.take() else { return };
        if let Some(receipt) = self.receipts.iter_mut().find(|(id, _)| *id == pending.id) {
            receipt.1 = state;
        }
    }

    /// End the request without a result. The phone may have acted on a request that it received.
    fn abandon(&mut self) {
        let is_sent = self.pending.as_ref().is_some_and(|pending| pending.is_sent);
        self.settle(if is_sent { State::Uncertain } else { State::Expired });
    }

    fn end(&mut self) {
        self.abandon();
        self.session = None;
        self.screen = None;
    }

    fn tick(&mut self, now: f64) {
        if self.session.as_ref().is_some_and(|session| now >= session.expires.min(session.contact)) {
            self.end();
        }
        if self.pending.as_ref().is_some_and(|pending| now >= pending.deadline) {
            self.abandon();
        }
        if self.screen.as_ref().is_some_and(|screen| now >= screen.until) {
            self.screen = None;
        }
    }

    /// Whether the phone may send a body as large as a screen.
    pub fn awaits_screen(&mut self, now: f64) -> bool {
        self.tick(now);
        self.pending.as_ref().is_some_and(|pending| pending.is_sent && pending.is_large())
    }

    /// Answer the command line: the status, a part of a screen, or one new request for the phone.
    pub fn control(&mut self, request: &Object, now: f64) -> Value {
        self.tick(now);
        let field = |name: &str| request.get(name).filter(|value| !value.is_null());
        let values = Values { value: field("value"), reference: field("ref"), text: field("text") };
        match field("op").and_then(Value::as_str).unwrap_or_default() {
            "status" => self.status(values.value, now),
            "screen" => self.part(values.value, field("part")),
            op if values.fit(op) => self.start(op, values, now),
            _ => refused(USAGE),
        }
    }

    /// The state of one request, or of the session.
    fn status(&self, id: Option<&Value>, now: f64) -> Value {
        if let Some(id) = id {
            return match id.as_str().and_then(|id| self.receipt(id)) {
                Some(state) => json!({"ok": true, "id": id, "state": state.name()}),
                None => refused("no request with this ID"),
            };
        }
        let session = self.session.as_ref();
        let left = session.map_or(0, |session| (session.expires - now).max(0.0) as u64);
        json!({"ok": true, "online": session.is_some(),
               "whole_device": session.is_some_and(|session| session.is_whole),
               "busy": self.pending.is_some(), "seconds_left": left})
    }

    /// One part of a screen. The last part ends it.
    fn part(&mut self, id: Option<&Value>, part: Option<&Value>) -> Value {
        let screen = self.screen.as_ref().filter(|screen| id.is_some_and(|id| *id == screen.id));
        // The text is ASCII, so each byte is a character.
        let found = screen.and_then(|screen| {
            let part = usize::try_from(part?.as_u64()?).ok()?;
            let data = screen.data.as_bytes().chunks(PART).nth(part)?;
            Some((part, screen.data.len().div_ceil(PART), str::from_utf8(data).ok()?))
        });
        let Some((part, parts, data)) = found else {
            return refused("the screen is no longer available; view it again");
        };
        let answer = json!({"ok": true, "id": id, "part": part, "parts": parts, "data": data});
        if part == parts - 1 {
            self.screen = None;
        }
        answer
    }

    fn start(&mut self, op: &str, values: Values<'_>, now: f64) -> Value {
        let Some(session) = &self.session else {
            return refused("no session: ask the user to start one in AKDBX Remote and allow it");
        };
        if matches!(op, "home" | "open" | "apps") && !session.is_whole {
            return refused(
                "the user allowed one app: home, apps and open need a session for the whole device",
            );
        }
        if self.pending.is_some() {
            return refused("another request is in progress");
        }
        let id = random::hex(16);
        let request = json!({"id": id, "op": op, "value": values.value, "ref": values.reference,
                             "text": values.text});
        let deadline = session.expires.min(now + f64::from(REQUEST_LIFETIME));
        self.pending = Some(Pending { id: id.clone(), op: op.to_owned(), request, deadline, is_sent: false });
        self.screen = None;
        let answer = json!({"ok": true, "id": id, "state": State::Pending.name()});
        self.receipts.push((id, State::Pending));
        let old = self.receipts.len().saturating_sub(MAX_RECEIPTS);
        self.receipts.drain(..old);
        answer
    }

    /// Answer a signed call of the paired phone. Only the phone can start a session.
    pub fn phone(&mut self, request: &Object, now: f64) -> Value {
        self.tick(now);
        let text = |name: &str| request.get(name).and_then(Value::as_str);
        let kind = text("kind");
        if kind == Some("remote-start") {
            // The app holds one session: a new one means that the last one is gone.
            self.end();
            let id = random::hex(16);
            let answer = json!({"ok": true, "session": id, "seconds": SESSION_LIFETIME});
            self.session = Some(Session {
                id,
                is_whole: request.get("whole") == Some(&Value::Bool(true)),
                expires: now + f64::from(SESSION_LIFETIME),
                contact: now + CONTACT_LIFETIME,
            });
            return answer;
        }
        let denied = || json!({"ok": false});
        let session = self.session.as_mut().filter(|session| text("session") == Some(&session.id));
        let Some(session) = session else { return denied() };
        session.contact = now + CONTACT_LIFETIME;
        match kind {
            Some("remote-stop") => self.end(),
            Some("remote-next") => {
                let request = self.pending.as_mut().map(|pending| {
                    pending.is_sent = true;
                    &pending.request
                });
                return json!({"ok": true, "request": request});
            }
            Some("remote-result") => {
                let id = text("id").filter(|id| self.receipt(id).is_some());
                let result = text("result").and_then(State::result);
                let (Some(id), Some(result)) = (id, result) else { return denied() };
                // The phone sends a result again when it lost the reply. The first one counts.
                if self.pending.as_ref().is_some_and(|pending| pending.id == id) {
                    self.finish(result, request, now);
                }
            }
            _ => return denied(),
        }
        json!({"ok": true})
    }

    /// Take the result of the pending request. A screen or a list that breaks a rule counts as none.
    fn finish(&mut self, mut result: State, request: &Object, now: f64) {
        let Some(pending) = &self.pending else { return };
        if pending.is_large() && result == State::Performed {
            let data = match pending.op.as_str() {
                "view" => request.get("screen").and_then(|screen| screen_text(&pending.id, screen)),
                _ => request.get("apps").and_then(apps_text),
            };
            match data {
                Some(data) => {
                    let (id, data) = (pending.id.clone(), Zeroizing::new(data));
                    self.screen = Some(Screen { id, data, until: now + SCREEN_LIFETIME });
                }
                None => result = State::Unavailable,
            }
        }
        self.settle(result);
    }
}

#[cfg(test)]
mod tests;
