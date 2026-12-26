//! `android remote`: see and use a phone in a session that the user allowed in AKDBX Remote.

use super::{MAX_ERROR, Outcome, is_pairing_url};
use crate::android_remote::{REQUEST_LIFETIME, State, USAGE};
use crate::android_route::AndroidError;
use crate::args::Matches;
use crate::cli::receipt::{Fields, is_hex};
use crate::cli::request::Requests;
use crate::json::{Object, Value, json};
use crate::mobile::code as device_code;
use crate::notifications::pairing::is_device;
use crate::relay::{FolderError, PrivateFolder, state_directory, strerror};
use crate::text::truncate;
use base64::prelude::{BASE64_STANDARD, Engine};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// The actions, with the least and the most values of each.
const ACTIONS: [(&str, usize, usize); 11] = [
    ("status", 0, 1),
    ("view", 0, 0),
    ("tap", 1, 2),
    ("type", 2, 3),
    ("add", 2, 3),
    ("enter", 1, 2),
    ("scroll", 2, 2),
    ("back", 0, 0),
    ("home", 0, 0),
    ("apps", 0, 0),
    ("open", 1, 1),
];
/// The names of the actions, for the command line.
pub const NAMES: [&str; ACTIONS.len()] = {
    let mut names = [""; ACTIONS.len()];
    let mut index = 0;
    while index < ACTIONS.len() {
        names[index] = ACTIONS[index].0;
        index += 1;
    }
    names
};
const STEP: Duration = Duration::from_millis(200);
const NOT_A_CODE: &str = "use the 32-digit device code shown by AKDBX Remote";
const INVALID: &str = "invalid Remote result";
const NOT_IN_SESSION: &str = "open needs a package from apps: Android settings, AKDBX, app stores and apps without an \
                              icon are not in the session";

/// What a state other than `performed` means for the agent.
fn meaning(state: State) -> &'static str {
    match state {
        State::Unavailable => {
            "the screen changed, the area is at its end, or the phone could not do this; view it again (anyway works \
             beside a clock, timer or progress bar, but not on an element whose own text or state changes). add puts a \
             text at the end; type needs anyway to replace a text that the list shows cut, and cannot replace the text \
             of a field with more lines that Remote cannot select as a whole. No text goes in a password field, or in \
             a field for which the app asks for a password keyboard, as some apps do in a search or number field: ask \
             the user to fill it"
        }
        State::Paused => {
            "a screen outside the session is in front on the phone; ask the user to finish there or to return (in a \
             session for the whole device, back and home also leave it)"
        }
        State::Protected => "the app does not allow pictures of this screen; the user must do this step",
        State::Expired => "the phone did not take the request in time; check the session",
        State::Unseen => {
            "Android took the text, but the field does not show it: the app can have changed, sent or dropped it. View \
             the screen before you type again"
        }
        State::Uncertain => {
            "the phone took the request but sent no result; view the screen before you try again"
        }
        State::Pending | State::Performed => "no result yet",
    }
}

fn full_code(args: &Matches) -> Outcome<String> {
    Ok(device_code::parse(args.word("code")).filter(|code| is_device(code)).ok_or(NOT_A_CODE)?)
}

/// `remote-pair`: ask for the private page that pairs AKDBX Remote.
pub fn pair(args: &Matches, broker: &dyn Requests) -> Outcome<Value> {
    let code = full_code(args)?;
    let payload = json!({"action": "android-remote-pair", "device": code});
    let result = broker.request(payload).map_err(|_| AndroidError::Failed)?;
    if let Some(error) = result.string("error").filter(|_| result.is_false("ok")) {
        return Err(truncate(error, MAX_ERROR).to_owned().into());
    }
    let is_answer = result.succeeded() && result.string("device") == Some(&code);
    let url = result.string("pairing_url").filter(|url| is_answer && is_pairing_url(url));
    let url = url.ok_or("Remote pairing request failed. Update akdbx on the broker.")?;
    Ok(json!({"ok": true, "device": code, "pairing_url": url}))
}

/// The text of a field from standard input, without the end of its last line.
fn read_text(input: &mut dyn Read) -> Outcome<String> {
    let mut data = Vec::new();
    input.read_to_end(&mut data)?;
    let text = String::from_utf8(data).map_err(|_| "the text must be UTF-8")?;
    // Windows PowerShell can put a byte order mark before the text.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let text = text.strip_suffix('\n').unwrap_or(text);
    Ok(text.strip_suffix('\r').unwrap_or(text).to_owned())
}

/// The requests for the session of one phone.
struct Remote<'a> {
    broker: &'a dyn Requests,
    code: &'a str,
}

impl Remote<'_> {
    fn request(&self, op: &str, fields: Value) -> Outcome<Object> {
        let mut payload = json!({"action": "android-remote", "device": self.code, "op": op});
        if let (Some(payload), Value::Object(fields)) = (payload.as_object_mut(), fields) {
            payload.extend(fields);
        }
        let result = self.broker.request(payload).map_err(|_| AndroidError::Failed)?;
        if !result.succeeded() {
            let error = result.string("error").unwrap_or("Remote request refused");
            return Err(truncate(error, MAX_ERROR).to_owned().into());
        }
        Ok(result)
    }

    fn state(&self, id: &str) -> Outcome<State> {
        let result = self.request("status", json!({"value": id}))?;
        let state = result.string("state").filter(|_| result.string("id") == Some(id));
        Ok(state.and_then(State::parse).ok_or(INVALID)?)
    }

    /// The final state of a request. The broker settles each one in its time, also when the phone is gone.
    fn wait(&self, id: &str) -> Outcome<State> {
        let deadline = Instant::now() + Duration::from_secs(u64::from(REQUEST_LIFETIME) + 5);
        loop {
            let state = self.state(id)?;
            if state != State::Pending || Instant::now() >= deadline {
                return Ok(state);
            }
            thread::sleep(STEP);
        }
    }

    /// What the phone sent. The picture goes to the private folder `pictures`, in place of the last one.
    fn reply(&self, id: &str, pictures: &Path) -> Outcome<Object> {
        let (mut data, mut next, mut parts) = (String::new(), 0, 1);
        while next < parts {
            let result = self.request("screen", json!({"value": id, "part": next}))?;
            parts = result["parts"].as_u64().ok_or(INVALID)?;
            data.push_str(result.string("data").ok_or(INVALID)?);
            next += 1;
        }
        let mut reply: Object = serde_json::from_str(&data).map_err(|_| INVALID)?;
        let Some(image) = reply.shift_remove("image") else { return Ok(reply) };
        let image = image.as_str().and_then(|image| BASE64_STANDARD.decode(image).ok()).ok_or(INVALID)?;
        let folder = PrivateFolder::new(pictures);
        let name = format!("{}.jpg", self.code);
        folder.write(&name, &image).map_err(|error| match error {
            FolderError::Refused(message) => message,
            FolderError::Io(error) => format!(
                "the picture could not be saved in {} ({})",
                folder.directory.display(),
                strerror(&error)
            ),
        })?;
        let mut answer = Object::new();
        answer.insert("image".to_owned(), folder.path(&name).to_string_lossy().into());
        answer.extend(reply);
        Ok(answer)
    }

    /// The state of the session, or of one request.
    fn status(&self, id: Option<&str>) -> Outcome<Value> {
        if let Some(id) = id {
            return Ok(json!({"ok": true, "id": id, "state": self.state(id)?.name()}));
        }
        let result = self.request("status", json!({}))?;
        let mut answer = Object::new();
        for name in ["ok", "online", "whole_device", "busy", "seconds_left"] {
            answer.insert(name.to_owned(), result.field(name).ok_or(INVALID)?.clone());
        }
        Ok(answer.into())
    }
}

/// The values of an action as the broker takes them.
fn fields(op: &str, values: &[&str], input: &mut dyn Read) -> Outcome<Value> {
    let mut values = values.iter().copied();
    let reference = if op == "open" { None } else { values.next() };
    let text = if matches!(op, "type" | "add") { values.next() } else { None };
    let text = match text {
        Some("-") => Some(read_text(input)?),
        text => text.map(str::to_owned),
    };
    Ok(json!({"value": values.next(), "ref": reference, "text": text}))
}

/// `remote`: one action, and its result.
pub fn run(args: &Matches, broker: &dyn Requests) -> Outcome<Value> {
    act(args, broker, state_directory("remote"), &mut io::stdin().lock())
}

/// Do one action. A picture goes to the private folder `pictures`, and a long text comes from `input`.
fn act(
    args: &Matches,
    broker: &dyn Requests,
    pictures: Option<PathBuf>,
    input: &mut dyn Read,
) -> Outcome<Value> {
    let (op, mut values) = (args.word("op"), args.texts("values"));
    if let Some(index) = values.iter().position(|value| *value == "--") {
        // The first one only says that no option follows.
        values.remove(index);
    }
    let code = full_code(args)?;
    let (_, least, most) = ACTIONS.into_iter().find(|(name, ..)| *name == op).ok_or(USAGE)?;
    if !(least..=most).contains(&values.len()) {
        return Err(USAGE.into());
    }
    let remote = Remote { broker, code: &code };
    if op == "status" {
        return remote.status(values.first().copied());
    }
    let result = remote.request(op, fields(op, &values, input)?)?;
    let id = result.string("id").filter(|id| is_hex(id, 32)).ok_or(INVALID)?;
    let state = remote.wait(id)?;
    let is_done = matches!(state, State::Performed | State::Unseen);
    let mut answer = json!({"ok": is_done, "id": id, "state": state.name()});
    match state {
        State::Performed if matches!(op, "view" | "apps") => {
            let pictures = pictures.ok_or(AndroidError::Failed)?;
            answer.as_object_mut().ok_or(INVALID)?.extend(remote.reply(id, &pictures)?);
        }
        State::Performed => {}
        State::Unseen => answer["note"] = meaning(state).into(),
        State::Unavailable if op == "open" => answer["error"] = NOT_IN_SESSION.into(),
        _ => answer["error"] = meaning(state).into(),
    }
    Ok(answer)
}

#[cfg(test)]
mod tests;
