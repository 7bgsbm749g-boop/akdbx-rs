//! One session between the extension in a browser and the broker.

use crate::browser_import::erase;
use crate::extension_route::versions::valid_extension_version;
use crate::extension_route::{
    BROWSERS, EXTENSION_ID, EXTENSION_ORIGIN, FIREFOX_EXTENSION_ID, HostConnection, PROTOCOL,
};
use crate::hardware_key::{self, HardwareKeyError, NO_KEY, NOT_TOUCHED};
use crate::json::{self, Object, Value, json};
use crate::protocol::MAX_MESSAGE;
use crate::versions::{from_hex, hex};
use parking_lot::Mutex;
use std::fmt;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const FROM_BROKER: [&str; 5] = ["attached", "state", "call", "response", "error"];
const FROM_EXTENSION: [&str; 2] = ["reply", "request"];
/// The first message that asks for the hardware key on this computer in place of the broker.
const HARDWARE_KEY: &str = "hardware-key";
/// Every read or write of one message to or from the broker.
pub const BROKER_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the reader of the broker's messages waits before it looks whether the session is over.
const STEP: Duration = Duration::from_secs(1);
/// How long the reader may still run after the browser ended the session.
const LAST_WAIT: Duration = Duration::from_secs(2);
const LARGEST_CHALLENGE: usize = 64;

/// Why a message of the browser, or one to it, was not passed on. The text has no content of the message.
#[derive(Debug)]
pub enum FrameError {
    Refused(&'static str),
    Io(io::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::Refused(message) => f.write_str(message),
            FrameError::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::UnexpectedEof => FrameError::Refused("truncated native message"),
            _ => FrameError::Io(error),
        }
    }
}

/// One message of the browser: a length of 32 bits in the order of the processor, then JSON. `None` at the end of
/// the stream.
pub fn read_frame(stream: &mut dyn Read) -> Result<Option<Object>, FrameError> {
    let mut size = [0; 4];
    // The stream may only end before a message.
    let first = loop {
        match stream.read(&mut size) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => break result?,
        }
    };
    if first == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut size[first..])?;
    let size = u32::from_le_bytes(size) as usize;
    if !(1..=MAX_MESSAGE).contains(&size) {
        return Err(FrameError::Refused("native message size out of range"));
    }
    let mut data = Zeroizing::new(vec![0; size]);
    stream.read_exact(&mut data)?;
    match serde_json::from_slice(&data) {
        Ok(Value::Object(message)) => Ok(Some(message)),
        Ok(_) => Err(FrameError::Refused("native message must be an object")),
        Err(_) => Err(FrameError::Refused("invalid native message")),
    }
}

pub fn write_frame(stream: &mut dyn Write, message: &Value) -> Result<(), FrameError> {
    let data = Zeroizing::new(json::compact(message));
    if data.len() > MAX_MESSAGE {
        return Err(FrameError::Refused("native message too large"));
    }
    stream.write_all(&(data.len() as u32).to_le_bytes())?;
    stream.write_all(data.as_bytes())?;
    Ok(stream.flush()?)
}

fn has_type(message: &Object, types: &[&str]) -> bool {
    message.get("type").and_then(Value::as_str).is_some_and(|kind| types.contains(&kind))
}

/// The broker's first message for a session, made from the extension's. `None` when that one is not valid.
///
/// The oldest extensions report no version; they still attach and show as outdated. A worker that found a newer
/// build on the disk, and could not load it, says `stale: true`.
fn attachment(hello: &Object, browser: &str) -> Option<Value> {
    let known = ["type", "protocol", "public_key", "version", "stale"];
    let public_key = hello.get("public_key")?.as_str()?;
    let is_key = public_key.len() == 87
        && public_key.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte));
    let is_valid = hello.keys().all(|key| known.contains(&key.as_str()))
        && hello.get("type")? == "hello"
        && hello.get("protocol")?.as_i64() == Some(PROTOCOL)
        && is_key
        && hello.get("version").is_none_or(|version| version.as_str().is_some_and(valid_extension_version))
        && hello.get("stale").is_none_or(|stale| *stale == true);
    if !is_valid {
        return None;
    }
    let mut message = json!({"action": "extension-attach", "extension_protocol": PROTOCOL,
                             "extension_id": EXTENSION_ID, "browser": browser, "public_key": public_key});
    if let Some(version) = hello.get("version") {
        message["extension_version"] = version.clone();
    }
    if hello.contains_key("stale") {
        message["extension_stale"] = true.into();
    }
    Some(message)
}

/// The streams to the browser, and what the session needs from outside.
pub struct Session<'a> {
    pub incoming: &'a mut dyn Read,
    /// The host's other thread writes the broker's messages.
    pub outgoing: Arc<Mutex<dyn Write + Send>>,
    /// What the browser names as the extension that asks.
    pub caller: &'a str,
    pub browser: &'a str,
}

impl Session<'_> {
    /// Run the session, and return the status of the process.
    ///
    /// `broker_closed` runs on the thread that reads from the broker, after the broker ended the connection. A read
    /// from the browser can wait then for ever, so a host process ends itself there.
    pub fn run(
        self,
        connect: impl FnOnce() -> Option<Box<dyn HostConnection>>,
        broker_closed: impl FnOnce() + Send + 'static,
    ) -> i32 {
        let Session { incoming, outgoing, caller, browser } = self;
        let expected = if browser == "firefox" { FIREFOX_EXTENSION_ID } else { EXTENSION_ORIGIN };
        if caller != expected || !BROWSERS.contains(&browser) {
            return 1;
        }
        let Ok(Some(hello)) = read_frame(incoming) else { return 1 };
        if has_type(&hello, &[HARDWARE_KEY]) {
            // A short connection of its own. The key on this computer answers, and no broker is needed.
            return hardware_request(&hello, &outgoing, hardware_key::responses);
        }
        let Some(attachment) = attachment(&hello, browser) else { return 1 };
        let Some(connection) = connect() else {
            let state = json!({"type": "state", "connected": false, "error": "broker unavailable"});
            let _ = write_frame(&mut *outgoing.lock(), &state);
            return 0;
        };
        let connection: Arc<dyn HostConnection> = Arc::from(connection);
        if connection.send(&attachment, BROKER_TIMEOUT).is_ok() {
            exchange(incoming, outgoing, &connection, broker_closed);
        }
        connection.close();
        0
    }
}

/// Pass messages in both directions until one side ends.
fn exchange(
    incoming: &mut dyn Read,
    outgoing: Arc<Mutex<dyn Write + Send>>,
    connection: &Arc<dyn HostConnection>,
    broker_closed: impl FnOnce() + Send + 'static,
) {
    let closed = Arc::new(AtomicBool::new(false));
    let reader = {
        let (connection, closed) = (connection.clone(), closed.clone());
        move || {
            from_broker(&outgoing, &*connection, &closed);
            closed.store(true, Ordering::Release);
            connection.close();
            broker_closed();
        }
    };
    let Ok(reader) = thread::Builder::new().name("akdbx-host-broker".into()).spawn(reader) else { return };
    while !closed.load(Ordering::Acquire) {
        let Ok(Some(message)) = read_frame(incoming) else { break };
        if !has_type(&message, &FROM_EXTENSION)
            || connection.send(&Value::Object(message), BROKER_TIMEOUT).is_err()
        {
            break;
        }
    }
    closed.store(true, Ordering::Release);
    connection.close();
    let until = Instant::now() + LAST_WAIT;
    while !reader.is_finished() && Instant::now() < until {
        thread::sleep(Duration::from_millis(5));
    }
}

fn from_broker(outgoing: &Mutex<dyn Write + Send>, connection: &dyn HostConnection, closed: &AtomicBool) {
    while !closed.load(Ordering::Acquire) {
        if !connection.wait_readable(STEP) {
            continue;
        }
        let Ok(message) = connection.receive(BROKER_TIMEOUT) else { return };
        if !has_type(&message, &FROM_BROKER)
            || write_frame(&mut *outgoing.lock(), &Value::Object(message)).is_err()
        {
            return;
        }
    }
}

/// The number of a request to the hardware key, and its challenge.
fn hardware_challenge(message: &Object) -> Option<(i64, Vec<u8>)> {
    let id = message.get("id")?.as_i64().filter(|id| (0..1 << 31).contains(id))?;
    let challenge = message.get("challenge")?.as_str()?;
    let is_plain = challenge.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    let challenge = from_hex(challenge).filter(|_| is_plain && message.len() == 3)?;
    (1..=LARGEST_CHALLENGE).contains(&challenge.len()).then_some((id, challenge))
}

/// Ask the hardware key of this computer, and return the status of the process.
///
/// The extension sends such a message only for an unlock page of akdbx that it trusts or that the user allowed. The
/// answer has the responses of the key, or a fixed word.
fn hardware_request(
    message: &Object,
    outgoing: &Mutex<dyn Write + Send>,
    ask: impl FnOnce(&[u8]) -> Result<hardware_key::Responses, HardwareKeyError>,
) -> i32 {
    let Some((id, challenge)) = hardware_challenge(message) else { return 1 };
    let answer = |key: &str, value: Value| json!({"type": HARDWARE_KEY, "id": id, key: value});
    let mut answer = match ask(&challenge) {
        // The time cut the search short, so the right slot can be missing. Another try is better than responses that
        // could cost the user one of the attempts of the link.
        Ok(responses) if !responses.complete => answer("error", "timeout".into()),
        Ok(responses) => {
            let found: Vec<String> = responses.found.iter().map(|response| hex(response)).collect();
            answer("responses", found.into())
        }
        Err(NO_KEY) => answer("error", "no-key".into()),
        Err(NOT_TOUCHED) => answer("error", "timeout".into()),
        Err(_) => answer("error", "failed".into()),
    };
    let _ = write_frame(&mut *outgoing.lock(), &answer);
    erase(&mut answer);
    0
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;
