//! Sessions between bytes in memory and a scripted broker. No browser and no hardware key takes part.

use super::*;
use crate::extension_route::built_version;
use crate::hardware_key::Responses;
use crate::protocol::ProtocolError;
use std::io::Cursor;
use std::sync::mpsc::{Receiver, Sender, channel};

/// What the scripted broker got, and what it says.
#[derive(Default)]
struct Script {
    sent: Mutex<Vec<Value>>,
    messages: Mutex<Vec<Value>>,
    closed: AtomicBool,
}

struct Scripted(Arc<Script>);

impl HostConnection for Scripted {
    fn send(&self, message: &Value, _: Duration) -> Result<(), ProtocolError> {
        self.0.sent.lock().push(message.clone());
        Ok(())
    }

    fn wait_readable(&self, _: Duration) -> bool {
        thread::sleep(Duration::from_millis(1));
        self.0.closed.load(Ordering::Acquire) || !self.0.messages.lock().is_empty()
    }

    fn receive(&self, _: Duration) -> Result<Object, ProtocolError> {
        let mut messages = self.0.messages.lock();
        if messages.is_empty() {
            return Err(ProtocolError::Refused("connection closed"));
        }
        Ok(messages.remove(0).as_object().unwrap().clone())
    }

    fn close(&self) {
        self.0.closed.store(true, Ordering::Release);
    }
}

/// A browser that sends nothing more and does not close its end.
struct Waiting(Cursor<Vec<u8>>, Receiver<()>);

impl Read for Waiting {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buffer)? {
            0 => {
                let _ = self.1.recv();
                Ok(0)
            }
            size => Ok(size),
        }
    }
}

fn key() -> String {
    "A".repeat(87)
}

fn hello() -> Value {
    json!({"type": "hello", "protocol": 1, "public_key": key()})
}

fn frames(messages: &[Value]) -> Vec<u8> {
    let mut stream = Vec::new();
    for message in messages {
        write_frame(&mut stream, message).unwrap();
    }
    stream
}

fn all_frames(data: &[u8]) -> Vec<Value> {
    let mut stream = data;
    std::iter::from_fn(|| read_frame(&mut stream).unwrap()).map(Value::Object).collect()
}

/// Run a session. `None` when it asked for no connection, else what the broker got.
fn run(incoming: &[u8], browser: &str, caller: &str, broker: Option<Arc<Script>>) -> (i32, Vec<u8>, bool) {
    let outgoing = Arc::new(Mutex::new(Vec::new()));
    let mut connected = false;
    let session = Session { incoming: &mut &*incoming, outgoing: outgoing.clone(), caller, browser };
    let connect = || {
        connected = true;
        broker.map(|script| Box::new(Scripted(script)) as Box<dyn HostConnection>)
    };
    let status = session.run(connect, || {});
    let written = outgoing.lock().clone();
    (status, written, connected)
}

#[test]
fn frames_have_a_size_and_an_object() {
    let state = json!({"type": "state", "text": "\u{e9}"});
    let data = frames(std::slice::from_ref(&state));
    assert_eq!(data[4..], *br#"{"type":"state","text":"\u00e9"}"#);
    assert_eq!(all_frames(&data), [state]);
    assert!(read_frame(&mut io::empty()).unwrap().is_none());
    let sized = |size: u32, data: &[u8]| [&size.to_le_bytes(), data].concat();
    for (data, error) in [
        (vec![1, 0], "truncated native message"),
        (sized(5, b"{}"), "truncated native message"),
        (sized(0, b""), "native message size out of range"),
        (sized(65537, &[b' '; 65537]), "native message size out of range"),
        (sized(2, b"[]"), "native message must be an object"),
        (sized(2, b"{x"), "invalid native message"),
        (sized(2, b"\xff\xff"), "invalid native message"),
    ] {
        assert_eq!(read_frame(&mut &*data).unwrap_err().to_string(), error);
    }
    let large = json!({"data": "x".repeat(MAX_MESSAGE)});
    assert_eq!(write_frame(&mut Vec::new(), &large).unwrap_err().to_string(), "native message too large");
}

#[test]
fn another_caller_or_a_wrong_first_message_reaches_no_broker() {
    let refused = |incoming: &[u8], browser: &str, caller: &str| {
        assert_eq!(run(incoming, browser, caller, None), (1, Vec::new(), false), "{browser} {caller}");
    };
    let good = frames(&[hello()]);
    let other = format!("chrome-extension://{}/", "a".repeat(32));
    for (browser, caller) in [
        ("helium", other.as_str()),
        ("helium", FIREFOX_EXTENSION_ID),
        ("firefox", EXTENSION_ORIGIN),
        ("firefox", ""),
        ("opera", EXTENSION_ORIGIN),
    ] {
        refused(&good, browser, caller);
    }
    let with = |key: &str, value: Value| {
        let mut message = hello();
        message[key] = value;
        message
    };
    let mut wrong = vec![
        json!({"type": "reply", "id": 1}),
        json!({"type": "hello", "protocol": 1}),
        with("protocol", 2.into()),
        with("protocol", true.into()),
        with("protocol", json!(1.0)),
        with("public_key", "x".into()),
        with("public_key", format!("{}+", "A".repeat(86)).into()),
        with("other", 1.into()),
        with("version", "1.0".into()),
        with("version", Value::Null),
    ];
    wrong.extend([json!(false), json!(1), json!("true"), Value::Null].map(|stale| with("stale", stale)));
    for message in wrong {
        refused(&frames(&[message]), "helium", EXTENSION_ORIGIN);
    }
    refused(b"", "helium", EXTENSION_ORIGIN);
    refused(b"not a frame", "helium", EXTENSION_ORIGIN);
}

#[test]
fn a_session_passes_only_known_types() {
    let script = Arc::new(Script::default());
    let reply = json!({"type": "reply", "id": 1, "result": {}});
    let messages = [hello(), reply.clone(), json!({"type": "unexpected"}), reply.clone()];
    let (status, _, _) = run(&frames(&messages), "chrome", EXTENSION_ORIGIN, Some(script.clone()));
    let attach = json!({"action": "extension-attach", "extension_protocol": 1, "extension_id": EXTENSION_ID,
                        "browser": "chrome", "public_key": key()});
    assert_eq!((status, &*script.sent.lock()), (0, &vec![attach, reply]));
    assert!(script.closed.load(Ordering::Acquire));
}

#[test]
fn the_broker_gets_the_version_and_the_stale_mark() {
    let script = Arc::new(Script::default());
    let mut message = hello();
    message["version"] = built_version().into();
    message["stale"] = true.into();
    run(&frames(&[message]), "firefox", FIREFOX_EXTENSION_ID, Some(script.clone()));
    let sent = script.sent.lock();
    assert_eq!(sent[0]["extension_version"], built_version());
    assert_eq!(sent[0]["extension_stale"], true);
}

#[test]
fn the_end_of_the_broker_ends_the_host() {
    let script = Arc::new(Script::default());
    let known = [json!({"type": "attached", "paired": false}), json!({"type": "state", "paired": true})];
    *script.messages.lock() = [&known[..], &[json!({"type": "other"}), known[0].clone()]].concat();
    let outgoing = Arc::new(Mutex::new(Vec::new()));
    let ((end, ended), (stop, stopped)): ((Sender<()>, _), (Sender<()>, _)) = (channel(), channel());
    let session = {
        let outgoing = outgoing.clone();
        move || {
            let mut incoming = Waiting(Cursor::new(frames(&[hello()])), stopped);
            let session =
                Session { incoming: &mut incoming, outgoing, caller: EXTENSION_ORIGIN, browser: "edge" };
            let connect = || Some(Box::new(Scripted(script)) as Box<dyn HostConnection>);
            session.run(connect, move || end.send(()).unwrap())
        }
    };
    let session = thread::spawn(session);
    // The message of an unknown type ends the connection, while the host still waits for the browser.
    ended.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(all_frames(&outgoing.lock()), known);
    assert!(!session.is_finished());
    drop(stop);
    assert_eq!(session.join().unwrap(), 0);
}

#[test]
fn the_browser_learns_that_no_broker_answers() {
    let (status, written, connected) = run(&frames(&[hello()]), "helium", EXTENSION_ORIGIN, None);
    let state = json!({"type": "state", "connected": false, "error": "broker unavailable"});
    assert_eq!((status, all_frames(&written), connected), (0, vec![state], true));
}

#[test]
fn the_hardware_key_answers_one_challenge() {
    let ask = |message: Value, answer: Result<Responses, HardwareKeyError>| {
        let outgoing = Mutex::new(Vec::new());
        let mut asked = None;
        let status = hardware_request(message.as_object().unwrap(), &outgoing, |challenge| {
            asked = Some(challenge.to_vec());
            answer
        });
        let answers = all_frames(&outgoing.lock());
        (status, asked, answers)
    };
    let request =
        |id: Value, challenge: &str| json!({"type": HARDWARE_KEY, "id": id, "challenge": challenge});
    let found = |complete| Ok(Responses { found: vec![Zeroizing::new(vec![0xab, 1])], complete });
    let answer = |key: &str, value: Value| vec![json!({"type": HARDWARE_KEY, "id": 7, key: value})];
    for (result, expected) in [
        (found(true), answer("responses", json!(["ab01"]))),
        (found(false), answer("error", "timeout".into())),
        (Err(NO_KEY), answer("error", "no-key".into())),
        (Err(NOT_TOUCHED), answer("error", "timeout".into())),
        (Err(HardwareKeyError("other")), answer("error", "failed".into())),
    ] {
        assert_eq!(ask(request(7.into(), "00ff"), result), (0, Some(vec![0, 0xff]), expected));
    }
    let mut more = request(1.into(), "00");
    more["other"] = 1.into();
    for wrong in [
        more,
        request((-1).into(), "00"),
        request((1_i64 << 31).into(), "00"),
        request(true.into(), "00"),
        request("1".into(), "00"),
        request(1.into(), ""),
        request(1.into(), "0"),
        request(1.into(), "0F"),
        request(1.into(), "+1"),
        request(1.into(), &"00".repeat(65)),
        json!({"type": HARDWARE_KEY, "id": 1}),
    ] {
        assert_eq!(ask(wrong.clone(), found(true)), (1, None, Vec::new()), "{wrong}");
    }
}
