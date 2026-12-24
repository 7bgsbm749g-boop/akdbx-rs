//! A broker for tests that gives its status, refuses every other request and keeps them.

use super::output::Step;
use super::request::{Call, RequestError, Requests};
use crate::args::Matches;
use crate::devtools_handoff;
use crate::json::{Object, Value, json};
use std::cell::RefCell;

/// A request other than the one for the status.
pub struct Sent {
    pub payload: Value,
    /// The longest wait for the answer, in seconds.
    pub timeout: Option<u64>,
    /// The port of the browser whose connection was passed.
    pub port: Option<u16>,
}

struct Broker {
    status: Object,
    sent: RefCell<Vec<Sent>>,
}

impl Requests for Broker {
    fn call(&self, payload: Object, call: Call<'_>) -> Result<Object, RequestError> {
        if payload["action"] == "ping" {
            return Ok(self.status.clone());
        }
        let port = call.handoff.map(|socket| socket.peer_addr().unwrap().port());
        self.sent.borrow_mut().push(Sent { payload: payload.into(), timeout: call.timeout, port });
        Ok(object(json!({"ok": false, "error": devtools_handoff::MISSING})))
    }
}

fn object(value: Value) -> Object {
    let Value::Object(object) = value else { panic!("not an object") };
    object
}

/// What a command sends to a broker of this account and status.
pub fn sent(
    run: impl FnOnce(&Matches, &dyn Requests) -> Step<i32>,
    uid: u32,
    status: Value,
    words: &[&str],
) -> Vec<Sent> {
    let uid = uid.to_string();
    let line = ["--broker-uid", &uid].into_iter().chain(words.iter().copied());
    let args = super::commands::parser().parse(line.map(Into::into)).unwrap();
    let broker = Broker { status: object(status), sent: RefCell::default() };
    let _ = run(&args, &broker);
    broker.sent.into_inner()
}
