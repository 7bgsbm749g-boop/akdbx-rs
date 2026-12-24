//! The broker's named pipe: one request and one answer for each connection.

use super::Broker;
use super::workers::{CONNECTION_TIMEOUT, Workers, connection_error};
use crate::desktop_lock::{WATCH_ACTION, WATCH_REFUSAL};
use crate::devtools_handoff::{self, PassedDevTools};
use crate::extension_route::PipeHost;
use crate::json::{self, Object};
use crate::protocol::{ProtocolError, receive_message, send_message};
use crate::runtime::{serves_another_user, service_started};
use crate::windows::handle::Event;
use crate::windows::names::pipe_name;
use crate::windows::pipe::{Listener, PipeConnection};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

fn has_action(request: &Object, action: &str) -> bool {
    request.get("action").is_some_and(|found| found == action)
}

/// Read one request, with the browser connection that the desktop user of a broker in its own account lent for it.
fn receive(connection: &mut PipeConnection, default_route: &str) -> Option<(Object, Option<PassedDevTools>)> {
    let mut request = receive_message(connection, Some(Instant::now() + CONNECTION_TIMEOUT)).ok()?;
    let mut sockets = Vec::new();
    if serves_another_user() {
        let copy = |value| connection.copy_socket(value);
        request = devtools_handoff::take_lent(request, &mut sockets, default_route, copy).ok()?;
    }
    devtools_handoff::accept(request, &mut sockets, default_route).ok()
}

/// Answer one connection. A failure here never stops the listener.
fn answer(mut connection: PipeConnection, broker: &Arc<Broker>) {
    connection.set_timeout(Some(CONNECTION_TIMEOUT));
    let response = match receive(&mut connection, broker.default_route()) {
        None => connection_error(),
        // The host of a browser extension keeps its connection, and the route sends its own answers.
        Some((request, None)) if has_action(&request, "extension-attach") => {
            let host = PipeHost::new(&connection);
            // The host sees the end of the pipe when the route closes its ends.
            drop(connection);
            if let Ok(host) = host {
                broker.extension.attach(broker, Box::new(host), &request);
            }
            return;
        }
        Some((request, None)) if has_action(&request, WATCH_ACTION) => json::refused(WATCH_REFUSAL),
        Some((request, devtools)) => {
            // After its one request, anything to read or an end of the pipe stops a delivery.
            let ready = || connection.is_waiting();
            let serve = || devtools_handoff::offer(devtools, || broker.dispatch(&request, Some(&ready)));
            catch_unwind(AssertUnwindSafe(serve)).unwrap_or_else(|_| connection_error())
        }
    };
    connection.set_timeout(Some(CONNECTION_TIMEOUT));
    if let Err(ProtocolError::Refused(_)) = send_message(&mut connection, &response) {
        let _ = send_message(&mut connection, &connection_error());
    }
}

/// Listen on a pipe until `stop` is set. A pipe of this name that exists already is refused.
pub fn serve(path: &Path, broker: &Arc<Broker>, stop: Option<&Event>) -> io::Result<()> {
    let name = pipe_name(path.to_str().unwrap_or_default())
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    let listener = Listener::new(name)?;
    broker.resume_notifications();
    // A service reports itself running only now.
    service_started();
    let workers = Arc::new(Workers::default());
    let result = listener.accept(stop, |connection| {
        let broker = broker.clone();
        workers.start(move || answer(connection, &broker));
    });
    // A connection of a browser extension has no end of its own.
    broker.extension.close();
    broker.native.close();
    broker.close_notifications();
    workers.wait();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::Clock;
    use crate::testing::is_wine;
    use crate::windows::pipe::connect;
    use p256::elliptic_curve::sec1::ToSec1Point;
    use serde_json::{Value, json};
    use std::io::Write;
    use std::time::Duration;

    /// Connect when the server listens. It is busy for a moment after each other client.
    fn client(name: &str) -> PipeConnection {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match connect(name, None) {
                Ok(client) => return client,
                Err(error) => assert!(Instant::now() < deadline, "{error}"),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn ask(name: &str, request: &Value) -> Object {
        let mut client = client(name);
        send_message(&mut client, request).unwrap();
        receive_message(&mut client, None).unwrap()
    }

    #[test]
    fn the_pipe_answers_one_request_for_each_connection() {
        let name = format!(r"\\.\pipe\akdbx-test-{}", crate::random::hex(16));
        let broker = Broker::new(None, 3600, Clock::monotonic(), Clock::wall());
        let stop = Arc::new(Event::new().unwrap());
        let server = {
            let (name, broker, stop) = (name.clone(), broker.clone(), stop.clone());
            std::thread::spawn(move || serve(Path::new(&name), &broker, Some(&stop)))
        };
        assert_eq!(ask(&name, &json!({"action": "ping"}))["locked"], true);
        // A second broker on this name is refused.
        assert!(is_wine() || serve(Path::new(&name), &broker, None).is_err());
        assert_eq!(ask(&name, &json!({"action": "ping"}))["target_fill_delivery"], "win32-char-v1");
        let watch = json!({"action": WATCH_ACTION, "lock_watch_protocol": 1});
        assert_eq!(ask(&name, &watch), *json::refused(WATCH_REFUSAL).as_object().unwrap());
        let refused = json!({"type": "error", "error": "extension attach refused"});
        assert_eq!(Value::Object(ask(&name, &json!({"action": "extension-attach"}))), refused);
        // The end of the broker ends an attached host.
        let mut host = client(&name);
        let point = crate::relay::new_key().public_key().to_sec1_point(false);
        let attach = json!({
            "action": "extension-attach", "extension_protocol": 1, "browser": "edge",
            "extension_id": crate::extension_route::EXTENSION_ID,
            "public_key": crate::quick_unlock::b64u(point.as_bytes()),
        });
        send_message(&mut host, &attach).unwrap();
        assert_eq!(receive_message(&mut host, None).unwrap()["type"], "attached");
        let mut client = client(&name);
        client.write_all(b"\0\0\0\x02[]").unwrap();
        assert_eq!(Value::Object(receive_message(&mut client, None).unwrap()), connection_error());
        stop.set();
        server.join().unwrap().unwrap();
        assert!(connect(&name, None).is_err());
        assert!(receive_message(&mut host, None).is_err());
    }
}
