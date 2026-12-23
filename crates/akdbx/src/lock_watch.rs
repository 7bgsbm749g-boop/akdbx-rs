//! macOS: the desktop user's login session tells a broker in its own account when to lock.
//!
//! Such a broker runs outside the login session of the user that it serves, so it cannot hear that session's
//! notifications of a screen lock, a sleep or a wake. `akdbx lock-watch`, which the desktop user runs, for
//! example as a LaunchAgent, listens in the session and holds one connection to the broker. It sends one byte
//! for each event. The broker locks on each byte, and when a watch ends. Its status shows the state as the
//! source `macos`: `listening` while a watch is attached, else `unavailable`.

use crate::desktop_lock::{Lockable, Stop};
use crate::json::{self, Object, Value, json};
use crate::protocol::{receive_message, send_message};
use crate::runtime::{own_uid, serves_another_user};
use crate::unix_wait::readable;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

pub const ACTION: &str = "lock-watch";
pub const PROTOCOL: i64 = 1;
pub const SOURCE: &str = "macos";
const EVENT: u8 = b'L';
/// Each watch holds one of the broker's request workers. One is enough; a second covers a restart.
pub const MAX_WATCHES: usize = 2;
pub const RETRY: Duration = Duration::from_secs(5);
/// The session helper writes this once it hears the notifications.
const READY: u8 = b'R';
const READY_TIME: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_millis(500);
pub const REFUSAL: &str = "lock watch refused: only a macOS broker in its own account takes a lock watch";
pub const BUSY: &str = "lock watch refused: the broker already has two lock watches";
const OLD_BROKER: &str = "the broker lacks lock watch protocol 1; require broker 0.87.0 or newer";

/// True for a macOS broker in its own account: the desktop user's watch is its source of session locks.
pub fn applies() -> bool {
    cfg!(target_os = "macos") && serves_another_user()
}

/// Hold one watch until it closes: lock on each event byte, and at its end.
pub fn serve(connection: &mut UnixStream, request: &Object, broker: &dyn Lockable) {
    serve_when(applies(), connection, request, broker);
}

fn serve_when(applies: bool, connection: &mut UnixStream, request: &Object, broker: &dyn Lockable) {
    let protocol = request.get("lock_watch_protocol").and_then(Value::as_i64);
    if !applies || !json::has_only(request, &["action", "lock_watch_protocol"]) || protocol != Some(PROTOCOL)
    {
        // The peer can be gone already.
        let _ = send_message(connection, &json::refused(REFUSAL));
        return;
    }
    let events = broker.lock_events();
    if !events.attach(SOURCE, MAX_WATCHES) {
        let _ = send_message(connection, &json::refused(BUSY));
        return;
    }
    if send_message(connection, &json!({"ok": true, "lock_watch_protocol": PROTOCOL})).is_ok()
        && connection.set_read_timeout(None).is_ok()
    {
        let mut data = [0; 64];
        loop {
            match connection.read(&mut data) {
                // Any other byte ends the watch, as its close does.
                Ok(size) if size > 0 && data[..size].iter().all(|byte| *byte == EVENT) => {
                    (0..size).for_each(|_| broker.lock());
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                _ => break,
            }
        }
    }
    events.detach(SOURCE);
    broker.lock();
}

type Reason = String;

/// Ask the broker at the other end to accept a watch.
fn attach(mut client: UnixStream) -> Result<UnixStream, Reason> {
    let request = json!({"action": ACTION, "lock_watch_protocol": PROTOCOL});
    send_message(&mut client, &request).map_err(|error| error.to_string())?;
    let reply = receive_message(&mut client, None).map_err(|error| error.to_string())?;
    let protocol = reply.get("lock_watch_protocol").and_then(Value::as_i64);
    if reply.get("ok") == Some(&json!(true)) && protocol == Some(PROTOCOL) {
        return Ok(client);
    }
    let error = reply.get("error").and_then(Value::as_str);
    Err(error.filter(|error| error.starts_with("lock watch refused")).unwrap_or(OLD_BROKER).to_owned())
}

/// Wait until the helper hears the notifications. Returns the events that came after its ready byte.
fn wait_ready(helper: &mut ChildStdout, stop: &Stop) -> Result<Vec<u8>, Reason> {
    let deadline = Instant::now() + READY_TIME;
    let mut seen = Vec::new();
    while !stop.is_set() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("the session notifications did not start".to_owned());
        }
        if readable(&[&*helper], left.min(TICK)).map_err(|error| error.to_string())?[0] {
            let mut data = [0; 4096];
            let size = helper.read(&mut data).map_err(|error| error.to_string())?;
            if size == 0 {
                return Err("the session notifications ended".to_owned());
            }
            seen.extend_from_slice(&data[..size]);
            if let Some(place) = seen.iter().position(|byte| *byte == READY) {
                return Ok(seen.split_off(place + 1));
            }
        }
    }
    Ok(Vec::new())
}

/// Send one byte to the broker for each lock event of the helper. Returns why the watch ended.
fn forward(helper: &mut ChildStdout, client: &mut UnixStream, stop: &Stop, pending: &[u8]) -> Reason {
    let mut run = || -> std::io::Result<&'static str> {
        let send = |mut client: &UnixStream, events: &[u8]| {
            let count = events.iter().filter(|byte| **byte == EVENT).count();
            client.write_all(&vec![EVENT; count])
        };
        send(client, pending)?;
        while !stop.is_set() {
            let ready = readable(&[&*helper, &*client], TICK)?;
            // The broker sends nothing more, so this is its end.
            if ready[1] {
                return Ok("the broker closed the watch");
            }
            if ready[0] {
                let mut events = [0; 4096];
                match helper.read(&mut events)? {
                    0 => return Ok("the session notifications ended"),
                    size => send(client, &events[..size])?,
                }
            }
        }
        Ok("")
    };
    run().map_or_else(|error| error.to_string(), str::to_owned)
}

/// Forward this login session's lock events to the broker until `stop`. Returns the exit status.
///
/// `connect` opens the broker's socket after it checked its folder, its owner and the user of its peer, with a
/// time limit for reads. `helper` is the program that writes a byte for each notification of the session.
pub fn run(
    socket: &Path,
    broker_uid: u32,
    connect: &dyn Fn() -> Result<UnixStream, String>,
    helper: &dyn Fn() -> Command,
    stop: &Stop,
) -> i32 {
    if !cfg!(target_os = "macos") {
        eprintln!("akdbx lock-watch is for a macOS broker in its own account");
        return 2;
    }
    if broker_uid == own_uid() {
        eprintln!(
            "akdbx lock-watch is for a broker in its own account: set up its trust file, or pass --broker-uid"
        );
        return 2;
    }
    watch(connect, helper, stop, RETRY, &|line| {
        eprintln!("akdbx: lock watch{}", line.replace("SOCKET", &socket.display().to_string()));
    });
    0
}

fn watch(
    connect: &dyn Fn() -> Result<UnixStream, String>,
    helper: &dyn Fn() -> Command,
    stop: &Stop,
    retry: Duration,
    report: &dyn Fn(&str),
) {
    const WATCHING: &str = "watching";
    let mut reported = String::new();
    while !stop.is_set() {
        let mut once = || -> Result<Reason, Reason> {
            let mut command = helper();
            command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
            let mut process = command.spawn().map_err(|error| error.to_string())?;
            // The helper ends when its input closes, so the input stays open here.
            let _input = process.stdin.take();
            let output = process.stdout.take();
            let result = output.ok_or_else(String::new).and_then(|mut output| {
                let pending = wait_ready(&mut output, stop)?;
                if stop.is_set() {
                    return Ok(String::new());
                }
                let mut client = attach(connect()?)?;
                if reported != WATCHING {
                    report(" attached to SOCKET");
                    reported = WATCHING.to_owned();
                }
                Ok(forward(&mut output, &mut client, stop, &pending))
            });
            let _ = process.kill();
            let _ = process.wait();
            result
        };
        let reason = once().unwrap_or_else(|error| error);
        if stop.is_set() {
            return;
        }
        if !reason.is_empty() && reason != reported {
            report(&format!(": {reason}; retrying every 5 seconds"));
            reported = reason;
        }
        stop.wait(retry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop_lock::WatchState;
    use crate::desktop_lock::tests::{Locks, until};
    use parking_lot::Mutex;
    use std::net::Shutdown;
    use std::sync::Arc;
    use std::thread::JoinHandle;

    fn request(value: Value) -> Object {
        value.as_object().cloned().unwrap()
    }

    fn watch_with(broker: &Arc<Locks>, applies: bool, value: Value) -> (UnixStream, JoinHandle<()>) {
        let (client, mut server) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let broker = broker.clone();
        let serve = move || serve_when(applies, &mut server, &request(value), &*broker);
        (client, std::thread::spawn(serve))
    }

    fn attached(broker: &Arc<Locks>) -> (UnixStream, JoinHandle<()>) {
        let (mut client, thread) =
            watch_with(broker, true, json!({"action": ACTION, "lock_watch_protocol": 1}));
        let reply = receive_message(&mut client, None).unwrap();
        assert_eq!(Value::Object(reply), json!({"ok": true, "lock_watch_protocol": 1}));
        (client, thread)
    }

    const LISTENING: [(&str, WatchState); 1] = [(SOURCE, WatchState::Listening)];
    const UNAVAILABLE: [(&str, WatchState); 1] = [(SOURCE, WatchState::Unavailable)];

    #[test]
    fn each_event_and_the_end_of_a_watch_lock() {
        let broker = Locks::new();
        let (mut client, thread) = attached(&broker);
        assert_eq!((broker.lock_events().states(), broker.lock_events().watches()), (LISTENING.to_vec(), 1));
        client.write_all(b"L").unwrap();
        until(|| broker.count() == 1);
        client.write_all(b"LL").unwrap();
        until(|| broker.count() == 3);
        client.shutdown(Shutdown::Write).unwrap();
        thread.join().unwrap();
        assert_eq!(broker.count(), 4);
        assert_eq!(
            (broker.lock_events().states(), broker.lock_events().watches()),
            (UNAVAILABLE.to_vec(), 0)
        );

        let (mut client, thread) = attached(&broker);
        client.write_all(b"x").unwrap();
        thread.join().unwrap();
        assert_eq!((broker.count(), broker.lock_events().states()), (5, UNAVAILABLE.to_vec()));
    }

    #[test]
    fn a_third_watch_and_other_requests_are_refused() {
        let broker = Locks::new();
        let refused = |applies, value, message| {
            let (mut client, thread) = watch_with(&broker, applies, value);
            let reply = receive_message(&mut client, None).unwrap();
            assert_eq!(Value::Object(reply), json!({"ok": false, "error": message}));
            thread.join().unwrap();
        };
        let good = json!({"action": ACTION, "lock_watch_protocol": 1});
        refused(false, good.clone(), REFUSAL);
        refused(true, json!({"action": ACTION, "lock_watch_protocol": 2}), REFUSAL);
        refused(true, json!({"action": ACTION, "lock_watch_protocol": true}), REFUSAL);
        refused(true, json!({"action": ACTION, "lock_watch_protocol": 1, "extra": 1}), REFUSAL);
        assert!(broker.lock_events().states().is_empty());
        let watches = [attached(&broker), attached(&broker)];
        refused(true, good, BUSY);
        assert_eq!((broker.lock_events().watches(), broker.count()), (2, 0));
        for (client, thread) in watches {
            assert_eq!(broker.lock_events().states(), LISTENING);
            drop(client);
            thread.join().unwrap();
        }
        assert_eq!(broker.lock_events().states(), UNAVAILABLE);
    }

    fn shell(script: &'static str) -> impl Fn() -> Command {
        move || {
            let mut command = Command::new("sh");
            command.args(["-c", script]);
            command
        }
    }

    /// A broker's side of each connection: it accepts the watch and records the bytes.
    #[test]
    fn each_session_event_is_sent_once_and_a_failure_is_tried_again() {
        let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let connects = Mutex::new(0);
        let connect = || {
            let mut connects = connects.lock();
            *connects += 1;
            if *connects == 1 {
                return Err("broker peer UID does not match the configured broker UID".to_owned());
            }
            let (client, mut server) = UnixStream::pair().unwrap();
            let received = received.clone();
            std::thread::spawn(move || {
                receive_message(&mut server, None).unwrap();
                send_message(&mut server, &json!({"ok": true, "lock_watch_protocol": 1})).unwrap();
                let mut events = Vec::new();
                server.read_to_end(&mut events).unwrap();
                received.lock().push(events);
            });
            Ok(client)
        };
        let lines = Mutex::new(Vec::new());
        let stop = Stop::default();
        std::thread::scope(|scope| {
            // One read holds the ready byte with two events; two more come later.
            let helper = shell("printf RLL; sleep 0.1; printf LxL; sleep 0.1");
            let report = |line: &str| lines.lock().push(line.to_owned());
            let (connect, stop) = (&connect, &stop);
            scope.spawn(move || watch(connect, &helper, stop, Duration::from_millis(10), &report));
            until(|| !received.lock().is_empty());
            stop.set();
        });
        assert_eq!(received.lock()[0], b"LLLL");
        let lines = lines.into_inner();
        assert_eq!(
            lines[0],
            ": broker peer UID does not match the configured broker UID; retrying every 5 seconds"
        );
        assert_eq!(lines[1], " attached to SOCKET");
    }

    #[test]
    fn a_watch_attaches_only_after_the_helper_is_ready() {
        let connects = Mutex::new(0);
        let connect = || {
            *connects.lock() += 1;
            Err(String::new())
        };
        let lines = Mutex::new(Vec::new());
        let stop = Stop::default();
        std::thread::scope(|scope| {
            let report = |line: &str| lines.lock().push(line.to_owned());
            let (connect, stop, lines) = (&connect, &stop, &lines);
            let helper = shell("printf x");
            scope.spawn(move || watch(connect, &helper, stop, Duration::from_millis(10), &report));
            until(|| !lines.lock().is_empty());
            std::thread::sleep(Duration::from_millis(100));
            stop.set();
        });
        assert_eq!(*connects.lock(), 0);
        // The same reason is reported once.
        assert_eq!(*lines.lock(), [": the session notifications ended; retrying every 5 seconds"]);
    }

    #[test]
    fn a_broker_that_refuses_names_its_reason() {
        for (reply, reason) in [
            (json!({"ok": false, "error": BUSY}), BUSY),
            (json!({"ok": false, "error": "unknown action"}), OLD_BROKER),
            (json!({"ok": true}), OLD_BROKER),
        ] {
            let (client, mut server) = UnixStream::pair().unwrap();
            send_message(&mut server, &reply).unwrap();
            assert_eq!(attach(client).unwrap_err(), reason);
        }
    }
}
