//! The lock events of logind and of the Hyprland compositor.

use super::{Listener, Source, WatchState};
use crate::unix_wait::{readable, wait_child};
use regex::Regex;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const SLEEP: &str = "/org/freedesktop/login1: org.freedesktop.login1.Manager.PrepareForSleep ";
const TICK: Duration = Duration::from_millis(500);
const MAX_EVENT: usize = 65536;
const QUERY_TIME: Duration = Duration::from_secs(3);

pub(super) fn sources() -> Vec<Source> {
    let tools = Tools::default();
    let mut found = vec![Source { name: "logind", listen: Box::new(move |listener| tools.logind(listener)) }];
    let set = |name| std::env::var_os(name).filter(|value| !value.is_empty());
    let desktop = set("XDG_CURRENT_DESKTOP").unwrap_or_default().to_string_lossy().to_lowercase();
    if let Some(display) = set("WAYLAND_DISPLAY")
        && (set("HYPRLAND_INSTANCE_SIGNATURE").is_some() || desktop.contains("hyprland"))
    {
        let listen = move |listener: &Listener<'_>| {
            let path = if Path::new(&display).is_absolute() {
                PathBuf::from(&display)
            } else {
                Path::new(&std::env::var_os("XDG_RUNTIME_DIR").ok_or(ErrorKind::NotFound)?).join(&display)
            };
            hyprland(&path, listener)
        };
        found.push(Source { name: "hyprland", listen: Box::new(listen) });
    }
    found
}

/// The system programs that talk to logind.
struct Tools {
    gdbus: PathBuf,
    inhibit: PathBuf,
}

impl Default for Tools {
    fn default() -> Self {
        Tools { gdbus: "/usr/bin/gdbus".into(), inhibit: "/usr/bin/systemd-inhibit".into() }
    }
}

/// A child that is killed when its use ends.
struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// logind's delay of a sleep, held until this value is dropped or the broker exits.
struct SleepDelay {
    helper: Child,
    input: Option<ChildStdin>,
    output: Option<ChildStdout>,
}

impl SleepDelay {
    fn new(program: &Path) -> io::Result<Self> {
        let mut helper = Command::new(program)
            .args([
                "--what=sleep",
                "--mode=delay",
                "--who=akdbx",
                "--why=Lock the open vault",
                "/usr/bin/cat",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let (input, output) = (helper.stdin.take(), helper.stdout.take());
        Ok(SleepDelay { helper, input, output })
    }

    /// True once logind granted the delay: only then does the helper start the program that answers.
    fn granted(&mut self) -> bool {
        let mut ask = || -> io::Result<bool> {
            let (Some(input), Some(output)) = (&mut self.input, &mut self.output) else { return Ok(false) };
            input.write_all(b"1")?;
            let mut answer = [0];
            Ok(readable(&[&*output], Duration::from_secs(1))?[0]
                && output.read(&mut answer)? == 1
                && answer == *b"1")
        };
        let granted = ask().unwrap_or(false);
        if !granted {
            self.input = None;
        }
        granted
    }
}

impl Drop for SleepDelay {
    fn drop(&mut self) {
        self.output = None;
        self.input = None;
        if !wait_child(&mut self.helper, Duration::from_secs(2)) {
            let _ = self.helper.kill();
            let _ = self.helper.wait();
        }
    }
}

impl Tools {
    fn gdbus(&self, arguments: &[&str]) -> io::Result<Killed> {
        // The texts of the signals must not depend on the language.
        let mut command = Command::new(&self.gdbus);
        command.args(arguments).env("LC_ALL", "C").stdin(Stdio::null());
        command.stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map(Killed)
    }

    /// The user of a logind session, or `None` when logind does not name one.
    fn session_user(&self, session: &str) -> io::Result<Option<u64>> {
        static USER: LazyLock<Regex> =
            LazyLock::new(|| Regex::new("uint32 ([0-9]+)").expect("a fixed pattern"));
        let mut query = self.gdbus(&[
            "call",
            "--system",
            "--dest",
            "org.freedesktop.login1",
            "--object-path",
            session,
            "--method",
            "org.freedesktop.DBus.Properties.Get",
            "org.freedesktop.login1.Session",
            "User",
        ])?;
        let deadline = Instant::now() + QUERY_TIME;
        let mut output = query.0.stdout.take().ok_or(ErrorKind::BrokenPipe)?;
        let mut answer = Vec::new();
        loop {
            if !readable(&[&output], deadline.saturating_duration_since(Instant::now()))?[0] {
                return Err(ErrorKind::TimedOut.into());
            }
            let mut part = [0; 1024];
            match output.read(&mut part)? {
                0 => break,
                size => answer.extend_from_slice(&part[..size]),
            }
            if answer.len() > MAX_EVENT {
                return Err(ErrorKind::InvalidData.into());
            }
        }
        let answer = String::from_utf8_lossy(&answer);
        Ok(USER.captures(&answer).and_then(|user| user[1].parse().ok()))
    }

    /// True for an event that locks the vault. A wake locks too, because the process could be frozen before it
    /// read the event of the sleep.
    fn locks(&self, line: &str) -> io::Result<bool> {
        static SESSION: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new("^(/org/freedesktop/login1/session/[A-Za-z0-9_]+): (.*)").expect("a fixed pattern")
        });
        if line.starts_with(SLEEP) {
            return Ok(true);
        }
        let Some(event) = SESSION.captures(line) else { return Ok(false) };
        let signal = &event[2];
        let hinted = signal.starts_with("org.freedesktop.DBus.Properties.PropertiesChanged ")
            && signal.contains("'org.freedesktop.login1.Session'")
            && signal.contains("'LockedHint': <true>");
        if !hinted && !signal.starts_with("org.freedesktop.login1.Session.Lock (") {
            return Ok(false);
        }
        // A broker in its own account follows the session of the user that it serves. A session that is gone
        // locks, to be safe.
        let user = self.session_user(&event[1])?;
        Ok(user.is_none_or(|user| user == u64::from(crate::runtime::client_uid())))
    }

    fn delay(&self, held: &mut Option<SleepDelay>) -> WatchState {
        *held = SleepDelay::new(&self.inhibit).ok();
        // Without the helper, the events of a sleep and a wake still arrive.
        let granted = held.as_mut().is_some_and(SleepDelay::granted);
        if granted { WatchState::Listening } else { WatchState::SignalsOnly }
    }

    fn logind(&self, listener: &Listener<'_>) -> io::Result<()> {
        let mut monitor = self.gdbus(&["monitor", "--system", "--dest", "org.freedesktop.login1"])?;
        let mut output = monitor.0.stdout.take().ok_or(ErrorKind::BrokenPipe)?;
        let mut awake = None;
        let mut pending = Vec::new();
        while !listener.stop.is_set() {
            if !readable(&[&output], TICK)?[0] {
                continue;
            }
            let mut chunk = [0; 8192];
            let size = output.read(&mut chunk)?;
            if size == 0 {
                return Ok(());
            }
            pending.extend_from_slice(&chunk[..size]);
            let rest = pending.iter().rposition(|byte| *byte == b'\n').map_or(0, |end| end + 1);
            let lines: Vec<u8> = pending.drain(..rest).collect();
            if pending.len() > MAX_EVENT {
                return Err(ErrorKind::InvalidData.into());
            }
            for line in lines.split_inclusive(|byte| *byte == b'\n') {
                let line = String::from_utf8_lossy(line.strip_suffix(b"\n").unwrap_or(line));
                if line.contains(" is owned by ") {
                    drop(awake.take());
                    (listener.ready)(self.delay(&mut awake));
                } else if line.contains("does not have an owner") {
                    return Ok(());
                } else if self.locks(&line)? {
                    (listener.lock)();
                    if line.starts_with(SLEEP) {
                        // The vault is locked, so the sleep can go on.
                        drop(awake.take());
                        (listener.ready)(WatchState::SignalsOnly);
                        if line.ends_with("(false,)") {
                            (listener.ready)(self.delay(&mut awake));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

const LOCK_NOTIFIER: &[u8] = b"hyprland_lock_notifier_v1\0";

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|value| value.to_ne_bytes()).collect()
}

fn request(stream: &mut UnixStream, object: u32, opcode: u32, payload: &[u8]) -> io::Result<()> {
    let head = words(&[object, (8 + payload.len() as u32) << 16 | opcode]);
    stream.write_all(&[&head[..], payload].concat())
}

/// The word at a place of a Wayland message.
fn word(data: &[u8], place: usize) -> io::Result<u32> {
    let bytes = data.get(place..).and_then(|data| data.first_chunk()).ok_or(ErrorKind::InvalidData)?;
    Ok(u32::from_ne_bytes(*bytes))
}

/// Subscribe to `hyprland-lock-notify-v1`, which also reports locks that only the compositor knows.
fn hyprland(path: &Path, listener: &Listener<'_>) -> io::Result<()> {
    const DISPLAY: u32 = 1;
    const REGISTRY: u32 = 2;
    const SYNC: u32 = 3;
    const NOTIFIER: u32 = 4;
    const NOTIFICATION: u32 = 5;

    let mut stream = UnixStream::connect(path)?;
    request(&mut stream, DISPLAY, 1, &words(&[REGISTRY]))?; // wl_display.get_registry
    request(&mut stream, DISPLAY, 0, &words(&[SYNC]))?; // The answer comes after the first globals.
    let mut data = Vec::new();
    let mut bound = false;
    while !listener.stop.is_set() {
        if !readable(&[&stream], TICK)?[0] {
            continue;
        }
        let mut part = [0; 8192];
        let count = stream.read(&mut part)?;
        if count == 0 {
            return Ok(());
        }
        data.extend_from_slice(&part[..count]);
        while data.len() >= 8 {
            let (object, head) = (word(&data, 0)?, word(&data, 4)?);
            let (size, opcode) = ((head >> 16) as usize, head & 0xffff);
            if size < 8 || !size.is_multiple_of(4) {
                return Err(ErrorKind::InvalidData.into());
            }
            if data.len() < size {
                break;
            }
            let message: Vec<u8> = data.drain(..size).collect();
            let payload = &message[8..];
            match (object, opcode) {
                (REGISTRY, 0) if !bound => {
                    let (name, length) = (word(payload, 0)?, word(payload, 4)?);
                    let end = (length as usize).saturating_add(8).min(payload.len());
                    if &payload[8..end] == LOCK_NOTIFIER {
                        let mut arguments = [words(&[name, length]), LOCK_NOTIFIER.to_vec()].concat();
                        arguments.resize(arguments.len().next_multiple_of(4), 0);
                        arguments.extend(words(&[1, NOTIFIER]));
                        request(&mut stream, REGISTRY, 0, &arguments)?; // bind, version 1
                        request(&mut stream, NOTIFIER, 1, &words(&[NOTIFICATION]))?; // get_lock_notification
                        bound = true;
                    }
                }
                // The compositor has no lock notifications.
                (SYNC, _) if !bound => return Err(ErrorKind::Unsupported.into()),
                (SYNC, _) => (listener.ready)(WatchState::Listening),
                // Also sent at once for a screen that is locked already.
                (NOTIFICATION, 0) => (listener.lock)(),
                _ => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop_lock::Stop;
    use std::cell::{Cell, RefCell};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    /// The states and the number of locks that a source reported until it ended.
    fn heard(listen: impl FnOnce(&Listener<'_>) -> io::Result<()>) -> (Vec<&'static str>, usize, bool) {
        let (states, locks) = (RefCell::new(Vec::new()), Cell::new(0));
        let ready = |state: WatchState| states.borrow_mut().push(state.as_str());
        let lock = || locks.set(locks.get() + 1);
        let result = listen(&Listener { lock: &lock, ready: &ready, stop: &Stop::default() });
        (states.take(), locks.get(), result.is_ok())
    }

    /// Scripts in the place of the system programs.
    fn tools(folder: &Path, gdbus: &str, inhibit: &str) -> Tools {
        let script = |name: &str, text: &str| {
            let path = folder.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{text}\n")).unwrap();
            std::fs::set_permissions(&path, PermissionsExt::from_mode(0o700)).unwrap();
            path
        };
        Tools { gdbus: script("gdbus", gdbus), inhibit: script("inhibit", inhibit) }
    }

    const OWNED: &str = "The name org.freedesktop.login1 is owned by :1.4";
    const LOCK: &str = "/org/freedesktop/login1/session/_31: org.freedesktop.login1.Session.Lock ()";

    #[test]
    fn only_lock_events_of_the_served_user_lock() {
        let own = crate::runtime::own_uid();
        let changed = |name: &str, value: &str| {
            format!(
                "/org/freedesktop/login1/session/_31: org.freedesktop.DBus.Properties.PropertiesChanged \
                 ('org.freedesktop.login1.{name}', {{{value}}}, @as [])"
            )
        };
        for (line, user, expected) in [
            (LOCK.to_owned(), Some(own), true),
            (LOCK.to_owned(), Some(own + 1), false),
            // The session is gone.
            (LOCK.to_owned(), None, true),
            (LOCK.replace("Lock", "Unlock"), Some(own), false),
            (LOCK.replace("_31", "../x"), Some(own), false),
            (changed("Session", "'LockedHint': <true>"), Some(own), true),
            (changed("Session", "'LockedHint': <false>"), Some(own), false),
            (changed("User", "'LockedHint': <true>"), Some(own), false),
            (format!("{SLEEP}(true,)"), Some(own + 1), true),
            (format!("x{SLEEP}(true,)"), Some(own), false),
            (OWNED.to_owned(), Some(own), false),
        ] {
            let (_keep, folder) = crate::testing::private_folder();
            let answer = user.map_or("exit 1".to_owned(), |user| format!("echo '(<uint32 {user}>,)'"));
            assert_eq!(tools(&folder, &answer, "").locks(&line).unwrap(), expected, "{line} {user:?}");
        }
        let missing = Tools { gdbus: "/nonexistent/gdbus".into(), ..Default::default() };
        assert!(missing.locks(LOCK).is_err());
    }

    #[test]
    fn a_sleep_locks_and_then_ends_its_delay() {
        let (_keep, folder) = crate::testing::private_folder();
        let monitor = format!(
            "[ \"$1\" = call ] && {{ echo '(<uint32 {}>,)'; exit; }}\n\
             printf '%s\\n' '{OWNED}' '{LOCK}' '{SLEEP}(true,)' '{SLEEP}(false,)' 'other'",
            crate::runtime::own_uid()
        );
        let result = heard(|listener| tools(&folder, &monitor, "exec cat").logind(listener));
        let states = vec!["listening", "signals-only", "signals-only", "listening"];
        assert_eq!(result, (states, 3, true));
        // Without the grant only the events are left.
        let result = heard(|listener| tools(&folder, &monitor, "exit 1").logind(listener));
        assert_eq!(result, (vec!["signals-only"; 4], 3, true));
        let monitor = "echo 'The name org.freedesktop.login1 does not have an owner'; exec sleep 60";
        assert_eq!(heard(|listener| tools(&folder, monitor, "").logind(listener)), (vec![], 0, true));
        let monitor = "head -c 70000 /dev/zero; exec sleep 60";
        assert_eq!(heard(|listener| tools(&folder, monitor, "").logind(listener)), (vec![], 0, false));
    }

    fn event(object: u32, opcode: u32, payload: &[u8]) -> Vec<u8> {
        [words(&[object, (8 + payload.len() as u32) << 16 | opcode]), payload.to_vec()].concat()
    }

    fn global(name: u32, interface: &[u8]) -> Vec<u8> {
        let mut payload = [words(&[name, interface.len() as u32]), interface.to_vec()].concat();
        payload.resize(payload.len().next_multiple_of(4), 0);
        payload.extend(words(&[1]));
        event(2, 0, &payload)
    }

    /// Answer one client with `events`, and return the source's reports and the client's requests.
    fn compositor(events: Vec<u8>) -> ((Vec<&'static str>, usize, bool), Vec<u8>) {
        let (_keep, folder) = crate::testing::private_folder();
        let path = folder.join("wayland");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // Two parts, so that a message arrives cut.
            let (first, second) = events.split_at(events.len() / 2);
            stream.write_all(first).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            // The client can be gone already after a message that it refuses.
            let _ = stream.write_all(second);
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut requests = Vec::new();
            let _ = stream.read_to_end(&mut requests);
            requests
        });
        let result = heard(|listener| hyprland(&path, listener));
        (result, server.join().unwrap())
    }

    #[test]
    fn a_compositor_with_lock_notifications_locks() {
        let done = event(3, 0, &words(&[0]));
        let globals = [global(1, b"wl_compositor\0"), global(7, LOCK_NOTIFIER)].concat();
        let locked = event(5, 0, &[]);
        let events = [&globals[..], &done, &locked, &event(5, 1, &[]), &locked].concat();
        let (result, requests) = compositor(events);
        assert_eq!(result, (vec!["listening"], 2, true));
        let mut name = LOCK_NOTIFIER.to_vec();
        name.resize(28, 0);
        let bind = [words(&[7, 26]), name, words(&[1, 4])].concat();
        let start = [event(1, 1, &words(&[2])), event(1, 0, &words(&[3]))].concat();
        assert_eq!(requests, [start, event(2, 0, &bind), event(4, 1, &words(&[5]))].concat());

        assert_eq!(compositor([global(1, b"wl_compositor\0"), done].concat()).0, (vec![], 0, false));
        assert_eq!(compositor(words(&[2, 7 << 16])).0, (vec![], 0, false));
        assert_eq!(compositor(event(2, 0, &[])).0, (vec![], 0, false));
    }
}
