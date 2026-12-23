//! Lock the vault when the desktop locks or the computer sleeps, and when the idle time ends.
//!
//! Every source reports events. Nothing asks for the state again and again.

use crate::json::Object;
use crate::relay::Event;
use crate::vault_lock::VaultSession;
use parking_lot::Mutex;
use std::io;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const RETRY: Duration = Duration::from_secs(5);
/// How long a stop waits for each thread.
const STOP_WAIT: Duration = Duration::from_secs(4);

/// The open vault that the events lock.
pub trait LockTarget: Send + Sync + 'static {
    /// Close the vault. A locked vault stays locked.
    fn lock(&self);
    fn session(&self) -> &VaultSession;
}

/// The state of each source: `starting`, `listening`, `signals-only` or `unavailable`.
#[derive(Debug, Default)]
pub struct LockEvents(Mutex<Vec<(&'static str, &'static str)>>);

impl LockEvents {
    /// For a status answer.
    pub fn status(&self) -> Object {
        self.0.lock().iter().map(|(name, state)| ((*name).to_owned(), (*state).into())).collect()
    }

    /// Set the state of a source and return the one before.
    fn set(&self, name: &str, state: &'static str) -> &'static str {
        let mut events = self.0.lock();
        let entry = events.iter_mut().find(|entry| entry.0 == name);
        entry.map_or("", |entry| std::mem::replace(&mut entry.1, state))
    }
}

/// What a source gets: how to lock, when to stop and how to report that it listens.
struct Watch<'a> {
    lock: &'a dyn Fn(),
    stop: &'a Event,
    ready: &'a dyn Fn(&'static str),
}

/// Returns when its connection ends. The error holds no event content.
type Source = fn(&Watch<'_>) -> io::Result<()>;

/// The running sources and the idle timer. They stop with this value.
pub struct LockWatch {
    pub events: Arc<LockEvents>,
    target: Arc<dyn LockTarget>,
    stop: Arc<Event>,
    /// Set by each thread when it ends.
    threads: Vec<Arc<Event>>,
}

impl LockWatch {
    fn spawn(&mut self, name: &str, run: impl FnOnce() + Send + 'static) -> io::Result<()> {
        struct Ended(Arc<Event>);
        impl Drop for Ended {
            fn drop(&mut self) {
                self.0.set();
            }
        }
        let ended = Arc::new(Event::default());
        let signal = Ended(ended.clone());
        thread::Builder::new().name(name.to_owned()).spawn(move || {
            let _signal = signal;
            run();
        })?;
        self.threads.push(ended);
        Ok(())
    }

    /// Stop every source. False when one still runs, which can yet lock the vault.
    pub fn stop(&self) -> bool {
        self.stop.set();
        self.target.session().stop();
        // Each thread gets its time, also after one that did not end.
        self.threads.iter().filter(|thread| !thread.wait(STOP_WAIT)).count() == 0
    }
}

impl Drop for LockWatch {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Watch this desktop's locks, the computer's sleep and the idle time.
pub fn watch_locks(target: Arc<dyn LockTarget>) -> io::Result<LockWatch> {
    watch_sources(target, &sources())
}

fn watch_sources(target: Arc<dyn LockTarget>, sources: &[(&'static str, Source)]) -> io::Result<LockWatch> {
    let events = LockEvents(Mutex::new(sources.iter().map(|source| (source.0, "starting")).collect()));
    let mut watch = LockWatch {
        events: Arc::new(events),
        target: target.clone(),
        stop: Arc::default(),
        threads: Vec::new(),
    };
    watch.spawn("akdbx-idle-lock", {
        let target = target.clone();
        move || {
            while target.session().wait_until_due() {
                target.lock();
            }
        }
    })?;
    for (name, source) in sources.iter().copied() {
        let (target, events, stop) = (target.clone(), watch.events.clone(), watch.stop.clone());
        watch.spawn(&format!("akdbx-lock-{name}"), move || listen(&*target, &events, &stop, name, source))?;
    }
    Ok(watch)
}

/// Run a source again and again. When a source that listened ends, a lock could be missed, so the vault locks.
fn listen(target: &dyn LockTarget, events: &LockEvents, stop: &Event, name: &'static str, source: Source) {
    while !stop.is_set() {
        let ready = |state| {
            events.set(name, state);
        };
        let _ = source(&Watch { lock: &|| target.lock(), stop, ready: &ready });
        if stop.is_set() {
            return;
        }
        let before = events.set(name, "unavailable");
        if matches!(before, "listening" | "signals-only") {
            target.lock();
        }
        if before != "unavailable" {
            eprintln!("akdbx: {name} lock notifications unavailable; retrying in 5 seconds");
        }
        stop.wait(RETRY);
    }
}

#[cfg(target_os = "linux")]
fn sources() -> Vec<(&'static str, Source)> {
    let set = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default().to_lowercase();
    let mut sources: Vec<(_, Source)> = vec![("logind", linux::logind)];
    if set("WAYLAND_DISPLAY") && (set("HYPRLAND_INSTANCE_SIGNATURE") || desktop.contains("hyprland")) {
        sources.push(("hyprland", linux::hyprland));
    }
    sources
}

/// The events of these systems need a window or an event loop of the system, which this build does not have. The
/// status shows the source as unavailable.
#[cfg(not(target_os = "linux"))]
fn sources() -> Vec<(&'static str, Source)> {
    let name = if cfg!(windows) { "windows" } else { "macos" };
    vec![(name, |_| Err(io::ErrorKind::Unsupported.into()))]
}

#[cfg(target_os = "linux")]
mod linux {
    use super::Watch;
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use std::io::{self, Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    const MANAGER: &str = "/org/freedesktop/login1: org.freedesktop.login1.Manager.PrepareForSleep ";
    const CHECK: Duration = Duration::from_millis(500);
    const LONGEST_LINE: usize = 65536;

    /// Wait until there is something to read, or the end of the data.
    fn readable(source: &impl AsFd, timeout: Duration) -> io::Result<bool> {
        let timeout = Timespec::try_from(timeout).map_err(|_| io::ErrorKind::InvalidInput)?;
        match poll(&mut [PollFd::new(source, PollFlags::IN)], Some(&timeout)) {
            Err(rustix::io::Errno::INTR) => Ok(false),
            result => Ok(result? > 0),
        }
    }

    /// Ends the program when it goes out of scope.
    struct Program(Child);

    impl Drop for Program {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// The programs that talk to logind, each with its first arguments.
    pub(super) struct Programs<'a> {
        pub gdbus: &'a [&'a str],
        pub inhibit: &'a [&'a str],
    }

    const SYSTEM: Programs<'static> = Programs {
        gdbus: &["/usr/bin/gdbus"],
        inhibit: &[
            "/usr/bin/systemd-inhibit",
            "--what=sleep",
            "--mode=delay",
            "--who=akdbx",
            "--why=Lock the open vault",
            "/usr/bin/cat",
        ],
    };

    fn command(start: &[&str], arguments: &[&str]) -> Command {
        let mut command = Command::new(start.first().copied().unwrap_or_default());
        command.args(start.iter().skip(1)).args(arguments).env("LC_ALL", "C").stderr(Stdio::null());
        command
    }

    /// Holds logind's bounded delay of a sleep until this value or the broker ends.
    pub(super) struct SleepDelay {
        child: Child,
        pipes: Option<(ChildStdin, ChildStdout)>,
        pub granted: bool,
    }

    impl SleepDelay {
        /// `None` without the program. A minimal system still reports sleep and resume.
        pub(super) fn take(programs: &Programs<'_>) -> Option<Self> {
            let mut command = command(programs.inhibit, &[]);
            let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().ok()?;
            let pipes = child.stdin.take().zip(child.stdout.take());
            let mut delay = SleepDelay { child, pipes, granted: false };
            let (stdin, stdout) = delay.pipes.as_mut()?;
            // The program repeats this byte only after logind grants the delay.
            let mut answer = [0];
            delay.granted = stdin.write_all(b"1").is_ok()
                && readable(stdout, Duration::from_secs(1)).unwrap_or(false)
                && stdout.read(&mut answer).is_ok_and(|count| count == 1)
                && answer == *b"1";
            Some(delay)
        }
    }

    impl Drop for SleepDelay {
        fn drop(&mut self) {
            self.pipes = None;
            let deadline = Instant::now() + Duration::from_secs(2);
            while matches!(self.child.try_wait(), Ok(None)) {
                if Instant::now() >= deadline {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    /// The first number after `uint32 ` in the answer of a property call.
    fn number(answer: &[u8]) -> Option<&str> {
        let answer = std::str::from_utf8(answer).ok()?;
        answer.split("uint32 ").skip(1).find_map(|rest| {
            let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
            (end > 0).then_some(&rest[..end])
        })
    }

    /// True when the session belongs to the user whose vault this is, or no longer exists.
    fn is_own_session(programs: &Programs<'_>, path: &str) -> io::Result<bool> {
        let arguments = [
            "call",
            "--system",
            "--dest",
            "org.freedesktop.login1",
            "--object-path",
            path,
            "--method",
            "org.freedesktop.DBus.Properties.Get",
            "org.freedesktop.login1.Session",
            "User",
        ];
        let mut call = command(programs.gdbus, &arguments);
        let mut call = Program(call.stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?);
        let mut stdout = call.0.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let (mut answer, mut part) = (Vec::new(), [0; 1024]);
        while answer.len() < LONGEST_LINE {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if readable(&stdout, left)? {
                match stdout.read(&mut part)? {
                    0 => break,
                    count => answer.extend_from_slice(&part[..count]),
                }
            }
        }
        // A broker in its own account locks with the session of the desktop user that it serves.
        Ok(number(&answer).is_none_or(|owner| owner.parse() == Ok(crate::runtime::client_uid())))
    }

    /// True for a line of the monitor that reports a lock of this user's session, a sleep or a resume.
    ///
    /// A resume also locks, because the process can be frozen before it reads the event of the sleep.
    pub(super) fn is_lock(programs: &Programs<'_>, line: &str) -> io::Result<bool> {
        if line.starts_with(MANAGER) {
            return Ok(true);
        }
        let Some((path, signal)) = line.split_once(": ") else { return Ok(false) };
        let session = path.strip_prefix("/org/freedesktop/login1/session/").is_some_and(|name| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        });
        let locks = signal.starts_with("org.freedesktop.login1.Session.Lock (")
            || signal.starts_with("org.freedesktop.DBus.Properties.PropertiesChanged ")
                && signal.contains("'org.freedesktop.login1.Session'")
                && signal.contains("'LockedHint': <true>");
        Ok(session && locks && is_own_session(programs, path)?)
    }

    pub(super) fn logind(watch: &Watch<'_>) -> io::Result<()> {
        logind_with(&SYSTEM, watch)
    }

    pub(super) fn logind_with(programs: &Programs<'_>, watch: &Watch<'_>) -> io::Result<()> {
        let mut monitor =
            command(programs.gdbus, &["monitor", "--system", "--dest", "org.freedesktop.login1"]);
        let mut monitor = Program(monitor.stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?);
        let mut stdout = monitor.0.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let mut awake: Option<SleepDelay> = None;
        let hold = |awake: &mut Option<SleepDelay>| {
            drop(awake.take());
            *awake = SleepDelay::take(programs);
            let granted = awake.as_ref().is_some_and(|delay| delay.granted);
            (watch.ready)(if granted { "listening" } else { "signals-only" });
        };
        let (mut pending, mut part) = (Vec::new(), [0; 8192]);
        while !watch.stop.is_set() {
            if !readable(&stdout, CHECK)? {
                continue;
            }
            let count = stdout.read(&mut part)?;
            if count == 0 {
                return Ok(());
            }
            pending.extend_from_slice(&part[..count]);
            let end = pending.iter().rposition(|byte| *byte == b'\n').map_or(0, |end| end + 1);
            if pending.len() - end > LONGEST_LINE {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let lines: Vec<u8> = pending.drain(..end).collect();
            for line in lines.split_inclusive(|byte| *byte == b'\n') {
                let line = String::from_utf8_lossy(&line[..line.len() - 1]);
                if line.contains(" is owned by ") {
                    hold(&mut awake);
                } else if line.contains("does not have an owner") {
                    return Ok(());
                } else if is_lock(programs, &line)? {
                    (watch.lock)();
                    if line.starts_with(MANAGER) {
                        // The vault is locked now, so the sleep can go on.
                        awake = None;
                        (watch.ready)("signals-only");
                        if line.ends_with("(false,)") {
                            hold(&mut awake);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Listen to the compositor's own lock notifications, which also report locks that logind does not see.
    pub(super) fn hyprland(watch: &Watch<'_>) -> io::Result<()> {
        let folder = std::env::var_os("XDG_RUNTIME_DIR").unwrap_or_default();
        let display = std::env::var_os("WAYLAND_DISPLAY").ok_or(io::ErrorKind::NotFound)?;
        hyprland_on(UnixStream::connect(PathBuf::from(folder).join(display))?, watch)
    }

    pub(super) const NOTIFIER: &[u8] = b"hyprland_lock_notifier_v1\0";

    /// One Wayland message: the object, then the size and the operation, then the arguments.
    pub(super) fn message(object: u32, operation: u16, arguments: &[&[u8]]) -> Vec<u8> {
        let arguments = arguments.concat();
        let word = (8 + arguments.len() as u32) << 16 | u32::from(operation);
        [&object.to_ne_bytes()[..], &word.to_ne_bytes(), &arguments].concat()
    }

    /// The number at a place of the data.
    fn word(data: &[u8], place: usize) -> Option<u32> {
        Some(u32::from_ne_bytes(data.get(place..place + 4)?.try_into().ok()?))
    }

    pub(super) fn hyprland_on(mut stream: UnixStream, watch: &Watch<'_>) -> io::Result<()> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        // The objects of this connection: 1 is the display.
        const REGISTRY: u32 = 2;
        const INITIAL: u32 = 3;
        const MANAGER: u32 = 4;
        const NOTIFICATION: u32 = 5;
        stream.write_all(&message(1, 1, &[&REGISTRY.to_ne_bytes()]))?;
        // Answered after the compositor has named each of its interfaces.
        stream.write_all(&message(1, 0, &[&INITIAL.to_ne_bytes()]))?;
        let (mut data, mut part, mut bound) = (Vec::new(), [0; 8192], false);
        while !watch.stop.is_set() {
            if !readable(&stream, CHECK)? {
                continue;
            }
            let count = stream.read(&mut part)?;
            if count == 0 {
                return Ok(());
            }
            data.extend_from_slice(&part[..count]);
            while let (Some(object), Some(head)) = (word(&data, 0), word(&data, 4)) {
                let (size, operation) = ((head >> 16) as usize, head & 0xffff);
                if size < 8 || !size.is_multiple_of(4) {
                    return Err(invalid());
                }
                if data.len() < size {
                    break;
                }
                let payload: Vec<u8> = data.drain(..size).skip(8).collect();
                match (object, operation) {
                    (REGISTRY, 0) if !bound => {
                        let (name, length) = (word(&payload, 0), word(&payload, 4));
                        let (name, length) = name.zip(length).ok_or_else(invalid)?;
                        let interface = payload.get(8..).unwrap_or_default();
                        if interface.get(..length as usize) == Some(NOTIFIER) {
                            let mut padded = NOTIFIER.to_vec();
                            padded.resize(padded.len().next_multiple_of(4), 0);
                            // Version 1 of the interface, then its one request.
                            stream.write_all(&message(
                                REGISTRY,
                                0,
                                &[
                                    &name.to_ne_bytes(),
                                    &length.to_ne_bytes(),
                                    &padded,
                                    &1u32.to_ne_bytes(),
                                    &MANAGER.to_ne_bytes(),
                                ],
                            ))?;
                            stream.write_all(&message(MANAGER, 1, &[&NOTIFICATION.to_ne_bytes()]))?;
                            bound = true;
                        }
                    }
                    (INITIAL, _) if !bound => return Err(io::ErrorKind::Unsupported.into()),
                    (INITIAL, _) => (watch.ready)("listening"),
                    // Also sent when the screen is already locked.
                    (NOTIFICATION, 0) => (watch.lock)(),
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::linux::{NOTIFIER, Programs, SleepDelay, hyprland_on, is_lock, logind_with, message};
    use super::*;
    use crate::relay::fakes::wait_until;
    use crate::testing::private_folder;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    struct Target {
        session: VaultSession,
        locks: AtomicUsize,
    }

    impl LockTarget for Target {
        fn lock(&self) {
            self.locks.fetch_add(1, Ordering::SeqCst);
            self.session.closed();
        }

        fn session(&self) -> &VaultSession {
            &self.session
        }
    }

    fn target(timeout: u64) -> Arc<Target> {
        Arc::new(Target { session: VaultSession::new(timeout, true), locks: AtomicUsize::new(0) })
    }

    #[test]
    fn the_idle_time_locks_without_a_request() {
        let target = target(1);
        let watch = watch_sources(
            target.clone(),
            &[("test", |watch| {
                (watch.ready)("listening");
                watch.stop.wait(Duration::from_secs(60));
                Ok(())
            })],
        )
        .unwrap();
        assert_eq!(target.locks.load(Ordering::SeqCst), 0);
        wait_until("idle lock", || target.locks.load(Ordering::SeqCst) == 1);
        assert_eq!(watch.events.status()["test"], "listening");
        let start = Instant::now();
        assert!(watch.stop());
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(target.locks.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_source_that_ends_locks_the_vault_only_when_it_listened() {
        for (source, locks) in [
            (
                (|watch: &Watch<'_>| {
                    (watch.ready)("signals-only");
                    Ok(())
                }) as Source,
                1,
            ),
            (|_| Err(io::ErrorKind::NotFound.into()), 0),
        ] {
            let target = target(600);
            let watch = watch_sources(target.clone(), &[("test", source)]).unwrap();
            wait_until("end", || watch.events.status()["test"] == "unavailable");
            // The stop waits for the source, so a lock would be counted.
            assert!(watch.stop());
            assert_eq!(target.locks.load(Ordering::SeqCst), locks);
        }
    }

    #[test]
    fn the_sleep_delay_needs_the_answer_of_its_program() {
        for (program, granted) in [
            (&["/bin/cat"][..], Some(true)),
            (&["/bin/false"], Some(false)),
            (&["/bin/absent-program"], None),
        ] {
            let delay = SleepDelay::take(&Programs { gdbus: &[], inhibit: program });
            assert_eq!(delay.map(|delay| delay.granted), granted, "{program:?}");
        }
    }

    const LOCK: &str = "/org/freedesktop/login1/session/_32: org.freedesktop.login1.Session.Lock ()";
    const HINT: &str = "/org/freedesktop/login1/session/_32: org.freedesktop.DBus.Properties.PropertiesChanged \
                        ('org.freedesktop.login1.Session', {'LockedHint': <true>}, @as [])";
    const SLEEP: &str = "/org/freedesktop/login1: org.freedesktop.login1.Manager.PrepareForSleep ";

    #[test]
    fn only_locks_of_this_user_and_sleep_count() {
        let own = crate::runtime::client_uid();
        let owner = |uid: u32| format!("(<(uint32 {uid}, objectpath '/x')>,)");
        let check = |answer: &str, line: &str| {
            is_lock(&Programs { gdbus: &["/bin/echo", answer], inhibit: &[] }, line).unwrap()
        };
        for line in [LOCK, HINT] {
            assert!(check(&owner(own), line));
            assert!(!check(&owner(own + 1), line));
            // A session that is gone.
            assert!(check("", line));
        }
        for line in [
            &HINT.replace("<true>", "<false>"),
            &LOCK.replace("/_32", "/a-b"),
            &LOCK.replace(".Lock (", ".Unlock ("),
            &LOCK.replace("/session/_32", "/user/_32"),
            "The name org.freedesktop.login1 is owned by :1.2",
        ] {
            assert!(!check(&owner(own), line), "{line}");
        }
        assert!(is_lock(&Programs { gdbus: &[], inhibit: &[] }, &format!("{SLEEP}(true,)")).unwrap());
    }

    #[test]
    fn a_sleep_locks_and_then_lets_the_computer_sleep() {
        let (_folder, path) = private_folder();
        let script = path.join("gdbus");
        let lines = [
            "The name org.freedesktop.login1 is owned by :1.2",
            &format!("{SLEEP}(true,)"),
            &format!("{SLEEP}(false,)"),
            "The name org.freedesktop.login1 does not have an owner",
        ];
        std::fs::write(&script, format!("cat <<'END'\n{}\nEND\n", lines.join("\n"))).unwrap();
        let log = Mutex::new(Vec::new());
        let programs = Programs { gdbus: &["/bin/sh", script.to_str().unwrap()], inhibit: &["/bin/cat"] };
        let watch = Watch {
            lock: &|| log.lock().push("lock"),
            stop: &Event::default(),
            ready: &|state| log.lock().push(state),
        };
        logind_with(&programs, &watch).unwrap();
        assert_eq!(*log.lock(), ["listening", "lock", "signals-only", "lock", "signals-only", "listening"]);
    }

    #[test]
    fn the_compositors_lock_notification_locks() {
        let (near, mut far) = UnixStream::pair().unwrap();
        far.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (stop, ready, locks) = (Event::default(), Event::default(), AtomicUsize::new(0));
        let n = |number: u32| number.to_ne_bytes();
        let expect = |wanted: Vec<u8>, far: &mut UnixStream| {
            let mut data = vec![0; wanted.len()];
            far.read_exact(&mut data).unwrap();
            assert_eq!(data, wanted);
        };
        thread::scope(|scope| {
            let source = scope.spawn(|| {
                hyprland_on(
                    near,
                    &Watch {
                        lock: &|| {
                            locks.fetch_add(1, Ordering::SeqCst);
                        },
                        stop: &stop,
                        ready: &|_| ready.set(),
                    },
                )
            });
            expect(message(1, 1, &[&n(2)]), &mut far);
            expect(message(1, 0, &[&n(3)]), &mut far);
            let mut interface = [&n(15)[..], &n(NOTIFIER.len() as u32), NOTIFIER].concat();
            interface.resize(interface.len().next_multiple_of(4), 0);
            far.write_all(&message(2, 0, &[&n(9), &n(4), b"foo\0", &n(1)])).unwrap();
            // A message can arrive in parts.
            let global = message(2, 0, &[&interface, &n(1)]);
            far.write_all(&global[..10]).unwrap();
            thread::sleep(Duration::from_millis(20));
            far.write_all(&global[10..]).unwrap();
            expect(message(2, 0, &[&interface, &n(1), &n(4)]), &mut far);
            expect(message(4, 1, &[&n(5)]), &mut far);
            assert!(!ready.is_set());
            far.write_all(&message(3, 0, &[&n(42)])).unwrap();
            assert!(ready.wait(Duration::from_secs(5)));
            far.write_all(&message(5, 0, &[])).unwrap();
            wait_until("lock", || locks.load(Ordering::SeqCst) == 1);
            stop.set();
            source.join().unwrap().unwrap();
        });
    }

    #[test]
    fn a_compositor_without_the_notification_is_unavailable() {
        for (data, kind) in [
            (message(3, 0, &[&[0; 4]]), io::ErrorKind::Unsupported),
            (message(2, 0, &[]), io::ErrorKind::InvalidData),
            ([[0; 4], 6u32.to_ne_bytes()].concat(), io::ErrorKind::InvalidData),
        ] {
            let (near, mut far) = UnixStream::pair().unwrap();
            far.write_all(&data).unwrap();
            let watch = Watch { lock: &|| {}, stop: &Event::default(), ready: &|_| {} };
            assert_eq!(hyprland_on(near, &watch).unwrap_err().kind(), kind);
        }
    }
}
