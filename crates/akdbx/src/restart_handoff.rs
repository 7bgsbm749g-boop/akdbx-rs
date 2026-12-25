//! Keeps the open vault and the paired browsers across a restart of a broker in its own account.
//!
//! Such a broker gives its session to the next broker of the same systemd unit through the unit's file descriptor
//! store. At the end of its work it takes the open vault's keys and the keys of the paired extensions, locks, and
//! writes them to a memory file that only PID 1 and the broker account can get. The next broker takes the file out
//! of the store before it uses it, so a crash cannot replay it, and opens the vault only when every check passes.
//!
//! Only a broker in its own account does this: its unit and its program belong to root, so a program of the desktop
//! user can neither read the store nor become the next broker. A stop, a reboot and a failed unit drop the store.
//!
//! Every lock still ends the session. A lock request after the hand-over takes the session out of the store again.
//! The new broker restores nothing when its lock watch does not start in time, when the computer slept, when a
//! login session of the user is locked, when a lock came first, when the idle time is over, or when the vault or
//! key file changed. The idle time goes on from where it was.

use crate::android_route::process;
use crate::broker::{self, Broker, OpenVault};
use crate::desktop_lock::WatchState;
use crate::json::{self, Object, Value, json};
use crate::runtime::{client_uid, own_uid, serves_another_user};
use crate::unlock_keys::{UnlockKeys, parse_hex};
use crate::versions::hex;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use regex::Regex;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{MemfdFlags, fstat, memfd_create};
use rustix::io::{IoSlice, pread, write};
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use rustix::process::{PidfdFlags, getpid, pidfd_open};
use rustix::time::{ClockId, clock_gettime};
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, LazyLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const NAME: &str = "akdbx-handoff";
/// Set by the unit of a broker in its own account: it has a descriptor store also under a systemd that does not
/// say so.
pub const MARKER: &str = "AKDBX_RESTART_HANDOFF";
/// The time of each relay request at a start that has a session to restore.
pub const RELAY_TIMEOUT: Duration = Duration::from_millis(2500);
/// The time of that whole relay check.
pub const RELAY_DEADLINE: Duration = Duration::from_secs(4);
/// The seconds from the capture to the ready lock watch of the new broker.
pub const WINDOW: f64 = 10.0;
const VERSION: i64 = 1;
/// The boot clock counts a sleep and the monotonic clock does not. This allows for the time between two reads.
const SLEEP_TOLERANCE: f64 = 0.5;
const MAX_PAYLOAD: usize = 3 * 1024 * 1024;
const BARRIER_TIMEOUT: Timespec = Timespec { tv_sec: 5, tv_nsec: 0 };
/// The descriptors that systemd passes start here.
const FIRST_FD: RawFd = 3;
/// Every variable that names the store or its descriptors.
const VARIABLES: [&str; 7] =
    ["LISTEN_PID", "LISTEN_PIDFDID", "LISTEN_FDS", "LISTEN_FDNAMES", "NOTIFY_SOCKET", "FDSTORE", MARKER];
const INVALID: &str = "the restart hand-off was not valid; the vault stays locked";

/// The bytes of a session. They hold the vault's keys.
pub type Payload = Zeroizing<Vec<u8>>;

/// The variables of this process that the hand-off reads.
#[derive(Debug, Default, Clone)]
pub struct Variables(HashMap<&'static str, String>);

impl Variables {
    pub fn of_process() -> Variables {
        Variables(VARIABLES.iter().filter_map(|name| Some((*name, std::env::var(name).ok()?))).collect())
    }

    /// Remove them from this process, so that no child process gets them.
    ///
    /// # Safety
    /// No other thread may read or change the environment meanwhile.
    pub unsafe fn remove_from_process() {
        for name in VARIABLES {
            // SAFETY: the caller promises that no other thread uses the environment.
            unsafe { std::env::remove_var(name) };
        }
    }

    fn get(&self, name: &str) -> &str {
        self.0.get(name).map_or("", String::as_str)
    }

    /// Whether this broker gives and takes sessions: in its own account, in a unit with a descriptor store.
    fn is_enabled(&self) -> bool {
        serves_another_user() && client_uid() != own_uid() && self.have_store()
    }

    fn have_store(&self) -> bool {
        let stored = match self.get("FDSTORE") {
            "" => 0,
            number => match number.trim().parse::<i64>() {
                Ok(number) => number,
                Err(_) => return false,
            },
        };
        (stored > 0 || self.get(MARKER) == "1") && !self.get("NOTIFY_SOCKET").is_empty()
    }

    /// Whether the variables name this process.
    fn are_ours(&self) -> bool {
        if self.get("LISTEN_PID") != getpid().as_raw_nonzero().to_string() {
            return false;
        }
        let expected = self.get("LISTEN_PIDFDID");
        let id = || Some(fstat(&pidfd_open(getpid(), PidfdFlags::empty()).ok()?).ok()?.st_ino.to_string());
        expected.is_empty() || id().as_deref() == Some(expected)
    }

    fn names(&self) -> Vec<&str> {
        self.get("LISTEN_FDNAMES").split(':').collect()
    }

    /// Whether systemd passed a session to this broker. This reads nothing of it.
    pub fn has_session(&self) -> bool {
        self.is_enabled() && self.are_ours() && self.names().contains(&NAME)
    }
}

/// The notification socket of the unit.
#[derive(Debug)]
pub struct Notifier(SocketAddr);

impl Notifier {
    fn new(address: &str) -> io::Result<Notifier> {
        Ok(Notifier(match address.strip_prefix('@') {
            Some(name) => SocketAddr::from_abstract_name(name)?,
            None => SocketAddr::from_pathname(address)?,
        }))
    }

    fn send(&self, text: &str, descriptor: Option<BorrowedFd<'_>>) -> io::Result<()> {
        let socket = UnixDatagram::unbound()?;
        socket.connect_addr(&self.0)?;
        let descriptors: Vec<BorrowedFd> = descriptor.into_iter().collect();
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !descriptors.is_empty() {
            control.push(SendAncillaryMessage::ScmRights(&descriptors));
        }
        sendmsg(&socket, &[IoSlice::new(text.as_bytes())], &mut control, SendFlags::empty())?;
        Ok(())
    }

    /// Return when systemd has read every earlier message: it closes the pipe that comes with this one.
    fn barrier(&self) -> io::Result<()> {
        let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
        self.send("BARRIER=1", Some(write.as_fd()))?;
        drop(write);
        match poll(&mut [PollFd::new(&read, PollFlags::IN)], Some(&BARRIER_TIMEOUT))? {
            0 => Err(io::ErrorKind::TimedOut.into()),
            _ => Ok(()),
        }
    }

    fn store(&self, mut data: &[u8]) -> io::Result<()> {
        let file = memfd_create(NAME, MemfdFlags::CLOEXEC)?;
        while !data.is_empty() {
            data = &data[write(&file, data)?..];
        }
        self.send(&format!("FDSTORE=1\nFDNAME={NAME}"), Some(file.as_fd()))
    }

    fn remove(&self) -> io::Result<()> {
        self.send(&format!("FDSTOREREMOVE=1\nFDNAME={NAME}"), None)
    }

    /// Give a session to systemd, and take it back when a lock request came after `locks`. The caller asks for
    /// the number of locks again just before it exits, and then may [`Notifier::withdraw`] it.
    pub fn give(&self, broker: &Broker, session: &Captured) -> bool {
        if self.store(&session.data).is_err() {
            return false;
        }
        // Without a confirmation, systemd may hold the descriptor all the same.
        if self.barrier().is_err() || broker.lock_requests() != session.locks {
            self.withdraw();
            return false;
        }
        true
    }

    pub fn withdraw(&self) {
        if self.remove().is_ok() {
            let _ = self.barrier();
        }
    }
}

fn read_all(file: &OwnedFd) -> io::Result<Payload> {
    let size = usize::try_from(fstat(file)?.st_size).unwrap_or(0).min(MAX_PAYLOAD + 1);
    // One buffer of the full size, so that no copy stays behind when it grows.
    let mut data = Zeroizing::new(vec![0; size]);
    let mut done = 0;
    while done < size {
        match pread(file, &mut data[done..], done as u64)? {
            0 => break,
            count => done += count,
        }
    }
    data.truncate(done);
    if done > MAX_PAYLOAD { Err(io::ErrorKind::InvalidData.into()) } else { Ok(data) }
}

/// Take what systemd passed at the start: the notifier for this broker's own hand-over, and the session.
///
/// The session leaves the store before this returns, so it is good for one use. A broker that takes no sessions
/// only drops it.
///
/// # Safety
/// The descriptors that `variables` names must belong to no other part of the program.
pub unsafe fn take(variables: &Variables) -> (Option<Notifier>, Option<Payload>) {
    // SAFETY: the same promise.
    unsafe { take_from(variables, variables.is_enabled(), FIRST_FD) }
}

unsafe fn take_from(
    variables: &Variables,
    is_enabled: bool,
    first: RawFd,
) -> (Option<Notifier>, Option<Payload>) {
    let notifier = Notifier::new(variables.get("NOTIFY_SOCKET")).ok();
    let mut payload = None;
    let mut received = false;
    if variables.are_ours() {
        let names = variables.names();
        let count = variables.get("LISTEN_FDS").trim().parse::<i32>().unwrap_or(0).clamp(0, 64);
        for index in 0..count {
            let number = first + index;
            // A number that is not open has nothing to close.
            // SAFETY: the descriptor is borrowed only for this check.
            if rustix::io::fcntl_getfd(unsafe { BorrowedFd::borrow_raw(number) }).is_err() {
                continue;
            }
            // SAFETY: systemd passed this descriptor, and the caller promises that nothing else has it.
            let file = unsafe { OwnedFd::from_raw_fd(number) };
            if names.get(index as usize) == Some(&NAME) {
                received = true;
                if payload.is_none() && is_enabled {
                    payload = read_all(&file).ok();
                }
            }
        }
    }
    if let (true, Some(notifier)) = (received, &notifier)
        && notifier.remove().and_then(|()| notifier.barrier()).is_err()
    {
        // A crash could replay a session that may still be in the store.
        payload = None;
    }
    (notifier.filter(|_| is_enabled), payload)
}

fn seconds(clock: ClockId) -> f64 {
    let time = clock_gettime(clock);
    time.tv_sec as f64 + time.tv_nsec as f64 / 1e9
}

fn boot_time() -> f64 {
    seconds(ClockId::Boottime)
}

fn sleep_offset() -> f64 {
    boot_time() - seconds(ClockId::Monotonic)
}

fn boot_id() -> Option<String> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(id.trim().to_owned())
}

/// What the broker of this unit serves. The next one must serve the same.
#[derive(Debug, Clone, Copy)]
pub struct Service<'a> {
    pub database: &'a Path,
    pub keyfile: Option<&'a Path>,
    pub client_uid: u32,
}

/// A session that left its broker.
pub struct Captured {
    data: Payload,
    /// The lock requests that the broker had taken. A later one ends the session.
    pub locks: u64,
}

/// Add a secret text to the end of a JSON object. The buffer has room for it, so no copy stays behind.
fn push_secret(data: &mut Payload, name: &str, value: Option<&str>) {
    data.pop();
    data.extend_from_slice(format!(",\"{name}\":").as_bytes());
    // A string always has a JSON text, and a vector takes it.
    let _ = serde_json::to_writer(&mut **data, &value);
    data.push(b'}');
}

fn session_of(
    broker: &Broker,
    vault: &OpenVault,
    remaining: Duration,
    service: Service<'_>,
) -> Option<Payload> {
    let store = vault.store.as_ref()?;
    let (snapshot, keyfile_digest) = {
        let state = store.state();
        if remaining.is_zero() || state.recovery_required {
            return None;
        }
        (state.expected.as_ref()?.sha256, state.keyfile_digest())
    };
    let password = vault.vault.password();
    let material = vault.vault.keyfile().map(|key| Zeroizing::new(STANDARD.encode(key)));
    let derived = vault.vault.derived_key().map(|key| Zeroizing::new(STANDARD.encode(&*key)));
    if password.is_none() && material.is_none() {
        return None;
    }
    let approved: Vec<String> = broker.approved_extensions().iter().map(|key| hex(key)).collect();
    let public = json!({
        "v": VERSION, "boot_id": boot_id(), "captured": boot_time(), "sleep_offset": sleep_offset(),
        "remaining": remaining.as_secs_f64(), "client_uid": service.client_uid,
        "vault": service.database.to_string_lossy(),
        "keyfile": service.keyfile.map(|path| path.to_string_lossy()),
        "keyfile_digest": keyfile_digest.as_ref().map(|digest| hex(digest)), "snapshot": hex(&snapshot),
        "approved": approved,
    });
    let public = json::compact(&public);
    // An escape makes a character at most six times longer.
    let length = |text: &Option<Zeroizing<String>>| text.as_ref().map_or(0, |text| text.len());
    let room = 6 * password.map_or(0, str::len) + length(&material) + length(&derived) + 64;
    let mut data = Zeroizing::new(Vec::with_capacity(public.len() + room));
    data.extend_from_slice(public.as_bytes());
    push_secret(&mut data, "password", password);
    push_secret(&mut data, "material", material.as_ref().map(|text| text.as_str()));
    push_secret(&mut data, "derived", derived.as_ref().map(|text| text.as_str()));
    Some(data)
}

/// Lock the broker and return its session. `None` when it was locked, its idle time is over, or it has nothing
/// to keep.
pub fn capture(broker: &Broker, service: Service<'_>) -> Option<Captured> {
    // The number is read in the step that takes the vault, so every later lock request changes it.
    let session = broker.lock_and_capture(|vault, remaining| {
        Some(Captured { data: session_of(broker, vault, remaining, service)?, locks: broker.lock_requests() })
    });
    session.flatten()
}

/// Runs a program and gives its output, or `None` when it failed.
type Run<'a> = &'a dyn Fn(&[&str]) -> Option<String>;

fn gdbus(arguments: &[&str]) -> Option<String> {
    let mut command = Command::new("/usr/bin/gdbus");
    command.args(arguments).env("LC_ALL", "C");
    let finished = process::run(&mut command, Duration::from_secs(3)).ok()?;
    finished.success.then(|| String::from_utf8_lossy(&finished.stdout).into_owned())
}

/// Whether a login session of this user is locked, or logind cannot say.
fn is_session_locked(uid: u32, run: Run<'_>) -> bool {
    // The answer names the types of its first tuple only.
    static SESSION: LazyLock<Regex> = LazyLock::new(|| {
        let pattern = r"\('[^']*', (?:uint32 )?(\d+), '[^']*', '[^']*', (?:objectpath )?'([^']+)'\)";
        Regex::new(pattern).expect("a valid pattern")
    });
    let call = |path: &str, method: &str, more: &[&str]| {
        let to = ["call", "--system", "--dest", "org.freedesktop.login1", "--object-path", path, "--method"];
        run(&[&to[..], &[method], more].concat())
    };
    let listing = call("/org/freedesktop/login1", "org.freedesktop.login1.Manager.ListSessions", &[]);
    let Some(listing) = listing else { return true };
    let sessions: Vec<_> = SESSION.captures_iter(&listing).map(|found| found.extract::<2>().1).collect();
    if sessions.len() != listing.matches("('").count() {
        return true;
    }
    sessions.into_iter().filter(|[owner, _]| owner.parse() == Ok(uid)).any(|[_, path]| {
        let of = ["org.freedesktop.login1.Session", "LockedHint"];
        let hint = call(path, "org.freedesktop.DBus.Properties.Get", &of);
        !hint.is_some_and(|hint| hint.contains("<false>"))
    })
}

/// A session that an earlier broker gave.
struct Session {
    boot_id: Option<String>,
    captured: f64,
    sleep_offset: f64,
    remaining: f64,
    client_uid: i64,
    vault: String,
    keyfile: Option<String>,
    keyfile_digest: Option<String>,
    snapshot: String,
    password: Option<Zeroizing<String>>,
    material: Option<Zeroizing<String>>,
    /// The result of the key derivation. An older broker gives none.
    derived: Option<Zeroizing<String>>,
    approved: Vec<[u8; 32]>,
}

/// An optional text; the outer `None` is a value of another type.
fn optional(object: &mut Object, name: &str) -> Option<Option<String>> {
    match object.remove(name) {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(text)) => Some(Some(text)),
        Some(_) => None,
    }
}

impl Session {
    fn parse(data: &[u8]) -> Option<Session> {
        let Ok(Value::Object(mut object)) = serde_json::from_slice(data) else { return None };
        // The secrets leave the object first: it does not erase what it drops.
        let password = optional(&mut object, "password").map(|text| text.map(Zeroizing::new));
        let material = optional(&mut object, "material").map(|text| text.map(Zeroizing::new));
        // The vault opens without this one, so another type is as good as none.
        let derived = optional(&mut object, "derived").flatten().map(Zeroizing::new);
        if object.get("v").and_then(Value::as_i64) != Some(VERSION) {
            return None;
        }
        let number = |name: &str| object.get(name).and_then(Value::as_f64);
        let digest = |text: &Value| -> Option<[u8; 32]> {
            let text =
                text.as_str().filter(|text| !text.contains(|letter: char| letter.is_ascii_uppercase()))?;
            parse_hex(text, 32)?.as_slice().try_into().ok()
        };
        let snapshot = object.get("snapshot").filter(|text| digest(text).is_some())?.as_str()?.to_owned();
        Some(Session {
            captured: number("captured")?,
            sleep_offset: number("sleep_offset")?,
            remaining: number("remaining")?,
            client_uid: object.get("client_uid")?.as_i64()?,
            vault: object.get("vault")?.as_str()?.to_owned(),
            snapshot,
            approved: object.get("approved")?.as_array()?.iter().map(digest).collect::<Option<_>>()?,
            boot_id: optional(&mut object, "boot_id")?,
            keyfile: optional(&mut object, "keyfile")?,
            keyfile_digest: optional(&mut object, "keyfile_digest")?,
            password: password?,
            material: material?,
            derived,
        })
    }

    fn age(&self) -> f64 {
        boot_time() - self.captured
    }

    /// Why the session must not come back now. With `in_window`, also when the restart took too long.
    fn refusal(&self, broker: &Broker, service: Service<'_>, in_window: bool) -> Option<&'static str> {
        let same_path =
            |path: Option<&Path>, text: Option<&str>| path.map(Path::to_string_lossy).as_deref() == text;
        let age = self.age();
        Some(if self.boot_id.is_none() || self.boot_id != boot_id() {
            "the computer restarted"
        } else if self.client_uid != i64::from(service.client_uid)
            || !same_path(Some(service.database), Some(&self.vault))
            || !same_path(service.keyfile, self.keyfile.as_deref())
        {
            "the broker serves another user, vault or key file"
        } else if age < 0.0 || in_window && age > WINDOW {
            "the restart took too long"
        } else if (sleep_offset() - self.sleep_offset).abs() > SLEEP_TOLERANCE {
            "the computer slept"
        } else if self.remaining - age <= 0.0 {
            "the idle time ran out"
        } else if broker.lock_requests() != 0 {
            "a lock came first"
        } else if broker.unlock_blocked() {
            "the unlock link is blocked"
        } else {
            return None;
        })
    }

    fn matches(&self, vault: &OpenVault) -> bool {
        let Some(store) = &vault.store else { return false };
        let state = store.state();
        state.expected.as_ref().is_some_and(|snapshot| hex(&snapshot.sha256) == self.snapshot)
            && state.keyfile_digest().as_ref().map(|digest| hex(digest)) == self.keyfile_digest
            && !state.recovery_required
    }
}

fn has_lock_watch(broker: &Broker) -> bool {
    let states = broker.lock_events.states();
    !states.is_empty() && states.iter().all(|(_, state): &(_, WatchState)| state.is_heard())
}

/// Opens the vault with the keys of the session.
type Opener<'a> = &'a dyn Fn(Option<&str>, Option<&UnlockKeys>) -> Option<OpenVault>;

/// Open the vault again when every check passes. The result is a line for the log: `Ok` for an open vault.
fn restore(
    broker: &Broker,
    data: Payload,
    service: Service<'_>,
    open: Opener<'_>,
    run: Run<'_>,
) -> Result<String, String> {
    let locked = |reason: &str| format!("{reason}; the vault stays locked after the restart");
    let session = Session::parse(&data).ok_or(INVALID)?;
    drop(data);
    // A lock event counts only when this broker's own watch hears it.
    let deadline = Instant::now() + Duration::try_from_secs_f64(WINDOW - session.age()).unwrap_or_default();
    while !has_lock_watch(broker) {
        if Instant::now() >= deadline || broker.lock_requests() != 0 {
            return Err("no lock watch was ready after the restart; the vault stays locked".to_owned());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let watch_delay = session.age();
    let refusal = session.refusal(broker, service, true);
    if let Some(reason) = refusal {
        return Err(locked(reason));
    }
    if is_session_locked(service.client_uid, run) {
        return Err(locked("a login session of the user is locked"));
    }
    let bytes = |text: &Option<Zeroizing<String>>| {
        let text = text.as_ref().filter(|text| !text.is_empty());
        text.map(|text| STANDARD.decode(text.as_bytes()).map(Zeroizing::new).map_err(|_| INVALID)).transpose()
    };
    let (material, derived) = (bytes(&session.material)?, bytes(&session.derived).unwrap_or_default());
    let keys = (material.is_some() || derived.is_some()).then(|| UnlockKeys {
        material,
        derived,
        ..UnlockKeys::default()
    });
    let vault = open(session.password.as_ref().map(|text| text.as_str()), keys.as_ref());
    let vault =
        vault.ok_or("the vault did not open with the keys of the last broker; the vault stays locked")?;
    if !session.matches(&vault) {
        return Err("the vault or key file changed during the restart; the vault stays locked".to_owned());
    }
    // The key derivation takes time, so the clocks are read again. The watch now counts every lock, so the
    // window does not apply any more.
    if let Some(reason) = session.refusal(broker, service, false) {
        return Err(locked(reason));
    }
    let remaining = || Duration::try_from_secs_f64(session.remaining - session.age()).ok();
    if !broker.restore(vault, 0, &session.approved, remaining) {
        return Err(locked("a lock or a blocked unlock link came first"));
    }
    Ok(format!("restart capture to lock watch: {:.0} ms", watch_delay * 1000.0))
}

/// Restore in another thread, so that the broker answers while its lock watch starts. The status shows
/// `restoring` until this ends: a locked status then is not final.
pub fn start_restore(
    broker: &Arc<Broker>,
    data: Payload,
    service: Service<'_>,
) -> io::Result<JoinHandle<()>> {
    struct Restoring(Arc<Broker>);
    impl Drop for Restoring {
        fn drop(&mut self) {
            self.0.set_restoring(false);
        }
    }
    broker.set_restoring(true);
    let restoring = Restoring(broker.clone());
    let (database, keyfile) = (service.database.to_owned(), service.keyfile.map(Path::to_owned));
    let client_uid = service.client_uid;
    std::thread::Builder::new().name("akdbx-restart-handoff".to_owned()).spawn(move || {
        let broker = &restoring.0;
        let service = Service { database: &database, keyfile: keyfile.as_deref(), client_uid };
        let open = |password: Option<&str>, keys: Option<&UnlockKeys>| {
            broker::open_vault(service.database, password, service.keyfile, keys).ok()
        };
        match restore(broker, data, service, &open, &gdbus) {
            Ok(text) => {
                eprintln!("akdbx: {text}");
                eprintln!("akdbx: the vault and the paired browsers were kept across the broker restart");
            }
            Err(text) => eprintln!("akdbx: {text}"),
        }
    })
}

#[cfg(test)]
mod tests;
