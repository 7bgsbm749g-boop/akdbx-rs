use super::*;
use crate::clock::Clock;
use crate::testing::{Bench, private_folder};
use parking_lot::Mutex;
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
use std::os::fd::IntoRawFd;
use std::path::PathBuf;

const USER: u32 = 4321;

/// The notification socket of a unit: it records each message and closes the descriptors that come with it.
struct Systemd {
    path: PathBuf,
    messages: Arc<Mutex<Vec<String>>>,
    stored: Arc<Mutex<Vec<Vec<u8>>>>,
    _folder: tempfile::TempDir,
}

impl Systemd {
    /// `on_store` runs when a session arrives; without `answers` the first barrier stays open.
    fn new(on_store: impl Fn() + Send + 'static) -> Systemd {
        let (folder, path) = private_folder();
        let path = path.join("notify");
        let socket = UnixDatagram::bind(&path).unwrap();
        let (messages, stored) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
        let (seen, kept) = (messages.clone(), stored.clone());
        std::thread::spawn(move || {
            loop {
                let mut text = [0; 4096];
                let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
                let mut control = RecvAncillaryBuffer::new(&mut space);
                let mut into = [io::IoSliceMut::new(&mut text)];
                let Ok(found) = recvmsg(&socket, &mut into, &mut control, RecvFlags::CMSG_CLOEXEC) else {
                    return;
                };
                let text = String::from_utf8(text[..found.bytes].to_vec()).unwrap();
                let files: Vec<OwnedFd> = control
                    .drain()
                    .filter_map(|message| match message {
                        RecvAncillaryMessage::ScmRights(files) => Some(files),
                        _ => None,
                    })
                    .flatten()
                    .collect();
                if text.starts_with("FDSTORE=1") {
                    kept.lock().push(read_all(&files[0]).unwrap().to_vec());
                    on_store();
                }
                // The message is on record before a barrier's pipe closes.
                seen.lock().push(text);
            }
        });
        Systemd { path, messages, stored, _folder: folder }
    }

    fn variables(&self) -> Variables {
        Variables(HashMap::from([
            ("NOTIFY_SOCKET", self.path.to_str().unwrap().to_owned()),
            ("FDSTORE", "1".to_owned()),
            ("LISTEN_PID", std::process::id().to_string()),
            ("LISTEN_FDS", "1".to_owned()),
            ("LISTEN_FDNAMES", NAME.to_owned()),
        ]))
    }

    fn notifier(&self) -> Notifier {
        Notifier::new(self.path.to_str().unwrap()).unwrap()
    }
}

fn removed() -> [String; 2] {
    [format!("FDSTOREREMOVE=1\nFDNAME={NAME}"), "BARRIER=1".to_owned()]
}

/// A descriptor as systemd passes it.
fn passed(data: &[u8]) -> RawFd {
    let file = memfd_create("test", MemfdFlags::CLOEXEC).unwrap();
    write(&file, data).unwrap();
    file.into_raw_fd()
}

/// The identity of an open file: another thread can get the number of a closed one at once.
fn inode(number: RawFd) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(std::fs::metadata(format!("/proc/self/fd/{number}")).ok()?.ino())
}

fn service(database: &Path) -> Service<'_> {
    Service { database, keyfile: None, client_uid: USER }
}

#[test]
fn a_session_is_taken_once_and_leaves_the_store() {
    let systemd = Systemd::new(|| ());
    let variables = systemd.variables();
    assert!(variables.have_store() && variables.are_ours());
    let file = passed(b"{\"session\": 1}");
    let before = inode(file);
    let (notifier, data) = unsafe { take_from(&variables, true, file) };
    assert_eq!((data.unwrap().as_slice(), notifier.is_some()), (&b"{\"session\": 1}"[..], true));
    assert_eq!(*systemd.messages.lock(), removed());
    assert!(inode(file) != before);
}

#[test]
fn a_broker_that_takes_no_sessions_only_drops_them() {
    let systemd = Systemd::new(|| ());
    // This process serves its own user.
    assert!(!systemd.variables().is_enabled() && !systemd.variables().has_session());
    let file = passed(b"{}");
    let before = inode(file);
    let (notifier, data) = unsafe { take_from(&systemd.variables(), false, file) };
    assert!(notifier.is_none() && data.is_none() && inode(file) != before);
    assert_eq!(*systemd.messages.lock(), removed());
}

#[test]
fn the_variables_must_name_a_store_and_this_process() {
    let systemd = Systemd::new(|| ());
    let with = |name: &'static str, value: &str| {
        let mut variables = systemd.variables();
        variables.0.insert(name, value.to_owned());
        variables
    };
    assert!(!with("FDSTORE", "0").have_store() && !with("FDSTORE", "x").have_store());
    let mut marked = with(MARKER, "1");
    marked.0.remove("FDSTORE");
    assert!(marked.have_store());
    assert!(!with("NOTIFY_SOCKET", "").have_store());
    assert!(!with("LISTEN_PID", "1").are_ours() && !with("LISTEN_PIDFDID", "1").are_ours());
    let file = passed(b"{}");
    let before = inode(file);
    let (_, data) = unsafe { take_from(&with("LISTEN_PID", "1"), true, file) };
    assert!(data.is_none() && inode(file) == before && systemd.messages.lock().is_empty());
    drop(unsafe { OwnedFd::from_raw_fd(file) });
}

#[test]
fn a_capture_locks_and_carries_the_keys_and_the_idle_time() {
    let bench = Bench::new();
    let captured = capture(&bench.broker, service(&bench.path)).unwrap();
    assert!(bench.broker.locked() && bench.broker.lock_requests() == 0 && captured.locks == 0);
    let value: Value = serde_json::from_slice(&captured.data).unwrap();
    assert_eq!((&value["password"], &value["material"]), (&json!("master"), &Value::Null));
    assert_eq!(STANDARD.decode(value["derived"].as_str().unwrap()).unwrap().len(), 64);
    assert_eq!((&value["client_uid"], &value["v"]), (&json!(USER), &json!(1)));
    assert_eq!(value["snapshot"], json!(crate::versions::sha256_hex(&bench.bytes())));
    let remaining = value["remaining"].as_f64().unwrap();
    assert!(3590.0 < remaining && remaining <= 3600.0);
    assert!(capture(&bench.broker, service(&bench.path)).is_none());
}

#[test]
fn a_lock_after_the_capture_takes_the_session_back() {
    let bench = Bench::new();
    let captured = capture(&bench.broker, service(&bench.path)).unwrap();
    let systemd = Systemd::new(|| ());
    assert!(systemd.notifier().give(&bench.broker, &captured));
    assert_eq!(*systemd.stored.lock(), [captured.data.to_vec()]);
    assert_eq!(*systemd.messages.lock(), [format!("FDSTORE=1\nFDNAME={NAME}"), "BARRIER=1".to_owned()]);
    // The lock comes while the session is in the store.
    let broker = bench.broker.clone();
    let systemd = Systemd::new(move || broker.lock());
    assert!(!systemd.notifier().give(&bench.broker, &captured));
    assert_eq!(systemd.messages.lock()[2..], removed());
}

fn listing(more: &str) -> String {
    format!(
        "([('c1', uint32 994, 'other', '', objectpath '/org/freedesktop/login1/session/c1'), \
         ('c2', {USER}, 'u', 'seat0', '/org/freedesktop/login1/session/c2'){more}],)"
    )
}

/// logind with these answers for the lock of a session.
fn logind<'a>(
    more: &'a str,
    hint: impl Fn(&str) -> &'static str + 'a,
) -> impl Fn(&[&str]) -> Option<String> + 'a {
    move |words| {
        let after = |name: &str| words[words.iter().position(|word| *word == name).unwrap() + 1];
        let listed = after("--method").ends_with("ListSessions");
        Some(if listed { listing(more) } else { hint(after("--object-path")).to_owned() })
    }
}

fn unlocked(words: &[&str]) -> Option<String> {
    logind("", |_| "(<false>,)")(words)
}

#[test]
fn logind_must_say_that_no_session_of_the_user_is_locked() {
    assert!(!is_session_locked(USER, &unlocked));
    let more = format!(", ('c3', {USER}, 'u', '', '/org/freedesktop/login1/session/c3')");
    let last = logind(&more, |path| if path.ends_with("c3") { "(<true>,)" } else { "(<false>,)" });
    assert!(is_session_locked(USER, &last));
    // The session of another user does not count.
    let other = logind("", |path| if path.ends_with("c1") { "(<true>,)" } else { "(<false>,)" });
    assert!(!is_session_locked(USER, &other));
    assert!(is_session_locked(USER, &|_| None));
    assert!(is_session_locked(USER, &|_| Some("([('c1', 'odd')],)".to_owned())));
}

struct Next {
    bench: Bench,
    session: Value,
    broker: Arc<Broker>,
}

impl Next {
    /// A captured session and the next broker, which hears lock events.
    fn new() -> Next {
        let bench = Bench::new();
        let session = capture(&bench.broker, service(&bench.path)).unwrap();
        let session = serde_json::from_slice(&session.data).unwrap();
        let broker = Broker::new(None, 60, Clock::monotonic(), Clock::wall());
        assert!(broker.lock_events.attach("logind", 1));
        Next { bench, session, broker }
    }

    fn with(name: &str, value: Value) -> Next {
        let mut next = Next::new();
        next.session[name] = value;
        next
    }

    fn restore(&self, before_open: impl Fn(), run: Run<'_>) -> Result<String, String> {
        let service = service(&self.bench.path);
        let open = |password: Option<&str>, keys: Option<&UnlockKeys>| {
            before_open();
            broker::open_vault(service.database, password, service.keyfile, keys).ok()
        };
        let data = Zeroizing::new(serde_json::to_vec(&self.session).unwrap());
        let result = restore(&self.broker, data, service, &open, run);
        assert_eq!(result.is_ok(), !self.broker.locked());
        result
    }

    fn refusal(&self) -> String {
        self.restore(|| (), &unlocked).unwrap_err()
    }
}

#[test]
fn the_vault_comes_back_with_the_idle_time_that_was_left() {
    let next = Next::with("remaining", json!(30));
    let text = next.restore(|| (), &unlocked).unwrap();
    assert!(text.starts_with("restart capture to lock watch: ") && text.ends_with(" ms"), "{text}");
    let left = next.broker.session.state().deadline.unwrap().saturating_duration_since(Instant::now());
    assert!(Duration::from_secs(20) < left && left <= Duration::from_secs(30));
    assert!(next.broker.approved_extensions().is_empty());
    // A restart never gives more time than the broker's own limit.
    let next = Next::new();
    next.restore(|| (), &unlocked).unwrap();
    let left = next.broker.session.state().deadline.unwrap().saturating_duration_since(Instant::now());
    assert!(left <= Duration::from_secs(60));
}

#[test]
fn the_paired_browser_extensions_stay_paired() {
    let next = Next::with("approved", json!(["ab".repeat(32)]));
    next.restore(|| (), &unlocked).unwrap();
    assert_eq!(next.broker.approved_extensions(), [[0xab; 32]]);
    // The next restart gives them on.
    let session = capture(&next.broker, service(&next.bench.path)).unwrap();
    let session: Value = serde_json::from_slice(&session.data).unwrap();
    assert_eq!(session["approved"], json!(["ab".repeat(32)]));
}

#[test]
fn an_old_or_foreign_session_stays_locked() {
    let user = "the broker serves another user, vault or key file";
    for (name, value, reason) in [
        ("captured", json!(boot_time() - WINDOW - 1.0), "the restart took too long"),
        ("captured", json!(boot_time() + 100.0), "the restart took too long"),
        ("remaining", json!(0.0), "the idle time ran out"),
        ("boot_id", json!("another"), "the computer restarted"),
        ("boot_id", Value::Null, "the computer restarted"),
        ("client_uid", json!(USER + 1), user),
        ("vault", json!("/other.kdbx"), user),
        ("keyfile", json!("/key"), user),
        ("sleep_offset", json!(sleep_offset() - 5.0), "the computer slept"),
    ] {
        let expected = format!("{reason}; the vault stays locked after the restart");
        assert_eq!(Next::with(name, value).refusal(), expected, "{name}");
    }
    let locked = Next::new().restore(|| (), &logind("", |_| "(<true>,)"));
    let expected = "a login session of the user is locked; the vault stays locked after the restart";
    assert_eq!(locked, Err(expected.to_owned()));
}

#[test]
fn a_damaged_session_is_refused() {
    for (name, value) in [
        ("v", json!(2)),
        ("captured", json!("1")),
        ("client_uid", json!(1.5)),
        ("vault", Value::Null),
        ("snapshot", json!("00")),
        ("password", json!(1)),
        ("approved", json!(["x"])),
        ("material", json!("not base64")),
    ] {
        assert_eq!(Next::with(name, value).refusal(), INVALID, "{name}");
    }
    assert!(Session::parse(b"[]").is_none() && Session::parse(b"\xff").is_none());
}

#[test]
fn a_damaged_derived_key_only_costs_a_derivation() {
    for value in [json!("not base64"), json!(1), json!("AAAA"), Value::Null] {
        let next = Next::with("derived", value);
        next.restore(|| (), &unlocked).unwrap();
        assert!(!next.broker.locked());
    }
}

#[test]
fn a_lock_request_wins_over_the_restore() {
    let first = "a lock came first; the vault stays locked after the restart";
    let next = Next::new();
    next.broker.lock();
    assert_eq!(next.refusal(), first);
    // Also one that comes during the key derivation.
    let next = Next::new();
    assert_eq!(next.restore(|| next.broker.lock(), &unlocked).unwrap_err(), first);
}

#[test]
fn a_changed_file_or_another_password_stays_locked() {
    let changed = "the vault or key file changed during the restart; the vault stays locked";
    assert_eq!(Next::with("snapshot", json!("00".repeat(32))).refusal(), changed);
    assert_eq!(Next::with("keyfile_digest", json!("00".repeat(32))).refusal(), changed);
    let closed = "the vault did not open with the keys of the last broker; the vault stays locked";
    assert_eq!(Next::with("password", json!("other")).refusal(), closed);
}

#[test]
fn nothing_opens_before_the_lock_watch_is_ready() {
    let next = Next::with("captured", json!(boot_time() - WINDOW + 0.2));
    next.broker.lock_events.detach("logind");
    assert_eq!(next.refusal(), "no lock watch was ready after the restart; the vault stays locked");
}

#[test]
fn a_restore_in_the_background_shows_in_the_status() {
    let next = Next::new();
    let data = Zeroizing::new(serde_json::to_vec(&next.session).unwrap());
    next.broker.set_restoring(true);
    let status = next.broker.dispatch(json!({"action": "ping"}).as_object().unwrap(), None);
    assert_eq!(
        (&status["restoring"], &status["lock_event_sources"]),
        (&json!(true), &json!({"logind": "listening"}))
    );
    start_restore(&next.broker, data, service(&next.bench.path)).unwrap().join().unwrap();
    let status = next.broker.dispatch(json!({"action": "ping"}).as_object().unwrap(), None);
    assert!(status.get("restoring").is_none());
}
