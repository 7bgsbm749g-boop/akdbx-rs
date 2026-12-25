//! Runs a broker in its own account as a Windows service.
//!
//! An administrator installs the service with the account of the broker and this command line:
//!
//! ```text
//! "C:\Program Files\akdbx\akdbx.exe" windows-service --socket \\.\pipe\akdbx-NAME
//!     serve VAULT --tls-cert CERT --tls-key KEY --client-sid SID
//! ```
//!
//! The words after the first one are the akdbx command line of the broker (`serve` only). The service adds
//! `--no-print-unlock-link` and writes the messages of the broker to `%LOCALAPPDATA%\akdbx\service.log` of its
//! account. A service has no window: Windows sends it session and power events, so the broker locks when a session of
//! the desktop user that it serves locks or ends, and before the computer sleeps, and no window hook of another
//! program can reach it.

use super::files::{ensure_private_folder, local_app_data};
use super::handle::{Event, is_code, os_error, pcwstr, wide};
use super::process::own_identity;
use super::security::account_sid;
use crate::cli;
use crate::desktop_lock::{Stop, WatchState};
use crate::runtime::{client_sid, set_service};
use parking_lot::{Condvar, Mutex};
use std::ffi::{OsString, c_void};
use std::io;
use std::os::windows::io::AsRawHandle;
use std::panic::catch_unwind;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_SERVICE_SPECIFIC_ERROR,
    HANDLE, NO_ERROR, WIN32_ERROR,
};
use windows::Win32::System::Console::{STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle};
use windows::Win32::System::Power::{
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, HPOWERNOTIFY, PowerRegisterSuspendResumeNotification,
    PowerUnregisterSuspendResumeNotification,
};
use windows::Win32::System::RemoteDesktop::{
    WTS_INFO_CLASS, WTSDomainName, WTSFreeMemory, WTSQuerySessionInformationW, WTSSESSION_NOTIFICATION,
    WTSUserName,
};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_POWEREVENT, SERVICE_ACCEPT_SESSIONCHANGE,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_POWEREVENT,
    SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};
use windows::Win32::UI::WindowsAndMessaging::DEVICE_NOTIFY_CALLBACK;
use windows::core::PWSTR;

/// The first word of the command line that runs the service.
pub const COMMAND: &str = super::names::SERVICE_COMMAND;
const NAME: &str = "akdbx";
const LOG_NAME: &str = "service.log";
/// Variables that change what a broker serves. The command line of the service alone decides that: a variable of the
/// whole computer must not turn the SSH agent on, move its pipe, or add a browser profile or secret sinks.
const IGNORED: [&str; 6] = [
    "AKDBX_SSH_AGENT",
    "AKDBX_SSH_AGENT_SOCKET",
    "AKDBX_BROWSER_PROFILE_ROOT",
    "AKDBX_PASSWORD_BROWSER_PROFILE",
    "AKDBX_CARD_BROWSER_PROFILE",
    "AKDBX_SECRET_SINKS",
];

const WTS_SESSION_LOGOFF: u32 = 6;
pub(super) const WTS_SESSION_LOCK: u32 = 7;
pub(super) const PBT_APMSUSPEND: u32 = 4;
const PBT_APMRESUMESUSPEND: u32 = 7;
const PBT_APMRESUMEAUTOMATIC: u32 = 18;

/// How long a suspend waits for the lock. Longer than the suspend deadline (about 2 s; Windows decides when to
/// suspend), and shorter than the 30 s in which a service control handler must return.
const WAIT_FOR_LOCK: Duration = Duration::from_secs(25);
/// How long a start may report progress: two attempts of the relay with room to spare. After it, Windows sees no
/// progress and reports a start that hangs.
const START_DEADLINE: Duration = Duration::from_secs(300);
const PROGRESS_EVERY: Duration = Duration::from_secs(5);
const WAIT_FOR_WATCH: Duration = Duration::from_secs(10);
/// The end code of a service that failed; the log says why.
const FAILED: u32 = 0x2000_0001;

/// A suspend, or one of the two messages after a resume.
pub(super) fn is_power_change(kind: u32) -> bool {
    matches!(kind, PBT_APMSUSPEND | PBT_APMRESUMESUSPEND | PBT_APMRESUMEAUTOMATIC)
}

/// Lock requests from the service control handler to the lock watch of the broker.
pub struct Events {
    state: Mutex<Requests>,
    changed: Condvar,
}

#[derive(Default)]
struct Requests {
    asked: u64,
    done: u64,
    /// Windows refused the callback of suspend and resume.
    refused: bool,
    listening: bool,
}

pub static EVENTS: Events = Events::new();

impl Events {
    const fn new() -> Events {
        let state = Requests { asked: 0, done: 0, refused: false, listening: false };
        Events { state: Mutex::new(state), changed: Condvar::new() }
    }

    fn request_lock(&self, wait: bool) {
        let mut state = self.state.lock();
        state.asked += 1;
        let request = state.asked;
        self.changed.notify_all();
        if wait {
            self.changed.wait_while_for(&mut state, |state| state.done < request, WAIT_FOR_LOCK);
        }
    }

    /// The lock events of a broker in a service, until the stop.
    pub fn listen(&self, lock: &dyn Fn(), ready: &dyn Fn(WatchState), stop: &Stop) {
        let refused = self.state.lock().refused;
        ready(if refused { WatchState::SignalsOnly } else { WatchState::Listening });
        self.state.lock().listening = true;
        self.changed.notify_all();
        while !stop.is_set() {
            let asked = {
                let mut state = self.state.lock();
                self.changed.wait_while_for(
                    &mut state,
                    |state| state.asked == state.done,
                    Duration::from_millis(500),
                );
                if state.asked == state.done {
                    continue;
                }
                state.asked
            };
            lock();
            self.state.lock().done = asked;
            self.changed.notify_all();
        }
    }

    fn wait_listening(&self, time: Duration) -> bool {
        let mut state = self.state.lock();
        self.changed.wait_while_for(&mut state, |state| !state.listening, time);
        state.listening
    }

    fn on_power(&self, kind: u32) {
        if is_power_change(kind) {
            // Windows waits for this answer before it suspends: hold it until the broker has locked.
            self.request_lock(kind == PBT_APMSUSPEND);
        }
    }

    fn on_session(&'static self, kind: u32, session: Option<u32>) {
        if !matches!(kind, WTS_SESSION_LOCK | WTS_SESSION_LOGOFF) {
            return;
        }
        let Some(session) = session else { return self.request_lock(false) };
        // The user of the session is read on its own thread: an account lookup can wait for a domain controller, and
        // neither the handler nor a power lock may wait for it.
        let look = move || {
            if served_session(session) {
                self.request_lock(false);
            }
        };
        if std::thread::Builder::new().name("akdbx-session-lock".to_owned()).spawn(look).is_err() {
            self.request_lock(false);
        }
    }
}

pub(super) fn session_text(session: u32, kind: WTS_INFO_CLASS) -> io::Result<String> {
    let (mut text, mut size) = (PWSTR::null(), 0);
    // SAFETY: both places are valid. A successful call gives a text with its end mark, which is copied and then freed
    // once.
    unsafe {
        WTSQuerySessionInformationW(None, session, kind, &mut text, &mut size).map_err(os_error)?;
        let copy = text.to_string();
        WTSFreeMemory(text.0.cast());
        copy.map_err(io::Error::other)
    }
}

/// False only for a session of a known user other than the one that the broker serves.
///
/// A session whose user this account cannot read (it has ended, or it has no user) counts as one of the served user: a
/// lock that may not be needed is safe.
fn served_session(session: u32) -> bool {
    let served = client_sid().map_or_else(|| own_identity().map(|own| own.sid.clone()), Ok);
    !served.and_then(|served| is_other_user(session, &served)).unwrap_or(false)
}

/// The session has a user, who is not the one with this SID.
fn is_other_user(session: u32, served: &str) -> io::Result<bool> {
    let user = session_text(session, WTSUserName)?;
    let domain = session_text(session, WTSDomainName)?;
    if user.is_empty() {
        return Ok(false);
    }
    let account = if domain.is_empty() { user } else { format!(r"{domain}\{user}") };
    Ok(account_sid(&account)? != served)
}

/// The registration of the suspend and resume callback, which computers with Modern Standby call only on request.
struct PowerCallback(Option<HPOWERNOTIFY>);

unsafe extern "system" fn on_power(_context: *const c_void, kind: u32, _setting: *const c_void) -> u32 {
    EVENTS.on_power(kind);
    0
}

impl PowerCallback {
    fn register() -> PowerCallback {
        let mut parameters =
            DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback: Some(on_power), Context: std::ptr::null_mut() };
        let mut registration = std::ptr::null_mut();
        // SAFETY: with this flag the recipient is the address of the parameters, which the call copies.
        let status = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                HANDLE((&raw mut parameters).cast()),
                &mut registration,
            )
        };
        let registered = status == NO_ERROR;
        EVENTS.state.lock().refused = !registered;
        PowerCallback(registered.then_some(HPOWERNOTIFY(registration as _)))
    }
}

impl Drop for PowerCallback {
    fn drop(&mut self) {
        if let Some(registration) = self.0 {
            // SAFETY: the registration is open and ends once.
            let _ = unsafe { PowerUnregisterSuspendResumeNotification(registration) };
        }
    }
}

/// The command line of the broker: `serve` only, and it never prints the unlock link.
fn command_line(mut words: Vec<OsString>) -> Result<Vec<OsString>, &'static str> {
    let invalid = "the service command line is not a valid akdbx command line";
    let arguments = cli::commands::parser().parse(words.iter().cloned()).map_err(|_| invalid)?;
    if arguments.word("command") != "serve" {
        return Err("the service runs only the akdbx serve command");
    }
    if arguments.flag("no_print_unlock_link") {
        return Ok(words);
    }
    // Before a "--" that ends the options, if the command line has one.
    let start = words.iter().position(|word| word == "serve").ok_or(invalid)?;
    let end = words[start..].iter().position(|word| word == "--").map_or(words.len(), |end| start + end);
    words.insert(end, "--no-print-unlock-link".into());
    let arguments = cli::commands::parser().parse(words.iter().cloned());
    if !arguments.is_ok_and(|arguments| arguments.flag("no_print_unlock_link")) {
        return Err("the service could not turn off the printed unlock link");
    }
    Ok(words)
}

/// Run the broker until the stop and return its exit status. `started` runs once its pipe listens.
fn run(
    words: Vec<OsString>,
    stop: Arc<Event>,
    started: impl Fn() + Send + Sync + 'static,
) -> io::Result<i32> {
    let folder = local_app_data()?.join("akdbx");
    ensure_private_folder(&folder)?;
    // Open to the end of the process, which has no console.
    let log = Box::leak(Box::new(std::fs::File::create(folder.join(LOG_NAME))?));
    for stream in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: the file is never closed.
        unsafe { SetStdHandle(stream, HANDLE(log.as_raw_handle())) }.map_err(os_error)?;
    }
    let words = match command_line(words) {
        Ok(words) => words,
        Err(error) => {
            eprintln!("akdbx service: {error}");
            return Ok(2);
        }
    };
    set_service(Some(stop), Some(Arc::new(started)));
    let power = PowerCallback::register();
    if power.0.is_none() {
        eprintln!(
            "akdbx service: Windows refused the suspend and resume callback; on a Modern Standby computer the vault \
             may not lock before sleep"
        );
    }
    catch_unwind(|| cli::main(words)).map_err(|_| {
        eprintln!("akdbx service: the broker stopped: panic");
        io::Error::other("the broker stopped")
    })
}

/// What the service control manager knows of this service.
struct Status {
    /// The address in [`SERVICE_STATUS_HANDLE`], which is closed by the system only.
    handle: usize,
    state: SERVICE_STATUS_CURRENT_STATE,
    checkpoint: u32,
    /// The broker does not listen yet, and has not ended.
    starting: bool,
}

struct Host {
    words: Vec<OsString>,
    stop: Arc<Event>,
    status: Mutex<Status>,
}

static HOST: OnceLock<Host> = OnceLock::new();

impl Status {
    fn report(&mut self, state: SERVICE_STATUS_CURRENT_STATE, hint: Duration, failure: Option<u32>) {
        self.state = state;
        self.checkpoint =
            if matches!(state, SERVICE_RUNNING | SERVICE_STOPPED) { 0 } else { self.checkpoint + 1 };
        let accepted = if matches!(state, SERVICE_START_PENDING | SERVICE_STOPPED) {
            0
        } else {
            SERVICE_ACCEPT_STOP
                | SERVICE_ACCEPT_SHUTDOWN
                | SERVICE_ACCEPT_SESSIONCHANGE
                | SERVICE_ACCEPT_POWEREVENT
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepted,
            dwWin32ExitCode: if failure.is_some() { ERROR_SERVICE_SPECIFIC_ERROR.0 } else { NO_ERROR.0 },
            dwServiceSpecificExitCode: failure.unwrap_or_default(),
            dwCheckPoint: self.checkpoint,
            dwWaitHint: hint.as_millis() as u32,
        };
        // SAFETY: the handle came from the registration of this service, and the structure is valid.
        let _ = unsafe { SetServiceStatus(SERVICE_STATUS_HANDLE(self.handle as _), &status) };
    }
}

const HINT: Duration = Duration::from_secs(5);
const START_HINT: Duration = Duration::from_secs(15);
const STOP_HINT: Duration = Duration::from_secs(30);

impl Host {
    /// The pipe of the broker listens: report the service as running, once.
    fn started(&self) {
        if !EVENTS.wait_listening(WAIT_FOR_WATCH) {
            // As outside a service, the broker runs; `akdbx status` shows the state of the lock watch.
            eprintln!("akdbx service: the session lock watch is not listening yet");
        }
        let mut status = self.status.lock();
        if status.starting {
            status.starting = false;
            status.report(SERVICE_RUNNING, HINT, None);
            eprintln!("akdbx service: the broker is ready; Stop-Service ends it.");
        }
    }

    fn run(&'static self) {
        // Pending until the broker listens, so that a failed start is reported as one.
        self.status.lock().report(SERVICE_START_PENDING, START_HINT, None);
        let deadline = Instant::now() + START_DEADLINE;
        let progress = move || {
            while Instant::now() < deadline {
                std::thread::sleep(PROGRESS_EVERY);
                let mut status = self.status.lock();
                if !status.starting {
                    return;
                }
                // The relay can take tens of seconds: show that the start goes on.
                status.report(SERVICE_START_PENDING, START_HINT, None);
            }
        };
        let _ = std::thread::Builder::new().name("akdbx-service-start".to_owned()).spawn(progress);
        let result = run(self.words.clone(), self.stop.clone(), || self.started());
        let failure = (!matches!(result, Ok(0))).then_some(FAILED);
        let mut status = self.status.lock();
        status.starting = false;
        status.report(SERVICE_STOP_PENDING, HINT, None);
        status.report(SERVICE_STOPPED, Duration::ZERO, failure);
    }

    fn control(&self, control: u32, kind: u32, data: *const c_void) -> WIN32_ERROR {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                // The threads of the broker end within a few seconds each.
                self.status.lock().report(SERVICE_STOP_PENDING, STOP_HINT, None);
                self.stop.set();
            }
            SERVICE_CONTROL_INTERROGATE => {}
            SERVICE_CONTROL_SESSIONCHANGE => {
                // SAFETY: with this control the data is this structure or null.
                let session = unsafe { data.cast::<WTSSESSION_NOTIFICATION>().as_ref() };
                EVENTS.on_session(kind, session.map(|session| session.dwSessionId));
            }
            SERVICE_CONTROL_POWEREVENT => EVENTS.on_power(kind),
            _ => return ERROR_CALL_NOT_IMPLEMENTED,
        }
        NO_ERROR
    }
}

unsafe extern "system" fn on_control(
    control: u32,
    kind: u32,
    data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    HOST.get().map_or(ERROR_CALL_NOT_IMPLEMENTED, |host| host.control(control, kind, data)).0
}

unsafe extern "system" fn service_main(_count: u32, _words: *mut PWSTR) {
    let (Some(host), Ok(name)) = (HOST.get(), wide(NAME)) else { return };
    // SAFETY: the name has its end mark, and the handler has the type that the call wants.
    let Ok(handle) = (unsafe { RegisterServiceCtrlHandlerExW(pcwstr(&name), Some(on_control), None) }) else {
        return;
    };
    host.status.lock().handle = handle.0 as usize;
    host.run();
}

/// The entry point of the service: the arguments are the command line of the broker. Return the exit status.
pub fn main(words: &[OsString]) -> i32 {
    for name in IGNORED {
        // SAFETY: the functions of Windows that read and set the environment lock it.
        unsafe { std::env::remove_var(name) };
    }
    let served = || -> io::Result<()> {
        let status = Status { handle: 0, state: SERVICE_STOPPED, checkpoint: 0, starting: true };
        let host = Host { words: words.to_vec(), stop: Arc::new(Event::new()?), status: Mutex::new(status) };
        HOST.set(host).map_err(|_| io::Error::other("the service runs already"))?;
        let mut name = wide(NAME)?;
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(name.as_mut_ptr()),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        // SAFETY: the table ends with an empty entry, and it and its name live to the end of the call.
        unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.map_err(os_error)
    };
    match served() {
        // This also ends the threads that outlive the broker: they must not keep the process of a stopped service,
        // and its pipe, alive.
        Ok(()) => 0,
        Err(error) if is_code(&error, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) => {
            eprintln!(
                "akdbx windows-service runs only as a Windows service; to run the broker here, use akdbx serve"
            );
            2
        }
        Err(error) => {
            eprintln!("akdbx service: {error}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Services::SERVICE_CONTROL_PARAMCHANGE;

    #[test]
    fn a_suspend_waits_for_the_lock() {
        static EVENTS: Events = Events::new();
        let (stop, locks) = (Arc::new(Stop::default()), Arc::new(AtomicUsize::new(0)));
        let watch = std::thread::spawn({
            let (stop, locks) = (stop.clone(), locks.clone());
            move || {
                let lock = || {
                    std::thread::sleep(Duration::from_millis(50));
                    locks.fetch_add(1, Ordering::SeqCst);
                };
                EVENTS.listen(&lock, &|state| assert_eq!(state, WatchState::Listening), &stop);
            }
        });
        assert!(EVENTS.wait_listening(Duration::from_secs(5)));
        EVENTS.on_power(PBT_APMSUSPEND);
        assert_eq!(locks.load(Ordering::SeqCst), 1);
        EVENTS.on_power(10);
        EVENTS.on_session(8, Some(1));
        assert_eq!(EVENTS.state.lock().asked, 1);
        // No such session: its user is not known.
        EVENTS.on_session(WTS_SESSION_LOCK, Some(0x7FFF_FFF0));
        let deadline = Instant::now() + Duration::from_secs(5);
        while locks.load(Ordering::SeqCst) < 2 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        stop.set();
        watch.join().unwrap();
    }

    #[test]
    fn only_serve_runs_in_a_service() {
        let words = |text: &str| text.split(' ').map(OsString::from).collect::<Vec<_>>();
        assert_eq!(command_line(words("status")), Err("the service runs only the akdbx serve command"));
        let invalid = Err("the service command line is not a valid akdbx command line");
        assert_eq!(command_line(words("serve --no-such")), invalid);
        let given = r"--socket \\.\pipe\akdbx-a serve C:\v.kdbx";
        let expected = Ok(words(&format!("{given} --no-print-unlock-link")));
        assert_eq!(command_line(words(given)), expected);
        assert_eq!(command_line(expected.clone().unwrap()), expected);
        assert_eq!(
            command_line(words("serve -- v.kdbx")),
            Ok(words("serve --no-print-unlock-link -- v.kdbx"))
        );
    }

    fn own_session() -> u32 {
        let mut session = 0;
        // SAFETY: the place for the number is valid.
        unsafe { ProcessIdToSessionId(std::process::id(), &mut session) }.unwrap();
        session
    }

    #[test]
    fn only_a_session_of_a_known_other_user_does_not_lock() {
        let session = own_session();
        if session_text(session, WTSUserName).unwrap_or_default().is_empty() {
            eprintln!("skipped: the session of this process has no user");
            return;
        }
        assert!(served_session(session));
        assert!(!is_other_user(session, &own_identity().unwrap().sid).unwrap());
        assert!(is_other_user(session, "S-1-5-21-1-2-3-1001").unwrap());
        // Its user cannot be read, so the lock is the safe answer.
        assert!(served_session(0x7FFF_FFF0));
    }

    #[test]
    fn a_refused_power_callback_shows_as_signals_only() {
        let states = |events: Events| {
            let (stop, states) = (Stop::default(), Mutex::new(Vec::new()));
            stop.set();
            events.listen(&|| {}, &|state| states.lock().push(state), &stop);
            states.into_inner()
        };
        assert_eq!(states(Events::new()), [WatchState::Listening]);
        let refused = Events::new();
        refused.state.lock().refused = true;
        assert_eq!(states(refused), [WatchState::SignalsOnly]);
    }

    #[test]
    fn a_service_is_reported_as_running_once_and_never_after_its_end() {
        // Without the service control manager each report only changes the state here.
        let host = |starting| {
            let status = Status { handle: 0, state: SERVICE_START_PENDING, checkpoint: 1, starting };
            Host { words: vec![], stop: Arc::new(Event::new().unwrap()), status: Mutex::new(status) }
        };
        let state = |host: &Host| host.status.lock().state;
        EVENTS.state.lock().listening = true;

        let running = host(true);
        running.started();
        assert_eq!(state(&running), SERVICE_RUNNING);
        assert_eq!(running.control(SERVICE_CONTROL_INTERROGATE, 0, std::ptr::null()), NO_ERROR);
        assert_eq!(
            running.control(SERVICE_CONTROL_PARAMCHANGE, 0, std::ptr::null()),
            ERROR_CALL_NOT_IMPLEMENTED
        );
        assert!(!running.stop.is_set());
        assert_eq!(running.control(SERVICE_CONTROL_STOP, 0, std::ptr::null()), NO_ERROR);
        assert!(running.stop.is_set());
        running.started();
        assert_eq!(state(&running), SERVICE_STOP_PENDING);

        let failed = host(false);
        failed.started();
        assert_eq!(state(&failed), SERVICE_START_PENDING);
    }
}
