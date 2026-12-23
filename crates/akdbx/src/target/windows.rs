//! Directed Unicode window messages: no global input, no clipboard, and nothing is read back.

use super::{Check, Session, Step, Typer, deliver, require};
use crate::browser_slots::SlotError;
use crate::clock::Clock;
use crate::target_error::{DeliveryError, TargetError};
use crate::windows::process::Process;
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, IsWindowEnabled};
use windows::Win32::UI::WindowsAndMessaging::{
    GA_ROOT, GUI_CARETBLINKING, GUITHREADINFO, GetAncestor, GetClassNameW, GetForegroundWindow,
    GetGUIThreadInfo, GetWindowThreadProcessId, IsWindowUnicode, IsWindowVisible, SMTO_ABORTIFHUNG,
    SMTO_BLOCK, SMTO_ERRORONEXIT, SendMessageTimeoutW, WM_CHAR,
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, TargetError>;

const UNAVAILABLE: TargetError = TargetError::Unavailable;
/// The time of the window for one message, in milliseconds.
const MESSAGE_TIMEOUT: u32 = 100;

/// A window by its number. The system reuses numbers, so every use checks the owner as well.
pub(crate) type Window = usize;

pub(crate) fn handle(window: Window) -> HWND {
    HWND(window as *mut _)
}

/// The thread and the process that own a window.
pub(crate) fn owner(window: Window) -> Result<(u32, u32)> {
    let mut pid = 0;
    // SAFETY: `pid` is a valid place, and a number that is no window makes the call fail.
    let thread = unsafe { GetWindowThreadProcessId(handle(window), Some(&mut pid)) };
    if thread == 0 || pid == 0 { Err(UNAVAILABLE) } else { Ok((thread, pid)) }
}

pub(crate) fn class_name(window: Window) -> Result<String> {
    let mut name = [0; 256];
    // SAFETY: the call gets the size of the buffer with it.
    let size = unsafe { GetClassNameW(handle(window), &mut name) };
    let name = usize::try_from(size).ok().filter(|size| *size > 0).and_then(|size| name.get(..size));
    name.map(String::from_utf16_lossy).ok_or(UNAVAILABLE)
}

/// Whether the window belongs to the top window `root`, or is it, and is visible and enabled.
pub(crate) fn is_usable(window: Window, root: Window) -> bool {
    // SAFETY: the calls have no pointers, and a number that is no window makes them fail.
    unsafe {
        GetAncestor(handle(window), GA_ROOT) == handle(root)
            && IsWindowVisible(handle(window)).as_bool()
            && IsWindowEnabled(handle(window)).as_bool()
    }
}

pub(crate) fn foreground() -> Option<Window> {
    // SAFETY: the call only reads the state of the desktop.
    Some(unsafe { GetForegroundWindow() }.0 as Window).filter(|window| *window != 0)
}

pub(crate) fn is_unicode(window: Window) -> bool {
    // SAFETY: the call has no pointer, and a number that is no window makes it fail.
    unsafe { IsWindowUnicode(handle(window)) }.as_bool()
}

fn has_pressed_key() -> bool {
    // SAFETY: the call only reads the state of a key.
    (1..256).any(|key| unsafe { GetAsyncKeyState(key) } < 0)
}

/// The window of `thread` with the keyboard focus, while `window` is active and no menu, drag or resize is open.
fn focus_of(thread: u32, window: Window) -> Result<Window> {
    let mut info = GUITHREADINFO { cbSize: size_of::<GUITHREADINFO>() as u32, ..Default::default() };
    // SAFETY: the structure is valid and has its size in it.
    unsafe { GetGUIThreadInfo(thread, &mut info) }.map_err(|_| UNAVAILABLE)?;
    let quiet = info.flags.0 & !GUI_CARETBLINKING.0 == 0 && info.hwndCapture.is_invalid();
    require(quiet && info.hwndActive == handle(window) && !info.hwndFocus.is_invalid())?;
    Ok(info.hwndFocus.0 as Window)
}

/// What must stay the same from the pin to the last key.
#[derive(Clone, Debug, PartialEq)]
pub struct Identity {
    pid: u32,
    window: Window,
    pub(crate) focus: Window,
    pub(crate) thread: u32,
    /// When the process started.
    created: u64,
    window_class: String,
    focus_class: String,
}

impl Identity {
    /// Whether nothing but the focus differs.
    pub(crate) fn is_same_window(&self, other: &Identity) -> bool {
        let focus = Identity { focus: self.focus, focus_class: self.focus_class.clone(), ..other.clone() };
        *self == focus
    }
}

pub(crate) fn snapshot(process: &Process, pid: u32, window: Window) -> Result<Identity> {
    require(process.is_running())?;
    let (thread, found) = owner(window)?;
    require(found == pid && foreground() == Some(window) && is_usable(window, window))?;
    let focus = focus_of(thread, window)?;
    require(owner(focus)? == (thread, pid) && is_usable(focus, window) && is_unicode(focus))?;
    require(!has_pressed_key())?;
    let (window_class, focus_class) = (class_name(window)?, class_name(focus)?);
    Ok(Identity { pid, window, focus, thread, created: process.created, window_class, focus_class })
}

pub struct WindowsSession {
    process: Process,
    identity: Identity,
}

impl Session for WindowsSession {
    type Identity = Identity;
    /// One UTF-16 unit.
    type Key = u16;

    fn open(pid: u32, window: u64, _display: Option<&str>) -> Result<Self> {
        let process = Process::verify(pid).map_err(|_| UNAVAILABLE)?;
        let window = Window::try_from(window).map_err(|_| UNAVAILABLE)?;
        let identity = snapshot(&process, pid, window)?;
        Ok(WindowsSession { process, identity })
    }

    fn place(identity: &Identity) -> (u32, u64, Option<&str>) {
        (identity.pid, identity.window as u64, None)
    }

    fn identity(&self) -> &Identity {
        &self.identity
    }

    fn check(&mut self) -> Result<()> {
        require(snapshot(&self.process, self.identity.pid, self.identity.window)? == self.identity)
    }

    /// A Tab key would need global keyboard input, or a guess of the next field: the user name and the password need a
    /// pin each.
    fn prepare(&mut self, steps: &[Step<'_>]) -> Result<Zeroizing<Vec<u16>>> {
        let mut texts = Vec::with_capacity(steps.len());
        for step in steps {
            match step {
                Step::Text(text) => texts.push(*text),
                Step::Tab => return Err(UNAVAILABLE),
            }
        }
        // With its full size from the start, the list never leaves a copy in memory that it freed.
        let size = texts.iter().map(|text| text.encode_utf16().count()).sum();
        let mut keys = Zeroizing::new(Vec::with_capacity(size));
        keys.extend(texts.iter().flat_map(|text| text.encode_utf16()));
        Ok(keys)
    }

    /// The message goes to a fixed window, so a change of the foreground window cannot redirect it.
    fn send_pair(&mut self, key: &u16) -> Result<()> {
        let mut result = 0_usize;
        let how = SMTO_BLOCK | SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT;
        // SAFETY: the message has no pointers, and `result` is a valid place for the time of the call.
        let sent = unsafe {
            SendMessageTimeoutW(
                handle(self.identity.focus),
                WM_CHAR,
                WPARAM(usize::from(*key)),
                LPARAM(1),
                how,
                MESSAGE_TIMEOUT,
                Some(&mut result),
            )
        };
        require(sent.0 != 0)
    }
}

/// Captures and fills windows of this user in this desktop session.
pub struct WindowsTyper {
    clock: Clock,
}

impl Default for WindowsTyper {
    fn default() -> Self {
        WindowsTyper { clock: Clock::monotonic() }
    }
}

impl Typer for WindowsTyper {
    type Identity = Identity;

    fn capture(&self, pid: u32, window: u64, display: Option<&str>) -> Result<Identity> {
        let mut session = WindowsSession::open(pid, window, display)?;
        session.check()?;
        Ok(session.identity)
    }

    fn locate(&self, _pid: u32, _name: &str) -> std::result::Result<String, SlotError> {
        Err(SlotError("browser slot window pins need Linux X11".to_owned()))
    }

    fn deliver(
        &self,
        identity: &Identity,
        steps: &[Step<'_>],
        ready: Check<'_>,
        guard: Option<Check<'_>>,
    ) -> std::result::Result<(), DeliveryError> {
        let (pid, window, display) = WindowsSession::place(identity);
        deliver(|| WindowsSession::open(pid, window, display), identity, steps, ready, guard, &self.clock)
    }
}
