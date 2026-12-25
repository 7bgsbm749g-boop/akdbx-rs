//! Native field pins on Windows: the text controls of a window, and of WPF through UI Automation. No global input, Tab
//! or clipboard.

use crate::native_fields::{Facts, FieldSession, FieldSessions, MAX_TEXT, Result, UNAVAILABLE, require};
use crate::target::windows::{
    Identity, Window, class_name, foreground, handle, is_unicode, is_usable, owner, snapshot,
};
use crate::windows::process::Process;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, WPARAM};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_CONTROL_FLAGS, DESKTOP_READOBJECTS, GetThreadDesktop, GetUserObjectInformationW,
    HDESK, OpenInputDesktop, UOI_NAME,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, GWL_STYLE, GetDlgCtrlID, GetParent, GetWindowLongW, SMTO_ABORTIFHUNG, SMTO_BLOCK,
    SMTO_ERRORONEXIT, SendMessageTimeoutW, WM_GETTEXT, WM_GETTEXTLENGTH, WM_SETTEXT,
};
use windows::core::BOOL;
use zeroize::Zeroizing;

const BROWSERS: [&str; 12] = [
    "chrome.exe",
    "chromium.exe",
    "firefox.exe",
    "msedge.exe",
    "helium.exe",
    "brave.exe",
    "opera.exe",
    "msedgewebview2.exe",
    "electron.exe",
    "vivaldi.exe",
    "waterfox.exe",
    "librewolf.exe",
];
/// Starts of the class names of windows with web content, in small letters.
const WEB_CLASSES: [&str; 4] = ["chrome_", "cef", "mozilla", "internet explorer_server"];

const ES_MULTILINE: i32 = 0x4;
const ES_PASSWORD: i32 = 0x20;
const ES_READONLY: i32 = 0x800;
/// Upper case, lower case and the conversion to the old character set.
const CONVERTING: i32 = 0x8 | 0x10 | 0x400;
const EM_GETPASSWORDCHAR: u32 = 0xD2;
const EM_GETLIMITTEXT: u32 = 0xD5;

/// Every question to a control stays short, so that listing and pinning stay well inside the time of the client.
const PROBE_TIMEOUT: Duration = Duration::from_millis(100);
/// A responsive application can take longer to answer while its change handlers run (Windows Forms during and after
/// the change of a text). Only the change and the check of its length wait longer, and never past the deadline.
const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_CHILDREN: usize = 1024;
const MAX_CONTROLS: usize = 128;

fn is_edit_class(name: &str) -> bool {
    name == "Edit" || name.to_uppercase().starts_with("WINDOWSFORMS10.EDIT.")
}

fn desktop_name(desktop: HDESK) -> Result<String> {
    let mut name = [0_u16; 256];
    let mut size = 0;
    // SAFETY: the call gets the size of the buffer in bytes with it.
    unsafe {
        GetUserObjectInformationW(
            HANDLE(desktop.0),
            UOI_NAME,
            Some(name.as_mut_ptr().cast()),
            size_of_val(&name) as u32,
            Some(&mut size),
        )
    }
    .map_err(|_| UNAVAILABLE)?;
    let end = name.iter().position(|unit| *unit == 0).ok_or(UNAVAILABLE)?;
    Ok(String::from_utf16_lossy(&name[..end]))
}

/// Refuse a secure desktop, also when the broker may open it.
fn check_desktop(thread: u32) -> Result<()> {
    // SAFETY: the calls have no pointers. The desktop that one of them opens is closed once; the one of the thread
    // is not owned.
    let (input, own) = unsafe {
        let desktop = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS)
            .map_err(|_| UNAVAILABLE)?;
        let input = desktop_name(desktop);
        let _ = CloseDesktop(desktop);
        (input?, desktop_name(GetThreadDesktop(thread).map_err(|_| UNAVAILABLE)?)?)
    };
    require([input, own].iter().all(|name| name.to_lowercase() == "default"))
}

unsafe extern "system" fn add_child(window: HWND, list: LPARAM) -> BOOL {
    // SAFETY: the caller of the enumeration gives a list that lives longer than the call, and nothing else uses it
    // meanwhile.
    let list = unsafe { &mut *(list.0 as *mut Vec<Window>) };
    list.push(window.0 as Window);
    (list.len() <= MAX_CHILDREN).into()
}

/// All windows inside a window.
fn children(window: Window) -> Result<Vec<Window>> {
    let mut list = Vec::new();
    // SAFETY: the list lives to the end of the call, which calls the function on this thread only.
    let _ =
        unsafe { EnumChildWindows(Some(handle(window)), Some(add_child), LPARAM((&raw mut list) as isize)) };
    require(list.len() < MAX_CHILDREN)?;
    Ok(list)
}

/// Refuse a window with web content in it.
fn check_native_window(window: Window) -> Result<()> {
    for window in std::iter::once(window).chain(children(window)?) {
        let name = class_name(window)?.to_lowercase();
        require(!WEB_CLASSES.iter().any(|start| name.starts_with(start)))?;
    }
    Ok(())
}

fn milliseconds(time: Duration) -> Result<u32> {
    // Without time left after a write started the result is uncertain, and nothing tries again.
    u32::try_from(time.as_millis()).ok().filter(|time| *time > 0).ok_or(UNAVAILABLE)
}

/// Send a message without a pointer in it. A window that hangs fails at once.
fn ask(window: Window, message: u32, timeout: Duration) -> Result<usize> {
    // SAFETY: the message has no pointer.
    unsafe { send(window, message, 0, 0, timeout) }
}

/// # Safety
/// `data` must be what the message wants, for the time of the call. The system copies the texts of the messages below
/// `WM_USER` between processes.
unsafe fn send(window: Window, message: u32, word: usize, data: isize, timeout: Duration) -> Result<usize> {
    let mut result = 0_usize;
    let how = SMTO_BLOCK | SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT;
    let timeout = milliseconds(timeout)?;
    // SAFETY: the caller answers for `data`, and `result` is a valid place.
    let sent = unsafe {
        SendMessageTimeoutW(
            handle(window),
            message,
            WPARAM(word),
            LPARAM(data),
            how,
            timeout,
            Some(&mut result),
        )
    };
    require(sent.0 != 0)?;
    Ok(result)
}

/// The window that a session is bound to.
pub(crate) struct Bound {
    process: Process,
    pub pid: u32,
    pub window: Window,
    pub identity: Identity,
}

impl Bound {
    fn new(process: Process, pid: u32, window: Window) -> Result<Bound> {
        let identity = snapshot(&process, pid, window)?;
        Ok(Bound { process, pid, window, identity })
    }

    /// Refuse a window that changed, and return its present identity.
    ///
    /// The list binds the user name by its focus, and then the pin of a login binds the password by its focus. So the
    /// focus may differ here; the check of a delivery compares it as well.
    pub fn check(&self) -> Result<Identity> {
        let now = snapshot(&self.process, self.pid, self.window)?;
        require(now.is_same_window(&self.identity))?;
        check_desktop(now.thread)?;
        check_native_window(self.window)?;
        Ok(now)
    }
}

/// The edit controls of a window.
struct WindowsFields {
    bound: Bound,
    controls: Vec<Window>,
}

impl WindowsFields {
    fn new(bound: Bound) -> Result<WindowsFields> {
        let mut controls = Vec::new();
        for window in children(bound.window)? {
            require(controls.len() < MAX_CONTROLS)?;
            if is_edit_class(&class_name(window)?) && is_unicode(window) && is_usable(window, bound.window) {
                controls.push(window);
            }
        }
        require(!controls.is_empty())?;
        Ok(WindowsFields { bound, controls })
    }

    fn facts(&self, index: usize) -> Result<(Facts, i32)> {
        self.bound.check()?;
        let window = self.controls[index];
        require(owner(window)? == (self.bound.identity.thread, self.bound.pid))?;
        require(
            is_usable(window, self.bound.window) && is_unicode(window) && is_edit_class(&class_name(window)?),
        )?;
        // SAFETY: the call only reads a number.
        let style = unsafe { GetWindowLongW(handle(window), GWL_STYLE) };
        let masked = style & ES_PASSWORD != 0;
        require((ask(window, EM_GETPASSWORDCHAR, PROBE_TIMEOUT)? != 0) == masked)?;
        // SAFETY: the calls only read numbers.
        let (parent, id) = unsafe {
            (GetParent(handle(window)).map_err(|_| UNAVAILABLE)?.0 as Window, GetDlgCtrlID(handle(window)))
        };
        let facts = Facts {
            masked,
            readonly: style & ES_READONLY != 0,
            multiline: style & ES_MULTILINE != 0,
            detail: format!("{style} {parent} {id}"),
        };
        Ok((facts, style))
    }
}

impl FieldSession for WindowsFields {
    fn count(&self) -> usize {
        self.controls.len()
    }

    fn describe(&self, index: usize) -> Result<Facts> {
        Ok(self.facts(index)?.0)
    }

    fn focus(&self, indices: &[usize]) -> Result<usize> {
        let focus = self.bound.check()?.focus;
        only(indices.iter().copied().filter(|index| self.controls[*index] == focus))
    }

    fn prepare(&self, index: usize, value: &str) -> Result<()> {
        let (_, style) = self.facts(index)?;
        require(style & CONVERTING == 0)?;
        let limit = ask(self.controls[index], EM_GETLIMITTEXT, PROBE_TIMEOUT)?;
        require(value.encode_utf16().count() <= limit)
    }

    fn write(&self, index: usize, value: &str, before_write: &dyn Fn() -> Result<f64>) -> Result<()> {
        let size = value.encode_utf16().count();
        // With its full size from the start, the text never leaves a copy in memory that it freed.
        let mut text = Zeroizing::new(Vec::with_capacity(size + 1));
        text.extend(value.encode_utf16());
        text.push(0);
        let left = Duration::try_from_secs_f64(before_write()?).map_err(|_| UNAVAILABLE)?;
        let end = Instant::now() + left;
        let timeout = || WRITE_TIMEOUT.min(end.saturating_duration_since(Instant::now()));
        let window = self.controls[index];
        // SAFETY: the text has its end mark and lives longer than the call.
        let changed = unsafe { send(window, WM_SETTEXT, 0, text.as_ptr() as isize, timeout()) }?;
        require(changed != 0 && ask(window, WM_GETTEXTLENGTH, timeout())? == size)
    }

    fn read(&self, index: usize) -> Result<Zeroizing<String>> {
        let facts = self.describe(index)?;
        require(!facts.masked && facts.readonly)?;
        let window = self.controls[index];
        let size = ask(window, WM_GETTEXTLENGTH, PROBE_TIMEOUT)?;
        require((1..=MAX_TEXT).contains(&size))?;
        let mut text = Zeroizing::new(vec![0_u16; MAX_TEXT + 2]);
        let (room, place) = (text.len(), text.as_mut_ptr() as isize);
        // SAFETY: the message has the size of the buffer with it, and the buffer lives longer than the call.
        let count = unsafe { send(window, WM_GETTEXT, room, place, PROBE_TIMEOUT) }?;
        require(count == size && ask(window, WM_GETTEXTLENGTH, PROBE_TIMEOUT)? == size)?;
        let end = text.iter().position(|unit| *unit == 0).unwrap_or(room);
        text_of(&text[..end])
    }
}

/// The text of UTF-16 units, without a copy left in memory.
pub(crate) fn text_of(units: &[u16]) -> Result<Zeroizing<String>> {
    // One unit gives up to three bytes.
    let mut text = Zeroizing::new(String::with_capacity(units.len() * 3));
    for character in char::decode_utf16(units.iter().copied()) {
        text.push(character.map_err(|_| UNAVAILABLE)?);
    }
    Ok(text)
}

/// The item of a list that has exactly one.
pub(crate) fn only<T>(mut items: impl Iterator<Item = T>) -> Result<T> {
    match (items.next(), items.next()) {
        (Some(item), None) => Ok(item),
        _ => Err(UNAVAILABLE),
    }
}

/// The active window of a process, when it has fields that can be pinned.
pub fn scan(pid: u32) -> Result<FieldSessions> {
    let process = Process::verify(pid).map_err(|_| UNAVAILABLE)?;
    let program = process.program().map_err(|_| UNAVAILABLE)?;
    let name = program.file_name().ok_or(UNAVAILABLE)?.to_string_lossy().to_lowercase();
    require(!BROWSERS.contains(&name.as_str()))?;
    let window = foreground().ok_or(UNAVAILABLE)?;
    let (thread, found) = owner(window)?;
    // The system does not deliver messages to a program with more rights than this one.
    require(found == pid && process.has_more_rights().is_ok_and(|more| !more))?;
    check_desktop(thread)?;
    check_native_window(window)?;
    let wpf = class_name(window)?.starts_with("HwndWrapper[");
    let bound = Bound::new(process, pid, window)?;
    if wpf {
        return Ok(vec![Box::new(crate::windows_uia::WpfFields::new(bound)?)]);
    }
    let fields = WindowsFields::new(bound)?;
    for index in 0..fields.controls.len() {
        fields.describe(index)?;
    }
    Ok(vec![Box::new(fields)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_control_is_known_by_its_class() {
        for name in ["Edit", "WindowsForms10.EDIT.app.0.141b42a_r6_ad1", "windowsforms10.edit.x"] {
            assert!(is_edit_class(name), "{name}");
        }
        for name in ["edit", "RichEdit20W", "WindowsForms10.EDIT", "ComboBox", ""] {
            assert!(!is_edit_class(name), "{name}");
        }
    }

    #[test]
    fn a_text_must_be_whole() {
        assert_eq!(*text_of(&"né😀".encode_utf16().collect::<Vec<_>>()).unwrap(), "né😀");
        assert!(text_of(&[0x41, 0xD83D]).is_err());
        assert!(only([1, 2].into_iter()).is_err() && only([1].into_iter()).is_ok());
    }
}
