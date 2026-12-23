//! Owned handles, system errors and texts for calls of the Windows API.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::Duration;
use windows::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND,
    ERROR_SHARING_VIOLATION, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::GetLongPathNameW;
use windows::Win32::System::Console::{CONSOLE_SCREEN_BUFFER_INFO, GetConsoleScreenBufferInfo};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects,
};
use windows::core::PCWSTR;

/// The system error behind a failed call. [`io::Error::raw_os_error`] then has its number, which a refusal of
/// this crate does not have.
pub fn os_error(error: windows::core::Error) -> io::Error {
    WIN32_ERROR::from_error(&error).map_or_else(
        || io::Error::other("a Windows call failed"),
        |code| io::Error::from_raw_os_error(code.0 as i32),
    )
}

/// The result of a call that returns an error number.
pub fn status(code: WIN32_ERROR) -> io::Result<()> {
    if code.0 == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code.0 as i32)) }
}

pub fn is_code(error: &io::Error, code: WIN32_ERROR) -> bool {
    error.raw_os_error() == Some(code.0 as i32)
}

/// Another process holds the file open and does not share it.
pub fn is_busy(error: &io::Error) -> bool {
    is_code(error, ERROR_SHARING_VIOLATION)
}

/// The file or a folder above it does not exist.
pub fn is_missing(error: &io::Error) -> bool {
    is_code(error, ERROR_FILE_NOT_FOUND) || is_code(error, ERROR_PATH_NOT_FOUND)
}

/// A refusal of this crate.
pub fn denied(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.into())
}

/// A text with its end mark, for the time of one call. A text with a zero inside is refused.
pub fn wide(text: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut units: Vec<u16> = text.as_ref().encode_wide().collect();
    if units.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a name has a zero character"));
    }
    units.push(0);
    Ok(units)
}

/// The path with the long names that the disk has for its parts. An 8.3 name opens the same file, but the files beside
/// a vault have its long name. No link is followed.
pub fn long_path(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let short = wide(path).ok()?;
    let mut long = vec![0; 1024];
    loop {
        // SAFETY: the name has its end mark, and the call gets the size of the buffer with it.
        let size = unsafe { GetLongPathNameW(pcwstr(&short), Some(&mut long)) } as usize;
        match size {
            0 => return None,
            size if size <= long.len() => return Some(std::ffi::OsString::from_wide(&long[..size]).into()),
            size => long.resize(size, 0),
        }
    }
}

pub fn pcwstr(text: &[u16]) -> PCWSTR {
    assert_eq!(text.last(), Some(&0), "a text with its end mark");
    PCWSTR(text.as_ptr())
}

pub fn raw(handle: &impl AsRawHandle) -> HANDLE {
    HANDLE(handle.as_raw_handle())
}

/// Own a new handle, which is closed at the end.
///
/// # Safety
/// The handle is open, and nothing else closes it.
pub unsafe fn own(handle: HANDLE) -> OwnedHandle {
    // SAFETY: the caller gives the handle away.
    unsafe { OwnedHandle::from_raw_handle(handle.0) }
}

/// Copy a handle of the process `source` into this process.
pub fn copy_from(source: &OwnedHandle, value: usize) -> io::Result<OwnedHandle> {
    let mut copy = HANDLE::default();
    // SAFETY: a value that is no handle of the source process makes the call fail, and `copy` is a valid place.
    unsafe {
        DuplicateHandle(
            raw(source),
            HANDLE(value as *mut _),
            GetCurrentProcess(),
            &mut copy,
            0,
            false,
            DUPLICATE_SAME_ACCESS,
        )
        .map_err(os_error)?;
        Ok(own(copy))
    }
}

/// Close a raw handle that did not become an [`OwnedHandle`].
///
/// # Safety
/// The handle is open, and nothing else closes it.
pub unsafe fn close(handle: HANDLE) {
    // SAFETY: the caller gives the handle away.
    let _ = unsafe { CloseHandle(handle) };
}

/// The width of the console window behind the standard output.
pub fn output_columns() -> Option<usize> {
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    // SAFETY: `info` is a valid place, and a handle that is no console makes the call fail.
    unsafe { GetConsoleScreenBufferInfo(raw(&std::io::stdout()), &mut info) }.ok()?;
    let width = i32::from(info.srWindow.Right) - i32::from(info.srWindow.Left) + 1;
    usize::try_from(width).ok().filter(|width| *width > 0)
}

/// Something that happens once: set by one thread, awaited by others.
#[derive(Debug)]
pub struct Event(OwnedHandle);

impl Event {
    pub fn new() -> io::Result<Event> {
        // SAFETY: no pointer is given.
        unsafe {
            CreateEventW(None, true, false, PCWSTR::null()).map(|event| Event(own(event))).map_err(os_error)
        }
    }

    pub fn set(&self) {
        // SAFETY: the handle is open while `self` lives.
        let _ = unsafe { SetEvent(raw(&self.0)) };
    }

    pub fn reset(&self) {
        // SAFETY: the handle is open while `self` lives.
        let _ = unsafe { ResetEvent(raw(&self.0)) };
    }

    pub fn is_set(&self) -> bool {
        self.wait(Duration::ZERO)
    }

    /// Wait until the event is set, or the time is over; return whether it is set.
    pub fn wait(&self, timeout: Duration) -> bool {
        matches!(wait_any(&[raw(&self.0)], Some(timeout)), Ok(Some(0)))
    }

    pub fn handle(&self) -> HANDLE {
        raw(&self.0)
    }
}

/// Wait for one of these handles, and return its index, or `None` when the time is over.
///
/// The caller keeps the handles open during the call.
pub(crate) fn wait_any(handles: &[HANDLE], timeout: Option<Duration>) -> io::Result<Option<usize>> {
    // Round up: a wait that ends early would make the caller wait again without time left.
    let milliseconds = timeout
        .map_or(INFINITE, |timeout| timeout.as_micros().div_ceil(1000).min(u128::from(INFINITE - 1)) as u32);
    // SAFETY: the slice is valid, and a handle that is not open makes the call fail.
    let result = unsafe { WaitForMultipleObjects(handles, false, milliseconds) };
    let index = result.0.wrapping_sub(WAIT_OBJECT_0.0) as usize;
    if result == WAIT_TIMEOUT {
        Ok(None)
    } else if index < handles.len() {
        Ok(Some(index))
    } else {
        Err(io::Error::last_os_error())
    }
}
