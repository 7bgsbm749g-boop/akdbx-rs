//! The console window of this program: Ctrl-C, and a start without a window.

use super::handle::{Event, os_error};
use std::ffi::OsString;
use std::io;
use std::sync::{Arc, OnceLock};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Console::{
    CTRL_C_EVENT, FreeConsole, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCtrlHandler,
    SetStdHandle,
};
use windows::core::BOOL;

/// The first word of a command line that runs without a console window, for the logon task.
pub const COMMAND: &str = "windows-background";

static INTERRUPT: OnceLock<Arc<Event>> = OnceLock::new();

/// Take the first Ctrl-C. Windows ends the process at the second one, and at each other event of the console.
unsafe extern "system" fn on_event(kind: u32) -> BOOL {
    let first = INTERRUPT.get().filter(|event| kind == CTRL_C_EVENT && !event.is_set());
    first.inspect(|event| event.set()).is_some().into()
}

/// An event that the first Ctrl-C sets from now on, instead of the end of the process.
pub fn interrupt() -> io::Result<Arc<Event>> {
    if let Some(event) = INTERRUPT.get() {
        return Ok(event.clone());
    }
    let event = INTERRUPT.get_or_init({
        let event = Arc::new(Event::new()?);
        || event
    });
    // SAFETY: the handler has the type that the call wants, and it stays valid to the end of the process.
    unsafe { SetConsoleCtrlHandler(Some(on_event), true) }.map_err(os_error)?;
    Ok(event.clone())
}

/// Run the command line after the first word without a console.
///
/// The task scheduler starts a console program with a window of its own, which closes when its last program leaves it.
pub fn main(words: &[OsString]) -> i32 {
    // SAFETY: no pointer is given. A closed console leaves handles that later files can get again, so the streams
    // must not keep them; without a handle they discard their output.
    unsafe {
        for stream in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let _ = SetStdHandle(stream, HANDLE::default());
        }
        let _ = FreeConsole();
    }
    crate::cli::main(words.iter().cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_first_interrupt_is_taken() {
        let event = interrupt().unwrap();
        // SAFETY: the handler has no conditions.
        let sent = |kind| unsafe { on_event(kind) }.as_bool();
        let closed = 2;
        assert!(!sent(closed) && !event.is_set());
        assert!(sent(CTRL_C_EVENT) && interrupt().unwrap().is_set());
        assert!(!sent(CTRL_C_EVENT));
    }
}
