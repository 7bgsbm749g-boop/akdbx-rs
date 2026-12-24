//! Receives the screen lock and sleep messages of Windows for the broker.
//!
//! A window hook of any program of the same user can load its library into a thread that receives window messages. So
//! the broker, which holds the open vault, has no window: this separate process does. It writes `R` when it listens
//! and `L` for each lock or sleep; the broker answers each `L` with `A` once the vault is locked. It ends when the
//! broker closes its standard input.

use super::handle::{os_error, pcwstr, wide};
use super::service::{PBT_APMSUSPEND, WTS_SESSION_LOCK, is_power_change};
use parking_lot::{Condvar, Mutex};
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::time::Duration;
use windows::Win32::Foundation::{HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Power::RegisterSuspendResumeNotification;
use windows::Win32::System::RemoteDesktop::{NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DEVICE_NOTIFY_WINDOW_HANDLE, DefWindowProcW, DispatchMessageW, GetMessageW, MSG,
    RegisterClassW, WINDOW_EX_STYLE, WINDOW_STYLE, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW,
};
use windows::core::PCWSTR;

/// The first word of the command line that runs the helper.
pub const COMMAND: &str = "windows-lock-helper";
/// Longer than the suspend deadline (about 2 s): Windows decides when to suspend, and the helper still ends if the
/// broker does not answer.
const WAIT_FOR_LOCK: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Counts {
    sent: u64,
    locked: u64,
}

static COUNTS: Mutex<Counts> = Mutex::new(Counts { sent: 0, locked: 0 });
static ANSWERED: Condvar = Condvar::new();

fn write(event: u8) {
    let mut output = io::stdout();
    let _ = output.write_all(&[event]).and_then(|()| output.flush());
}

/// Tell the broker to lock, and with `wait` hold this thread until it did.
fn lock(wait: bool) {
    let sent = {
        let mut counts = COUNTS.lock();
        counts.sent += 1;
        counts.sent
    };
    write(b'L');
    if wait {
        ANSWERED.wait_while_for(&mut COUNTS.lock(), |counts| counts.locked < sent, WAIT_FOR_LOCK);
    }
}

unsafe extern "system" fn message(window: HWND, message: u32, param: WPARAM, data: LPARAM) -> LRESULT {
    match (message, param.0 as u32) {
        (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK) => lock(false),
        (WM_POWERBROADCAST, kind) if is_power_change(kind) => {
            // Windows waits for the answer to a suspend, for about 2 s, before it suspends: hold it until the broker
            // has locked.
            lock(kind == PBT_APMSUSPEND);
            return LRESULT(1);
        }
        _ => {}
    }
    // SAFETY: these are the arguments that the system gave to this window procedure.
    unsafe { DefWindowProcW(window, message, param, data) }
}

fn listen(name: &str) -> io::Result<()> {
    let class = wide(format!("akdbx-vault-lock-{name}"))?;
    // SAFETY: the texts live to the end of the function, which is longer than the window lives, and the window
    // procedure has the type that the class wants.
    unsafe {
        let instance = HINSTANCE(GetModuleHandleW(PCWSTR::null()).map_err(os_error)?.0);
        let description = WNDCLASSW {
            hInstance: instance,
            lpszClassName: pcwstr(&class),
            lpfnWndProc: Some(message),
            ..Default::default()
        };
        if RegisterClassW(&description) == 0 {
            return Err(io::Error::last_os_error());
        }
        // A hidden top-level window receives power broadcasts; a message-only window does not.
        let window = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            pcwstr(&class),
            PCWSTR::null(),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            None,
            None,
            Some(instance),
            None,
        )
        .map_err(os_error)?;
        WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION).map_err(os_error)?;
        // Suspend and resume come only on request on a computer with Modern Standby. The registration ends with the
        // process.
        RegisterSuspendResumeNotification(HANDLE(window.0), DEVICE_NOTIFY_WINDOW_HANDLE).map_err(os_error)?;
        write(b'R');
        let mut next = MSG::default();
        while GetMessageW(&mut next, None, 0, 0).0 > 0 {
            DispatchMessageW(&next);
        }
    }
    Ok(())
}

/// The entry point of the helper: one argument, the name of its window class. Return the exit status.
pub fn main(arguments: &[OsString]) -> i32 {
    let Some(name) = arguments.first().and_then(|name| name.to_str()) else { return 2 };
    let answers = std::thread::Builder::new().name("akdbx-lock-answers".to_owned()).spawn(|| {
        // The pipe also closes when the broker ends abruptly.
        while matches!(io::stdin().read(&mut [0]), Ok(1)) {
            COUNTS.lock().locked += 1;
            ANSWERED.notify_all();
        }
        std::process::exit(0);
    });
    i32::from(answers.is_err() || listen(name).is_err())
}
