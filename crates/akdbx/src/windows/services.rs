//! The services of this computer, as an administrator installs, starts and removes them.

use super::handle::{is_code, os_error, pcwstr, wide};
use std::io;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE,
};
use windows::Win32::Storage::FileSystem::DELETE;
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW,
    DeleteService, ENUM_SERVICE_TYPE, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfig2W, QueryServiceConfigW, QueryServiceStatus, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE,
    SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW,
    SERVICE_ERROR, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_START_TYPE, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows::core::{PCWSTR, PWSTR};
use zeroize::Zeroizing;

/// The largest answer of a question for the settings of a service.
const MOST: usize = 8192;
const CHECK: Duration = Duration::from_millis(500);
/// Restart three times after a crash. A refusal, which the service reports as a stop, starts nothing.
const RESTART: SC_ACTION = SC_ACTION { Type: SC_ACTION_RESTART, Delay: 10_000 };
const RESET_SECONDS: u32 = 86_400;

/// An open service, or the manager of all services.
struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is open and is closed once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager() -> io::Result<Handle> {
    // SAFETY: a successful call gives a new handle.
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) }
        .map(Handle)
        .map_err(os_error)
}

fn open(manager: &Handle, name: &str, access: u32) -> io::Result<Handle> {
    let name = wide(name)?;
    // SAFETY: the name has its end mark, and a successful call gives a new handle.
    unsafe { OpenServiceW(manager.0, pcwstr(&name), access) }.map(Handle).map_err(os_error)
}

fn service(name: &str, access: u32) -> io::Result<Handle> {
    open(&manager()?, name, access)
}

fn is_no_service(error: &io::Error) -> bool {
    is_code(error, ERROR_SERVICE_DOES_NOT_EXIST)
}

fn state_of(service: &Handle) -> io::Result<SERVICE_STATUS_CURRENT_STATE> {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: the place is valid.
    unsafe { QueryServiceStatus(service.0, &mut status) }.map_err(os_error)?;
    Ok(status.dwCurrentState)
}

/// # Safety
/// The text is empty or has its end mark.
unsafe fn copy(text: PWSTR) -> String {
    // SAFETY: the caller promises a complete text.
    if text.is_null() { String::new() } else { unsafe { String::from_utf16_lossy(text.as_wide()) } }
}

pub struct Service {
    pub command: String,
    pub description: String,
    pub state: SERVICE_STATUS_CURRENT_STATE,
}

/// A service with its settings, or `None` when there is none of that name.
pub fn find(name: &str) -> io::Result<Option<Service>> {
    let service = match service(name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS) {
        Err(error) if is_no_service(&error) => return Ok(None),
        service => service?,
    };
    // In units of a pointer, for the alignment of both structures.
    let (mut config, mut size) = (vec![0_u64; MOST / size_of::<u64>()], 0);
    let mut description = vec![0_u64; MOST / size_of::<u64>()];
    // SAFETY: each call gets the size of its buffer. A successful call fills it with its structure, whose texts are in
    // the same buffer.
    unsafe {
        let place = config.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        QueryServiceConfigW(service.0, Some(place), MOST as u32, &mut size).map_err(os_error)?;
        let bytes = std::slice::from_raw_parts_mut(description.as_mut_ptr().cast::<u8>(), MOST);
        QueryServiceConfig2W(service.0, SERVICE_CONFIG_DESCRIPTION, Some(bytes), &mut size)
            .map_err(os_error)?;
        Ok(Some(Service {
            command: copy(place.read().lpBinaryPathName),
            description: copy(description.as_ptr().cast::<SERVICE_DESCRIPTIONW>().read().lpDescription),
            state: state_of(&service)?,
        }))
    }
}

/// A service that starts with the computer and runs as an account.
pub struct Settings<'a> {
    pub name: &'a str,
    pub display: &'a str,
    pub description: &'a str,
    pub command: &'a str,
    pub account: &'a str,
    pub password: &'a str,
}

/// Create a service, or change the one of that name.
pub fn write(new: &Settings<'_>) -> io::Result<()> {
    let manager = manager()?;
    let (name, display, command) = (wide(new.name)?, wide(new.display)?, wide(new.command)?);
    let (account, password) = (wide(new.account)?, Zeroizing::new(wide(new.password)?));
    let none = PCWSTR::null();
    let service = match open(&manager, new.name, SERVICE_ALL_ACCESS) {
        // SAFETY: every text has its end mark, and a successful call gives a new handle.
        Err(error) if is_no_service(&error) => unsafe {
            CreateServiceW(
                manager.0,
                pcwstr(&name),
                pcwstr(&display),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                pcwstr(&command),
                none,
                None,
                none,
                pcwstr(&account),
                pcwstr(&password),
            )
        }
        .map(Handle)
        .map_err(os_error)?,
        service => {
            let service = service?;
            // SAFETY: every text has its end mark.
            unsafe {
                ChangeServiceConfigW(
                    service.0,
                    ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                    SERVICE_AUTO_START,
                    SERVICE_ERROR(SERVICE_NO_CHANGE),
                    pcwstr(&command),
                    none,
                    None,
                    none,
                    pcwstr(&account),
                    pcwstr(&password),
                    pcwstr(&display),
                )
            }
            .map_err(os_error)?;
            service
        }
    };
    let mut description = wide(new.description)?;
    set(
        &service,
        SERVICE_CONFIG_DESCRIPTION,
        &SERVICE_DESCRIPTIONW { lpDescription: PWSTR(description.as_mut_ptr()) },
    )?;
    let mut actions = [RESTART; 3];
    set(
        &service,
        SERVICE_CONFIG_FAILURE_ACTIONS,
        &SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: RESET_SECONDS,
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
            ..Default::default()
        },
    )
}

/// Set one more part of the settings. `value` is the structure of `level`, and what it points to is valid.
fn set<T>(service: &Handle, level: SERVICE_CONFIG, value: &T) -> io::Result<()> {
    // SAFETY: both callers above give the structure of the level, whose texts and actions live during the call.
    unsafe { ChangeServiceConfig2W(service.0, level, Some((&raw const *value).cast())) }.map_err(os_error)
}

/// Give the service the new password of its account.
pub fn set_password(name: &str, account: &str, password: &str) -> io::Result<()> {
    let service = service(name, SERVICE_CHANGE_CONFIG)?;
    let (account, password) = (wide(account)?, Zeroizing::new(wide(password)?));
    let none = PCWSTR::null();
    // SAFETY: both texts have their end marks.
    unsafe {
        ChangeServiceConfigW(
            service.0,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_START_TYPE(SERVICE_NO_CHANGE),
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            none,
            none,
            None,
            none,
            pcwstr(&account),
            pcwstr(&password),
            none,
        )
    }
    .map_err(os_error)
}

pub fn state(name: &str) -> io::Result<SERVICE_STATUS_CURRENT_STATE> {
    state_of(&service(name, SERVICE_QUERY_STATUS)?)
}

pub fn start(name: &str) -> io::Result<()> {
    let service = service(name, SERVICE_START)?;
    // SAFETY: the service gets no arguments.
    unsafe { StartServiceW(service.0, None) }.map_err(os_error)
}

/// Stop a service. Return false when it still runs after the time.
pub fn stop(name: &str, time: Duration) -> io::Result<bool> {
    let service = service(name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;
    stop_with(
        || state_of(&service),
        || {
            let mut status = SERVICE_STATUS::default();
            // SAFETY: the place is valid.
            unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) }.map_err(os_error)
        },
        time,
        CHECK,
    )
}

/// Ask for a stop until the service takes the request, and wait for its end.
fn stop_with(
    state: impl Fn() -> io::Result<SERVICE_STATUS_CURRENT_STATE>,
    ask: impl Fn() -> io::Result<()>,
    time: Duration,
    check: Duration,
) -> io::Result<bool> {
    let until = Instant::now() + time;
    let mut asked = false;
    loop {
        let state = state()?;
        if state == SERVICE_STOPPED {
            return Ok(true);
        }
        if !asked && state != SERVICE_STOP_PENDING {
            match ask() {
                Ok(()) => asked = true,
                Err(error) if is_code(&error, ERROR_SERVICE_NOT_ACTIVE) => return Ok(true),
                // A service that starts cannot take the request yet.
                Err(error) if is_code(&error, ERROR_SERVICE_CANNOT_ACCEPT_CTRL) => {}
                Err(error) => return Err(error),
            }
        }
        if Instant::now() > until {
            return Ok(false);
        }
        std::thread::sleep(check);
    }
}

pub fn delete(name: &str) -> io::Result<()> {
    let service = service(name, DELETE.0)?;
    // SAFETY: the handle is open.
    unsafe { DeleteService(service.0) }.map_err(os_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, WIN32_ERROR};
    use windows::Win32::System::Services::{SERVICE_RUNNING, SERVICE_START_PENDING};

    fn stopped(
        states: &[SERVICE_STATUS_CURRENT_STATE],
        answers: &[Option<WIN32_ERROR>],
        time: Duration,
    ) -> (io::Result<bool>, usize) {
        let (states, asked) = (RefCell::new(states.iter().copied()), Cell::new(0));
        let last = Cell::new(SERVICE_RUNNING);
        let result = stop_with(
            || {
                last.set(states.borrow_mut().next().unwrap_or(last.get()));
                Ok(last.get())
            },
            || {
                asked.set(asked.get() + 1);
                match answers.get(asked.get() - 1).copied().flatten() {
                    Some(code) => Err(io::Error::from_raw_os_error(code.0 as i32)),
                    None => Ok(()),
                }
            },
            time,
            Duration::ZERO,
        );
        (result, asked.get())
    }

    #[test]
    fn a_service_that_starts_is_asked_again_and_a_stopped_one_is_not() {
        let minute = Duration::from_secs(60);
        let busy = Some(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
        let states = [SERVICE_START_PENDING, SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_STOP_PENDING];
        let (result, asked) =
            stopped(&[&states[..], &[SERVICE_STOPPED]].concat(), &[busy, busy, None], minute);
        assert_eq!((result.unwrap(), asked), (true, 3));
        assert_eq!(stopped(&[SERVICE_STOPPED], &[], minute).1, 0);
        let (result, asked) = stopped(&[SERVICE_RUNNING], &[Some(ERROR_SERVICE_NOT_ACTIVE)], minute);
        assert_eq!((result.unwrap(), asked), (true, 1));
        assert!(stopped(&[SERVICE_RUNNING], &[Some(ERROR_ACCESS_DENIED)], minute).0.is_err());
        // It took the request, and it still runs after the time: one request, and no success.
        let (result, asked) = stopped(&[SERVICE_RUNNING; 3], &[], Duration::from_millis(20));
        assert_eq!((result.unwrap(), asked), (false, 1));
    }

    #[test]
    fn a_name_that_no_service_has_is_none() {
        // Only an administrator can open the manager with all rights.
        if let Ok(found) = find("akdbx-synthetic-none") {
            assert!(found.is_none());
        }
    }
}
