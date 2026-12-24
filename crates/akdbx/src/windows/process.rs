//! Which user, logon session and integrity level a process has, and the protection of this process.

use super::handle::{copy_from, denied, is_code, os_error, own, raw, wait_any};
use super::names::is_account_sid;
use super::rules::{
    PROCESS_ALL_ACCESS, PROCESS_BROKER_PEER, PROCESS_DUP_HANDLE, THREAD_ALL_ACCESS, THREAD_BROKER_PEER,
    guard_sddl, lent_sddl,
};
use super::security::{Descriptor, object_list, sid_text};
use std::ffi::{OsString, c_void};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::OwnedHandle;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;
use windows::Win32::Foundation::{ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, FILETIME, HANDLE};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_INFORMATION_CLASS,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenIntegrityLevel, TokenSessionId,
    TokenUser,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, GetCurrentThreadId, GetProcessIdOfThread,
    GetProcessMitigationPolicy, GetProcessTimes, OpenProcess, OpenProcessToken, OpenThread,
    PROCESS_ACCESS_RIGHTS, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    ProcessExtensionPointDisablePolicy, QueryFullProcessImageNameW, SetProcessMitigationPolicy,
    THREAD_ACCESS_RIGHTS, THREAD_QUERY_LIMITED_INFORMATION, TerminateProcess,
};
use windows::core::PWSTR;

const WRITE_DAC: u32 = 0x0004_0000;
/// The end code of a broker that could not protect a new thread.
const UNPROTECTED: u32 = 70;

/// The account and logon session of a process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub sid: String,
    pub session: u32,
}

/// A part of a process token that is one 32-bit number. Windows refuses a buffer of another size for some of them.
fn token_number(token: &OwnedHandle, kind: TOKEN_INFORMATION_CLASS) -> io::Result<u32> {
    let (mut number, mut size) = (0_u32, 0);
    let place = Some((&raw mut number).cast::<c_void>());
    // SAFETY: `place` has room for the number, whose size the call gets.
    unsafe { GetTokenInformation(raw(token), kind, place, size_of::<u32>() as u32, &mut size) }
        .map_err(os_error)?;
    Ok(number)
}

/// Part of a process token, in memory with the alignment of a pointer.
fn token_information(token: &OwnedHandle, kind: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
    let mut size = 0;
    // SAFETY: the first call only asks for the size.
    let _ = unsafe { GetTokenInformation(raw(token), kind, None, 0, &mut size) };
    let mut data = vec![0_u64; (size as usize).div_ceil(size_of::<u64>()).max(1)];
    let room = size;
    // SAFETY: `data` is a buffer of at least `room` bytes.
    unsafe { GetTokenInformation(raw(token), kind, Some(data.as_mut_ptr().cast()), room, &mut size) }
        .map_err(os_error)?;
    Ok(data)
}

fn token(process: HANDLE) -> io::Result<OwnedHandle> {
    let mut token = HANDLE::default();
    // SAFETY: `token` is a valid place, and a successful call gives the handle away.
    unsafe {
        OpenProcessToken(process, TOKEN_QUERY, &mut token).map_err(os_error)?;
        Ok(own(token))
    }
}

fn identity(process: HANDLE) -> io::Result<Identity> {
    let token = token(process)?;
    let user = token_information(&token, TokenUser)?;
    let session = token_number(&token, TokenSessionId)?;
    // SAFETY: a successful call filled the buffer with this structure; the SID is in the same buffer.
    unsafe {
        let user = user.as_ptr().cast::<TOKEN_USER>().read();
        Ok(Identity { sid: sid_text(user.User.Sid)?, session })
    }
}

/// The identity of this process, which never changes.
pub fn own_identity() -> io::Result<&'static Identity> {
    static OWN: OnceLock<Identity> = OnceLock::new();
    if let Some(own) = OWN.get() {
        return Ok(own);
    }
    // SAFETY: the pseudo handle of this process is always valid.
    let own = identity(unsafe { GetCurrentProcess() })?;
    Ok(OWN.get_or_init(|| own))
}

/// Whether this process has the full rights of an administrator.
pub fn is_elevated() -> io::Result<bool> {
    // SAFETY: the pseudo handle of this process is always valid.
    let token = token(unsafe { GetCurrentProcess() })?;
    Ok(token_number(&token, TokenElevation)? != 0)
}

fn open_process(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> io::Result<OwnedHandle> {
    // SAFETY: a successful call gives a new handle.
    unsafe { OpenProcess(access, false, pid).map(|handle| own(handle)).map_err(os_error) }
}

/// Another process. Its number belongs to it while this value lives.
#[derive(Debug)]
pub struct Process {
    handle: OwnedHandle,
    pub identity: Identity,
    /// When it started, in units of 100 ns. With the number of the process this names it for good.
    pub created: u64,
}

impl Process {
    pub fn open(pid: u32) -> io::Result<Process> {
        let handle = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE)?;
        let identity = identity(raw(&handle))?;
        let mut times = [FILETIME::default(); 4];
        let [created, ended, kernel, user] = &mut times;
        // SAFETY: four valid places.
        unsafe { GetProcessTimes(raw(&handle), created, ended, kernel, user) }.map_err(os_error)?;
        Ok(Process { handle, identity, created: ticks(*created) })
    }

    /// Open a process of this user in this logon session.
    pub fn verify(pid: u32) -> io::Result<Process> {
        let process = Process::open(pid)?;
        if process.identity != *own_identity()? {
            return Err(denied("Windows peer must have the same user and desktop session"));
        }
        Ok(process)
    }

    pub fn is_running(&self) -> bool {
        matches!(wait_any(&[raw(&self.handle)], Some(Duration::ZERO)), Ok(None))
    }

    /// The program file of the process.
    pub fn program(&self) -> io::Result<PathBuf> {
        let mut path = vec![0; 32768];
        let mut size = path.len() as u32;
        // SAFETY: the call gets the size of the buffer with it.
        unsafe {
            QueryFullProcessImageNameW(
                raw(&self.handle),
                PROCESS_NAME_WIN32,
                PWSTR(path.as_mut_ptr()),
                &mut size,
            )
        }
        .map_err(os_error)?;
        Ok(OsString::from_wide(path.get(..size as usize).unwrap_or_default()).into())
    }

    /// Whether the process has a higher integrity level than this one.
    pub fn has_more_rights(&self) -> io::Result<bool> {
        // SAFETY: the pseudo handle of this process is always valid.
        Ok(integrity(raw(&self.handle))? > integrity(unsafe { GetCurrentProcess() })?)
    }

    pub fn require_same_integrity(&self) -> io::Result<()> {
        // SAFETY: the pseudo handle of this process is always valid.
        if integrity(raw(&self.handle))? != integrity(unsafe { GetCurrentProcess() })? {
            return Err(denied("Windows peer must have the same integrity level"));
        }
        Ok(())
    }
}

pub(super) fn ticks(time: FILETIME) -> u64 {
    u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime)
}

fn integrity(process: HANDLE) -> io::Result<u32> {
    let label = token_information(&token(process)?, TokenIntegrityLevel)?;
    // SAFETY: a successful call filled the buffer with this structure and its SID. The level is the last part.
    unsafe {
        let sid = label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>().read().Label.Sid;
        let count = GetSidSubAuthorityCount(sid).read();
        if count == 0 {
            return Err(denied("the integrity level is missing"));
        }
        Ok(GetSidSubAuthority(sid, u32::from(count) - 1).read())
    }
}

/// Load no global window hook, AppInit or old input method library into this process. There is no way back.
///
/// Without this, a global window hook of a program of this user loads its library into every process with a window
/// thread. A hook on one thread still loads, so the broker itself receives no window messages.
fn disable_extension_points() -> io::Result<()> {
    let policy = 1_u32;
    let mut check = 0_u32;
    // SAFETY: this policy is one 32-bit word of flags.
    unsafe {
        SetProcessMitigationPolicy(
            ProcessExtensionPointDisablePolicy,
            (&raw const policy).cast(),
            size_of::<u32>(),
        )
        .map_err(os_error)?;
        GetProcessMitigationPolicy(
            GetCurrentProcess(),
            ProcessExtensionPointDisablePolicy,
            (&raw mut check).cast(),
            size_of::<u32>(),
        )
        .map_err(os_error)?;
    }
    if check & 1 == 1 { Ok(()) } else { Err(io::Error::other("Windows extension points are still enabled")) }
}

/// The threads of this process.
fn own_threads() -> io::Result<Vec<u32>> {
    // SAFETY: a successful call gives a new handle.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0).map(|handle| own(handle)) }
        .map_err(os_error)?;
    let mut entry = THREADENTRY32 { dwSize: size_of::<THREADENTRY32>() as u32, ..Default::default() };
    let mut found = Vec::new();
    // SAFETY: the entry is a valid place and has its size.
    let mut more = unsafe { Thread32First(raw(&snapshot), &mut entry) };
    // SAFETY: this call has no conditions.
    let own = unsafe { GetCurrentProcessId() };
    while more.is_ok() {
        if entry.th32OwnerProcessID == own {
            found.push(entry.th32ThreadID);
        }
        // SAFETY: as for the first entry.
        more = unsafe { Thread32Next(raw(&snapshot), &mut entry) };
    }
    // A list that ends early is an error.
    match more.map_err(os_error) {
        Err(error) if !is_code(&error, ERROR_NO_MORE_FILES) => Err(error),
        _ => Ok(found),
    }
}

/// The access list of each thread of a protected broker. While it is empty, new threads keep the usual list.
static THREAD_GUARD: OnceLock<Descriptor> = OnceLock::new();

const THREAD_ATTACH: u32 = 2;

/// Runs at the start of each new thread, before the thread's own code. An open thread would let a program of this
/// user change what it runs, so the broker ends when a thread cannot be protected.
unsafe extern "system" fn at_thread_start(_module: *mut c_void, reason: u32, _reserved: *mut c_void) {
    let Some(guard) = THREAD_GUARD.get().filter(|_| reason == THREAD_ATTACH) else { return };
    // SAFETY: the pseudo handles of this thread and process are always valid. Nothing here allocates memory or uses
    // thread-local values, which are not ready yet.
    unsafe {
        if guard.guard(GetCurrentThread()).is_err() {
            let _ = TerminateProcess(GetCurrentProcess(), UNPROTECTED);
        }
    }
}

/// The program loader calls every function in this section for each new thread.
#[used]
#[unsafe(link_section = ".CRT$XLM")]
static AT_THREAD_START: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) = at_thread_start;

/// Keep other programs of this user out of the memory and threads of this process.
///
/// By default a program of the same user and integrity level can open the broker to read its memory, or open a thread
/// and change what it runs. This sets the list of the process and of each thread that runs now; each later thread
/// gets the list at its start.
pub fn protect() -> io::Result<()> {
    disable_extension_points()?;
    let sid = &own_identity()?.sid;
    let process = Descriptor::parse(&guard_sddl(sid, PROCESS_ALL_ACCESS, PROCESS_BROKER_PEER))?;
    let thread = Descriptor::parse(&guard_sddl(sid, THREAD_ALL_ACCESS, THREAD_BROKER_PEER))?;
    let thread = THREAD_GUARD.get_or_init(|| thread);
    // The read keeps the entry of the section in the program.
    // SAFETY: a static value is always valid.
    std::hint::black_box(unsafe { (&raw const AT_THREAD_START).read_volatile() });
    // SAFETY: the pseudo handle of this process is always valid.
    process.guard(unsafe { GetCurrentProcess() })?;
    let threads = own_threads()?;
    // SAFETY: these calls have no conditions.
    let (own_process, own_thread) = unsafe { (GetCurrentProcessId(), GetCurrentThreadId()) };
    if !threads.contains(&own_thread) {
        return Err(io::Error::other("the thread list is incomplete"));
    }
    for id in threads {
        let access = THREAD_ACCESS_RIGHTS(WRITE_DAC) | THREAD_QUERY_LIMITED_INFORMATION;
        // SAFETY: a successful call gives a new handle.
        let opened = unsafe { OpenThread(access, false, id).map(|handle| own(handle)) }.map_err(os_error);
        let handle = match opened {
            Err(error) if is_code(&error, ERROR_INVALID_PARAMETER) => continue, // The thread ended.
            result => result?,
        };
        // Another process can get the number of a thread that ended.
        // SAFETY: the handle is open.
        match unsafe { GetProcessIdOfThread(raw(&handle)) } {
            0 => return Err(io::Error::last_os_error()),
            owner if owner == own_process => thread.guard(raw(&handle))?,
            _ => {}
        }
    }
    Ok(())
}

/// The broker account may copy the handles of this process until this value is dropped.
///
/// A broker in its own account copies the browser connection that the command line opened and checked: Windows
/// passes a socket only to a process that the sender may open, and this user may not open the broker. Until the end
/// that account can act as this process; it already holds the vault.
pub struct LentHandles(Descriptor);

pub fn lend_handles(sid: &str) -> io::Result<LentHandles> {
    if !is_account_sid(sid) {
        return Err(denied("the broker account of the trust file is not an account SID"));
    }
    // SAFETY: the pseudo handle of this process is always valid.
    let process = unsafe { GetCurrentProcess() };
    let before = object_list(process)?;
    let lent = lent_sddl(&before.list_text()?, sid)
        .ok_or_else(|| denied("this process has no access list to add the broker account to"))?;
    Descriptor::parse(&lent)?.set_list(process)?;
    Ok(LentHandles(before))
}

impl Drop for LentHandles {
    fn drop(&mut self) {
        // SAFETY: the pseudo handle of this process is always valid.
        let _ = self.0.set_list(unsafe { GetCurrentProcess() });
    }
}

/// Copy the handle `value` of a process that lent its handles.
pub(super) fn copy_lent(pid: u32, value: u32) -> io::Result<OwnedHandle> {
    copy_from(&open_process(pid, PROCESS_ACCESS_RIGHTS(PROCESS_DUP_HANDLE))?, value as usize)
}

/// Seconds since the start of the computer. Every process reads the same value.
pub fn uptime() -> f64 {
    static FREQUENCY: OnceLock<f64> = OnceLock::new();
    let read = |call: unsafe fn(*mut i64) -> windows::core::Result<()>| {
        let mut value = 0;
        // SAFETY: `value` is a valid place. The calls cannot fail on a supported system.
        let _ = unsafe { call(&mut value) };
        value as f64
    };
    read(QueryPerformanceCounter) / FREQUENCY.get_or_init(|| read(QueryPerformanceFrequency).max(1.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_has_an_account_and_known_rights() {
        let own = own_identity().unwrap();
        assert!(own.sid.starts_with("S-1-5-"), "{own:?}");
        is_elevated().unwrap();
        // SAFETY: the pseudo handle of this process is always valid.
        let process = unsafe { GetCurrentProcess() };
        assert_eq!(identity(process).unwrap(), *own);
        assert!(integrity(process).unwrap() > 0);
    }
}
