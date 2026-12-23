//! Windows cannot replace a process: the program runs as a child that shares the standard handles and ends with
//! this process.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::process::{Child, Command};

const EXTENDED_LIMITS: i32 = 9;
const SILENT_BREAKAWAY_OK: u32 = 0x1000;
const KILL_ON_JOB_CLOSE: u32 = 0x2000;

/// `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`.
#[repr(C)]
#[derive(Default)]
struct Limits {
    process_user_time: i64,
    job_user_time: i64,
    flags: u32,
    minimum_working_set: usize,
    maximum_working_set: usize,
    active_processes: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
    io_counters: [u64; 6],
    process_memory: usize,
    job_memory: usize,
    peak_process_memory: usize,
    peak_job_memory: usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> RawHandle;
    fn SetInformationJobObject(job: RawHandle, class: i32, information: *const c_void, size: u32) -> i32;
    fn AssignProcessToJobObject(job: RawHandle, process: RawHandle) -> i32;
    fn SetConsoleCtrlHandler(handler: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
}

/// Ctrl+C and Ctrl+Break go to both processes. Only the program decides what they do; this process reports its status.
unsafe extern "system" fn leave_to_program(event: u32) -> i32 {
    i32::from(event <= 1)
}

pub fn start(command: &mut Command) -> io::Result<i32> {
    // SAFETY: the handler is a function without state, valid as long as the process.
    unsafe { SetConsoleCtrlHandler(Some(leave_to_program), 1) };
    let mut child = command.spawn()?;
    let job = end_with_this_process(&child);
    let _job = match job {
        Ok(job) => job,
        Err(error) => {
            let _ = child.kill();
            return Err(error);
        }
    };
    Ok(child.wait()?.code().unwrap_or(1))
}

/// Windows closes the job when this process ends in any way, and ends the program with it. What the program itself
/// starts is not in the job.
fn end_with_this_process(child: &Child) -> io::Result<OwnedHandle> {
    let done = |result: i32| if result == 0 { Err(io::Error::last_os_error()) } else { Ok(()) };
    // SAFETY: no attributes and no name; the handle belongs to this function when it is not null.
    let job = unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        OwnedHandle::from_raw_handle(job)
    };
    let limits = Limits { flags: SILENT_BREAKAWAY_OK | KILL_ON_JOB_CLOSE, ..Limits::default() };
    // SAFETY: both handles are open, and the pointer and size describe `limits`.
    unsafe {
        done(SetInformationJobObject(
            job.as_raw_handle(),
            EXTENDED_LIMITS,
            (&raw const limits).cast(),
            size_of::<Limits>() as u32,
        ))?;
        done(AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()))?;
    }
    Ok(job)
}
