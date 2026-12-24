//! Run a program as another account of this computer, and capture its output.

use super::files::create_private_folder;
use super::handle::{os_error, own, pcwstr, raw, wait_any, wide};
use crate::random;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;
use windows::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows::Win32::System::Threading::{
    CREATE_NEW_CONSOLE, CREATE_UNICODE_ENVIRONMENT, CreateProcessWithLogonW, GetExitCodeProcess,
    LOGON_WITH_PROFILE, PROCESS_INFORMATION, STARTF_USESHOWWINDOW, STARTF_USESTDHANDLES, STARTUPINFOW,
    TerminateProcess,
};
use windows::core::{PCWSTR, PWSTR};
use zeroize::Zeroizing;

const OUTPUT_LIMIT: u64 = 1 << 20;
const WAIT_FOR_END: Duration = Duration::from_secs(10);

/// The end of a program.
#[derive(Debug)]
pub struct Ended {
    pub status: u32,
    pub stdout: String,
    pub stderr: String,
}

/// A folder of this user for one run.
struct Folder(PathBuf);

impl Folder {
    fn new() -> io::Result<Folder> {
        let path = std::env::temp_dir().join(format!("akdbx-isolate-run-{}", random::hex(8)));
        create_private_folder(&path)?;
        Ok(Folder(path))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Open a file whose handle the new process gets.
fn inherited(path: &Path, write: bool) -> io::Result<File> {
    let file = OpenOptions::new().read(!write).write(write).create_new(write).open(path)?;
    // SAFETY: the handle is open.
    unsafe { SetHandleInformation(raw(&file), HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) }
        .map_err(os_error)?;
    Ok(file)
}

fn output(path: &Path) -> io::Result<String> {
    let mut data = Vec::new();
    File::open(path)?.take(OUTPUT_LIMIT).read_to_end(&mut data)?;
    Ok(String::from_utf8_lossy(&data).into_owned())
}

/// Run a command line as a local account with its profile, without a window. `None`: it ran too long and was ended.
///
/// The output goes to files that this process opened, so the account needs no access to them.
pub fn run(account: &str, password: &str, command: &str, time: Duration) -> io::Result<Option<Ended>> {
    let folder = Folder::new()?;
    let (out, err) = (folder.0.join("out"), folder.0.join("err"));
    let files = [inherited(Path::new("NUL"), false)?, inherited(&out, true)?, inherited(&err, true)?];
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES,
        hStdInput: raw(&files[0]),
        hStdOutput: raw(&files[1]),
        hStdError: raw(&files[2]),
        ..Default::default()
    };
    let (account, domain) = (wide(account)?, wide(".")?);
    let (password, mut command) = (Zeroizing::new(wide(password)?), wide(command)?);
    let system = wide(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))?;
    let mut made = PROCESS_INFORMATION::default();
    // SAFETY: every text has its end mark, the command line is this call's own, and the handles are open. A successful
    // call gives two new handles.
    let process = unsafe {
        CreateProcessWithLogonW(
            pcwstr(&account),
            pcwstr(&domain),
            pcwstr(&password),
            LOGON_WITH_PROFILE,
            PCWSTR::null(),
            Some(PWSTR(command.as_mut_ptr())),
            CREATE_NEW_CONSOLE | CREATE_UNICODE_ENVIRONMENT,
            None,
            pcwstr(&system),
            &startup,
            &mut made,
        )
        .map_err(os_error)?;
        drop(own(made.hThread));
        own(made.hProcess)
    };
    drop(files);
    if wait_any(&[raw(&process)], Some(time))?.is_none() {
        // SAFETY: the handle is open.
        let _ = unsafe { TerminateProcess(raw(&process), 1) };
        let _ = wait_any(&[raw(&process)], Some(WAIT_FOR_END));
        return Ok(None);
    }
    let mut status = 0;
    // SAFETY: the handle is open, and the place is valid.
    unsafe { GetExitCodeProcess(raw(&process), &mut status) }.map_err(os_error)?;
    Ok(Some(Ended { status, stdout: output(&out)?, stderr: output(&err)? }))
}
