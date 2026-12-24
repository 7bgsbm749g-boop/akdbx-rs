//! Other programs that a command runs.

use crate::android_route::process::wait_until;
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

/// The searched folders when the environment names none.
const DEFAULT_FOLDERS: &str = "/bin:/usr/bin";

/// This user may run the file.
#[cfg(unix)]
pub fn is_program(path: &Path) -> bool {
    use rustix::fs::{Access, access};
    path.is_file() && access(path, Access::EXEC_OK).is_ok()
}

#[cfg(not(unix))]
pub fn is_program(path: &Path) -> bool {
    path.is_file()
}

/// The status to end with after a program: its own, or the negative number of the signal that ended it.
pub fn status(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return -signal;
    }
    status.code().unwrap_or(1)
}

/// The program of this name in the searched folders.
pub fn find(name: &str) -> Option<PathBuf> {
    let folders = std::env::var_os("PATH").unwrap_or_else(|| DEFAULT_FOLDERS.into());
    if folders.is_empty() {
        return None;
    }
    let name = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(&folders).map(|folder| folder.join(&name)).find(|path| is_program(path))
}

/// Run a program without input, and take what it prints.
pub fn capture<S: AsRef<OsStr>>(program: &str, arguments: impl IntoIterator<Item = S>) -> io::Result<Output> {
    Command::new(program).args(arguments).stdin(Stdio::null()).output()
}

pub fn text(output: &[u8]) -> String {
    String::from_utf8_lossy(output).into_owned()
}

/// Run a program with this input. At the time limit it is killed, and the error is `TimedOut`.
pub fn exchange(command: &mut Command, input: Vec<u8>, timeout: Duration) -> io::Result<Output> {
    let until = Instant::now() + timeout;
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A program that ends without reading its input tells why in its own output.
        thread::Builder::new().spawn(move || drop(stdin.write_all(&input)))?;
    }
    let result = collect(&mut child, until);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn collect(child: &mut Child, until: Instant) -> io::Result<Output> {
    let stdout = read(child.stdout.take())?;
    let stderr = read(child.stderr.take())?;
    let receive = |receiver: Receiver<Vec<u8>>| {
        let left = until.saturating_duration_since(Instant::now());
        receiver.recv_timeout(left).map_err(|_| io::Error::from(io::ErrorKind::TimedOut))
    };
    let (stdout, stderr) = (receive(stdout)?, receive(stderr)?);
    wait_until(child, until)?.ok_or(io::ErrorKind::TimedOut)?;
    Ok(Output { status: child.wait()?, stdout, stderr })
}

/// Read a pipe on a thread of its own, because a program that the child left behind can hold it open.
fn read(pipe: Option<impl Read + Send + 'static>) -> io::Result<Receiver<Vec<u8>>> {
    let mut pipe = pipe.ok_or(io::ErrorKind::BrokenPipe)?;
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new().spawn(move || {
        let mut output = Vec::new();
        let _ = pipe.read_to_end(&mut output);
        let _ = sender.send(output);
    })?;
    Ok(receiver)
}
