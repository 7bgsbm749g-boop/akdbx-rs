//! Run a short program with a time limit.

use std::ffi::OsString;
use std::io::{self, Read};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const CHECK: Duration = Duration::from_millis(10);

pub(crate) struct Finished {
    pub success: bool,
    pub stdout: Vec<u8>,
}

/// Run a program without input and return its output. At the time limit it is killed, and the error is `TimedOut`.
pub(crate) fn run(command: &mut Command, timeout: Duration) -> io::Result<Finished> {
    let until = Instant::now() + timeout;
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let result = finish(&mut child, until);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn finish(child: &mut Child, until: Instant) -> io::Result<Finished> {
    let mut pipe = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let (sender, receiver) = mpsc::channel();
    // A program that the child left behind can hold the pipe open, so the reader has a thread of its own.
    thread::Builder::new().spawn(move || {
        let mut output = Vec::new();
        let result = pipe.read_to_end(&mut output).map(|_| output);
        let _ = sender.send(result);
    })?;
    let left = until.saturating_duration_since(Instant::now());
    let stdout = receiver.recv_timeout(left).map_err(|_| io::ErrorKind::TimedOut)??;
    match wait_until(child, until)? {
        Some(success) => Ok(Finished { success, stdout }),
        None => Err(io::ErrorKind::TimedOut.into()),
    }
}

/// Wait for a child to end. `None` when it still runs at the given time.
pub(crate) fn wait_until(child: &mut Child, until: Instant) -> io::Result<Option<bool>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status.success()));
        }
        if Instant::now() >= until {
            return Ok(None);
        }
        thread::sleep(CHECK);
    }
}

/// This process's environment without the settings that could send adb to another server or device.
pub(crate) fn environment() -> Vec<(OsString, OsString)> {
    let redirects = |name: &OsString| {
        let name = name.to_string_lossy();
        // ADBHOST makes adb register a remote emulator under the serial of a local one.
        name.starts_with("ADB_") || name.starts_with("ANDROID_") || name == "ADBHOST"
    };
    std::env::vars_os().filter(|(name, _)| !redirects(name)).collect()
}
