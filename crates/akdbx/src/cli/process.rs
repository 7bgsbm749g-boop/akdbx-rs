//! Run another program with captured output and a time limit; never through a shell.

use crate::args::repr;
use crate::relay::os_error_text;
use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const CHECK: Duration = Duration::from_millis(10);

/// The end of a program that ran.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Finished {
    /// The exit status, or the negative number of the signal that ended it.
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Finished {
    /// The end of the error text, or of the output without one.
    pub fn message(&self) -> &str {
        let text = if self.stderr.is_empty() { &self.stdout } else { &self.stderr };
        last(crate::text::strip(text), 300)
    }
}

/// The last characters of a text.
pub fn last(text: &str, count: usize) -> &str {
    let start = text.char_indices().rev().nth(count.saturating_sub(1)).map_or(0, |(place, _)| place);
    &text[start..]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub timeout: Duration,
    /// The umask of the program, where the system has one.
    pub umask: Option<u32>,
}

impl Limits {
    pub const fn seconds(seconds: u64) -> Limits {
        Limits { timeout: Duration::from_secs(seconds), umask: None }
    }
}

/// Why a program did not run to its end.
#[derive(Debug)]
pub enum RunError {
    Start { program: String, error: io::Error },
    TimedOut { argv: Vec<String>, seconds: u64 },
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunError::Start { program, error } => write!(f, "{}: {}", os_error_text(error), repr(program)),
            RunError::TimedOut { argv, seconds } => {
                let words: Vec<_> = argv.iter().map(|word| repr(word)).collect();
                write!(f, "Command '[{}]' timed out after {seconds} seconds", words.join(", "))
            }
        }
    }
}

/// How this program starts another one. Tests give a scripted one.
pub type Runner<'a> = dyn Fn(&[String], Limits) -> Result<Finished, RunError> + 'a;

pub fn run(argv: &[String], limits: Limits) -> Result<Finished, RunError> {
    let program = argv.first().cloned().unwrap_or_default();
    let mut command = Command::new(&program);
    command.args(argv.iter().skip(1)).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    if let Some(umask) = limits.umask {
        use std::os::unix::process::CommandExt;
        let mask = rustix::fs::Mode::from_raw_mode(umask as _);
        // SAFETY: umask is async-signal-safe and touches no memory of the parent.
        unsafe {
            command.pre_exec(move || {
                rustix::process::umask(mask);
                Ok(())
            });
        }
    }
    let failed = |error| RunError::Start { program: program.clone(), error };
    let until = Instant::now() + limits.timeout;
    let mut child = command.spawn().map_err(failed)?;
    let result = finish(&mut child, until);
    if !matches!(result, Ok(Some(_))) {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
        .map_err(failed)?
        .ok_or_else(|| RunError::TimedOut { argv: argv.to_owned(), seconds: limits.timeout.as_secs() })
}

/// Read a pipe in a thread of its own: a program that the child left behind can hold it open.
fn reader(mut pipe: impl Read + Send + 'static) -> io::Result<mpsc::Receiver<String>> {
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new().spawn(move || {
        let mut output = Vec::new();
        // What came before a read error still counts.
        let _ = pipe.read_to_end(&mut output);
        let text = String::from_utf8_lossy(&output).replace("\r\n", "\n").replace('\r', "\n");
        let _ = sender.send(text);
    })?;
    Ok(receiver)
}

/// `None` when the program still runs at the given time.
fn finish(child: &mut Child, until: Instant) -> io::Result<Option<Finished>> {
    let missing = || io::Error::from(io::ErrorKind::BrokenPipe);
    let stdout = reader(child.stdout.take().ok_or_else(missing)?)?;
    let stderr = reader(child.stderr.take().ok_or_else(missing)?)?;
    let text = |receiver: mpsc::Receiver<String>| {
        receiver.recv_timeout(until.saturating_duration_since(Instant::now())).ok()
    };
    let (Some(stdout), Some(stderr)) = (text(stdout), text(stderr)) else { return Ok(None) };
    loop {
        if let Some(status) = child.try_wait()? {
            #[cfg(unix)]
            let signal = std::os::unix::process::ExitStatusExt::signal(&status);
            #[cfg(not(unix))]
            let signal: Option<i32> = None;
            let status = status.code().or(signal.map(|signal| -signal)).unwrap_or(-1);
            return Ok(Some(Finished { status, stdout, stderr }));
        }
        if Instant::now() >= until {
            return Ok(None);
        }
        thread::sleep(CHECK);
    }
}

/// Run this at the first Ctrl-C, instead of the end of the process.
pub fn on_interrupt(action: impl FnOnce() + Send + 'static) {
    #[cfg(unix)]
    if let Ok(mut signals) = signal_hook::iterator::Signals::new([signal_hook::consts::SIGINT]) {
        thread::spawn(move || {
            if signals.forever().next().is_some() {
                action();
            }
        });
    }
    #[cfg(windows)]
    if let Ok(event) = crate::windows::console::interrupt() {
        thread::spawn(move || {
            while !event.wait(Duration::MAX) {}
            action();
        });
    }
}

/// Where a program is on the search path of this process.
pub fn which(name: &str) -> Option<PathBuf> {
    which_in(name, &std::env::var_os("PATH")?)
}

pub fn which_in(name: &str, path: &std::ffi::OsStr) -> Option<PathBuf> {
    if name.contains('/') || cfg!(windows) && name.contains('\\') {
        return Some(PathBuf::from(name)).filter(|path| is_program(path));
    }
    let named = |folder: PathBuf| {
        if cfg!(windows) && Path::new(name).extension().is_none() {
            folder.join(format!("{name}.exe"))
        } else {
            folder.join(name)
        }
    };
    std::env::split_paths(path)
        .filter(|folder| !folder.as_os_str().is_empty())
        .map(named)
        .find(|path| is_program(path))
}

fn is_program(path: &Path) -> bool {
    #[cfg(unix)]
    let allowed = rustix::fs::access(path, rustix::fs::Access::EXEC_OK).is_ok();
    #[cfg(not(unix))]
    let allowed = true;
    allowed && path.is_file()
}

/// The path of this program as its caller named it, so that a link to it that an update moves stays in use. When the
/// caller's name leads to another file, the path of the running file counts.
pub fn own_program() -> io::Result<PathBuf> {
    let running = std::env::current_exe()?;
    let named = std::env::args_os().next().and_then(|name| {
        let path = Path::new(&name);
        if path.components().count() > 1 {
            std::path::absolute(path).ok()
        } else {
            which(name.to_str()?).filter(|path| path.is_absolute())
        }
    });
    let same = |path: &PathBuf| path.canonicalize().ok() == running.canonicalize().ok();
    Ok(named.filter(same).unwrap_or(running))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str, limits: Limits) -> Result<Finished, RunError> {
        run(&["/bin/sh".into(), "-c".into(), script.into()], limits)
    }

    #[test]
    fn a_program_ends_with_its_output_status_and_umask() {
        let limits = Limits { umask: Some(0o077), ..Limits::seconds(20) };
        let result = sh("printf 'a\\r\\nb\\377'; echo bad >&2; umask; exit 3", limits).unwrap();
        assert_eq!((result.status, result.stdout.as_str()), (3, "a\nb\u{fffd}0077\n"));
        assert_eq!(result.message(), "bad");
        assert_eq!(sh("kill -9 $$", Limits::seconds(20)).unwrap().status, -9);
    }

    #[test]
    fn a_missing_or_slow_program_is_named() {
        let error = run(&["/no/such".into()], Limits::seconds(5)).unwrap_err();
        assert_eq!(error.to_string(), "[Errno 2] No such file or directory: '/no/such'");
        let error = sh("sleep 30", Limits::seconds(1)).unwrap_err().to_string();
        assert_eq!(error, "Command '['/bin/sh', '-c', 'sleep 30']' timed out after 1 seconds");
    }

    #[test]
    fn the_end_of_a_text_is_whole_characters() {
        assert_eq!((last("a\u{e9}b", 2), last("ab", 5), last("", 3)), ("\u{e9}b", "ab", ""));
    }
}
