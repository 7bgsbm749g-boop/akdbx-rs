//! `akdbx isolate`: run a desktop user's broker in its own system account.
//!
//! Programs of the desktop user can stop a broker that runs as that user, change the files that start it, and start a
//! fake broker with a fake unlock page. This command moves the broker into a system account that those programs cannot
//! reach. `--undo` gives the broker back to the user. Linux and macOS are in [`unix`]; Windows is in [`windows`], whose
//! decisions make no system call and therefore build and run on every system.
//!
//! This part has what the systems share: failures, the saved values, the routes of pins, the release wheel and the
//! answer of the command.

pub mod account;
#[cfg(unix)]
mod unix;
pub mod wheel;
pub mod windows;

use super::output::Step;
use super::process::{Finished, RunError};
use crate::args::{Matches, repr};
use crate::json::{self, Object, Value, json};
use crate::random;
use crate::relay::{os_error_name, os_error_text};
use crate::text::strip;
use std::ffi::OsStr;
use std::io;
#[cfg(unix)]
pub use unix::{Paths, Rights, System, ThisComputer, run_with, system};

const RECORD_VERSION: u64 = 1;
const PLACE_KEEP: &str = "keep";
const PLACE_MOVE: &str = "move";

/// Why a step did not work.
#[derive(Debug)]
pub enum Fault {
    /// A reason to stop before (or between) changes. The message says what to do.
    Refused(String),
    /// A failure of the system, with the path that it is about.
    Io { error: io::Error, path: Option<String> },
    /// Another failure, with its stable name.
    Other { name: &'static str, text: String },
}

type Result<T> = std::result::Result<T, Fault>;

impl Fault {
    const MISSING: &str = "FileNotFoundError";

    fn at(error: io::Error, path: impl AsRef<OsStr>) -> Fault {
        Fault::Io { error, path: Some(path.as_ref().to_string_lossy().into_owned()) }
    }

    fn other(name: &'static str, text: impl Into<String>) -> Fault {
        Fault::Other { name, text: text.into() }
    }

    fn is_missing(&self) -> bool {
        match self {
            Fault::Io { error, .. } => error.kind() == io::ErrorKind::NotFound,
            Fault::Other { name, .. } => *name == Fault::MISSING,
            Fault::Refused(_) => false,
        }
    }

    fn is_refusal(&self) -> bool {
        matches!(self, Fault::Refused(_))
    }

    fn text(&self) -> String {
        match self {
            Fault::Refused(text) | Fault::Other { text, .. } => text.clone(),
            Fault::Io { error, path: Some(path) } => format!("{}: {}", os_error_text(error), repr(path)),
            Fault::Io { error, path: None } => os_error_text(error),
        }
    }

    /// The text with the name of the failure; a refusal is complete without one.
    fn named(&self) -> String {
        let name = match self {
            Fault::Refused(text) => return text.clone(),
            // An access list that the file system or this program cannot keep.
            Fault::Io { error, .. } if cfg!(unix) && error.raw_os_error().is_none() => "AclError",
            Fault::Io { error, .. } => os_error_name(error),
            Fault::Other { name, .. } => name,
        };
        format!("{name}: {}", self.text())
    }
}

impl From<io::Error> for Fault {
    fn from(error: io::Error) -> Fault {
        Fault::Io { error, path: None }
    }
}

#[cfg(unix)]
impl From<rustix::io::Errno> for Fault {
    fn from(error: rustix::io::Errno) -> Fault {
        io::Error::from(error).into()
    }
}

impl From<RunError> for Fault {
    fn from(error: RunError) -> Fault {
        match error {
            RunError::Start { program, error } => Fault::at(error, program),
            RunError::TimedOut { .. } => Fault::other("TimeoutExpired", error.to_string()),
        }
    }
}

fn refused<T>(message: impl Into<String>) -> Result<T> {
    Err(Fault::Refused(message.into()))
}

// ----- saved values

/// Whether a saved value counts as given.
fn is_given(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => false,
        Value::Bool(true) => true,
        Value::Number(number) => number.as_f64() != Some(0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(items) => !items.is_empty(),
    }
}

fn is_yes(object: &Object, key: &str) -> bool {
    object.get(key).is_some_and(is_given)
}

/// A saved text that is not empty.
fn text<'a>(object: &'a Object, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str).filter(|text| !text.is_empty())
}

fn list<'a>(object: &'a Object, key: &str) -> &'a [Value] {
    object.get(key).and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default()
}

fn indented(value: &Value) -> String {
    json::indented(value, 2) + "\n"
}

/// The JSON object that a command printed, or an empty one.
fn parsed(text: &str) -> Object {
    serde_json::from_str(text).unwrap_or_default()
}

/// The version that a program named with `--version`: the output is the version alone.
fn named_version(result: &Finished) -> Option<&str> {
    Some(strip(&result.stdout)).filter(|version| result.status == 0 && !version.is_empty())
}

/// Whether an akdbx version is another one or newer. An unknown version counts as this akdbx.
fn at_least(version: &str, wanted: [u64; 3]) -> bool {
    let mut parts = version.splitn(3, '.');
    let mut number = || {
        let part = parts.next()?;
        part[..part.bytes().take_while(u8::is_ascii_digit).count()].parse::<u64>().ok()
    };
    let found = [number(), number(), number()];
    let is_plain = version.split('.').take(2).all(|part| part.bytes().all(|c| c.is_ascii_digit()));
    match found {
        [Some(major), Some(minor), Some(patch)] if is_plain => [major, minor, patch] >= wanted,
        _ => true,
    }
}

/// A time and a random part for a new name that no earlier run used.
fn stamp() -> String {
    format!("{}-{}", chrono::Utc::now().format("%Y%m%dT%H%M%SZ"), random::hex(3))
}

/// `NAME.before-akdbx-undo-STAMP.kdbx` for a vault that is kept aside. A long name is cut to fit 255 bytes.
fn aside_name(vault_name: &str, stamp: &str) -> String {
    let dot = vault_name.rfind('.').filter(|dot| *dot > 0 && dot + 1 < vault_name.len());
    let (stem, suffix) = vault_name.split_at(dot.unwrap_or(vault_name.len()));
    let tail = format!(".before-akdbx-undo-{stamp}{suffix}");
    // Cut at a whole character.
    let end = stem.floor_char_boundary(255_usize.saturating_sub(tail.len()));
    format!("{}{tail}", &stem[..end])
}

// ----- the routes of pins

/// The CDP profile and the default route of the broker account, and whether an option chose the profile.
struct Routes<P> {
    profile: Option<P>,
    default: &'static str,
    from_flag: bool,
}

/// Choose the routes of the broker account.
///
/// The profile, in order: `--cdp-profile DIR` or `--no-cdp-profile` (`option`); else the choice of an earlier run that
/// one of them made (a later run without the option keeps it); else the setup answers; else the last run's (`last`).
/// The user's command line connects to the Chrome of the profile and passes that connection to the broker, which never
/// opens the profile itself. The default route: the extension without a profile, and also when setup paired the
/// extension; without setup answers to use (none, or a file that is not used), the last run's for the same profile.
fn choose_routes<P: PartialEq>(
    option: Option<Option<P>>,
    last: Option<P>,
    saved: &Object,
    prior: &Object,
    absolute: impl Fn(&str) -> Result<P>,
) -> Result<Routes<P>> {
    let from_flag = option.is_some() || prior.get("cdp_from_flag") == Some(&Value::Bool(true));
    let answers = saved.contains_key("cdp_profile") || saved.contains_key("browsers");
    let route = prior.get("default_route").and_then(Value::as_str);
    let (profile, is_last) = match option {
        Some(profile) => {
            let is_last = profile == last;
            (profile, is_last)
        }
        None if from_flag || !answers => (last, true),
        None => (text(saved, "cdp_profile").map(absolute).transpose()?, false),
    };
    let extension = if answers { is_yes(saved, "browsers") } else { is_last && route == Some("extension") };
    let default = if profile.is_none() || extension { "extension" } else { "cdp" };
    Ok(Routes { profile, default, from_flag })
}

/// The routes note of a broker account without a CDP profile.
fn no_cdp_note(from_flag: bool) -> String {
    let start = "Pins use the browser extension route:";
    let again = "To use the CDP route, run this command again with --cdp-profile DIR (a private Chrome profile folder \
                 of yours)";
    if from_flag {
        return format!("{start} --no-cdp-profile chose no CDP profile. {again}.");
    }
    format!(
        "{start} akdbx setup saved no CDP profile for you. {again}, or run akdbx setup with a CDP profile and then this \
         command."
    )
}

/// The browser extension trusts one broker key; a broker in another account has another key.
fn extension_pairing(who: &str) -> String {
    format!(
        "The browser extension trusts one broker key. To pair it with {who}: in its popup, click Reset broker \
         trust... and then Reset and pair again when the address stays the same, or Forget this broker... and then \
         Forget and confirm again when the address changes (see \"Reset\" and \"Forget\" in docs/private-pages.md)."
    )
}

// ----- the answer

/// The status and the answer of a run. `recorded`: a record of the run exists, so that `--undo` can reverse it.
fn answer(
    result: Result<Value>,
    undo: bool,
    recorded: bool,
    changes: &[String],
    notes: &[String],
) -> (i32, Value) {
    let fault = match result {
        Ok(answer) => return (0, answer),
        Err(fault) => fault,
    };
    let mut error = fault.named();
    if recorded {
        error += if undo {
            ". Run --undo again after the fix."
        } else {
            ". Fix this and run akdbx isolate again, or run it with --undo to give the broker back."
        };
    }
    let answer = json!({"ok": false, "error": error, "changes": changes, "notes": notes});
    (if fault.is_refusal() { 2 } else { 1 }, answer)
}

/// Print the answer of a run: a failure as a line, and everything as JSON when that was asked for.
fn print(args: &Matches, (code, answer): (i32, Value), say: &dyn Fn(&str)) -> i32 {
    if args.flag("json") {
        say(&json::spaced(&answer));
    } else if let Some(error) = answer["error"].as_str() {
        say(&format!("akdbx isolate: {error}"));
    }
    code
}

pub fn run(args: &Matches) -> Step<i32> {
    #[cfg(unix)]
    return unix::run(args);
    #[cfg(windows)]
    return windows::run(args);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_installed_program_names_its_version() {
        let exit = super::super::commands::parser().parse(["--version".into()]).unwrap_err();
        let answer = |status, stdout: &str| Finished { status, stdout: stdout.into(), stderr: String::new() };
        assert_eq!(named_version(&answer(exit.status, &exit.output)), Some(crate::VERSION));
        assert_eq!(named_version(&answer(1, &exit.output)), None);
        assert_eq!(named_version(&answer(0, "\n")), None);
    }
}
