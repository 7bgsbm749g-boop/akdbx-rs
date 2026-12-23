//! What a command prints, and the status that it ends with.

use crate::json::{self, Value};
use std::io::Write;

/// The end of a command before its normal end. Its message is printed already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stop(pub i32);

pub type Step<T> = Result<T, Stop>;

/// A line on standard output. A reader that went away is no error of the command.
pub fn say(text: &str) {
    let _ = writeln!(std::io::stdout(), "{text}");
}

/// A line on standard error.
pub fn warn(text: &str) {
    let _ = writeln!(std::io::stderr(), "{text}");
}

/// Print an answer in lines, and give its status.
pub fn answer(response: &Value) -> i32 {
    say(&json::indented(response, 2));
    status(response)
}

/// Print an answer in one line, and give its status.
pub fn answer_line(response: &Value) -> i32 {
    say(&json::spaced(response));
    status(response)
}

fn status(response: &Value) -> i32 {
    if response["ok"] == true { 0 } else { 1 }
}

/// Print a refusal of this command itself: nothing was sent, or not the request that was asked for.
pub fn refuse<T>(message: impl Into<String>) -> Step<T> {
    Err(Stop(answer_line(&json::refused(message))))
}

/// Print why the command cannot give a result.
pub fn stop<T>(message: &str) -> Step<T> {
    warn(message);
    Err(Stop(2))
}

/// The status of a command.
pub fn finish(result: Step<i32>) -> i32 {
    result.unwrap_or_else(|stop| stop.0)
}
