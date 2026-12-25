//! Log lines for the service journal: `LEVEL name: text` on standard error.
//!
//! No line holds a client address, a secret, a signing request, a certificate or relayed bytes.

use std::fmt::Arguments;
use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};

pub const DEBUG: u8 = 10;
pub const INFO: u8 = 20;
pub const WARNING: u8 = 30;
pub const ERROR: u8 = 40;

static LOWEST: AtomicU8 = AtomicU8::new(INFO);

/// Show only lines of this level and above. An unknown name means `INFO`.
pub fn set_level(name: &str) {
    let level = match name {
        "NOTSET" => 0,
        "DEBUG" => DEBUG,
        "WARNING" | "WARN" => WARNING,
        "ERROR" => ERROR,
        "CRITICAL" | "FATAL" => 50,
        _ => INFO,
    };
    LOWEST.store(level, Ordering::Relaxed);
}

pub fn write(level: u8, name: &str, text: Arguments) {
    if level < LOWEST.load(Ordering::Relaxed) {
        return;
    }
    let label = match level {
        DEBUG => "DEBUG",
        INFO => "INFO",
        WARNING => "WARNING",
        _ => "ERROR",
    };
    // One write for the whole line. A closed standard error does not stop the relay.
    let _ = std::io::stderr().write_all(format!("{label} {name}: {text}\n").as_bytes());
}

macro_rules! debug {
    ($name:expr, $($text:tt)+) => { $crate::log::write($crate::log::DEBUG, $name, format_args!($($text)+)) };
}
macro_rules! info {
    ($name:expr, $($text:tt)+) => { $crate::log::write($crate::log::INFO, $name, format_args!($($text)+)) };
}
macro_rules! warning {
    ($name:expr, $($text:tt)+) => { $crate::log::write($crate::log::WARNING, $name, format_args!($($text)+)) };
}
macro_rules! error {
    ($name:expr, $($text:tt)+) => { $crate::log::write($crate::log::ERROR, $name, format_args!($($text)+)) };
}
pub(crate) use {debug, error, info, warning};
