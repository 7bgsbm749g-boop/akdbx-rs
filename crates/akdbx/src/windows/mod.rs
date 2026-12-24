//! What akdbx needs of Windows: access lists, private files, processes, local pipes and services.
//!
//! [`names`] and [`rules`] are texts and decisions without a system call, so they build and run on every system.

pub mod names;
pub mod rules;

#[cfg(windows)]
pub mod accounts;
#[cfg(windows)]
pub mod console;
#[cfg(windows)]
pub mod exact;
#[cfg(windows)]
pub mod files;
#[cfg(windows)]
pub mod handle;
#[cfg(windows)]
pub mod lock_helper;
#[cfg(windows)]
pub mod logon;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod privileges;
#[cfg(windows)]
pub mod process;
#[cfg(windows)]
pub mod registry;
#[cfg(windows)]
pub mod security;
#[cfg(windows)]
pub mod service;
#[cfg(windows)]
pub mod services;
#[cfg(windows)]
pub mod socket;
#[cfg(windows)]
pub mod tasks;

/// Run a part of akdbx that has a process of its own, when the command line names one, and return its exit status.
#[cfg(windows)]
pub fn run_part(words: &[std::ffi::OsString]) -> Option<i32> {
    let (first, arguments) = words.split_first()?;
    let part = match first.to_str()? {
        names::BACKGROUND => console::main,
        lock_helper::COMMAND => lock_helper::main,
        service::COMMAND => service::main,
        crate::sink_helper::COMMAND => crate::sink_helper::windows::main,
        _ => return None,
    };
    Some(part(arguments))
}
