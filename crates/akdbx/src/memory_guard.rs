//! Keep other programs of the same user out of the broker's memory.
//!
//! While the vault is unlocked, the broker holds its secrets in memory. By default any program of the same user
//! can read that memory. The broker sets this block once, at its start, before the vault opens. It does not stop
//! a program of the same user from changing the files that start the broker, or one that was already attached.

use std::io;

/// Only a process with the right to trace every process (root) can attach to this one or read its memory, and a
/// crash writes no core file.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn block_memory_reads() -> io::Result<()> {
    use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    match dumpable_behavior()? {
        DumpableBehavior::NotDumpable => Ok(()),
        _ => Err(io::Error::other("process is still dumpable")),
    }
}

/// The access list of the process and of each thread cannot be set here, and the broker must not start without it.
#[cfg(windows)]
pub fn block_memory_reads() -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "the memory of this process cannot be protected"))
}

/// The system already refuses such reads.
#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
pub fn block_memory_reads() -> io::Result<()> {
    Ok(())
}
