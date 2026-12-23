//! Waits on descriptors and child processes with a time limit.

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use std::io;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

/// Wait until one of the descriptors has data or its end, and tell which do. All are false after `time`.
pub fn readable(descriptors: &[&dyn AsFd], time: Duration) -> io::Result<Vec<bool>> {
    let deadline = Instant::now() + time;
    let mut entries: Vec<_> = descriptors
        .iter()
        .map(|descriptor| PollFd::from_borrowed_fd(descriptor.as_fd(), PollFlags::IN))
        .collect();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let left = Timespec::try_from(left).map_err(|_| io::ErrorKind::InvalidInput)?;
        match poll(&mut entries, Some(&left)) {
            Err(Errno::INTR) => {}
            Err(error) => return Err(error.into()),
            Ok(_) => return Ok(entries.iter().map(|entry| !entry.revents().is_empty()).collect()),
        }
    }
}

/// Wait for the end of a child, at most `time`.
#[cfg(target_os = "linux")]
pub fn wait_child(child: &mut std::process::Child, time: Duration) -> bool {
    let deadline = Instant::now() + time;
    loop {
        match child.try_wait() {
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(status) => return status.is_some(),
            Err(_) => return false,
        }
    }
}
