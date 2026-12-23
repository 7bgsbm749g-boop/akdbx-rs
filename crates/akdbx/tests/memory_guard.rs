//! The block applies to the whole process, so this test has a process of its own.
#![cfg(target_os = "linux")]

use std::process::Command;

/// Another program of this user reads the list of this process's memory, which needs the same right as the memory.
fn another_program_can_read() -> bool {
    let maps = format!("/proc/{}/maps", std::process::id());
    Command::new("/bin/cat").arg(maps).output().unwrap().status.success()
}

#[test]
fn another_program_of_this_user_cannot_read_the_memory() {
    assert!(another_program_can_read());
    akdbx::memory_guard::block_memory_reads().unwrap();
    // Root can read every process.
    assert_eq!(another_program_can_read(), akdbx::runtime::own_uid() == 0);
}
