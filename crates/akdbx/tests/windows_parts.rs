//! The parts of the program that run in a process of their own on Windows.
#![cfg(windows)]

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, SendMessageW, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE,
};
use windows::core::{HSTRING, PCWSTR};

const PROGRAM: &str = env!("CARGO_BIN_EXE_akdbx");
const SESSION_LOCK: usize = 7;
const SUSPEND: usize = 4;

#[test]
fn the_lock_helper_holds_a_suspend_until_the_vault_is_locked() {
    let name = format!("test-{}", std::process::id());
    let mut helper = Command::new(PROGRAM)
        .args(["windows-lock-helper", &name])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut answers, mut events) = (helper.stdin.take().unwrap(), helper.stdout.take().unwrap());
    let mut next = move || {
        let mut event = [0];
        events.read_exact(&mut event).unwrap();
        event[0]
    };
    assert_eq!(next(), b'R');
    let class = HSTRING::from(format!("akdbx-vault-lock-{name}"));
    let send = move |message, word| {
        // SAFETY: the name has its end mark, and the messages have no pointers.
        unsafe {
            let window = FindWindowW(&class, PCWSTR::null()).unwrap();
            SendMessageW(window, message, Some(WPARAM(word)), Some(LPARAM(0))).0
        }
    };
    send(WM_WTSSESSION_CHANGE, 8);
    send(WM_WTSSESSION_CHANGE, SESSION_LOCK);
    assert_eq!(next(), b'L');
    answers.write_all(b"A").unwrap();
    let suspend = std::thread::spawn(move || send(WM_POWERBROADCAST, SUSPEND));
    assert_eq!(next(), b'L');
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!suspend.is_finished());
    answers.write_all(b"A").unwrap();
    assert_eq!(suspend.join().unwrap(), 1);
    drop(answers);
    assert!(helper.wait().unwrap().success());
}

#[test]
fn the_service_runs_only_as_a_service() {
    let output = Command::new(PROGRAM).args(["windows-service", "serve", "vault.kdbx"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("runs only as a Windows service"));
}

#[test]
fn the_sink_helper_does_not_say_what_is_wrong() {
    let output = Command::new(PROGRAM).args(["windows-sink-helper", r"C:\missing.json"]).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let expected = "Windows sink helper unavailable; check its private configuration and pipe";
    assert_eq!(String::from_utf8_lossy(&output.stderr).trim_end(), expected);
}
