//! The helper process that hears the locks of the macOS login session.
#![cfg(target_os = "macos")]

use akdbx::macos_lock_helper::{COMMAND, EVENT, READY};
use core_foundation::base::TCFType;
use core_foundation::string::CFString;
use core_foundation_sys::notification_center::{
    CFNotificationCenterGetDistributedCenter, CFNotificationCenterPostNotification,
};
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::ptr::null;
use std::sync::mpsc;
use std::time::Duration;

/// The helper, and the bytes that it writes.
fn start() -> (Child, mpsc::Receiver<u8>) {
    let mut helper = Command::new(env!("CARGO_BIN_EXE_akdbx"))
        .arg(COMMAND)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let output = helper.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for byte in std::io::BufReader::new(output).bytes().map_while(Result::ok) {
            if sender.send(byte).is_err() {
                return;
            }
        }
    });
    (helper, receiver)
}

#[test]
fn the_helper_is_ready_and_ends_with_its_parent() {
    let (mut helper, bytes) = start();
    assert_eq!(bytes.recv_timeout(Duration::from_secs(30)), Ok(READY));
    drop(helper.stdin.take());
    assert_eq!(helper.wait().unwrap().code(), Some(0));
}

#[test]
#[ignore = "tells every program of the login session that the screen is locked"]
fn a_screen_lock_is_written() {
    let (mut helper, bytes) = start();
    assert_eq!(bytes.recv_timeout(Duration::from_secs(30)), Ok(READY));
    let name = CFString::from_static_string("com.apple.screenIsLocked");
    // SAFETY: the name is live, and the notification has no object and no details.
    unsafe {
        let center = CFNotificationCenterGetDistributedCenter();
        CFNotificationCenterPostNotification(center, name.as_concrete_TypeRef(), null(), null(), 1);
    }
    assert_eq!(bytes.recv_timeout(Duration::from_secs(10)), Ok(EVENT));
    drop(helper.stdin.take());
    helper.wait().unwrap();
}
