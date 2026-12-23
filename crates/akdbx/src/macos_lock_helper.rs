//! macOS: a process in the login session that writes a byte for each notification of a screen lock, a sleep or a wake.
//!
//! The notifications arrive on the run loop of a process's first thread, which the broker does not have free. The
//! helper writes [`READY`] once it is registered and [`EVENT`] for each notification, and ends when its input closes,
//! so that it also ends when its parent stops abruptly.

use std::process::Command;

/// The first and only argument that makes this program the helper.
pub const COMMAND: &str = "macos-lock-helper";
pub const READY: u8 = b'R';
pub const EVENT: u8 = b'L';

/// This program as the helper.
pub fn command() -> Command {
    // An unknown program has an empty path, which cannot start.
    let mut command = Command::new(std::env::current_exe().unwrap_or_default());
    command.arg(COMMAND);
    command
}

#[cfg(target_os = "macos")]
pub use system::run;

#[cfg(target_os = "macos")]
mod system {
    use super::{EVENT, READY};
    use core_foundation::base::TCFType;
    use core_foundation::runloop::{
        CFRunLoopAddSource, CFRunLoopGetCurrent, CFRunLoopRun, CFRunLoopSourceRef, kCFRunLoopCommonModes,
    };
    use core_foundation::string::CFString;
    use core_foundation_sys::dictionary::CFDictionaryRef;
    use core_foundation_sys::notification_center::{
        CFNotificationCenterAddObserver, CFNotificationCenterGetDistributedCenter, CFNotificationCenterRef,
        CFNotificationName, CFNotificationSuspensionBehaviorDeliverImmediately,
    };
    use std::ffi::c_void;
    use std::io::{Read, Write};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicU32, Ordering};

    const SCREEN_LOCKED: &str = "com.apple.screenIsLocked";
    // Messages of the system's power (IOMessage.h).
    const CAN_SLEEP: u32 = 0xe000_0270;
    const WILL_SLEEP: u32 = 0xe000_0280;
    const HAS_POWERED_ON: u32 = 0xe000_0300;

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IORegisterForSystemPower(
            context: *mut c_void,
            port: *mut *mut c_void,
            callback: extern "C" fn(*mut c_void, u32, u32, *mut c_void),
            notifier: *mut u32,
        ) -> u32;
        fn IOAllowPowerChange(connection: u32, notification: isize) -> i32;
        fn IONotificationPortGetRunLoopSource(port: *mut c_void) -> CFRunLoopSourceRef;
    }

    /// The connection that acknowledges a sleep.
    static POWER: AtomicU32 = AtomicU32::new(0);

    fn write(byte: u8) {
        // Without a reader the parent is gone, and the closed input ends this process.
        let mut output = std::io::stdout();
        let _ = output.write_all(&[byte]).and_then(|()| output.flush());
    }

    extern "C" fn screen_locked(
        _center: CFNotificationCenterRef,
        _observer: *mut c_void,
        _name: CFNotificationName,
        _object: *const c_void,
        _details: CFDictionaryRef,
    ) {
        write(EVENT);
    }

    extern "C" fn power_changed(
        _context: *mut c_void,
        _service: u32,
        message: u32,
        notification: *mut c_void,
    ) {
        if matches!(message, WILL_SLEEP | HAS_POWERED_ON) {
            write(EVENT);
        }
        if matches!(message, CAN_SLEEP | WILL_SLEEP) {
            // The system waits up to 30 seconds for this answer before it sleeps.
            // SAFETY: a plain call with the number that came with the message.
            unsafe { IOAllowPowerChange(POWER.load(Ordering::SeqCst), notification as isize) };
        }
    }

    /// Listen until the input closes. Returns only when a registration fails.
    pub fn run() -> i32 {
        std::thread::spawn(|| {
            let _ = std::io::stdin().read(&mut [0]);
            std::process::exit(0);
        });
        let name = CFString::from_static_string(SCREEN_LOCKED);
        let (mut port, mut notifier) = (null_mut(), 0);
        // SAFETY: the name is live during its call, both outputs have room for their values, and the callbacks live as
        // long as the program. The run loop is the one of this thread, and the port is never closed.
        unsafe {
            let center = CFNotificationCenterGetDistributedCenter();
            if center.is_null() {
                return 1;
            }
            // Without this behaviour the system holds notifications back from a process that has no window in front.
            let behaviour = CFNotificationSuspensionBehaviorDeliverImmediately;
            let name = name.as_concrete_TypeRef();
            CFNotificationCenterAddObserver(center, null(), screen_locked, name, null(), behaviour);
            let power = IORegisterForSystemPower(null_mut(), &mut port, power_changed, &mut notifier);
            if power == 0 || port.is_null() {
                return 1;
            }
            POWER.store(power, Ordering::SeqCst);
            let source = IONotificationPortGetRunLoopSource(port);
            CFRunLoopAddSource(CFRunLoopGetCurrent(), source, kCFRunLoopCommonModes);
            write(READY);
            CFRunLoopRun();
        }
        1
    }
}
