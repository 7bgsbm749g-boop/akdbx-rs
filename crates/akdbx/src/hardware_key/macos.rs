//! USB keys through IOKit.

use super::hid::{REPORT_BYTES, Report, Transport};
use super::{HardwareKeyError, INVALID_ANSWER, NOT_READ, OTP_USAGE, Open, allowed};
use std::ffi::{CStr, c_char, c_int, c_long, c_ulong, c_void};
use std::ptr::null;
use std::rc::Rc;

type Reference = *const c_void;

const UTF8: u32 = 0x0800_0100;
const NUMBER_SINT32: c_long = 3;
const REPORT_FEATURE: c_int = 2;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithCString(allocator: Reference, text: *const c_char, encoding: u32) -> Reference;
    fn CFRelease(object: Reference);
    fn CFSetGetCount(set: Reference) -> c_long;
    fn CFSetGetValues(set: Reference, values: *mut Reference);
    fn CFNumberGetValue(number: Reference, kind: c_long, value: *mut c_void) -> u8;
    fn CFGetTypeID(object: Reference) -> c_ulong;
    fn CFNumberGetTypeID() -> c_ulong;
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOHIDManagerCreate(allocator: Reference, options: u32) -> Reference;
    fn IOHIDManagerSetDeviceMatching(manager: Reference, matching: Reference);
    fn IOHIDManagerCopyDevices(manager: Reference) -> Reference;
    fn IOHIDDeviceGetProperty(device: Reference, key: Reference) -> Reference;
    fn IOHIDDeviceOpen(device: Reference, options: u32) -> i32;
    fn IOHIDDeviceClose(device: Reference, options: u32) -> i32;
    fn IOHIDDeviceSetReport(
        device: Reference,
        kind: c_int,
        id: c_long,
        report: *const u8,
        size: c_long,
    ) -> i32;
    fn IOHIDDeviceGetReport(
        device: Reference,
        kind: c_int,
        id: c_long,
        report: *mut u8,
        size: *mut c_long,
    ) -> i32;
}

/// An object that this program owns.
struct Owned(Reference);

impl Owned {
    fn new(object: Reference) -> Option<Self> {
        (!object.is_null()).then_some(Owned(object))
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: a "Create" or "Copy" function gave this object, and it is released once.
        unsafe { CFRelease(self.0) };
    }
}

pub(super) fn keys() -> Vec<Open> {
    find().unwrap_or_default()
}

fn find() -> Option<Vec<Open>> {
    // SAFETY: null stands for the default allocator and for every device.
    let manager = Rc::new(unsafe {
        let manager = Owned::new(IOHIDManagerCreate(null(), 0))?;
        IOHIDManagerSetDeviceMatching(manager.0, null());
        manager
    });
    // SAFETY: the manager is alive. The result is null or a set of devices.
    let devices = Owned::new(unsafe { IOHIDManagerCopyDevices(manager.0) })?;
    // SAFETY: the array has one place for each value of the set.
    let devices = unsafe {
        let mut values = vec![null(); usize::try_from(CFSetGetCount(devices.0)).ok()?];
        CFSetGetValues(devices.0, values.as_mut_ptr());
        values
    };
    let is_key = |device: &Reference| {
        let number = |name| number(*device, name);
        allowed(number(c"VendorID").unwrap_or(0), number(c"ProductID").unwrap_or(0))
            && number(c"PrimaryUsagePage").zip(number(c"PrimaryUsage")) == Some(OTP_USAGE)
    };
    let open = |device: Reference| -> Open {
        let manager = Rc::clone(&manager);
        Box::new(move || Ok(Box::new(Hid::open(manager, device)?)))
    };
    Some(devices.into_iter().filter(is_key).map(open).collect())
}

/// A number among the properties of a device.
fn number(device: Reference, name: &CStr) -> Option<u32> {
    // SAFETY: the device belongs to a live manager, which keeps the property too. The value has the size of
    // the number type that the call names.
    unsafe {
        let key = Owned::new(CFStringCreateWithCString(null(), name.as_ptr(), UTF8))?;
        let value = IOHIDDeviceGetProperty(device, key.0);
        if value.is_null() || CFGetTypeID(value) != CFNumberGetTypeID() {
            return None;
        }
        let mut number = 0_i32;
        let read = CFNumberGetValue(value, NUMBER_SINT32, (&raw mut number).cast());
        u32::try_from(number).ok().filter(|_| read != 0)
    }
}

struct Hid {
    device: Reference,
    /// The devices live as long as their manager.
    _manager: Rc<Owned>,
}

impl Hid {
    fn open(manager: Rc<Owned>, device: Reference) -> Result<Self, HardwareKeyError> {
        // SAFETY: the manager keeps the device alive.
        if unsafe { IOHIDDeviceOpen(device, 0) } != 0 {
            return Err(HardwareKeyError(
                "this user may not use the hardware key; allow Input Monitoring for akdbx",
            ));
        }
        Ok(Hid { device, _manager: manager })
    }
}

impl Drop for Hid {
    fn drop(&mut self) {
        // SAFETY: `open` opened this device, and the manager is still alive.
        unsafe { IOHIDDeviceClose(self.device, 0) };
    }
}

impl Transport for Hid {
    fn get(&mut self) -> Result<Report, HardwareKeyError> {
        let mut report = Report::default();
        let mut size = REPORT_BYTES as c_long;
        // SAFETY: `size` is the size of the buffer.
        let status =
            unsafe { IOHIDDeviceGetReport(self.device, REPORT_FEATURE, 0, report.as_mut_ptr(), &mut size) };
        match (status, size == REPORT_BYTES as c_long) {
            (0, true) => Ok(report),
            (0, false) => Err(INVALID_ANSWER),
            _ => Err(NOT_READ),
        }
    }

    fn set(&mut self, report: &[u8; REPORT_BYTES]) -> Result<(), HardwareKeyError> {
        let size = REPORT_BYTES as c_long;
        // SAFETY: `size` is the size of the buffer.
        match unsafe { IOHIDDeviceSetReport(self.device, REPORT_FEATURE, 0, report.as_ptr(), size) } {
            0 => Ok(()),
            _ => Err(HardwareKeyError("the hardware key could not be written")),
        }
    }
}
