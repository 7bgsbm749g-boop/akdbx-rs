//! USB keys through `hid.dll` and `setupapi.dll`.

use super::hid::{REPORT_BYTES, Report, Transport};
use super::{HardwareKeyError, NOT_READ, OTP_USAGE, Open, allowed};
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use zeroize::Zeroizing;

type Handle = *mut c_void;

const INVALID_HANDLE: Handle = usize::MAX as Handle;
/// `DIGCF_PRESENT | DIGCF_DEVICEINTERFACE`
const PRESENT_INTERFACES: u32 = 0x12;
const READ_WRITE: u32 = 0xc000_0000;
const SHARE_READ_WRITE: u32 = 3;
const OPEN_EXISTING: u32 = 3;
const CAPS_READ: i32 = 0x0011_0000;
/// The first byte is the report number, which these interfaces do not use.
const NUMBERED: usize = REPORT_BYTES + 1;
/// The size that the function wants in the first field of the detail: the field and one character, with the
/// alignment of the structure.
const DETAIL_SIZE: u32 = if size_of::<usize>() == 8 { 8 } else { 6 };
/// The path follows the size field.
const PATH_OFFSET: usize = 4;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct InterfaceData {
    size: u32,
    class: Guid,
    flags: u32,
    reserved: usize,
}

#[repr(C)]
struct Attributes {
    size: u32,
    vendor: u16,
    product: u16,
    version: u16,
}

#[repr(C)]
#[derive(Default)]
struct Caps {
    usage: u16,
    usage_page: u16,
    lengths: [u16; 3],
    reserved: [u16; 17],
    counts: [u16; 10],
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        path: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
}

#[link(name = "setupapi")]
unsafe extern "system" {
    fn SetupDiGetClassDevsW(class: *const Guid, enumerator: *const u16, parent: Handle, flags: u32)
    -> Handle;
    fn SetupDiEnumDeviceInterfaces(
        set: Handle,
        device: *const c_void,
        class: *const Guid,
        index: u32,
        data: *mut InterfaceData,
    ) -> i32;
    fn SetupDiGetDeviceInterfaceDetailW(
        set: Handle,
        data: *const InterfaceData,
        detail: *mut c_void,
        size: u32,
        needed: *mut u32,
        device: *mut c_void,
    ) -> i32;
    fn SetupDiDestroyDeviceInfoList(set: Handle) -> i32;
}

#[link(name = "hid")]
unsafe extern "system" {
    fn HidD_GetHidGuid(guid: *mut Guid);
    fn HidD_GetAttributes(device: Handle, attributes: *mut Attributes) -> u8;
    fn HidD_GetPreparsedData(device: Handle, data: *mut *mut c_void) -> u8;
    fn HidD_FreePreparsedData(data: *mut c_void) -> u8;
    fn HidP_GetCaps(data: *mut c_void, caps: *mut Caps) -> i32;
    fn HidD_SetFeature(device: Handle, report: *const u8, size: u32) -> u8;
    fn HidD_GetFeature(device: Handle, report: *mut u8, size: u32) -> u8;
}

pub(super) fn keys() -> Vec<Open> {
    let mut paths = interfaces();
    paths.retain(|path| Hid::open(path).is_ok_and(|device| device.carries_protocol()));
    let open = |path: Vec<u16>| -> Open { Box::new(move || Ok(Box::new(Hid::open(&path)?))) };
    paths.into_iter().map(open).collect()
}

/// The set of present HID interfaces.
struct DeviceSet(Handle);

impl Drop for DeviceSet {
    fn drop(&mut self) {
        // SAFETY: `interfaces` made this set.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

/// The path of each HID interface, with a zero at its end.
fn interfaces() -> Vec<Vec<u16>> {
    let mut class = Guid::default();
    // SAFETY: the function fills the class, and null stands for every device.
    let set = unsafe {
        HidD_GetHidGuid(&mut class);
        SetupDiGetClassDevsW(&class, null(), null_mut(), PRESENT_INTERFACES)
    };
    if set.is_null() || set == INVALID_HANDLE {
        return Vec::new();
    }
    let set = DeviceSet(set);
    let mut paths = Vec::new();
    for index in 0.. {
        let size = size_of::<InterfaceData>() as u32;
        let mut data = InterfaceData { size, class: Guid::default(), flags: 0, reserved: 0 };
        // SAFETY: the set and the class are alive, and `data` holds its own size.
        if unsafe { SetupDiEnumDeviceInterfaces(set.0, null(), &class, index, &mut data) } == 0 {
            break;
        }
        paths.extend(interface_path(&set, &data));
    }
    paths
}

fn interface_path(set: &DeviceSet, data: &InterfaceData) -> Option<Vec<u16>> {
    let mut size = 0;
    // SAFETY: without a buffer the function writes only the size.
    unsafe { SetupDiGetDeviceInterfaceDetailW(set.0, data, null_mut(), 0, &mut size, null_mut()) };
    if !(6..=4096).contains(&size) {
        return None;
    }
    // Words of 32 bits give the buffer the alignment of the size field.
    let mut detail = vec![0_u32; (size as usize).div_ceil(4)];
    detail[0] = DETAIL_SIZE;
    let buffer = detail.as_mut_ptr().cast();
    // SAFETY: the buffer has at least `size` bytes.
    if unsafe { SetupDiGetDeviceInterfaceDetailW(set.0, data, buffer, size, null_mut(), null_mut()) } == 0 {
        return None;
    }
    let units = detail.iter().skip(PATH_OFFSET / 4).flat_map(|word| [*word as u16, (word >> 16) as u16]);
    let mut path: Vec<u16> = units.take_while(|unit| *unit != 0).collect();
    path.push(0);
    Some(path)
}

struct Hid(Handle);

impl Drop for Hid {
    fn drop(&mut self) {
        // SAFETY: `open` made this handle.
        unsafe { CloseHandle(self.0) };
    }
}

impl Hid {
    /// `path` ends in a zero.
    fn open(path: &[u16]) -> Result<Self, HardwareKeyError> {
        // Windows keeps keyboards for itself; feature reports work with no access rights.
        for access in [READ_WRITE, 0] {
            // SAFETY: the path ends in a zero, and the other pointers may be null.
            let handle = unsafe {
                CreateFileW(path.as_ptr(), access, SHARE_READ_WRITE, null(), OPEN_EXISTING, 0, null_mut())
            };
            if !handle.is_null() && handle != INVALID_HANDLE {
                return Ok(Hid(handle));
            }
        }
        Err(HardwareKeyError("the hardware key could not be opened"))
    }

    fn carries_protocol(&self) -> bool {
        let size = size_of::<Attributes>() as u32;
        let mut attributes = Attributes { size, vendor: 0, product: 0, version: 0 };
        // SAFETY: the handle is open, and `attributes` holds its own size.
        if unsafe { HidD_GetAttributes(self.0, &mut attributes) } == 0
            || !allowed(attributes.vendor.into(), attributes.product.into())
        {
            return false;
        }
        let mut parsed = null_mut();
        // SAFETY: the function gives data that `HidD_FreePreparsedData` frees once, below.
        if unsafe { HidD_GetPreparsedData(self.0, &mut parsed) } == 0 {
            return false;
        }
        let mut caps = Caps::default();
        // SAFETY: `parsed` is the data of this device, and `caps` has the layout that the function fills.
        let read = unsafe {
            let status = HidP_GetCaps(parsed, &mut caps);
            HidD_FreePreparsedData(parsed);
            status == CAPS_READ
        };
        read && (u32::from(caps.usage_page), u32::from(caps.usage)) == OTP_USAGE
    }
}

impl Transport for Hid {
    fn get(&mut self) -> Result<Report, HardwareKeyError> {
        let mut buffer = Zeroizing::new([0_u8; NUMBERED]);
        // SAFETY: the size is the size of the buffer.
        if unsafe { HidD_GetFeature(self.0, buffer.as_mut_ptr(), NUMBERED as u32) } == 0 {
            return Err(NOT_READ);
        }
        let mut report = Report::default();
        report.copy_from_slice(&buffer[1..]);
        Ok(report)
    }

    fn set(&mut self, report: &[u8; REPORT_BYTES]) -> Result<(), HardwareKeyError> {
        let mut buffer = [0_u8; NUMBERED];
        buffer[1..].copy_from_slice(report);
        // SAFETY: the size is the size of the buffer.
        match unsafe { HidD_SetFeature(self.0, buffer.as_ptr(), NUMBERED as u32) } {
            0 => Err(HardwareKeyError("the hardware key could not be written")),
            _ => Ok(()),
        }
    }
}
