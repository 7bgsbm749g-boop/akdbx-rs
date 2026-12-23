//! USB keys through `hidraw`.

use super::hid::{REPORT_BYTES, Report, Transport, top_usage};
use super::{HardwareKeyError, NOT_READ, OTP_USAGE, Open, allowed};
use rustix::fs::{Mode, OFlags, open};
use rustix::io::Errno;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// `HIDIOCSFEATURE` and `HIDIOCGFEATURE` for a report number and an 8-byte report.
const SET_FEATURE: u32 = 0xc009_4806;
const GET_FEATURE: u32 = 0xc009_4807;
/// These interfaces use no report numbers, so the first byte is zero.
const NUMBERED: usize = REPORT_BYTES + 1;

pub(super) fn keys() -> Vec<Open> {
    let open = |path: PathBuf| -> Open { Box::new(move || Ok(Box::new(Hidraw::open(&path)?))) };
    devices(Path::new("/sys/class/hidraw")).into_iter().map(open).collect()
}

/// The device nodes of the interfaces that carry the protocol.
pub(super) fn devices(sysfs: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(sysfs) else { return Vec::new() };
    let mut entries: Vec<_> = entries.flatten().map(|entry| entry.path()).collect();
    entries.sort();
    entries.retain(|entry| carries_protocol(&entry.join("device")).unwrap_or(false));
    entries.iter().filter_map(|entry| Some(Path::new("/dev").join(entry.file_name()?))).collect()
}

fn carries_protocol(device: &Path) -> Option<bool> {
    let fields = std::fs::read_to_string(device.join("uevent")).ok()?;
    let id = fields.lines().filter_map(|line| line.strip_prefix("HID_ID=")).next_back()?;
    let mut numbers = id.split(':').skip(1).map(|number| u32::from_str_radix(number, 16).ok());
    let (vendor, product) = (numbers.next()??, numbers.next()??);
    if numbers.next().is_some() || !allowed(vendor, product) {
        return None;
    }
    Some(top_usage(&std::fs::read(device.join("report_descriptor")).ok()?) == Some(OTP_USAGE))
}

struct Hidraw(OwnedFd);

impl Hidraw {
    fn open(path: &Path) -> Result<Self, HardwareKeyError> {
        let flags = OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        open(path, flags, Mode::empty()).map(Hidraw).map_err(|error| match error {
            Errno::ACCESS | Errno::PERM => {
                HardwareKeyError("this user may not use the hardware key; allow it with a udev rule")
            }
            _ => NOT_READ,
        })
    }

    fn feature(&self, request: u32, buffer: &mut [u8; NUMBERED]) -> Result<(), HardwareKeyError> {
        // SAFETY: the size in both requests is the size of this buffer, and the call keeps no pointer to it.
        let result = unsafe { libc::ioctl(self.0.as_raw_fd(), request as _, buffer.as_mut_ptr()) };
        if result < 0 { Err(NOT_READ) } else { Ok(()) }
    }
}

impl Transport for Hidraw {
    fn get(&mut self) -> Result<Report, HardwareKeyError> {
        let mut buffer = Zeroizing::new([0; NUMBERED]);
        self.feature(GET_FEATURE, &mut buffer)?;
        let mut report = Report::default();
        report.copy_from_slice(&buffer[1..]);
        Ok(report)
    }

    fn set(&mut self, report: &[u8; REPORT_BYTES]) -> Result<(), HardwareKeyError> {
        let mut buffer = [0; NUMBERED];
        buffer[1..].copy_from_slice(report);
        self.feature(SET_FEATURE, &mut buffer)
    }
}
