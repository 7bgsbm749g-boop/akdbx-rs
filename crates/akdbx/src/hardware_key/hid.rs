//! The USB HID frame protocol: commands and answers in 8-byte feature reports.

use super::{CHALLENGE_BYTES, Fault, HardwareKeyError, INVALID_ANSWER, NOT_TOUCHED, RESPONSE_BYTES, Secret};
use std::thread::sleep;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub(super) const REPORT_BYTES: usize = 8;
/// The bytes of a report before its status byte.
const DATA_BYTES: usize = 7;
const RESPONSE_PENDING: u8 = 0x40;
const SLOT_WRITE: u8 = 0x80;
const WAITS_FOR_TOUCH: u8 = 0x20;
const SEQUENCE_MASK: u8 = 0x1f;
/// The CRC of an answer together with its own CRC.
const CRC_RESIDUAL: u16 = 0xf0b8;
/// The payload, the command, the CRC of the payload and three empty bytes.
const FRAME_BYTES: usize = CHALLENGE_BYTES + 6;
const READ_SERIAL: u8 = 0x10;

/// A report may hold a part of a response.
pub(super) type Report = Zeroizing<[u8; REPORT_BYTES]>;

/// An open HID interface. It closes on drop.
pub(super) trait Transport {
    fn get(&mut self) -> Result<Report, HardwareKeyError>;
    fn set(&mut self, report: &[u8; REPORT_BYTES]) -> Result<(), HardwareKeyError>;
}

pub(super) fn crc16(data: &[u8]) -> u16 {
    data.iter().fold(0xffff, |crc, byte| {
        (0..8).fold(crc ^ u16::from(*byte), |crc, _| crc >> 1 ^ if crc & 1 == 1 { 0x8408 } else { 0 })
    })
}

/// Send one challenge and read the response.
pub(super) fn hmac(
    key: &mut dyn Transport,
    command: u8,
    challenge: &[u8; CHALLENGE_BYTES],
    deadline: Instant,
    on_touch: &mut dyn FnMut(),
) -> Result<Secret, Fault> {
    exchange(key, command, challenge, RESPONSE_BYTES, deadline, on_touch)
}

/// The key's serial number (no touch), or `None` when the key does not tell it.
pub(super) fn serial(key: &mut dyn Transport, deadline: Instant) -> Option<u32> {
    let answer = exchange(key, READ_SERIAL, &[0; CHALLENGE_BYTES], 4, deadline, &mut || {}).ok()?;
    Some(u32::from_be_bytes(answer.as_slice().try_into().ok()?))
}

/// Wait until the key takes the next packet.
fn wait_ready(key: &mut dyn Transport) -> Result<(), HardwareKeyError> {
    for _ in 0..40 {
        if key.get()?[DATA_BYTES] & SLOT_WRITE == 0 {
            return Ok(());
        }
        sleep(Duration::from_millis(25));
    }
    Err(HardwareKeyError("the hardware key is busy"))
}

/// End the read mode, so that the next status report has no pending data.
fn reset(key: &mut dyn Transport) -> Result<(), HardwareKeyError> {
    key.set(&[0, 0, 0, 0, 0, 0, 0, 0xff])
}

/// Send one command frame and read an answer of `size` bytes. A slot that gives no answer is `Rejected`.
fn exchange(
    key: &mut dyn Transport,
    command: u8,
    payload: &[u8; CHALLENGE_BYTES],
    size: usize,
    deadline: Instant,
    on_touch: &mut dyn FnMut(),
) -> Result<Secret, Fault> {
    let mut frame = [0; FRAME_BYTES];
    frame[..CHALLENGE_BYTES].copy_from_slice(payload);
    frame[CHALLENGE_BYTES] = command;
    frame[CHALLENGE_BYTES + 1..CHALLENGE_BYTES + 3].copy_from_slice(&crc16(payload).to_le_bytes());
    key.get()?;
    let last = FRAME_BYTES / DATA_BYTES - 1;
    for (index, data) in frame.as_chunks::<DATA_BYTES>().0.iter().enumerate() {
        // Empty packets are skipped, except the first and the last.
        if index == 0 || index == last || data.iter().any(|byte| *byte != 0) {
            wait_ready(key)?;
            let mut report = [SLOT_WRITE | index as u8; REPORT_BYTES];
            report[..DATA_BYTES].copy_from_slice(data);
            key.set(&report)?;
        }
    }
    // A sequence number has five bits, so the buffer never grows.
    let mut answer = Zeroizing::new(Vec::with_capacity(DATA_BYTES * (usize::from(SEQUENCE_MASK) + 1)));
    let (mut expected, mut touched) = (0, false);
    loop {
        if Instant::now() > deadline {
            reset(key)?;
            return Err(NOT_TOUCHED.into());
        }
        let report = key.get()?;
        let status = report[DATA_BYTES];
        if status & RESPONSE_PENDING != 0 {
            if status & SEQUENCE_MASK == expected {
                answer.extend_from_slice(&report[..DATA_BYTES]);
                expected += 1;
            } else if status & SEQUENCE_MASK == 0 {
                reset(key)?;
                break;
            }
        } else if status == 0 {
            return Err(match (answer.is_empty(), touched) {
                (false, _) => HardwareKeyError("the hardware key gave an incomplete answer").into(),
                (true, true) => NOT_TOUCHED.into(),
                (true, false) => Fault::Rejected,
            });
        } else if status & WAITS_FOR_TOUCH != 0 {
            if !touched {
                touched = true;
                on_touch();
            }
            sleep(Duration::from_millis(100));
        } else {
            sleep(Duration::from_millis(20));
        }
    }
    if answer.len() < size + 2 || crc16(&answer[..size + 2]) != CRC_RESIDUAL {
        return Err(INVALID_ANSWER.into());
    }
    Ok(Zeroizing::new(answer[..size].to_vec()))
}

/// The usage page and usage of the first collection in a HID report descriptor.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn top_usage(descriptor: &[u8]) -> Option<(u32, u32)> {
    let (mut page, mut usage) = (None, None);
    let mut rest = descriptor;
    while let Some((prefix, after)) = rest.split_first() {
        if *prefix == 0xfe {
            // A long item: skip it.
            rest = after.get(2 + usize::from(*after.first()?)..)?;
            continue;
        }
        let size = [0, 1, 2, 4][usize::from(prefix & 3)];
        let (data, next) = after.split_at(size.min(after.len()));
        let value = data.iter().rev().fold(0, |value, byte| value << 8 | u32::from(*byte));
        match (prefix >> 2 & 3, prefix >> 4) {
            (1, 0) => page = Some(value),
            (2, 0) => usage = usage.or(Some(value)),
            (0, 0xa) => return page.zip(usage),
            _ => {}
        }
        rest = next;
    }
    None
}
