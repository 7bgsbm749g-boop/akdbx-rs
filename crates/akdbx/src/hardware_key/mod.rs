//! Hardware key challenge-response over the operating system's own libraries.
//!
//! A KeePass vault protected by a hardware key uses HMAC-SHA1 challenge-response: the key holds a secret in
//! one of its two slots, and answers a 64-byte challenge with a 20-byte response. The same protocol runs on
//! two transports:
//!
//! - USB HID feature reports (YubiKey, OnlyKey). Linux uses `hidraw` ioctls, Windows `hid.dll` and
//!   `setupapi.dll`, macOS `IOKit`.
//! - Smart card APDUs over PC/SC (USB smart card interface or an NFC reader): YubiKey, Nitrokey 3, Fidesmo,
//!   VivoKey Apex, Dangerous Things FlexSecure. The library is loaded when it is first needed, so the program
//!   also starts on a computer without it.
//!
//! A key that requires a touch waits for it; the caller sees `on_touch` once. Errors carry fixed text only,
//! never device data.

mod card;
mod hid;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod pcsc;
#[cfg(test)]
mod tests;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod usb;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod usb;
#[cfg(windows)]
#[path = "windows.rs"]
mod usb;

use card::Readers;
use hid::Transport;
use parking_lot::Mutex;
use std::fmt;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const CHALLENGE_BYTES: usize = 64;
const RESPONSE_BYTES: usize = 20;
/// The key's own touch timeout is 15 s; allow for the transfer around it.
pub const TOUCH_TIMEOUT: Duration = Duration::from_secs(20);
/// A smart card exchange cannot be stopped once sent: start one only with this much time left.
const CARD_WAIT: Duration = Duration::from_secs(15);
/// The HMAC-SHA1 challenge commands of slot 2 and slot 1. Slot 1 usually holds an OTP.
const SLOT_COMMANDS: [u8; 2] = [0x38, 0x30];
const YUBICO: u32 = 0x1050;
const ONLYKEY: (u32, u32) = (0x1d50, 0x60fc);
/// Usage page and usage of a keyboard: the interface that carries the protocol.
const OTP_USAGE: (u32, u32) = (1, 6);

/// A fixed, secret-free reason why no response came.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HardwareKeyError(pub &'static str);

impl fmt::Display for HardwareKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for HardwareKeyError {}

pub const NO_KEY: HardwareKeyError = HardwareKeyError("no hardware key found");
pub const NOT_TOUCHED: HardwareKeyError = HardwareKeyError("the hardware key was not touched in time");
const NO_SLOT: HardwareKeyError = HardwareKeyError("the hardware key has no challenge-response slot set up");
const NOT_READ: HardwareKeyError = HardwareKeyError("the hardware key could not be read");
const INVALID_ANSWER: HardwareKeyError = HardwareKeyError("the hardware key gave an invalid answer");
const INVALID_CHALLENGE: HardwareKeyError = HardwareKeyError("invalid challenge");

/// Why one slot gave no response.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    /// The slot is not set up for challenge-response.
    Rejected,
    Key(HardwareKeyError),
}

impl From<HardwareKeyError> for Fault {
    fn from(error: HardwareKeyError) -> Self {
        Fault::Key(error)
    }
}

type Secret = Zeroizing<Vec<u8>>;

/// The answers of each key slot. `complete` is false when time ended before every slot was asked.
#[derive(Default)]
pub struct Responses {
    pub found: Vec<Secret>,
    pub complete: bool,
}

/// Opens one USB interface.
type Open = Box<dyn FnOnce() -> Result<Box<dyn Transport>, HardwareKeyError>>;

/// Where keys are found.
trait Sources {
    fn usb(&self) -> Vec<Open>;
    fn readers(&self) -> Option<Box<dyn Readers + '_>>;
}

struct Computer;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl Sources for Computer {
    fn usb(&self) -> Vec<Open> {
        usb::keys()
    }

    fn readers(&self) -> Option<Box<dyn Readers + '_>> {
        pcsc::readers()
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
impl Sources for Computer {
    fn usb(&self) -> Vec<Open> {
        Vec::new()
    }

    fn readers(&self) -> Option<Box<dyn Readers + '_>> {
        None
    }
}

/// USB vendors and products that speak the challenge-response protocol.
fn allowed(vendor: u32, product: u32) -> bool {
    vendor == YUBICO || (vendor, product) == ONLYKEY
}

/// The 64 bytes sent to the key: the challenge with PKCS #7 padding.
fn padded(challenge: &[u8]) -> Result<[u8; CHALLENGE_BYTES], HardwareKeyError> {
    if challenge.is_empty() || challenge.len() > CHALLENGE_BYTES {
        return Err(INVALID_CHALLENGE);
    }
    let mut data = [(CHALLENGE_BYTES - challenge.len()) as u8; CHALLENGE_BYTES];
    data[..challenge.len()].copy_from_slice(challenge);
    Ok(data)
}

/// True when this computer has a hardware key that may answer a challenge. It looks at USB descriptors, and
/// at PC/SC cards that have a challenge-response applet; it never sends a challenge, so no key flashes.
pub fn available() -> bool {
    any_key(&Computer)
}

fn any_key(sources: &dyn Sources) -> bool {
    if !sources.usb().is_empty() {
        return true;
    }
    let Some(readers) = sources.readers() else { return false };
    for reader in readers.names() {
        match readers.connect(&reader).map(|card| card::selects_applet(&*card)) {
            Some(Ok(true)) => return true,
            Some(Err(_)) => return false,
            Some(Ok(false)) | None => {}
        }
    }
    false
}

/// Ask every key on this computer, with the usual time for a touch.
pub fn responses(challenge: &[u8]) -> Result<Responses, HardwareKeyError> {
    responses_with(challenge, TOUCH_TIMEOUT, &mut || {})
}

/// Every response that this computer's hardware keys give to `challenge`.
///
/// Each key is asked on slot 2, then slot 1; a slot that is not set up for challenge-response is skipped. A
/// USB YubiKey is also a smart card reader: a card whose serial number belongs to a key that already answered
/// over HID is not asked again, so the key flashes once. The error is `NO_KEY` when no key is found, and
/// another one when keys are found but none answers.
pub fn responses_with(
    challenge: &[u8],
    timeout: Duration,
    on_touch: &mut dyn FnMut(),
) -> Result<Responses, HardwareKeyError> {
    search(&Computer, challenge, timeout, on_touch)
}

/// What a search found so far.
#[derive(Default)]
struct Search {
    found: bool,
    answers: Vec<Secret>,
    failure: Option<HardwareKeyError>,
    /// The serial numbers of the USB keys that answered.
    answered: Vec<u32>,
    /// Time ended before every slot was asked.
    cut: bool,
}

fn search(
    sources: &dyn Sources,
    challenge: &[u8],
    timeout: Duration,
    on_touch: &mut dyn FnMut(),
) -> Result<Responses, HardwareKeyError> {
    /// One search at a time: two would mix their frames in one key.
    static LOCK: Mutex<()> = Mutex::new(());

    let deadline = Instant::now() + timeout;
    let challenge = padded(challenge)?;
    let mut search = Search::default();
    {
        let _lock = LOCK.lock();
        for open in sources.usb() {
            search.found = true;
            match open() {
                Ok(mut key) => search.ask_usb(&mut *key, &challenge, deadline, on_touch),
                Err(error) => search.failure = Some(error),
            }
        }
        if Instant::now() <= deadline
            && let Some(readers) = sources.readers()
        {
            for reader in readers.names() {
                if let Some(card) = readers.connect(&reader) {
                    search.found = true;
                    search.ask_card(&*card, &challenge, deadline)?;
                }
            }
        }
    }
    let mut unique: Vec<Secret> = Vec::new();
    for answer in search.answers {
        if !unique.iter().any(|known| bool::from(known.ct_eq(&answer))) {
            unique.push(answer);
        }
    }
    if !unique.is_empty() {
        return Ok(Responses { found: unique, complete: !search.cut });
    }
    Err(if search.found { search.failure.unwrap_or(NO_SLOT) } else { NO_KEY })
}

impl Search {
    fn ask_usb(
        &mut self,
        key: &mut dyn Transport,
        challenge: &[u8; CHALLENGE_BYTES],
        deadline: Instant,
        on_touch: &mut dyn FnMut(),
    ) {
        let before = self.answers.len();
        for command in SLOT_COMMANDS {
            match hid::hmac(key, command, challenge, deadline, on_touch) {
                Ok(answer) => self.answers.push(answer),
                Err(Fault::Rejected) => {}
                Err(Fault::Key(error)) => {
                    self.failure = Some(error);
                    self.cut |= error == NOT_TOUCHED;
                    break;
                }
            }
        }
        if self.answers.len() > before {
            self.answered.extend(hid::serial(key, deadline));
        }
    }

    fn ask_card(
        &mut self,
        card: &dyn card::Card,
        challenge: &[u8; CHALLENGE_BYTES],
        deadline: Instant,
    ) -> Result<(), HardwareKeyError> {
        if !self.answered.is_empty()
            && card::serial(card)?.is_some_and(|serial| self.answered.contains(&serial))
        {
            // The USB key that already answered.
            return Ok(());
        }
        for command in SLOT_COMMANDS {
            if deadline.saturating_duration_since(Instant::now()) < CARD_WAIT {
                self.failure.get_or_insert(NOT_TOUCHED);
                self.cut = true;
                break;
            }
            match card::hmac(card, command, challenge) {
                Ok(answer) => self.answers.push(answer),
                Err(Fault::Rejected) => {}
                Err(Fault::Key(error)) => {
                    self.failure = Some(error);
                    break;
                }
            }
        }
        Ok(())
    }
}
