//! The same protocol on smart cards, as APDUs.

use super::{CHALLENGE_BYTES, Fault, HardwareKeyError, RESPONSE_BYTES, Secret};

/// Applets that answer the challenge command.
pub(super) const APPLETS: [&[u8]; 3] = [
    // YubiKey OTP
    &[0xa0, 0, 0, 5, 0x27, 0x20, 1],
    // YubiKey OATH, and the Secrets app of a Nitrokey 3
    &[0xa0, 0, 0, 5, 0x27, 0x21, 1],
    // Fidesmo
    &[0xa0, 0, 0, 6, 0x17, 0, 7, 0x53, 0x4e, 0xaf, 1],
];
const DONE: u16 = 0x9000;

/// The smart card readers of this computer.
pub(super) trait Readers {
    fn names(&self) -> Vec<Vec<u8>>;
    /// The card in a reader, or `None` when it has none.
    fn connect(&self, reader: &[u8]) -> Option<Box<dyn Card + '_>>;
}

/// A connected card. It disconnects on drop.
pub(super) trait Card {
    /// Send one APDU; the answer is its data and status.
    fn exchange(&self, apdu: &[u8]) -> Result<(Secret, u16), HardwareKeyError>;
}

/// Send `apdu`; while the card answers 61xx, fetch the rest with GET RESPONSE.
pub(super) fn transmit(card: &dyn Card, apdu: &[u8]) -> Result<(Secret, u16), HardwareKeyError> {
    let (mut data, mut status) = card.exchange(apdu)?;
    for _ in 0..8 {
        if status >> 8 != 0x61 {
            break;
        }
        let (more, next) = card.exchange(&[0, 0xc0, 0, 0, status as u8])?;
        let mut all = Secret::new(Vec::with_capacity(data.len() + more.len()));
        all.extend_from_slice(&data);
        all.extend_from_slice(&more);
        (data, status) = (all, next);
    }
    Ok((data, status))
}

fn select(card: &dyn Card, applet: &[u8]) -> Result<bool, HardwareKeyError> {
    let apdu = [&[0, 0xa4, 4, 0, applet.len() as u8], applet].concat();
    Ok(transmit(card, &apdu)?.1 == DONE)
}

/// True when the card has one of the challenge-response applets (no challenge is sent).
pub(super) fn selects_applet(card: &dyn Card) -> Result<bool, HardwareKeyError> {
    for applet in APPLETS {
        if select(card, applet)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The serial number of a card with the YubiKey OTP applet (no touch), or `None`.
pub(super) fn serial(card: &dyn Card) -> Result<Option<u32>, HardwareKeyError> {
    if !select(card, APPLETS[0])? {
        return Ok(None);
    }
    let (data, status) = transmit(card, &[0, 1, 0x10, 0])?;
    Ok(data.as_slice().try_into().ok().filter(|_| status == DONE).map(u32::from_be_bytes))
}

/// Select a challenge-response applet and send the challenge.
pub(super) fn hmac(card: &dyn Card, command: u8, challenge: &[u8; CHALLENGE_BYTES]) -> Result<Secret, Fault> {
    if !selects_applet(card)? {
        return Err(Fault::Rejected);
    }
    let apdu = [&[0, 1, command, 0, CHALLENGE_BYTES as u8], &challenge[..]].concat();
    let (data, status) = transmit(card, &apdu)?;
    if status == DONE && data.len() == RESPONSE_BYTES { Ok(data) } else { Err(Fault::Rejected) }
}
