//! Random tokens from the operating system.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Fill an array. A system without random numbers cannot run a broker, so a failure ends the operation.
pub fn bytes<const N: usize>() -> [u8; N] {
    let mut data = [0; N];
    getrandom::fill(&mut data).expect("the system gives random numbers");
    data
}

pub fn vec(size: usize) -> Vec<u8> {
    let mut data = vec![0; size];
    getrandom::fill(&mut data).expect("the system gives random numbers");
    data
}

/// `size` random bytes as hex.
pub fn hex(size: usize) -> String {
    crate::versions::hex(&vec(size))
}

/// `size` random bytes as URL-safe Base64 without padding.
pub fn url_safe(size: usize) -> String {
    URL_SAFE_NO_PAD.encode(vec(size))
}

/// A uniform number below `limit`.
pub fn below(limit: u32) -> u32 {
    assert!(limit > 0, "a limit above zero");
    let end = u32::MAX - u32::MAX % limit;
    loop {
        let value = u32::from_le_bytes(bytes());
        if value < end {
            return value % limit;
        }
    }
}
