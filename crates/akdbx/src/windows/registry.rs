//! Texts in the registry of this user.

use super::handle::{pcwstr, status, wide};
use std::io;
use windows::Win32::Foundation::{ERROR_SUCCESS, ERROR_UNSUPPORTED_TYPE};
use windows::Win32::System::Registry::{
    HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyW, RegGetValueW, RegSetKeyValueW,
};
use windows::core::PCWSTR;

/// Longer than every path.
const MAX_TEXT: usize = 32768;

/// The default value of a key, or `None` when the key or the value cannot be read. A value of another type counts as
/// an empty text.
pub fn read(key: &str) -> Option<String> {
    let key = wide(key).ok()?;
    let mut text = vec![0_u16; MAX_TEXT];
    let mut size = size_of_val(text.as_slice()) as u32;
    // SAFETY: the name has its end mark, and the call gets the size of the buffer in bytes with it.
    let result = unsafe {
        let place = Some(text.as_mut_ptr().cast());
        RegGetValueW(
            HKEY_CURRENT_USER,
            pcwstr(&key),
            PCWSTR::null(),
            RRF_RT_REG_SZ,
            None,
            place,
            Some(&mut size),
        )
    };
    match result {
        // The size counts the end mark.
        ERROR_SUCCESS => Some(String::from_utf16_lossy(text.get(..(size as usize / 2).saturating_sub(1))?)),
        ERROR_UNSUPPORTED_TYPE => Some(String::new()),
        _ => None,
    }
}

/// Set the default value of a key, which is made when it does not exist.
pub fn write(key: &str, text: &str) -> io::Result<()> {
    let (key, text) = (wide(key)?, wide(text)?);
    let size = size_of_val(text.as_slice()) as u32;
    // SAFETY: both texts have their end mark, and `size` is the size of the second one in bytes.
    status(unsafe {
        let data = Some(text.as_ptr().cast());
        RegSetKeyValueW(HKEY_CURRENT_USER, pcwstr(&key), PCWSTR::null(), REG_SZ.0, data, size)
    })
}

/// Delete a key that has no keys in it.
pub fn delete(key: &str) -> io::Result<()> {
    let key = wide(key)?;
    // SAFETY: the name has its end mark.
    status(unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, pcwstr(&key)) })
}
