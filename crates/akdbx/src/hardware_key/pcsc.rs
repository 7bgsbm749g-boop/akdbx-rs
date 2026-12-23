//! Smart card readers through the PC/SC library of the system, loaded at run time.

use super::card::{Card, Readers};
use super::{HardwareKeyError, NOT_READ, Secret};
use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use zeroize::Zeroizing;

/// The integer types of each library, and the names that differ.
#[cfg(target_os = "linux")]
mod platform {
    use std::ffi::{CStr, c_long, c_ulong};
    pub type Handle = c_long;
    pub type Dword = c_ulong;
    pub type Status = c_long;
    pub const LIBRARY: &CStr = c"libpcsclite.so.1";
    pub const LIST_READERS: &CStr = c"SCardListReaders";
    pub const CONNECT: &CStr = c"SCardConnect";
}
#[cfg(target_os = "macos")]
mod platform {
    use std::ffi::CStr;
    pub type Handle = i32;
    pub type Dword = u32;
    pub type Status = i32;
    pub const LIBRARY: &CStr = c"/System/Library/Frameworks/PCSC.framework/PCSC";
    pub const LIST_READERS: &CStr = c"SCardListReaders";
    pub const CONNECT: &CStr = c"SCardConnect";
}
#[cfg(windows)]
mod platform {
    use std::ffi::CStr;
    pub type Handle = usize;
    pub type Dword = u32;
    pub type Status = i32;
    pub const LIBRARY: &CStr = c"winscard.dll";
    pub const LIST_READERS: &CStr = c"SCardListReadersA";
    pub const CONNECT: &CStr = c"SCardConnectA";
}
use platform::{Dword, Handle, Status};

const SCOPE_SYSTEM: Dword = 2;
const SHARE_SHARED: Dword = 2;
/// T=0 or T=1.
const PROTOCOLS: Dword = 3;
const LEAVE_CARD: Dword = 0;
/// 256 bytes of data and the status.
const MAX_ANSWER: usize = 258;
const MAX_NAMES: Dword = 65536;

#[repr(C)]
struct IoRequest {
    protocol: Dword,
    size: Dword,
}

struct Api {
    establish: unsafe extern "system" fn(Dword, *const c_void, *const c_void, *mut Handle) -> Status,
    release: unsafe extern "system" fn(Handle) -> Status,
    list: unsafe extern "system" fn(Handle, *const c_char, *mut c_char, *mut Dword) -> Status,
    connect:
        unsafe extern "system" fn(Handle, *const c_char, Dword, Dword, *mut Handle, *mut Dword) -> Status,
    transmit: unsafe extern "system" fn(
        Handle,
        *const IoRequest,
        *const u8,
        Dword,
        *mut c_void,
        *mut u8,
        *mut Dword,
    ) -> Status,
    disconnect: unsafe extern "system" fn(Handle, Dword) -> Status,
}

#[cfg(unix)]
mod loader {
    use std::ffi::{CStr, c_void};

    pub fn load(name: &CStr) -> *mut c_void {
        // SAFETY: the name ends in a zero byte. The library is a system library.
        unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) }
    }

    pub fn symbol(library: *mut c_void, name: &CStr) -> *mut c_void {
        // SAFETY: `library` came from `load`, and is never closed.
        unsafe { libc::dlsym(library, name.as_ptr()) }
    }
}

#[cfg(windows)]
mod loader {
    use std::ffi::{CStr, c_char, c_void};

    /// Search only in the system folder.
    const SEARCH_SYSTEM32: u32 = 0x800;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExA(name: *const c_char, file: *mut c_void, flags: u32) -> *mut c_void;
        fn GetProcAddress(library: *mut c_void, name: *const c_char) -> *mut c_void;
    }

    pub fn load(name: &CStr) -> *mut c_void {
        // SAFETY: the name ends in a zero byte. The library is a system library.
        unsafe { LoadLibraryExA(name.as_ptr(), std::ptr::null_mut(), SEARCH_SYSTEM32) }
    }

    pub fn symbol(library: *mut c_void, name: &CStr) -> *mut c_void {
        // SAFETY: `library` came from `load`, and is never closed.
        unsafe { GetProcAddress(library, name.as_ptr()) }
    }
}

impl Api {
    /// The library stays loaded, because its functions are kept. A computer that gets it later needs no
    /// restart: only a loaded library is remembered.
    fn get() -> Option<&'static Api> {
        static API: OnceLock<Api> = OnceLock::new();
        if let Some(api) = API.get() {
            return Some(api);
        }
        let api = Self::load()?;
        Some(API.get_or_init(|| api))
    }

    // The fields give the types.
    #[allow(clippy::missing_transmute_annotations)]
    fn load() -> Option<Api> {
        let library = Some(loader::load(platform::LIBRARY)).filter(|library| !library.is_null())?;
        let symbol = |name: &CStr| Some(loader::symbol(library, name)).filter(|found| !found.is_null());
        // SAFETY: each type is the one that the PC/SC header of this system gives the function.
        unsafe {
            Some(Api {
                establish: std::mem::transmute(symbol(c"SCardEstablishContext")?),
                release: std::mem::transmute(symbol(c"SCardReleaseContext")?),
                list: std::mem::transmute(symbol(platform::LIST_READERS)?),
                connect: std::mem::transmute(symbol(platform::CONNECT)?),
                transmit: std::mem::transmute(symbol(c"SCardTransmit")?),
                disconnect: std::mem::transmute(symbol(c"SCardDisconnect")?),
            })
        }
    }
}

struct Service {
    api: &'static Api,
    context: Handle,
}

/// The readers of this computer, or `None` without the library or its service.
pub(super) fn readers() -> Option<Box<dyn Readers>> {
    let api = Api::get()?;
    let mut context = 0;
    // SAFETY: `context` lives through the call, and the reserved arguments are null.
    let status = unsafe { (api.establish)(SCOPE_SYSTEM, null(), null(), &mut context) };
    if status == 0 { Some(Box::new(Service { api, context })) } else { None }
}

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: `readers` made this context, and no card of it is left.
        unsafe { (self.api.release)(self.context) };
    }
}

impl Readers for Service {
    fn names(&self) -> Vec<Vec<u8>> {
        let mut size = 0;
        // SAFETY: without a buffer the function writes only the size.
        let status = unsafe { (self.api.list)(self.context, null(), null_mut(), &mut size) };
        if status != 0 || !(1..=MAX_NAMES).contains(&size) {
            return Vec::new();
        }
        let mut names = vec![0_u8; size as usize];
        // SAFETY: `size` is the size of the buffer.
        let status = unsafe { (self.api.list)(self.context, null(), names.as_mut_ptr().cast(), &mut size) };
        if status != 0 {
            return Vec::new();
        }
        names.truncate(size as usize);
        names.split(|byte| *byte == 0).filter(|name| !name.is_empty()).map(<[u8]>::to_vec).collect()
    }

    fn connect(&self, reader: &[u8]) -> Option<Box<dyn Card + '_>> {
        let reader = CString::new(reader).ok()?;
        let (mut handle, mut protocol) = (0, 0);
        // SAFETY: the name ends in a zero byte, and both results live through the call.
        let status = unsafe {
            (self.api.connect)(
                self.context,
                reader.as_ptr(),
                SHARE_SHARED,
                PROTOCOLS,
                &mut handle,
                &mut protocol,
            )
        };
        if status == 0 { Some(Box::new(Connection { api: self.api, handle, protocol })) } else { None }
    }
}

struct Connection {
    api: &'static Api,
    handle: Handle,
    protocol: Dword,
}

impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: `connect` made this handle.
        unsafe { (self.api.disconnect)(self.handle, LEAVE_CARD) };
    }
}

impl Card for Connection {
    fn exchange(&self, apdu: &[u8]) -> Result<(Secret, u16), HardwareKeyError> {
        let request = IoRequest { protocol: self.protocol, size: size_of::<IoRequest>() as Dword };
        let mut answer = Zeroizing::new([0_u8; MAX_ANSWER]);
        let mut size = MAX_ANSWER as Dword;
        // SAFETY: both sizes are the sizes of their buffers, which live through the call.
        let status = unsafe {
            (self.api.transmit)(
                self.handle,
                &request,
                apdu.as_ptr(),
                apdu.len() as Dword,
                null_mut(),
                answer.as_mut_ptr(),
                &mut size,
            )
        };
        let answer = answer.get(..size as usize).filter(|_| status == 0).ok_or(NOT_READ)?;
        let (data, status) = answer.split_last_chunk().ok_or(NOT_READ)?;
        Ok((Zeroizing::new(data.to_vec()), u16::from_be_bytes(*status)))
    }
}
