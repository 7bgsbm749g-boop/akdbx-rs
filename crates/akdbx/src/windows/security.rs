//! Security descriptors of open objects, the accounts that this process trusts, and account SIDs.

use super::handle::{denied, os_error, pcwstr, raw, status, wide};
use super::names::is_account_sid;
use super::process::own_identity;
use super::rules::{self, Access, Entry, Kind};
use crate::runtime::client_sid;
use std::cell::Cell;
use std::ffi::c_void;
use std::io;
use std::os::windows::io::AsRawHandle;
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_OBJECT_TYPE,
};
use windows::Win32::Security::{
    ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorDacl,
    GetSecurityDescriptorOwner, LookupAccountNameW, LookupAccountSidW, OBJECT_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, SID_NAME_USE, SetKernelObjectSecurity, SidTypeUser,
};
use windows::core::{BOOL, PCWSTR, PWSTR};

const ACCESS_ALLOWED: u8 = 0;
const ACCESS_DENIED: u8 = 1;

/// A block that a system call allocated for this process.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: the block came from `LocalAlloc` and is freed once.
        unsafe { LocalFree(Some(HLOCAL(self.0))) };
    }
}

/// Take a text that a system call allocated.
///
/// # Safety
/// The pointer is a zero-terminated text from `LocalAlloc` that nothing else frees.
unsafe fn take_text(text: PWSTR) -> io::Result<String> {
    let owner = Local(text.0.cast());
    // SAFETY: the caller promises a zero-terminated text, and `owner` keeps it for this call.
    let result = unsafe { text.to_string() };
    drop(owner);
    result.map_err(|_| denied("a Windows text is damaged"))
}

/// The text of a SID.
///
/// # Safety
/// The pointer is a valid SID for the time of the call.
pub(super) unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = PWSTR::null();
    // SAFETY: the caller gives a valid SID, and a successful call gives the text away.
    unsafe {
        ConvertSidToStringSidW(sid, &mut text).map_err(os_error)?;
        take_text(text)
    }
}

/// An owner and an access list, for a new object or from an open one.
pub struct Descriptor(Local);

// SAFETY: the block is never changed after its creation, and any thread may free it.
unsafe impl Send for Descriptor {}
// SAFETY: as above; every method only reads.
unsafe impl Sync for Descriptor {}

impl Descriptor {
    pub fn parse(sddl: &str) -> io::Result<Descriptor> {
        let text = wide(sddl)?;
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the text has its end mark, and a successful call gives the descriptor away.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                pcwstr(&text),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .map_err(os_error)?;
        Ok(Descriptor(Local(descriptor.0)))
    }

    fn of(
        handle: HANDLE,
        kind: SE_OBJECT_TYPE,
        parts: OBJECT_SECURITY_INFORMATION,
    ) -> io::Result<Descriptor> {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `descriptor` is a valid place, and a successful call gives the descriptor away.
        status(unsafe {
            GetSecurityInfo(handle, kind, parts, None, None, None, None, Some(&mut descriptor))
        })?;
        Ok(Descriptor(Local(descriptor.0)))
    }

    fn pointer(&self) -> PSECURITY_DESCRIPTOR {
        PSECURITY_DESCRIPTOR(self.0.0)
    }

    /// The attributes of a new object with this descriptor, which no child process inherits. They are valid
    /// while the descriptor lives.
    pub(super) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: BOOL(0),
        }
    }

    /// The access list as a text.
    pub fn list_text(&self) -> io::Result<String> {
        let mut text = PWSTR::null();
        // SAFETY: the descriptor is valid while `self` lives, and a successful call gives the text away.
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.pointer(),
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                None,
            )
            .map_err(os_error)?;
            take_text(text)
        }
    }

    pub fn owner(&self) -> io::Result<String> {
        let (mut owner, mut defaulted) = (PSID::default(), BOOL(0));
        // SAFETY: the descriptor is valid while `self` lives, and the SID points into it.
        unsafe {
            GetSecurityDescriptorOwner(self.pointer(), &mut owner, &mut defaulted).map_err(os_error)?;
            if owner.is_invalid() {
                return Err(denied(rules::UNTRUSTED_OWNER));
            }
            sid_text(owner)
        }
    }

    fn entries(&self) -> io::Result<Option<Vec<Entry>>> {
        let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
        let mut list: *mut ACL = std::ptr::null_mut();
        // SAFETY: the descriptor is valid while `self` lives, and the list points into it.
        unsafe { GetSecurityDescriptorDacl(self.pointer(), &mut present, &mut list, &mut defaulted) }
            .map_err(os_error)?;
        if !present.as_bool() || list.is_null() {
            return Ok(None);
        }
        // SAFETY: the list is valid, see above.
        let count = unsafe { (*list).AceCount };
        let entry = |index: u16| -> io::Result<Entry> {
            let mut place = std::ptr::null_mut();
            // SAFETY: the list is valid. The system checked it, so an entry holds its header, and one that allows
            // or denies holds the mask and a whole SID after the header.
            unsafe {
                GetAce(list, u32::from(index), &mut place).map_err(os_error)?;
                let header = place.cast::<ACE_HEADER>().read_unaligned();
                let kind = match header.AceType {
                    ACCESS_ALLOWED => Kind::Allowed,
                    ACCESS_DENIED => Kind::Denied,
                    _ => {
                        return Ok(Entry {
                            kind: Kind::Other,
                            flags: header.AceFlags,
                            mask: 0,
                            sid: String::new(),
                        });
                    }
                };
                let mask = place.byte_add(size_of::<ACE_HEADER>()).cast::<u32>().read_unaligned();
                let sid = sid_text(PSID(place.byte_add(size_of::<ACE_HEADER>() + size_of::<u32>())))?;
                Ok(Entry { kind, flags: header.AceFlags, mask, sid })
            }
        };
        (0..count).map(entry).collect::<io::Result<_>>().map(Some)
    }

    pub fn access(&self) -> io::Result<Access> {
        Ok(Access { owner: self.owner()?, entries: self.entries()? })
    }

    /// Give a process or thread this access list. The list replaces every inherited entry.
    pub(super) fn guard(&self, handle: HANDLE) -> io::Result<()> {
        let parts = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        // SAFETY: the descriptor is valid while `self` lives.
        unsafe { SetKernelObjectSecurity(handle, parts, self.pointer()) }.map_err(os_error)
    }

    pub(super) fn set_list(&self, handle: HANDLE) -> io::Result<()> {
        // SAFETY: the descriptor is valid while `self` lives.
        unsafe { SetKernelObjectSecurity(handle, DACL_SECURITY_INFORMATION, self.pointer()) }
            .map_err(os_error)
    }
}

/// Who owns an open file or folder and who may use it.
pub fn file_access(handle: &impl AsRawHandle) -> io::Result<Access> {
    Descriptor::of(raw(handle), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)?
        .access()
}

/// The account that owns a pipe: the one that created its first instance. A program of an ordinary account can only
/// make itself the owner of what it creates.
pub fn pipe_owner(handle: &impl AsRawHandle) -> io::Result<String> {
    Descriptor::of(raw(handle), SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION)?.owner()
}

/// The access list of a process or thread.
pub(super) fn object_list(handle: HANDLE) -> io::Result<Descriptor> {
    Descriptor::of(handle, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION)
}

thread_local! {
    static VAULT_FILES: Cell<bool> = const { Cell::new(false) };
}

/// Whose files the checks of this thread trust, until this value is dropped.
#[must_use]
pub struct Scope {
    before: bool,
    /// The setting belongs to one thread.
    _thread: std::marker::PhantomData<*const ()>,
}

impl Scope {
    fn new(vault_files: bool) -> Scope {
        Scope { before: VAULT_FILES.replace(vault_files), _thread: std::marker::PhantomData }
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        VAULT_FILES.set(self.before);
    }
}

/// Check the vault, its folders, its key file and the akdbx files beside it.
///
/// A broker in its own account keeps the vault where the desktop user put it. In this scope that user is trusted as
/// the broker account is, so it may own these files and folders and have access to them. Outside of it, for the
/// broker's own state, TLS key and relay files, that user stays untrusted.
pub fn vault_files() -> Scope {
    Scope::new(true)
}

/// Inside of [`vault_files`]: code that can reach the broker's own state.
pub fn broker_files() -> Scope {
    Scope::new(false)
}

/// The access list of a file has no unsafe entry. A file that is not `private` is a folder above a private one.
pub fn check_access(handle: &impl AsRawHandle, private: bool) -> io::Result<()> {
    let own = own_identity()?;
    let client = if VAULT_FILES.get() { client_sid() } else { None };
    let mut trusted = vec![own.sid.as_str(), rules::SYSTEM, rules::ADMINISTRATORS, rules::TRUSTED_INSTALLER];
    trusted.extend(client.as_deref());
    file_access(handle)?.check_private(&trusted, private).map_err(denied)
}

/// This broker serves another user, and that user owns the file or folder or can change it.
pub fn client_can_change(handle: &impl AsRawHandle) -> io::Result<bool> {
    client_sid().map_or(Ok(false), |client| Ok(file_access(handle)?.changeable_by(&client)))
}

/// This account and the system only. `inherit`: also for the files that are made in the new folder.
/// `shared`: also the desktop user that this broker serves, for a vault that it saves in that user's folder.
pub fn private_descriptor(inherit: bool, shared: bool) -> io::Result<Descriptor> {
    let client = if shared {
        let refusal = || denied("only a broker that serves another user shares a file");
        Some(client_sid().ok_or_else(refusal)?)
    } else {
        None
    };
    Descriptor::parse(&rules::private_sddl(&own_identity()?.sid, inherit, client.as_deref()))
}

/// A SID in the memory of this process.
struct Sid(Local);

impl Sid {
    fn parse(text: &str) -> io::Result<Sid> {
        let text = wide(text)?;
        let mut sid = PSID::default();
        // SAFETY: the text has its end mark, and a successful call gives the SID away.
        unsafe { ConvertStringSidToSidW(pcwstr(&text), &mut sid) }.map_err(os_error)?;
        Ok(Sid(Local(sid.0)))
    }

    fn pointer(&self) -> PSID {
        PSID(self.0.0)
    }
}

fn parse_account(value: &str) -> Result<Sid, &'static str> {
    const NO_ACCOUNT: &str = "not an account SID (S-1-5-21-...)";
    if !is_account_sid(value) {
        return Err(NO_ACCOUNT);
    }
    let sid = Sid::parse(value).map_err(|_| NO_ACCOUNT)?;
    // Windows also reads other spellings of the same SID, such as leading zeros. The checks compare texts.
    // SAFETY: the SID is valid while `sid` lives.
    if unsafe { sid_text(sid.pointer()) }.ok().as_deref() != Some(value) {
        return Err("write the account SID as Windows does (whoami /user)");
    }
    Ok(sid)
}

/// Give a file or a folder the access list of a text.
#[cfg(test)]
pub(crate) fn set_list(path: &std::path::Path, sddl: &str) -> io::Result<()> {
    use windows::Win32::Security::SetFileSecurityW;
    let (path, descriptor) = (wide(path)?, Descriptor::parse(sddl)?);
    let what = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    // SAFETY: the name has its end mark, and the descriptor lives longer than the call.
    unsafe { SetFileSecurityW(pcwstr(&path), what, PSECURITY_DESCRIPTOR(descriptor.0.0)) }
        .ok()
        .map_err(os_error)
}

/// The SID of an account, by its name.
pub fn account_sid(account: &str) -> io::Result<String> {
    let account = wide(account)?;
    let (mut size, mut domain_size, mut kind) = (0, 0, SID_NAME_USE::default());
    // SAFETY: the name has its end mark. The first call only asks for the sizes; the second one gets buffers of these
    // sizes, and a successful call fills the first of them with a valid SID.
    unsafe {
        let name = pcwstr(&account);
        let _ = LookupAccountNameW(None, name, None, &mut size, None, &mut domain_size, &mut kind);
        let mut sid = vec![0_u32; (size as usize).div_ceil(size_of::<u32>()).max(1)];
        let mut domain = vec![0_u16; domain_size as usize + 1];
        let place = PSID(sid.as_mut_ptr().cast());
        let domain = Some(PWSTR(domain.as_mut_ptr()));
        LookupAccountNameW(None, name, Some(place), &mut size, domain, &mut domain_size, &mut kind)
            .map_err(os_error)?;
        sid_text(place)
    }
}

/// The name of an account as `DOMAIN\name`, and its kind.
fn account_name(sid: &Sid) -> io::Result<(String, SID_NAME_USE)> {
    let (mut name, mut domain) = ([0; 256], [0; 256]);
    let (mut name_size, mut domain_size) = (name.len() as u32, domain.len() as u32);
    let mut kind = SID_NAME_USE::default();
    // SAFETY: the SID is valid while `sid` lives, and each size is that of its buffer.
    unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid.pointer(),
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_size,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_size,
            &mut kind,
        )
    }
    .map_err(os_error)?;
    let text =
        |units: &[u16], size: u32| String::from_utf16_lossy(units.get(..size as usize).unwrap_or_default());
    Ok((format!(r"{}\{}", text(&domain, domain_size), text(&name, name_size)), kind))
}

/// The account of this process as `DOMAIN\name`.
pub fn own_account() -> io::Result<String> {
    Ok(account_name(&Sid::parse(&own_identity()?.sid)?)?.0)
}

/// The canonical text of a local or domain account's SID.
pub fn check_account_sid(value: &str) -> Result<(), &'static str> {
    parse_account(value).map(|_| ())
}

/// The SID of another user account that this computer knows.
pub fn check_client_sid(value: &str) -> Result<(), &'static str> {
    const NOT_ANOTHER: &str = "the client SID must name another Windows user account (S-1-5-21-...)";
    let sid = parse_account(value).map_err(|_| NOT_ANOTHER)?;
    if own_identity().map_err(|_| NOT_ANOTHER)?.sid == value {
        return Err(NOT_ANOTHER);
    }
    let (_, kind) =
        account_name(&sid).map_err(|_| "the client SID names no account that this computer knows")?;
    if kind == SidTypeUser { Ok(()) } else { Err("the client SID must name a user account, not a group") }
}
