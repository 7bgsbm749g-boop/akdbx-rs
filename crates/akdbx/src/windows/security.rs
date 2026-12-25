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
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, EXPLICIT_ACCESS_W,
    GRANT_ACCESS, GetSecurityInfo, REVOKE_ACCESS, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
    SE_OBJECT_TYPE, SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorControl,
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, InitializeSecurityDescriptor, LookupAccountNameW,
    LookupAccountSidW, NO_INHERITANCE, OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_AUTO_INHERITED,
    SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR_CONTROL, SID_NAME_USE,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, SetKernelObjectSecurity, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, SidTypeUser, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::core::{BOOL, PCWSTR, PWSTR};

const ACCESS_ALLOWED: u8 = 0;
const ACCESS_DENIED: u8 = 1;
const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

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

/// Parts of a security descriptor as a text.
///
/// # Safety
/// The descriptor and what it points to are valid.
unsafe fn descriptor_text(
    descriptor: PSECURITY_DESCRIPTOR,
    parts: OBJECT_SECURITY_INFORMATION,
) -> io::Result<String> {
    let mut text = PWSTR::null();
    // SAFETY: the caller gives a valid descriptor, and a successful call gives the text away.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            parts,
            &mut text,
            None,
        )
        .map_err(os_error)?;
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
        self.text(DACL_SECURITY_INFORMATION)
    }

    fn text(&self, parts: OBJECT_SECURITY_INFORMATION) -> io::Result<String> {
        // SAFETY: the descriptor is valid while `self` lives.
        unsafe { descriptor_text(self.pointer(), parts) }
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
        let list = self.list()?;
        if list.is_null() {
            return Ok(None);
        }
        // SAFETY: the list is valid while `self` lives.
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

    fn control(&self) -> io::Result<SECURITY_DESCRIPTOR_CONTROL> {
        let (mut control, mut revision) = (0, 0);
        // SAFETY: the descriptor is valid while `self` lives, and both places are valid.
        unsafe { GetSecurityDescriptorControl(self.pointer(), &mut control, &mut revision) }
            .map_err(os_error)?;
        Ok(SECURITY_DESCRIPTOR_CONTROL(control))
    }

    /// The access list, which lives as long as `self`. Null without one.
    fn list(&self) -> io::Result<*mut ACL> {
        let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
        let mut list = std::ptr::null_mut();
        // SAFETY: the descriptor is valid while `self` lives, and the list points into it.
        unsafe { GetSecurityDescriptorDacl(self.pointer(), &mut present, &mut list, &mut defaulted) }
            .map_err(os_error)?;
        Ok(if present.as_bool() { list } else { std::ptr::null_mut() })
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

const OWNER_AND_LIST: OBJECT_SECURITY_INFORMATION =
    OBJECT_SECURITY_INFORMATION(OWNER_SECURITY_INFORMATION.0 | DACL_SECURITY_INFORMATION.0);

/// The owner and the access list of an open file or folder, as a text.
pub fn file_security(handle: &impl AsRawHandle) -> io::Result<String> {
    Descriptor::of(raw(handle), SE_FILE_OBJECT, OWNER_AND_LIST)?.text(OWNER_AND_LIST)
}

/// What to write: the access list, with or without the entries that the folder above gives.
fn with_protection(control: SECURITY_DESCRIPTOR_CONTROL) -> OBJECT_SECURITY_INFORMATION {
    let is_protected = control.contains(SE_DACL_PROTECTED);
    DACL_SECURITY_INFORMATION
        | if is_protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        }
}

/// Give an open file or folder the owner and the access list of a text.
pub fn set_file_security(handle: &impl AsRawHandle, sddl: &str) -> io::Result<()> {
    let descriptor = Descriptor::parse(sddl)?;
    let (mut owner, mut defaulted) = (PSID::default(), BOOL(0));
    let parts = OWNER_SECURITY_INFORMATION | with_protection(descriptor.control()?);
    // SAFETY: the owner and the list point into the descriptor, which lives longer than the calls.
    status(unsafe {
        GetSecurityDescriptorOwner(descriptor.pointer(), &mut owner, &mut defaulted).map_err(os_error)?;
        let list = descriptor.list()?.cast_const();
        SetSecurityInfo(raw(handle), SE_FILE_OBJECT, parts, Some(owner), None, Some(list), None)
    })
}

/// An access list with changed entries, and the protection of the earlier one.
struct NewList {
    list: Local,
    control: SECURITY_DESCRIPTOR_CONTROL,
    /// The change is also for the files and folders below.
    goes_below: bool,
}

impl NewList {
    /// The list after `sid` gets the rights in addition to its entries, or loses all its explicit entries. `None` when
    /// there is nothing to change. An object without a list, which everybody can use, stays as it is.
    fn after(before: &Descriptor, sid: &str, grant: Option<(u32, bool)>) -> io::Result<Option<NewList>> {
        let Some(entries) = before.entries()? else { return Ok(None) };
        let own: Vec<&Entry> =
            entries.iter().filter(|entry| entry.is_explicit() && entry.sid == sid).collect();
        let goes_below = match grant {
            Some((_, below)) => below,
            None if own.is_empty() => return Ok(None),
            None => own.iter().any(|entry| entry.goes_below()),
        };
        let sid = Sid::parse(sid)?;
        let change = EXPLICIT_ACCESS_W {
            grfAccessPermissions: grant.map_or(0, |(rights, _)| rights),
            grfAccessMode: if grant.is_some() { GRANT_ACCESS } else { REVOKE_ACCESS },
            grfInheritance: match grant {
                Some((_, true)) => SUB_CONTAINERS_AND_OBJECTS_INHERIT,
                _ => NO_INHERITANCE,
            },
            Trustee: TRUSTEE_W {
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: PWSTR(sid.pointer().0.cast()),
                ..Default::default()
            },
        };
        let mut list = std::ptr::null_mut();
        // SAFETY: the SID and the earlier list live longer than the call, and a successful call gives the list away.
        status(unsafe { SetEntriesInAclW(Some(&[change]), Some(before.list()?), &mut list) })?;
        let control = before.control()? & (SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED);
        Ok(Some(NewList { list: Local(list.cast()), control, goes_below }))
    }

    /// Use the list in a descriptor with its protection.
    fn with<T>(&self, call: impl FnOnce(PSECURITY_DESCRIPTOR) -> io::Result<T>) -> io::Result<T> {
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let pointer = PSECURITY_DESCRIPTOR((&raw mut descriptor).cast());
        let kept = SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED;
        // SAFETY: the descriptor is a valid place, and it and the list live longer than the calls.
        unsafe {
            InitializeSecurityDescriptor(pointer, SECURITY_DESCRIPTOR_REVISION).map_err(os_error)?;
            SetSecurityDescriptorDacl(pointer, true, Some(self.list.0.cast()), false).map_err(os_error)?;
            SetSecurityDescriptorControl(pointer, kept, self.control).map_err(os_error)?;
        }
        call(pointer)
    }
}

/// Add rights (and whether they are also for everything below) to the entries of an account on an open file or folder,
/// or take away all its explicit entries. Return whether the list changed.
///
/// Only an entry that others inherit goes to the files below: Windows then writes the access list of every file under
/// the folder, which for the user's own folder is the whole profile. An entry for this object alone is written as it
/// is, and the object keeps its inheritance.
pub fn change_entries(handle: &impl AsRawHandle, sid: &str, grant: Option<(u32, bool)>) -> io::Result<bool> {
    let before = Descriptor::of(raw(handle), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION)?;
    let Some(new) = NewList::after(&before, sid, grant)? else { return Ok(false) };
    if new.goes_below {
        let list = Some(new.list.0.cast_const().cast());
        // SAFETY: the list lives longer than the call.
        status(unsafe {
            let parts = with_protection(new.control);
            SetSecurityInfo(raw(handle), SE_FILE_OBJECT, parts, None, None, list, None)
        })?;
    } else {
        new.with(|descriptor| {
            // SAFETY: the descriptor and its list live longer than the call.
            unsafe { SetKernelObjectSecurity(raw(handle), DACL_SECURITY_INFORMATION, descriptor) }
                .map_err(os_error)
        })?;
    }
    Ok(true)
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
pub(super) struct Sid(Local);

impl Sid {
    pub(super) fn parse(text: &str) -> io::Result<Sid> {
        let text = wide(text)?;
        let mut sid = PSID::default();
        // SAFETY: the text has its end mark, and a successful call gives the SID away.
        unsafe { ConvertStringSidToSidW(pcwstr(&text), &mut sid) }.map_err(os_error)?;
        Ok(Sid(Local(sid.0)))
    }

    pub(super) fn pointer(&self) -> PSID {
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
    find_account(account).map(|(sid, _)| sid)
}

/// The SID of a name, and whether it is a user account.
pub fn find_account(name: &str) -> io::Result<(String, bool)> {
    let account = wide(name)?;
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
        Ok((sid_text(place)?, kind == SidTypeUser))
    }
}

/// The canonical text of a local or domain account's SID.
pub fn check_account_sid(value: &str) -> Result<(), &'static str> {
    parse_account(value).map(|_| ())
}

/// The name of a SID.
pub struct AccountName {
    pub domain: String,
    pub name: String,
    pub is_user: bool,
}

fn name_of(sid: &Sid) -> io::Result<AccountName> {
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
    // A successful call gives the sizes without the end marks.
    let text =
        |units: &[u16], size: u32| String::from_utf16_lossy(&units[..(size as usize).min(units.len())]);
    Ok(AccountName {
        domain: text(&domain, domain_size),
        name: text(&name, name_size),
        is_user: kind == SidTypeUser,
    })
}

/// The name of an account, by its SID.
pub fn account_name(sid: &str) -> io::Result<AccountName> {
    name_of(&Sid::parse(sid)?)
}

/// The account of this process as `DOMAIN\name`.
pub fn own_account() -> io::Result<String> {
    let account = account_name(&own_identity()?.sid)?;
    Ok(format!(r"{}\{}", account.domain, account.name))
}

/// The SID of another user account that this computer knows.
pub fn check_client_sid(value: &str) -> Result<(), &'static str> {
    const NOT_ANOTHER: &str = "the client SID must name another Windows user account (S-1-5-21-...)";
    let sid = parse_account(value).map_err(|_| NOT_ANOTHER)?;
    if own_identity().map_err(|_| NOT_ANOTHER)?.sid == value {
        return Err(NOT_ANOTHER);
    }
    let account = name_of(&sid).map_err(|_| "the client SID names no account that this computer knows")?;
    if account.is_user { Ok(()) } else { Err("the client SID must name a user account, not a group") }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "S-1-5-21-1-2-3-1001";
    const BROKER: &str = "S-1-5-21-1-2-3-1002";
    const MODIFY: u32 = 0x0013_01BF;

    /// The access list of a text after a change, and whether the change goes below.
    fn after(sddl: &str, grant: Option<(u32, bool)>) -> Option<(String, bool)> {
        let new = NewList::after(&Descriptor::parse(sddl).unwrap(), BROKER, grant).unwrap()?;
        // SAFETY: the descriptor is valid during the call.
        let text = new.with(|descriptor| unsafe { descriptor_text(descriptor, DACL_SECURITY_INFORMATION) });
        Some((text.unwrap(), new.goes_below))
    }

    #[test]
    fn an_entry_for_a_folder_alone_does_not_go_below_and_keeps_the_inheritance() {
        let inherited = format!("(A;OICIID;FA;;;SY)(A;OICIID;FA;;;{USER})");
        for flags in ["AI", "P", "PAI", ""] {
            let list = format!("D:{flags}{inherited}");
            let (text, below) = after(&list, Some((0x0012_00A9, false))).unwrap();
            assert_eq!(text, format!("D:{flags}(A;;0x1200a9;;;{BROKER}){inherited}"));
            assert!(!below);
            // Without its entry the list is as it was.
            assert_eq!(after(&text, None), Some((list, false)));
        }
    }

    #[test]
    fn an_entry_that_others_inherit_goes_below_when_it_comes_and_when_it_goes() {
        let list = format!("D:AI(A;OICIID;FA;;;{USER})");
        let (text, below) = after(&list, Some((MODIFY, true))).unwrap();
        assert_eq!(text, format!("D:AI(A;OICI;0x1301bf;;;{BROKER})(A;OICIID;FA;;;{USER})"));
        assert!(below);
        assert_eq!(after(&text, None), Some((list, true)));
    }

    #[test]
    fn nothing_changes_without_an_explicit_entry_or_a_list() {
        let inherited = format!("D:AI(A;OICIID;FA;;;{BROKER})(A;OICIID;FA;;;{USER})");
        assert_eq!(after(&inherited, None), None);
        assert_eq!(after(&format!("O:{USER}"), Some((MODIFY, true))), None);
        // Wine reads this text as an empty list.
        assert!(after("D:NO_ACCESS_CONTROL", Some((MODIFY, true))).is_none() || crate::testing::is_wine());
        // The entries of others stay.
        let others = format!("D:(A;;FA;;;{USER})");
        let list = format!("D:(A;;FR;;;{BROKER})(A;;FA;;;{USER})");
        assert_eq!(after(&list, None), Some((others, false)));
    }

    #[test]
    fn the_accounts_of_the_system_have_names() {
        let system = account_name(rules::SYSTEM).unwrap();
        assert!(!system.name.is_empty() && !system.is_user);
        let own = own_identity().unwrap();
        let name = account_name(&own.sid).unwrap();
        assert!(name.is_user);
        assert_eq!(
            find_account(&format!(r"{}\{}", name.domain, name.name)).unwrap(),
            (own.sid.clone(), true)
        );
        assert!(find_account("akdbx-synthetic-none").is_err());
    }
}
