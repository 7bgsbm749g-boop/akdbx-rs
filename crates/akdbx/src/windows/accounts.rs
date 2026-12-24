//! The accounts of this computer: their names, and a local account that runs a service.

use super::handle::{pcwstr, wide};
use super::registry;
use super::rules::ADMINISTRATORS;
use super::security::{Sid, account_name};
use super::service::session_text;
use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use windows::Win32::Foundation::{ERROR_MEMBER_IN_ALIAS, WIN32_ERROR};
use windows::Win32::NetworkManagement::NetManagement::{
    LG_INCLUDE_INDIRECT, LOCALGROUP_MEMBERS_INFO_3, LOCALGROUP_USERS_INFO_0, MAX_PREFERRED_LENGTH,
    NERR_UserNotFound, NetApiBufferFree, NetLocalGroupAddMembers, NetUserAdd, NetUserGetInfo,
    NetUserGetLocalGroups, NetUserSetInfo, UF_DONT_EXPIRE_PASSWD, UF_PASSWD_CANT_CHANGE, UF_SCRIPT,
    USER_INFO_1, USER_INFO_1003, USER_PRIV_USER,
};
use windows::Win32::Security::Authentication::Identity::{
    LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaAddAccountRights, LsaClose,
    LsaNtStatusToWinError, LsaOpenPolicy,
};
use windows::Win32::System::RemoteDesktop::{WTSDomainName, WTSGetActiveConsoleSessionId, WTSUserName};
use windows::core::{PCWSTR, PWSTR};
use zeroize::Zeroizing;

const USERS: &str = "S-1-5-32-545";
const PROFILES: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const HIDDEN: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList";
const POLICY_ALL_ACCESS: u32 = 0x000F_0FFF;
const NO_SESSION: u32 = u32::MAX;

fn net(code: u32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

/// A block that a network management call allocated.
struct Block(*mut u8);

impl Drop for Block {
    fn drop(&mut self) {
        // SAFETY: the block came from such a call and is freed once.
        unsafe { NetApiBufferFree(Some(self.0.cast())) };
    }
}

/// `DOMAIN\name` of the user at the console of this computer.
pub fn console_user() -> Option<String> {
    // SAFETY: this call has no conditions.
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == NO_SESSION {
        return None;
    }
    let name = session_text(session, WTSUserName).ok()?;
    let domain = session_text(session, WTSDomainName).ok()?;
    (!name.is_empty()).then(|| format!(r"{domain}\{name}"))
}

/// The profile folder of an account that has logged on here.
pub fn profile(sid: &str) -> Option<PathBuf> {
    registry::machine_text(&format!(r"{PROFILES}\{sid}"), "ProfileImagePath")
        .map(|path| OsString::from(path).into())
}

/// The comment of a local account, or `None` when there is no such account.
pub fn comment(name: &str) -> io::Result<Option<String>> {
    let name = wide(name)?;
    let mut place = std::ptr::null_mut();
    // SAFETY: the name has its end mark, and a successful call gives a block with this structure, whose text has its
    // end mark and is in the block.
    unsafe {
        let code = NetUserGetInfo(PCWSTR::null(), pcwstr(&name), 1, &mut place);
        if code == NERR_UserNotFound {
            return Ok(None);
        }
        net(code)?;
        let block = Block(place);
        let comment = block.0.cast::<USER_INFO_1>().read().usri1_comment;
        Ok(Some(if comment.is_null() { String::new() } else { String::from_utf16_lossy(comment.as_wide()) }))
    }
}

/// Create a local account that is one of Users. Its password does not expire.
pub fn create(name: &str, password: &str, comment: &str) -> io::Result<()> {
    let (mut name, mut comment) = (wide(name)?, wide(comment)?);
    let mut password = Zeroizing::new(wide(password)?);
    let account = USER_INFO_1 {
        usri1_name: PWSTR(name.as_mut_ptr()),
        usri1_password: PWSTR(password.as_mut_ptr()),
        usri1_priv: USER_PRIV_USER,
        usri1_comment: PWSTR(comment.as_mut_ptr()),
        usri1_flags: UF_SCRIPT | UF_DONT_EXPIRE_PASSWD | UF_PASSWD_CANT_CHANGE,
        ..Default::default()
    };
    // SAFETY: the structure is that of level 1, and its texts have their end marks and live during the call.
    net(unsafe { NetUserAdd(PCWSTR::null(), 1, (&raw const account).cast(), None) })?;
    // The group has another name in other languages.
    let group = wide(account_name(USERS)?.name)?;
    let member = LOCALGROUP_MEMBERS_INFO_3 { lgrmi3_domainandname: account.usri1_name };
    // SAFETY: the structure is that of level 3, and the names have their end marks and live during the call.
    let code =
        unsafe { NetLocalGroupAddMembers(PCWSTR::null(), pcwstr(&group), 3, (&raw const member).cast(), 1) };
    if WIN32_ERROR(code) == ERROR_MEMBER_IN_ALIAS { Ok(()) } else { net(code) }
}

pub fn set_password(name: &str, password: &str) -> io::Result<()> {
    let name = wide(name)?;
    let mut password = Zeroizing::new(wide(password)?);
    let change = USER_INFO_1003 { usri1003_password: PWSTR(password.as_mut_ptr()) };
    // SAFETY: the structure is that of level 1003, and both texts have their end marks and live during the call.
    net(unsafe { NetUserSetInfo(PCWSTR::null(), pcwstr(&name), 1003, (&raw const change).cast(), None) })
}

/// Whether a user is one of Administrators, also through another group.
pub fn is_administrator(user: &str) -> io::Result<bool> {
    let administrators = account_name(ADMINISTRATORS)?.name;
    let user = wide(user)?;
    let (mut place, mut count, mut total) = (std::ptr::null_mut(), 0, 0);
    // SAFETY: the name has its end mark, and a successful call gives a block with `count` of these structures, whose
    // texts have their end marks and are in the block.
    unsafe {
        net(NetUserGetLocalGroups(
            PCWSTR::null(),
            pcwstr(&user),
            0,
            LG_INCLUDE_INDIRECT,
            &mut place,
            MAX_PREFERRED_LENGTH,
            &mut count,
            &mut total,
        ))?;
        let block = Block(place);
        let groups = block.0.cast::<LOCALGROUP_USERS_INFO_0>();
        Ok((0..count as usize).any(|index| {
            let name = groups.add(index).read().lgrui0_name;
            String::from_utf16_lossy(name.as_wide()) == administrators
        }))
    }
}

/// The local security policy.
struct Policy(LSA_HANDLE);

impl Drop for Policy {
    fn drop(&mut self) {
        // SAFETY: the handle is open and is closed once.
        let _ = unsafe { LsaClose(self.0) };
    }
}

/// Let an account log on as a service.
pub fn grant_service_logon(sid: &str) -> io::Result<()> {
    let sid = Sid::parse(sid)?;
    let mut right: Vec<u16> = "SeServiceLogonRight".encode_utf16().collect();
    let size = size_of_val(right.as_slice()) as u16;
    let right = LSA_UNICODE_STRING { Length: size, MaximumLength: size, Buffer: PWSTR(right.as_mut_ptr()) };
    let mut policy = LSA_HANDLE::default();
    let attributes = LSA_OBJECT_ATTRIBUTES::default();
    // SAFETY: the places are valid, the SID and the text with its size live during the calls, and a successful open
    // gives the handle away.
    unsafe {
        let check = |status| net(LsaNtStatusToWinError(status));
        check(LsaOpenPolicy(None, &attributes, POLICY_ALL_ACCESS, &mut policy))?;
        let policy = Policy(policy);
        check(LsaAddAccountRights(policy.0, sid.pointer(), &[right]))
    }
}

/// Leave an account out of the sign-in screen.
pub fn hide(name: &str) -> io::Result<()> {
    registry::set_machine_number(HIDDEN, name, 0)
}
