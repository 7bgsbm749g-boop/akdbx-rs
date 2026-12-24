//! Privileges of an administrator, enabled for the time of one step.

use super::handle::{os_error, own, pcwstr, raw, wide};
use std::io;
use std::os::windows::io::OwnedHandle;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

/// Open files of any account for reading.
pub const BACKUP: &str = "SeBackupPrivilege";
/// Open files of any account for changes, and give them any owner.
pub const RESTORE: &str = "SeRestorePrivilege";
pub const TAKE_OWNERSHIP: &str = "SeTakeOwnershipPrivilege";

const MOST: usize = 3;

/// `TOKEN_PRIVILEGES` with room for more than one privilege.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Set {
    count: u32,
    items: [LUID_AND_ATTRIBUTES; MOST],
}

/// Enabled privileges of this process. The earlier state is back when this value is dropped.
#[derive(Debug)]
pub struct Privileges {
    token: OwnedHandle,
    before: Set,
}

impl std::fmt::Debug for Set {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} privileges", self.count)
    }
}

fn adjust(token: &OwnedHandle, set: &Set) -> io::Result<Set> {
    let (mut before, mut size) = (Set::default(), 0);
    // SAFETY: both sets have the layout of `TOKEN_PRIVILEGES` with `count` items, and the call gets the size of the
    // place for the earlier state.
    unsafe {
        AdjustTokenPrivileges(
            raw(token),
            false,
            Some((&raw const *set).cast::<TOKEN_PRIVILEGES>()),
            size_of::<Set>() as u32,
            Some((&raw mut before).cast::<TOKEN_PRIVILEGES>()),
            Some(&mut size),
        )
    }
    .map_err(os_error)?;
    Ok(before)
}

impl Privileges {
    /// Enable at most three privileges. One that this process does not have stays off without an error: the call that
    /// needs it then fails.
    pub fn enable(names: &[&str]) -> io::Result<Privileges> {
        let mut token = HANDLE::default();
        // SAFETY: `token` is a valid place, and a successful call gives the handle away.
        let token = unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token)
                .map_err(os_error)?;
            own(token)
        };
        let mut set = Set::default();
        for (item, name) in set.items.iter_mut().zip(names) {
            let name = wide(name)?;
            item.Attributes = SE_PRIVILEGE_ENABLED;
            // SAFETY: the name has its end mark, and the place is valid.
            unsafe { LookupPrivilegeValueW(PCWSTR::null(), pcwstr(&name), &mut item.Luid) }
                .map_err(os_error)?;
            set.count += 1;
        }
        let before = adjust(&token, &set)?;
        Ok(Privileges { token, before })
    }
}

impl Drop for Privileges {
    fn drop(&mut self) {
        // The state holds only the privileges that this value changed.
        if self.before.count > 0 {
            let _ = adjust(&self.token, &self.before);
        }
    }
}
