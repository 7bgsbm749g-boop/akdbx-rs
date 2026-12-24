//! What the command uses of a Windows computer. Tests give a scripted one, on every system.

use super::path::WinPath;
use super::{Fault, Result};
use crate::cli::process::Finished;
use crate::json::Value;
use std::time::Duration;
use zeroize::Zeroizing;

/// Rights of an access list entry, as `icacls` gives them: `(RX)` on the folders above the vault, `M` on the vault's
/// folder and the vault, `R` on a key file, `F` on the vault's akdbx files.
pub mod rights {
    pub const READ_EXECUTE: u32 = 0x0012_00A9;
    pub const READ: u32 = 0x0012_0089;
    pub const MODIFY: u32 = 0x0013_01BF;
    pub const FULL: u32 = 0x001F_01FF;
}

/// The name of an account that the computer knows.
pub struct Known {
    pub sid: String,
    /// It is a user account, not a group or another name.
    pub is_user: bool,
}

pub struct LocalAccount {
    pub comment: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Stopped,
    Running,
    /// It starts, stops or pauses.
    Changing,
}

pub struct Service {
    pub command: String,
    pub description: String,
    pub state: State,
}

/// A service that runs as an account from the start of the computer.
pub struct NewService<'a> {
    pub name: &'a str,
    pub display: &'a str,
    pub description: &'a str,
    pub command: &'a str,
    pub account: &'a str,
    pub password: &'a Zeroizing<String>,
}

pub struct Task {
    pub enabled: bool,
    pub running: bool,
    /// The user that the task runs as: a SID, `DOMAIN\name` or a name.
    pub user: String,
    pub description: String,
}

/// How [`Host::exact`] opens a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Its owner, access list and kind.
    Look,
    /// Its data too.
    Read,
    /// Change the owner and the access list too.
    Change,
}

/// An open file or folder. Every question and change goes to this one, whatever its name leads to meanwhile.
pub trait Item {
    fn is_folder(&self) -> Result<bool>;
    /// The data, of at most `limit` bytes.
    fn read(&self, limit: usize) -> Result<Vec<u8>>;
    /// The SID of the owner.
    fn owner(&self) -> Result<String>;
    /// The owner and the access list, as SDDL.
    fn security(&self) -> Result<String>;
    fn set_security(&self, sddl: &str) -> Result<()>;
    /// Add the rights to the explicit entries of an account. `below`: also for the files and folders in this folder.
    fn grant(&self, sid: &str, rights: u32, below: bool) -> Result<()>;
    /// Take away every explicit entry of an account.
    fn revoke(&self, sid: &str) -> Result<()>;
    /// Whether an account has an explicit entry with at least these rights, for exactly this scope.
    fn has_entry(&self, sid: &str, rights: u32, below: bool) -> Result<bool>;
}

pub type Opened<'a> = Option<Box<dyn Item + 'a>>;

/// The computer. A path that does not exist is a failure that [`Fault::is_missing`] knows.
pub trait Host {
    // ----- who

    /// Whether this process has the full rights of an administrator.
    fn is_elevated(&self) -> Result<bool>;
    /// `DOMAIN\name` of the user of this process.
    fn current_user(&self) -> Result<String>;
    /// `DOMAIN\name` of the user at the console of this computer.
    fn console_user(&self) -> Option<String>;
    fn lookup(&self, name: &str) -> Option<Known>;
    /// `DOMAIN\name` of a SID.
    fn user_name(&self, sid: &str) -> Result<String>;
    /// The profile folder of an account that has logged on here.
    fn profile(&self, sid: &str) -> Option<WinPath>;
    fn is_administrator(&self, user: &str) -> bool;
    /// User Account Control asks before every elevation.
    fn uac_always_notifies(&self) -> bool;
    fn program_files(&self) -> Result<WinPath>;

    // ----- the broker account

    fn account(&self, name: &str) -> Result<Option<LocalAccount>>;
    fn create_account(&self, name: &str, password: &Zeroizing<String>, comment: &str) -> Result<()>;
    fn set_password(&self, name: &str, password: &Zeroizing<String>) -> Result<()>;
    /// Let an account log on as a service.
    fn grant_service_logon(&self, sid: &str) -> Result<()>;
    /// Leave an account out of the sign-in screen.
    fn hide_account(&self, name: &str) -> Result<()>;

    // ----- the service

    fn service(&self, name: &str) -> Result<Option<Service>>;
    /// Create a service, or change it.
    fn write_service(&self, service: &NewService<'_>) -> Result<()>;
    fn set_service_password(&self, name: &str, account: &str, password: &Zeroizing<String>) -> Result<()>;
    fn service_state(&self, name: &str) -> Result<State>;
    fn start_service(&self, name: &str) -> Result<()>;
    /// Stop a service and wait until it has stopped.
    fn stop_service(&self, name: &str) -> Result<()>;
    fn delete_service(&self, name: &str) -> Result<()>;

    // ----- the user's own broker

    fn task(&self, name: &str) -> Result<Option<Task>>;
    fn stop_task(&self, name: &str) -> Result<()>;
    fn enable_task(&self, name: &str, enabled: bool) -> Result<()>;
    fn run_task(&self, name: &str) -> Result<()>;
    /// The names of all pipes.
    fn pipes(&self) -> Vec<String>;

    // ----- commands

    fn run(&self, argv: &[String], seconds: u64) -> Result<Finished>;
    /// Run a command as the broker account, with its profile.
    fn run_as(
        &self,
        account: &str,
        password: &Zeroizing<String>,
        argv: &[String],
        seconds: u64,
    ) -> Result<Finished>;
    /// Ask the broker on a pipe, which the account must own, whether it answers. `None` when this process is not the
    /// desktop user `user`, whom the pipe lets in.
    fn ping(&self, user: &str, pipe: &str, broker: &str) -> Result<Option<Value>>;
    fn sleep(&self, time: Duration);
    /// The time of a clock that only goes forward.
    fn clock(&self) -> Duration;

    // ----- files

    /// The absolute form of a path, by name only.
    fn absolute(&self, path: &str) -> Result<WinPath>;
    /// Whether a path names something, also a link.
    fn exists(&self, path: &WinPath) -> bool;
    /// The data of an ordinary file, of at most `limit` bytes and one more; `None` when the path is no file.
    fn read_file(&self, path: &WinPath, limit: usize) -> Result<Option<Vec<u8>>>;
    /// Read a file that is private to another account.
    fn read_private(&self, path: &WinPath, limit: usize) -> Result<Vec<u8>>;
    /// Read a file that only the system and administrators can change; it and its folders are checked.
    fn read_machine(&self, path: &WinPath) -> Result<Vec<u8>>;
    /// Replace such a file, and check it. Its folders are made when they are missing.
    fn write_machine(&self, path: &WinPath, data: &[u8]) -> Result<()>;
    fn remove_file(&self, path: &WinPath) -> Result<()>;
    /// Create a folder and those above it, with the entries that they inherit.
    fn create_folders(&self, path: &WinPath) -> Result<()>;
    /// Create a file with the entries that it inherits.
    fn create_file(&self, path: &WinPath, data: &[u8]) -> Result<()>;
    /// Remove a folder and everything in it, as far as that works.
    fn remove_tree(&self, path: &WinPath);
    fn rename(&self, path: &WinPath, new: &WinPath) -> Result<()>;
    /// Create a folder with this owner and access list. The folder above it exists.
    fn make_folder(&self, path: &WinPath, sddl: &str) -> Result<()>;
    /// Copy a file to a name with this owner and access list: the complete file, or nothing.
    fn copy_file(&self, source: &WinPath, target: &WinPath, sddl: &str) -> Result<()>;
    fn digest(&self, path: &WinPath) -> Result<[u8; 32]>;
    /// Replace a file that the system and administrators can change and the account `sid` can only read.
    fn write_account_file(&self, path: &WinPath, data: &[u8], sid: &str) -> Result<()>;
    /// Why an ordinary account could change this path.
    fn machine_problem(&self, path: &WinPath) -> Result<Option<String>>;
    /// Open a file or folder without following a link. `None` when the path does not exist, is a link, or leads to
    /// another place.
    fn exact(&self, path: &WinPath, access: Access) -> Result<Opened<'_>>;
    /// Whether both paths open the same file or folder. A path that is gone, a link or closed is no such path.
    fn same_file(&self, first: &WinPath, second: &WinPath) -> bool;
    /// The names in a folder, also in one that is private to another account.
    fn names(&self, folder: &WinPath) -> Result<Vec<String>>;
}

/// A refusal of the rules for files.
pub fn denied(message: impl Into<String>) -> Fault {
    Fault::other("PermissionError", message)
}

impl Fault {
    /// A failure that means "not allowed" or "not valid", as opposed to one of the system.
    pub(super) fn is_rule(&self) -> bool {
        matches!(self, Fault::Other { name: "PermissionError" | "ValueError", .. })
    }
}
