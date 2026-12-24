//! A task of the task scheduler, in its root folder.

use super::handle::{is_missing, os_error};
use std::io;
use windows::Win32::Foundation::VARIANT_BOOL;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
};
use windows::Win32::System::TaskScheduler::{
    IRegisteredTask, ITaskService, TASK_STATE_RUNNING, TaskScheduler,
};
use windows::Win32::System::Variant::VARIANT;
use windows::core::BSTR;

/// A task that an account registered here.
pub struct Task(IRegisteredTask);

impl Task {
    /// The task of a name, or `None`.
    pub fn find(name: &str) -> io::Result<Option<Task>> {
        let none = VARIANT::default();
        // SAFETY: the arguments live during the calls. A thread that uses COM in another mode already can use the
        // scheduler too, so the answer of the first call does not matter.
        let task = unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let scheduler: ITaskService =
                CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).map_err(os_error)?;
            scheduler.Connect(&none, &none, &none, &none).map_err(os_error)?;
            let folder = scheduler.GetFolder(&BSTR::from("\\")).map_err(os_error)?;
            folder.GetTask(&BSTR::from(name)).map_err(os_error)
        };
        match task {
            Ok(task) => Ok(Some(Task(task))),
            Err(error) if is_missing(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn is_enabled(&self) -> io::Result<bool> {
        // SAFETY: the interface is valid while `self` lives.
        unsafe { self.0.Enabled() }.map(VARIANT_BOOL::as_bool).map_err(os_error)
    }

    pub fn is_running(&self) -> io::Result<bool> {
        // SAFETY: the interface is valid while `self` lives.
        unsafe { self.0.State() }.map(|state| state == TASK_STATE_RUNNING).map_err(os_error)
    }

    /// The user that the task runs as: a SID, `DOMAIN\name` or a name. Empty for a group.
    pub fn user(&self) -> io::Result<String> {
        let mut user = BSTR::new();
        // SAFETY: the interfaces are valid while they live, and `user` is a valid place.
        unsafe { self.0.Definition().and_then(|task| task.Principal()?.UserId(&mut user)) }
            .map_err(os_error)?;
        Ok(String::from_utf16_lossy(&user))
    }

    pub fn description(&self) -> io::Result<String> {
        let mut text = BSTR::new();
        // SAFETY: as for the user.
        unsafe { self.0.Definition().and_then(|task| task.RegistrationInfo()?.Description(&mut text)) }
            .map_err(os_error)?;
        Ok(String::from_utf16_lossy(&text))
    }

    pub fn enable(&self, enabled: bool) -> io::Result<()> {
        // SAFETY: the interface is valid while `self` lives.
        unsafe { self.0.SetEnabled(enabled.into()) }.map_err(os_error)
    }

    pub fn run(&self) -> io::Result<()> {
        // SAFETY: the interface is valid while `self` lives.
        unsafe { self.0.Run(&VARIANT::default()) }.map(drop).map_err(os_error)
    }

    pub fn stop(&self) -> io::Result<()> {
        // SAFETY: the interface is valid while `self` lives.
        unsafe { self.0.Stop(0) }.map_err(os_error)
    }
}
