//! This computer.

use super::host::{
    Access, Host, Item, Known, LocalAccount, NewService, Opened, Service, State, Task, denied,
};
use super::path::WinPath;
use super::{Fault, Result, STATE_LIMIT, refused};
use crate::cli::process::{self, Finished, Limits, RunError};
use crate::cli::shell::windows_arguments;
use crate::json::{Value, json};
use crate::protocol::{receive_message, send_message};
use crate::random;
use crate::windows::exact::{ExactFile, Use};
use crate::windows::files::{self, FileInfo, MachineFileError};
use crate::windows::handle::is_missing;
use crate::windows::process::{is_elevated, own_identity, uptime};
use crate::windows::rules::ADMINISTRATORS;
use crate::windows::{accounts, logon, pipe, registry, security, services, tasks};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, Instant};
use windows::Win32::System::Services::{SERVICE_RUNNING, SERVICE_STATUS_CURRENT_STATE, SERVICE_STOPPED};
use zeroize::Zeroizing;

const STOP_TIMEOUT: Duration = Duration::from_secs(60);
const COPY_CHUNK: usize = 1 << 20;
const PING_TIMEOUT: Duration = Duration::from_secs(10);
const UAC: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
/// The settings of "Always notify".
const ALWAYS_NOTIFY: [(&str, u32); 3] =
    [("EnableLUA", 1), ("ConsentPromptBehaviorAdmin", 2), ("PromptOnSecureDesktop", 1)];

pub struct ThisComputer;

impl AsRef<Path> for WinPath {
    fn as_ref(&self) -> &Path {
        Path::new(self.as_str())
    }
}

fn win_path(path: &Path) -> Result<WinPath> {
    match path.to_str() {
        Some(path) => Ok(WinPath::new(path)),
        None => Err(Fault::other("ValueError", format!("{}: a path must be valid Unicode", path.display()))),
    }
}

fn at(path: &WinPath) -> impl Fn(io::Error) -> Fault {
    move |error| Fault::at(error, path.as_str())
}

fn missing(path: &WinPath) -> Fault {
    Fault::other(Fault::MISSING, path.as_str())
}

fn state(state: SERVICE_STATUS_CURRENT_STATE) -> State {
    match state {
        SERVICE_STOPPED => State::Stopped,
        SERVICE_RUNNING => State::Running,
        _ => State::Changing,
    }
}

/// The data of a file, of at most `limit` bytes. `too_large` says what is wrong with more.
fn bounded(file: &File, limit: usize, too_large: impl FnOnce() -> String) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut data)?;
    if data.len() > limit { Err(Fault::other("ValueError", too_large())) } else { Ok(data) }
}

impl Item for ExactFile {
    fn is_folder(&self) -> Result<bool> {
        Ok(self.info()?.is_folder())
    }

    fn read(&self, limit: usize) -> Result<Vec<u8>> {
        bounded(&self.file, limit, || "the file is too large".to_owned())
    }

    fn owner(&self) -> Result<String> {
        Ok(self.access()?.owner)
    }

    fn security(&self) -> Result<String> {
        Ok(ExactFile::security(self)?)
    }

    fn set_security(&self, sddl: &str) -> Result<()> {
        Ok(ExactFile::set_security(self, sddl)?)
    }

    fn grant(&self, sid: &str, rights: u32, below: bool) -> Result<()> {
        Ok(ExactFile::grant(self, sid, rights, below).map(drop)?)
    }

    fn revoke(&self, sid: &str) -> Result<()> {
        Ok(ExactFile::revoke(self, sid).map(drop)?)
    }

    fn has_entry(&self, sid: &str, rights: u32, below: bool) -> Result<bool> {
        Ok(self.access()?.gives(sid, rights, below))
    }
}

/// Open a path for changes. A link and a path that leads to another place are refused.
fn change(path: &WinPath) -> Result<ExactFile> {
    ExactFile::open(path.as_ref(), Use::Change)
        .map_err(at(path))?
        .ok_or_else(|| denied(format!("{path} is a link or leads to another place")))
}

/// Remove a file that has the read-only attribute or not.
fn remove(path: &WinPath) {
    if fs::remove_file(path).is_ok() {
        return;
    }
    if let Ok(info) = fs::symlink_metadata(path) {
        let mut permissions = info.permissions();
        // On Windows this only clears the attribute.
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        let _ = fs::set_permissions(path, permissions);
        let _ = fs::remove_file(path);
    }
}

/// Copy a file to a new name that only its future owner, administrators and the system can open.
fn write_copy(source: &WinPath, temporary: &WinPath, owner: &str) -> Result<()> {
    let is_read_only = {
        let not_a_file =
            || denied(format!("{source} is not a file (or it is a link or leads to another place)"));
        let item = ExactFile::open(source.as_ref(), Use::Read).map_err(at(source))?.ok_or_else(not_a_file)?;
        let info = item.info()?;
        if info.is_folder() {
            return Err(not_a_file());
        }
        let mut copy = File::create_new(temporary).map_err(at(temporary))?;
        io::copy(&mut &item.file, &mut copy)?;
        copy.sync_all()?;
        info.read_only()
    };
    change(temporary)?
        .set_security(&format!("O:{owner}D:P(A;;FA;;;{owner})(A;;FA;;;BA)(A;;FA;;;SY)"))
        .map_err(at(temporary))?;
    if is_read_only {
        // A read-only vault stays read-only, as in place: the broker does not save it.
        let mut permissions = fs::metadata(temporary).map_err(at(temporary))?.permissions();
        permissions.set_readonly(true);
        fs::set_permissions(temporary, permissions).map_err(at(temporary))?;
    }
    Ok(())
}

/// Give the copy its name. `restore` gets the access list of the file that it replaces, before the change.
fn take_name(temporary: &WinPath, target: &WinPath, restore: &mut Option<String>) -> Result<()> {
    if fs::symlink_metadata(target).is_ok()
        && let Some(item) = ExactFile::open(target.as_ref(), Use::Change).map_err(at(target))?
    {
        let before = item.security()?;
        if item.grant(ADMINISTRATORS, super::host::rights::FULL, false)? {
            *restore = Some(before);
        }
    }
    files::replace(temporary.as_ref(), target.as_ref()).map_err(at(target))
}

/// Open each folder from the drive to a path, and the path, and say why an ordinary account could change it.
fn machine_problem(path: &WinPath) -> Result<Option<String>> {
    let path = std::path::absolute(path).map_err(at(path))?;
    let mut parts: Vec<&Path> = path.ancestors().collect();
    parts.reverse();
    let last = parts.len() - 1;
    for (index, part) in parts.iter().enumerate() {
        let handle = match files::look(part) {
            Ok(handle) => handle,
            Err(error) => {
                let code = error.raw_os_error().unwrap_or_default();
                return Ok(Some(format!("{} cannot be opened (Windows error {code})", part.display())));
            }
        };
        if FileInfo::of(&handle)?.is_link() {
            return Ok(Some(format!("{} is a link", part.display())));
        }
        // The path and its folder let no ordinary account add or change anything. The folders above may let one add a
        // folder, as `C:\` does, which cannot replace them.
        if security::file_access(&handle)?.check_machine(index + 1 < last).is_err() {
            return Ok(Some(format!(
                "{} can be changed by an account other than the system and administrators",
                part.display()
            )));
        }
    }
    Ok(None)
}

impl Host for ThisComputer {
    fn is_elevated(&self) -> Result<bool> {
        Ok(is_elevated()?)
    }

    fn current_user(&self) -> Result<String> {
        self.user_name(&own_identity()?.sid)
    }

    fn console_user(&self) -> Option<String> {
        accounts::console_user()
    }

    fn lookup(&self, name: &str) -> Option<Known> {
        security::find_account(name).ok().map(|(sid, is_user)| Known { sid, is_user })
    }

    fn user_name(&self, sid: &str) -> Result<String> {
        let found = security::account_name(sid)?;
        Ok(format!(r"{}\{}", found.domain, found.name))
    }

    fn profile(&self, sid: &str) -> Option<WinPath> {
        accounts::profile(sid).and_then(|path| win_path(&path).ok())
    }

    fn is_administrator(&self, user: &str) -> bool {
        accounts::is_administrator(user).unwrap_or(false)
    }

    fn uac_always_notifies(&self) -> bool {
        ALWAYS_NOTIFY.iter().all(|(name, value)| registry::machine_number(UAC, name) == Some(*value))
    }

    fn program_files(&self) -> Result<WinPath> {
        win_path(&files::program_files()?)
    }

    // ----- the broker account

    fn account(&self, name: &str) -> Result<Option<LocalAccount>> {
        Ok(accounts::comment(name)?.map(|comment| LocalAccount { comment }))
    }

    fn create_account(&self, name: &str, password: &Zeroizing<String>, comment: &str) -> Result<()> {
        Ok(accounts::create(name, password, comment)?)
    }

    fn set_password(&self, name: &str, password: &Zeroizing<String>) -> Result<()> {
        Ok(accounts::set_password(name, password)?)
    }

    fn grant_service_logon(&self, sid: &str) -> Result<()> {
        Ok(accounts::grant_service_logon(sid)?)
    }

    fn hide_account(&self, name: &str) -> Result<()> {
        Ok(accounts::hide(name)?)
    }

    // ----- the service

    fn service(&self, name: &str) -> Result<Option<Service>> {
        Ok(services::find(name)?.map(|found| Service {
            command: found.command,
            description: found.description,
            state: state(found.state),
        }))
    }

    fn write_service(&self, new: &NewService<'_>) -> Result<()> {
        let NewService { name, display, description, command, account, password } = *new;
        Ok(services::write(&services::Settings { name, display, description, command, account, password })?)
    }

    fn set_service_password(&self, name: &str, account: &str, password: &Zeroizing<String>) -> Result<()> {
        Ok(services::set_password(name, account, password)?)
    }

    fn service_state(&self, name: &str) -> Result<State> {
        Ok(state(services::state(name)?))
    }

    fn start_service(&self, name: &str) -> Result<()> {
        Ok(services::start(name)?)
    }

    fn stop_service(&self, name: &str) -> Result<()> {
        if services::stop(name, STOP_TIMEOUT)? {
            return Ok(());
        }
        refused(format!("the service {name} did not stop within {} seconds", STOP_TIMEOUT.as_secs()))
    }

    fn delete_service(&self, name: &str) -> Result<()> {
        Ok(services::delete(name)?)
    }

    // ----- the user's own broker

    fn task(&self, name: &str) -> Result<Option<Task>> {
        let Some(task) = tasks::Task::find(name)? else { return Ok(None) };
        Ok(Some(Task {
            enabled: task.is_enabled()?,
            running: task.is_running()?,
            user: task.user()?,
            description: task.description()?,
        }))
    }

    fn stop_task(&self, name: &str) -> Result<()> {
        Ok(tasks::Task::find(name)?.map_or(Ok(()), |task| task.stop())?)
    }

    fn enable_task(&self, name: &str, enabled: bool) -> Result<()> {
        Ok(tasks::Task::find(name)?.map_or(Ok(()), |task| task.enable(enabled))?)
    }

    fn run_task(&self, name: &str) -> Result<()> {
        match tasks::Task::find(name)? {
            Some(task) => Ok(task.run()?),
            None => Err(Fault::other(Fault::MISSING, format!("there is no logon task {name}"))),
        }
    }

    fn pipes(&self) -> Vec<String> {
        let Ok(names) = fs::read_dir(super::PIPES) else { return Vec::new() };
        names.flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()).collect()
    }

    // ----- commands

    fn run(&self, argv: &[String], seconds: u64) -> Result<Finished> {
        Ok(process::run(argv, Limits::seconds(seconds))?)
    }

    fn run_as(
        &self,
        account: &str,
        password: &Zeroizing<String>,
        argv: &[String],
        seconds: u64,
    ) -> Result<Finished> {
        let command = windows_arguments(argv);
        match logon::run(account, password, &command, Duration::from_secs(seconds))? {
            Some(ended) => Ok(Finished {
                status: ended.status.cast_signed(),
                stdout: ended.stdout,
                stderr: ended.stderr,
            }),
            None => Err(RunError::TimedOut { argv: argv.to_owned(), seconds }.into()),
        }
    }

    fn ping(&self, user: &str, pipe: &str, broker: &str) -> Result<Option<Value>> {
        if own_identity()?.sid != user {
            return Ok(None);
        }
        let failed = |error: crate::protocol::ProtocolError| Fault::other("OSError", error.to_string());
        let mut connection = pipe::connect(pipe, Some(broker))?;
        send_message(&mut connection, &json!({"action": "ping"})).map_err(failed)?;
        let answer = receive_message(&mut connection, Some(Instant::now() + PING_TIMEOUT)).map_err(failed)?;
        Ok(Some(answer.into()))
    }

    fn sleep(&self, time: Duration) {
        std::thread::sleep(time);
    }

    fn clock(&self) -> Duration {
        Duration::from_secs_f64(uptime())
    }

    // ----- files

    fn absolute(&self, path: &str) -> Result<WinPath> {
        win_path(&std::path::absolute(path).map_err(|error| Fault::at(error, path))?)
    }

    fn exists(&self, path: &WinPath) -> bool {
        fs::symlink_metadata(path).is_ok()
    }

    fn read_file(&self, path: &WinPath, limit: usize) -> Result<Option<Vec<u8>>> {
        if !fs::metadata(path).is_ok_and(|info| info.is_file()) {
            return Ok(None);
        }
        let mut data = Vec::new();
        File::open(path).map_err(at(path))?.take(limit as u64 + 1).read_to_end(&mut data)?;
        Ok(Some(data))
    }

    fn read_private(&self, path: &WinPath, limit: usize) -> Result<Vec<u8>> {
        let file = match files::open_any(path.as_ref()) {
            Err(error) if is_missing(&error) => return Err(missing(path)),
            file => file.map_err(at(path))?,
        };
        bounded(&file, limit, || format!("{path} is too large"))
    }

    fn read_machine(&self, path: &WinPath) -> Result<Vec<u8>> {
        files::read_machine_file(path.as_ref(), STATE_LIMIT as u64).map_err(|error| match error {
            MachineFileError::Missing => missing(path),
            MachineFileError::Unsafe(text) => denied(text),
            MachineFileError::TooLarge => Fault::other("ValueError", format!("{path} is too large")),
            MachineFileError::Io(error) => Fault::at(error, path.as_str()),
        })
    }

    fn write_machine(&self, path: &WinPath, data: &[u8]) -> Result<()> {
        self.create_folders(&path.parent())?;
        let temporary = path.with_name(&format!("{}.new", path.name()));
        fs::write(&temporary, data).map_err(at(&temporary))?;
        files::replace(temporary.as_ref(), path.as_ref()).map_err(at(path))?;
        // The file and its folders pass the checks of the command line.
        self.read_machine(path).map(drop)
    }

    fn remove_file(&self, path: &WinPath) -> Result<()> {
        fs::remove_file(path).map_err(at(path))
    }

    fn create_folders(&self, path: &WinPath) -> Result<()> {
        fs::create_dir_all(path).map_err(at(path))
    }

    fn create_file(&self, path: &WinPath, data: &[u8]) -> Result<()> {
        fs::write(path, data).map_err(at(path))
    }

    fn remove_tree(&self, path: &WinPath) {
        let _ = fs::remove_dir_all(path);
    }

    fn rename(&self, path: &WinPath, new: &WinPath) -> Result<()> {
        fs::rename(path, new).map_err(at(path))
    }

    fn make_folder(&self, path: &WinPath, sddl: &str) -> Result<()> {
        fs::create_dir(path).map_err(at(path))?;
        change(path)?.set_security(sddl).map_err(at(path))
    }

    /// Until the copy has its name, it and the file that it replaces let administrators in: the change of the name
    /// needs that access to both, also in a private folder of another user. The copy then takes its own access list.
    fn copy_file(&self, source: &WinPath, target: &WinPath, sddl: &str) -> Result<()> {
        let temporary = target.with_name(&format!(".akdbx-copy-{}", random::hex(8)));
        let owner = sddl.strip_prefix("O:").and_then(|rest| rest.split_once("D:"));
        let Some((owner, _)) = owner else {
            return Err(Fault::other("ValueError", "an access list for a copy names its owner"));
        };
        let mut restore = None;
        let copied =
            write_copy(source, &temporary, owner).and_then(|()| take_name(&temporary, target, &mut restore));
        if let Err(fault) = copied {
            remove(&temporary);
            if let Some(before) = restore {
                // The earlier file stays, with its own access list.
                let _ = change(target).and_then(|item| Ok(item.set_security(&before)?));
            }
            return Err(fault);
        }
        change(target)?.set_security(sddl).map_err(at(target))
    }

    fn digest(&self, path: &WinPath) -> Result<[u8; 32]> {
        let item = ExactFile::open(path.as_ref(), Use::Read)
            .map_err(at(path))?
            .ok_or_else(|| denied(format!("{path} is a link or leads to another place")))?;
        let (mut digest, mut chunk) = (Sha256::new(), vec![0; COPY_CHUNK]);
        loop {
            match (&item.file).read(&mut chunk).map_err(at(path))? {
                0 => return Ok(digest.finalize().into()),
                size => digest.update(&chunk[..size]),
            }
        }
    }

    fn write_account_file(&self, path: &WinPath, data: &[u8], sid: &str) -> Result<()> {
        let temporary = path.with_name(&format!("{}.new", path.name()));
        fs::write(&temporary, data).map_err(at(&temporary))?;
        // The list is set before the file takes its name.
        change(&temporary)?
            .set_security(&format!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sid})"))
            .map_err(at(&temporary))?;
        files::replace(temporary.as_ref(), path.as_ref()).map_err(at(path))
    }

    fn machine_problem(&self, path: &WinPath) -> Result<Option<String>> {
        machine_problem(path)
    }

    fn exact(&self, path: &WinPath, access: Access) -> Result<Opened<'_>> {
        let how = match access {
            Access::Look => Use::Look,
            Access::Read => Use::Read,
            Access::Change => Use::Change,
        };
        let item = ExactFile::open(path.as_ref(), how).map_err(at(path))?;
        Ok(item.map(|item| Box::new(item) as Box<dyn Item>))
    }

    fn same_file(&self, first: &WinPath, second: &WinPath) -> bool {
        let open = |path: &WinPath| ExactFile::open(path.as_ref(), Use::Look).ok().flatten();
        let Some(one) = open(first) else { return false };
        let Some(two) = open(second) else { return false };
        matches!((one.info(), two.info()), (Ok(one), Ok(two)) if one.place() == two.place())
    }

    fn names(&self, folder: &WinPath) -> Result<Vec<String>> {
        // A name that is no valid Unicode becomes one that no file has, which every step refuses or leaves alone.
        let name = |entry: io::Result<fs::DirEntry>| {
            entry.map(|entry| entry.file_name().to_string_lossy().into_owned())
        };
        let read = || files::names_of_any(folder.as_ref())?.map(name).collect::<io::Result<Vec<String>>>();
        read().map_err(at(folder))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{is_wine, private_folder};

    const HOST: ThisComputer = ThisComputer;

    fn own() -> &'static str {
        &own_identity().unwrap().sid
    }

    fn private() -> String {
        format!("O:{0}D:P(A;;FA;;;{0})(A;;FA;;;SY)", own())
    }

    fn data(path: &WinPath) -> String {
        fs::read_to_string(path).unwrap()
    }

    /// The names in a folder: no step leaves a temporary file.
    fn left(folder: &WinPath) -> Vec<String> {
        let mut names = HOST.names(folder).unwrap();
        names.sort();
        names
    }

    #[test]
    fn a_copy_is_complete_under_its_new_name_or_not_there() {
        let (_folder, folder) = private_folder();
        let folder = win_path(&folder).unwrap();
        let (source, target) = (folder.join("source.kdbx"), folder.join("copy.kdbx"));
        fs::write(&source, "synthetic").unwrap();
        HOST.copy_file(&source, &target, &private()).unwrap();
        assert_eq!(data(&target), "synthetic");
        assert_eq!(HOST.digest(&source).unwrap(), HOST.digest(&target).unwrap());
        assert_eq!(HOST.exact(&target, Access::Look).unwrap().unwrap().owner().unwrap(), own());
        // It replaces the file of that name.
        fs::write(&source, "newer").unwrap();
        HOST.copy_file(&source, &target, &private()).unwrap();
        assert_eq!(data(&target), "newer");
        for missing in [folder.join("missing"), folder.clone()] {
            let fault = HOST.copy_file(&missing, &target, &private()).unwrap_err();
            assert_eq!(
                fault.named(),
                format!(
                    "PermissionError: {missing} is not a file (or it is a link or leads to another place)"
                )
            );
        }
        // The last step fails: the earlier file stays, and the new one goes.
        let busy = folder.join("folder");
        HOST.make_folder(&busy, &private()).unwrap();
        assert!(HOST.copy_file(&source, &busy, &private()).is_err());
        assert_eq!(left(&folder), ["copy.kdbx", "folder", "source.kdbx"]);
    }

    #[test]
    fn a_copy_of_a_read_only_file_is_read_only() {
        let (_folder, folder) = private_folder();
        let folder = win_path(&folder).unwrap();
        let (source, target) = (folder.join("source.kdbx"), folder.join("copy.kdbx"));
        fs::write(&source, "synthetic").unwrap();
        let set = |path: &WinPath, read_only| {
            let mut permissions = fs::metadata(path).unwrap().permissions();
            permissions.set_readonly(read_only);
            fs::set_permissions(path, permissions).unwrap();
        };
        set(&source, true);
        HOST.copy_file(&source, &target, &private()).unwrap();
        // In Wine the access list, which the copy gets last, holds this attribute too.
        assert!(fs::metadata(&target).unwrap().permissions().readonly() || is_wine());
        // A failure after that step removes a read-only copy too.
        let busy = folder.join("folder");
        fs::create_dir(&busy).unwrap();
        assert!(HOST.copy_file(&source, &busy, &private()).is_err());
        assert_eq!(left(&folder), ["copy.kdbx", "folder", "source.kdbx"]);
        set(&source, false);
        set(&target, false);
    }

    #[test]
    fn files_are_read_with_their_limits_and_compared_by_their_place() {
        let (_folder, folder) = private_folder();
        let folder = win_path(&folder).unwrap();
        let path = folder.join("File");
        fs::write(&path, "12345").unwrap();
        assert_eq!(HOST.read_private(&path, 5).unwrap(), b"12345");
        assert_eq!(
            HOST.read_private(&path, 4).unwrap_err().named(),
            format!("ValueError: {path} is too large")
        );
        assert!(HOST.read_private(&folder.join("missing"), 5).unwrap_err().is_missing());
        assert!(HOST.read_private(&folder.join(r"missing\file"), 5).unwrap_err().is_missing());
        let item = HOST.exact(&path, Access::Read).unwrap().unwrap();
        assert_eq!(item.read(4).unwrap_err().named(), "ValueError: the file is too large");
        assert_eq!(HOST.read_file(&path, 3).unwrap().unwrap(), b"1234");
        assert!(HOST.read_file(&folder, 3).unwrap().is_none());
        assert!(HOST.same_file(&path, &folder.join("FILE")));
        assert!(!HOST.same_file(&path, &folder) && !HOST.same_file(&path, &folder.join("missing")));
        assert!(HOST.names(&folder.join("missing")).unwrap_err().is_missing());
    }

    #[test]
    fn a_file_of_an_ordinary_account_is_no_file_of_the_computer() {
        let (_folder, folder) = private_folder();
        let path = win_path(&folder).unwrap().join("record.json");
        assert!(HOST.read_machine(&path).unwrap_err().is_rule());
        // Written, and then refused by the check: its folders are those of this user.
        assert!(HOST.write_machine(&path, b"{}").unwrap_err().is_rule());
        let problem = HOST.machine_problem(&path).unwrap().unwrap();
        let text = " can be changed by an account other than the system and administrators";
        assert!(problem.ends_with(text), "{problem}");
        let gone = HOST.machine_problem(&WinPath::new(r"Q:\none")).unwrap().unwrap();
        assert!(gone.starts_with(r"Q:\ cannot be opened (Windows error "), "{gone}");
    }

    #[test]
    fn a_name_that_nothing_has_is_none() {
        const NONE: &str = "akdbx-synthetic-none";
        assert!(HOST.lookup(NONE).is_none());
        assert!(HOST.profile("S-1-5-21-1-2-3-1002").is_none());
        if !is_wine() {
            assert!(!HOST.is_administrator(NONE));
            assert!(HOST.account(NONE).unwrap().is_none());
            assert!(HOST.task(NONE).unwrap().is_none());
        }
        assert!(HOST.lookup(&HOST.current_user().unwrap()).unwrap().sid == own());
        assert!(HOST.ping("S-1-5-21-1-2-3-1002", "none", "none").unwrap().is_none());
    }
}
