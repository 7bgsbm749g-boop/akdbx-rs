//! What setup needs from other parts of the program and from the system.

use crate::browser_import::{self, Browser};
use crate::extension_host::build;
pub use crate::extension_host::install::{Folders, HostFiles, HostState, Installer};
#[cfg(unix)]
use crate::json::Value;
#[cfg(unix)]
use crate::launch_agent::{self, LaunchAgentError};
use crate::relay::RelayStore;
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[cfg(unix)]
fn agent_error(error: LaunchAgentError) -> String {
    match error {
        LaunchAgentError::Refused(message) => message.to_owned(),
        LaunchAgentError::Io(error) => crate::relay::os_error_text(&error),
    }
}

/// A saved relay registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedRelay {
    pub name: String,
    pub origin: String,
    pub enabled: bool,
}

/// The registration of the capture host that setup wants.
pub struct Capture<'a> {
    pub browser: &'a str,
    pub tool: &'a Path,
    pub origin: &'a str,
    pub socket: &'a Path,
    pub extension_id: Option<&'a str>,
}

const UNAVAILABLE: &str = "not available in this build";

fn unavailable<T>() -> Result<T, String> {
    Err(UNAVAILABLE.to_owned())
}

/// The other parts of the program that setup reads or calls directly. What a system does not have is an error.
pub trait Parts {
    /// The native messaging host for `program`; `socket` is the one that the user named.
    fn host_state(&self, browser: &str, program: &Path, socket: Option<&str>) -> HostState;

    /// Whether the folder holds exactly the extension build of this program.
    fn extension_built(&self, browser: &str, folder: &Path) -> bool;

    /// The name of the release file with the packed extension.
    fn extension_archive(&self, browser: &str, signed: bool) -> String;

    fn saved_relay(&self) -> Result<Option<SavedRelay>, String>;

    /// Whether the relay folder holds the certificate for the name.
    fn relay_certificate(&self, name: &str) -> Result<bool, String>;

    /// The file with the registration of the capture host.
    fn capture_config(&self) -> PathBuf;

    /// macOS: whether the capture host is registered exactly so.
    fn capture_matches(&self, _wanted: &Capture<'_>) -> bool {
        false
    }

    /// macOS: whether the browser has a manifest of the capture host.
    fn capture_manifest_exists(&self, _browser: &str) -> bool {
        false
    }

    /// macOS: the content of the login job that runs `argv`.
    fn agent_configuration(
        &self,
        _argv: &[String],
        _environment: &[(String, String)],
    ) -> Result<Vec<u8>, String> {
        unavailable()
    }

    /// macOS: the login job that setup wrote earlier.
    fn agent_read(&self, _path: &Path) -> Result<Option<Vec<u8>>, String> {
        unavailable()
    }

    /// macOS: replace the login job, only when it still has the `previous` content.
    fn agent_install(&self, _path: &Path, _data: &[u8], _previous: Option<&[u8]>) -> Result<(), String> {
        unavailable()
    }

    /// Windows: the broker's own checks of the vault path. The text says why it would refuse saves.
    fn windows_vault(&self, _vault: &Path, _keyfile: Option<&Path>) -> Result<Option<String>, String> {
        unavailable()
    }

    /// Windows: a file that only this user and the system can read. `None` when it does not exist.
    fn read_private(&self, _path: &Path, _limit: usize) -> Result<Option<Vec<u8>>, String> {
        unavailable()
    }

    /// Windows: create or check a folder that only this user and the system can open.
    fn private_folder(&self, _path: &Path) -> Result<(), String> {
        unavailable()
    }

    /// Windows: write a file that only this user and the system can read.
    fn replace_private(&self, _path: &Path, _data: &[u8]) -> Result<(), String> {
        unavailable()
    }

    /// Windows: whether this process has administrator rights.
    fn elevated(&self) -> bool {
        false
    }

    /// Windows: this user as `DOMAIN\name`.
    fn windows_user(&self) -> Option<String> {
        None
    }

    /// A symbolic link to a folder, or a directory junction on Windows, which needs no elevation.
    fn link(&self, source: &Path, target: &Path) -> Result<(), String> {
        #[cfg(unix)]
        return std::os::unix::fs::symlink(source, target).map_err(|error| {
            let [source, target] = [source, target].map(|path| crate::args::repr(&path.to_string_lossy()));
            format!("{}: {source} -> {target}", crate::relay::os_error_text(&error))
        });
        #[cfg(windows)]
        super::windows::link(source, target)
    }
}

/// The parts as they are on this computer.
pub struct ThisComputer {
    pub environment: HashMap<String, String>,
    pub home: PathBuf,
}

impl ThisComputer {
    fn folders(&self) -> Folders {
        Folders::new(self.home.clone(), |name| self.environment.get(name).map(OsString::from))
    }
}

impl Parts for ThisComputer {
    fn host_state(&self, browser: &str, program: &Path, socket: Option<&str>) -> HostState {
        let search_path = self.environment.get("PATH").map(OsString::from).unwrap_or_default();
        Installer::new(program, self.folders(), search_path).state(browser, socket.map(Path::new))
    }

    fn extension_built(&self, browser: &str, folder: &Path) -> bool {
        build::is_built(folder, browser)
    }

    fn extension_archive(&self, browser: &str, signed: bool) -> String {
        build::archive_name(browser, signed)
    }

    fn saved_relay(&self) -> Result<Option<SavedRelay>, String> {
        let Some(store) = RelayStore::of_account() else { return Ok(None) };
        let config = store.load().map_err(|error| error.to_string())?;
        Ok(config.map(|config| SavedRelay {
            origin: config.origin(),
            name: config.name,
            enabled: config.enabled,
        }))
    }

    fn relay_certificate(&self, name: &str) -> Result<bool, String> {
        let Some(store) = RelayStore::of_account() else { return Ok(false) };
        store.certificate(name).map(|found| found.is_some()).map_err(|error| error.to_string())
    }

    fn capture_config(&self) -> PathBuf {
        browser_import::config_path(Browser::Chromium)
    }

    #[cfg(unix)]
    fn capture_matches(&self, wanted: &Capture<'_>) -> bool {
        let places = browser_import::Places {
            executable: wanted.tool,
            manifest_dir: &self.folders().manifests(wanted.browser),
            config: &self.capture_config(),
        };
        browser_import::registration_matches(
            Browser::Chromium,
            &places,
            wanted.origin,
            wanted.socket,
            wanted.extension_id,
        )
    }

    #[cfg(windows)]
    fn windows_vault(&self, vault: &Path, keyfile: Option<&Path>) -> Result<Option<String>, String> {
        super::windows::vault(vault, keyfile)
    }

    #[cfg(windows)]
    fn read_private(&self, path: &Path, limit: usize) -> Result<Option<Vec<u8>>, String> {
        super::windows::read_private(path, limit)
    }

    #[cfg(windows)]
    fn private_folder(&self, path: &Path) -> Result<(), String> {
        super::windows::private_folder(path)
    }

    #[cfg(windows)]
    fn replace_private(&self, path: &Path, data: &[u8]) -> Result<(), String> {
        super::windows::replace_private(path, data)
    }

    #[cfg(windows)]
    fn elevated(&self) -> bool {
        super::windows::elevated()
    }

    #[cfg(windows)]
    fn windows_user(&self) -> Option<String> {
        super::windows::user()
    }

    fn capture_manifest_exists(&self, browser: &str) -> bool {
        let name = format!("{}.json", browser_import::HOST_NAME);
        self.folders().manifests(browser).join(name).symlink_metadata().is_ok()
    }

    #[cfg(unix)]
    fn agent_configuration(
        &self,
        argv: &[String],
        environment: &[(String, String)],
    ) -> Result<Vec<u8>, String> {
        let environment = environment.iter().map(|(name, value)| (name.clone(), Value::from(value.as_str())));
        launch_agent::configuration(argv, &environment.collect()).map_err(str::to_owned)
    }

    #[cfg(unix)]
    fn agent_read(&self, path: &Path) -> Result<Option<Vec<u8>>, String> {
        launch_agent::read(path).map_err(agent_error)
    }

    #[cfg(unix)]
    fn agent_install(&self, path: &Path, data: &[u8], previous: Option<&[u8]>) -> Result<(), String> {
        launch_agent::install(path, data, previous).map_err(agent_error)
    }
}
