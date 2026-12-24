//! What setup needs from other parts of the program and from the system.

use crate::browser_import::{self, Browser};
use crate::json::{Object, Value};
#[cfg(unix)]
use crate::launch_agent::{self, LaunchAgentError};
use crate::relay::RelayStore;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[cfg(unix)]
fn agent_error(error: LaunchAgentError) -> String {
    match error {
        LaunchAgentError::Refused(message) => message.to_owned(),
        LaunchAgentError::Io(error) => crate::relay::os_error_text(&error),
    }
}

/// The files that register the native messaging host of the fill extension for one browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFiles {
    pub launcher: PathBuf,
    pub manifest: PathBuf,
    /// The registry key, on Windows.
    pub registry: Option<String>,
}

/// The state of a browser's native messaging host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostState {
    pub files: HostFiles,
    /// The files are those that this program writes for its own path and the given socket.
    pub installed: bool,
    /// Windows: the folder of a registered manifest outside the usual place, which belongs to this installer.
    pub manifest_dir: Option<PathBuf>,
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
        #[cfg(not(unix))]
        {
            let _ = (source, target);
            unavailable()
        }
    }
}

/// The parts as they are on this computer.
pub struct ThisComputer {
    pub environment: HashMap<String, String>,
    pub home: PathBuf,
}

impl ThisComputer {
    fn set(&self, name: &str) -> Option<PathBuf> {
        self.environment.get(name).filter(|value| !value.is_empty()).map(PathBuf::from)
    }

    /// The browser whose registration this browser reads.
    fn registration<'a>(&self, browser: &'a str) -> &'a str {
        match browser {
            "chromium" if cfg!(windows) => "helium",
            "brave" if cfg!(any(windows, target_os = "macos")) => "chrome",
            browser => browser,
        }
    }

    /// The user's folder for native host manifests, on Linux and macOS.
    pub fn manifest_dir(&self, browser: &str) -> PathBuf {
        if cfg!(target_os = "macos") {
            let folder = match browser {
                "edge" => "Microsoft Edge",
                "helium" => "net.imput.helium",
                "chromium" => "Chromium",
                "firefox" => "Mozilla",
                _ => "Google/Chrome",
            };
            return self.home.join("Library/Application Support").join(folder).join("NativeMessagingHosts");
        }
        let folder = match browser {
            "firefox" => return self.home.join(".mozilla/native-messaging-hosts"),
            "edge" => "microsoft-edge",
            "helium" => "net.imput.helium",
            "chromium" => "chromium",
            "brave" => "BraveSoftware/Brave-Browser",
            _ => "google-chrome",
        };
        // Chrome, Chromium and Helium use a variable of their own first.
        let own = ["chrome", "helium", "chromium"].contains(&browser);
        let base = own.then(|| self.set("CHROME_CONFIG_HOME")).flatten();
        let base = base.or_else(|| self.set("XDG_CONFIG_HOME")).unwrap_or_else(|| self.home.join(".config"));
        base.join(folder).join("NativeMessagingHosts")
    }

    fn host_files(&self, browser: &str) -> HostFiles {
        const NAME: &str = "org.akdbx.extension";
        let browser = self.registration(browser);
        if cfg!(windows) {
            let folder = self.set("LOCALAPPDATA").unwrap_or_default().join("akdbx").join("extension-host");
            let key = match browser {
                "edge" => r"Software\Microsoft\Edge\NativeMessagingHosts",
                "helium" => r"Software\Chromium\NativeMessagingHosts",
                "firefox" => r"Software\Mozilla\NativeMessagingHosts",
                _ => r"Software\Google\Chrome\NativeMessagingHosts",
            };
            return HostFiles {
                launcher: folder.join(format!("{browser}.cmd")),
                manifest: folder.join(format!("{NAME}.{browser}.json")),
                registry: Some(format!(r"HKEY_CURRENT_USER\{key}\{NAME}")),
            };
        }
        let data = self.set("XDG_DATA_HOME").unwrap_or_else(|| self.home.join(".local/share"));
        HostFiles {
            launcher: data.join("akdbx/extension-host").join(format!("{browser}.sh")),
            manifest: self.manifest_dir(browser).join(format!("{NAME}.json")),
            registry: None,
        }
    }
}

impl Parts for ThisComputer {
    /// The launcher's text is not compared here, so a host never counts as installed: the command that installs it
    /// checks what is there and gives the same files again.
    fn host_state(&self, browser: &str, _program: &Path, _socket: Option<&str>) -> HostState {
        HostState { files: self.host_files(browser), installed: false, manifest_dir: None }
    }

    /// The files of the build are not compared here: the command that builds the extension writes them again.
    fn extension_built(&self, _browser: &str, _folder: &Path) -> bool {
        false
    }

    fn extension_archive(&self, browser: &str, signed: bool) -> String {
        let kind = if browser == "firefox" { "firefox" } else { "chrome" };
        let suffix = if signed { "xpi" } else { "zip" };
        format!("akdbx-extension-{kind}-{}.{suffix}", extension_version())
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
            manifest_dir: &self.manifest_dir(wanted.browser),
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

    fn capture_manifest_exists(&self, browser: &str) -> bool {
        let name = format!("{}.json", browser_import::HOST_NAME);
        self.manifest_dir(browser).join(name).symlink_metadata().is_ok()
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

const MANIFEST: &str = include_str!("../../../assets/fill_extension/manifest.json");

/// The version of the fill extension that this program builds.
pub fn extension_version() -> String {
    let manifest: Option<Object> = serde_json::from_str(MANIFEST).ok();
    let version = manifest.as_ref().and_then(|manifest| manifest.get("version")).and_then(Value::as_str);
    version.unwrap_or_default().to_owned()
}
