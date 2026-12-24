//! The registration of the native messaging host: a launcher and a manifest in this user's own folders.
//!
//! On Windows a registry key of this user names the manifest; on Linux and macOS each browser has a folder for
//! manifests. Some browsers read the registration of another one. No file is ever written through a link, and a
//! file that akdbx did not write is never replaced.

use super::firefox::{self, FirefoxPackage};
use super::launcher::{LIMIT, Launcher, Program};
use crate::cli::process;
use crate::extension_route::{BROWSERS, EXTENSION_ORIGIN, FIREFOX_EXTENSION_ID, HOST_NAME};
use crate::json::{self, Value, json};
use crate::paths::{clean, home};
use crate::random;
use crate::relay::path_error;
#[cfg(windows)]
use std::ffi::OsStr;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const WINDOWS: bool = cfg!(windows);
const MACOS: bool = cfg!(target_os = "macos");
const LARGEST_MANIFEST: usize = 64 * 1024;
#[cfg(windows)]
const HIVE: &str = r"HKEY_CURRENT_USER\";

/// A refusal is a text for the user.
type Result<T> = std::result::Result<T, String>;

/// The folders of the account that the registrations are in.
#[derive(Debug, Clone)]
pub struct Folders {
    home: PathBuf,
    /// The launchers.
    hosts: PathBuf,
    /// The settings of the browsers, and of those that have a variable of their own.
    config: PathBuf,
    chrome_config: PathBuf,
}

impl Folders {
    /// The folders for a home folder and the variables of an environment.
    pub fn new(home: PathBuf, variable: impl Fn(&str) -> Option<OsString>) -> Folders {
        let set = |name: &str| variable(name).filter(|value| !value.is_empty()).map(|value| clean(&value));
        let data = if WINDOWS {
            set("LOCALAPPDATA").unwrap_or_else(|| home.join("AppData").join("Local"))
        } else {
            set("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share"))
        };
        let config = set("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
        Folders {
            hosts: data.join("akdbx").join("extension-host"),
            chrome_config: set("CHROME_CONFIG_HOME").unwrap_or_else(|| config.clone()),
            config,
            home,
        }
    }

    /// The folders of this user.
    pub fn of_account() -> Result<Folders> {
        let home = home().ok_or("Could not determine home directory.")?;
        Ok(Folders::new(home, |name| std::env::var_os(name)))
    }

    /// The folder where a browser on Linux or macOS looks for the manifests of native hosts.
    pub fn manifests(&self, browser: &str) -> PathBuf {
        if MACOS {
            // Brave reads the folder of Chrome.
            let folder = match browser {
                "edge" => "Microsoft Edge",
                "helium" => "net.imput.helium",
                "chromium" => "Chromium",
                "firefox" => "Mozilla",
                _ => "Google/Chrome",
            };
            return self.home.join("Library/Application Support").join(folder).join("NativeMessagingHosts");
        }
        let (base, folder) = match browser {
            "firefox" => return self.home.join(".mozilla/native-messaging-hosts"),
            "edge" => (&self.config, "microsoft-edge"),
            "brave" => (&self.config, "BraveSoftware/Brave-Browser"),
            "helium" => (&self.chrome_config, "net.imput.helium"),
            "chromium" => (&self.chrome_config, "chromium"),
            _ => (&self.chrome_config, "google-chrome"),
        };
        base.join(folder).join("NativeMessagingHosts")
    }
}

/// The browser whose registration this browser reads.
pub fn registration_browser(browser: &str) -> &str {
    match browser {
        "chromium" if WINDOWS => "helium",
        "brave" if WINDOWS || MACOS => "chrome",
        browser => browser,
    }
}

/// The key of this user's registry where a browser looks for the manifests of native hosts.
#[cfg(windows)]
fn registry_folder(browser: &str) -> &'static str {
    match browser {
        "edge" => r"Software\Microsoft\Edge\NativeMessagingHosts",
        "helium" | "chromium" => r"Software\Chromium\NativeMessagingHosts",
        "firefox" => r"Software\Mozilla\NativeMessagingHosts",
        _ => r"Software\Google\Chrome\NativeMessagingHosts",
    }
}

/// The files that register the host for one browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFiles {
    pub launcher: PathBuf,
    pub manifest: PathBuf,
    /// The registry key, on Windows.
    pub registry: Option<String>,
}

/// What a user can choose for an installation.
#[derive(Debug, Clone, Copy, Default)]
pub struct InstallOptions<'a> {
    pub socket: Option<&'a Path>,
    /// Another folder for the manifest. On Windows its path is registered for all profiles of this user.
    pub manifest_dir: Option<&'a Path>,
    pub firefox_package: Option<FirefoxPackage>,
}

/// The state of a launcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LauncherState {
    Missing,
    /// Not written by akdbx.
    Foreign,
    /// It would not run this program: another one, or none.
    Stale,
    Current,
}

impl LauncherState {
    pub fn name(self) -> &'static str {
        match self {
            LauncherState::Missing => "missing",
            LauncherState::Foreign => "foreign",
            LauncherState::Stale => "stale",
            LauncherState::Current => "current",
        }
    }
}

/// The state of the registration for one browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostState {
    pub files: HostFiles,
    /// The files are those that this program writes for its own path and the given socket.
    pub installed: bool,
    /// Windows: the folder of a registered manifest outside the usual place, which belongs to this installer.
    pub manifest_dir: Option<PathBuf>,
}

/// Registers the host of one akdbx program for the browsers of one account.
#[derive(Debug, Clone)]
pub struct Installer {
    /// The program that the launchers name.
    program: PathBuf,
    folders: Folders,
    /// Where the Firefox program is searched.
    search_path: OsString,
    host_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Missing,
    File,
    /// A link, a folder or a device.
    Other,
}

/// What is at a path. It follows no link.
fn kind(path: &Path) -> Result<Kind> {
    match path.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Kind::Missing),
        Err(error) => Err(path_error(&error, path)),
        Ok(info) => {
            #[cfg(windows)]
            let is_link = std::os::windows::fs::MetadataExt::file_attributes(&info)
                & windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT.0
                != 0;
            #[cfg(not(windows))]
            let is_link = false;
            Ok(if info.is_file() && !is_link { Kind::File } else { Kind::Other })
        }
    }
}

/// The content of a regular file of at most `limit` bytes. `None` for a link, another file or a larger one.
pub(crate) fn read_regular(path: &Path, limit: usize) -> Option<Vec<u8>> {
    if kind(path) != Ok(Kind::File) {
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut options,
        (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as _,
    );
    let mut data = Vec::new();
    options.open(path).ok()?.take(limit as u64 + 1).read_to_end(&mut data).ok()?;
    (data.len() <= limit).then_some(data)
}

fn text_of(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Whether the manifest names this launcher.
fn owns_manifest(manifest: &Path, launcher: &Path) -> bool {
    let read = || serde_json::from_slice::<Value>(&read_regular(manifest, LARGEST_MANIFEST)?).ok();
    read().is_some_and(|manifest| manifest["path"] == text_of(launcher))
}

/// Write a new file beside the path and rename it to the path. A link there is replaced and never followed. Only the
/// new file is ever removed.
fn replace_file(path: &Path, text: &str, mode: u32) -> Result<()> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let temporary = path.with_file_name(format!(".{name}.{}.tmp", random::hex(8)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(&temporary).map_err(|error| path_error(&error, &temporary))?;
    let write = |mut file: File| {
        file.write_all(text.as_bytes())?;
        #[cfg(unix)]
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
        let _ = mode;
        drop(file);
        fs::rename(&temporary, path)
    };
    write(file).map_err(|error| {
        let _ = fs::remove_file(&temporary);
        path_error(&error, path)
    })
}

fn make_parent(path: &Path) -> Result<()> {
    let folder = path.parent().unwrap_or(path);
    fs::create_dir_all(folder).map_err(|error| path_error(&error, folder))
}

fn remove(path: &Path) -> Result<()> {
    fs::remove_file(path).map_err(|error| path_error(&error, path))
}

/// The absolute path as text. Its `..` parts stay.
fn absolute(path: &Path) -> Result<String> {
    let path = std::path::absolute(path).map_err(|error| path_error(&error, path))?;
    let text = clean(path.as_os_str()).into_os_string().into_string();
    text.map_err(|path| format!("the path {} is not UTF-8 text", Path::new(&path).display()))
}

impl Installer {
    /// The registrations of this user, for the akdbx program at this path.
    pub fn of_account(program: &Path) -> Result<Installer> {
        Ok(Installer::new(program, Folders::of_account()?, std::env::var_os("PATH").unwrap_or_default()))
    }

    pub fn new(program: &Path, folders: Folders, search_path: OsString) -> Installer {
        Installer { program: program.to_owned(), folders, search_path, host_name: HOST_NAME.to_owned() }
    }

    /// The akdbx program that the launchers name.
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Where the files for a browser are, or go.
    pub fn files(&self, browser: &str, manifest_dir: Option<&Path>) -> HostFiles {
        let browser = registration_browser(browser);
        let hosts = &self.folders.hosts;
        #[cfg(windows)]
        return HostFiles {
            launcher: hosts.join(format!("{browser}.cmd")),
            manifest: manifest_dir
                .map_or_else(
                    || hosts.clone(),
                    |folder| std::path::absolute(folder).unwrap_or(folder.to_owned()),
                )
                .join(format!("{}.{browser}.json", self.host_name)),
            registry: Some(format!("{HIVE}{}", self.registry_key(browser))),
        };
        #[cfg(not(windows))]
        HostFiles {
            launcher: hosts.join(format!("{browser}.sh")),
            manifest: manifest_dir
                .map_or_else(|| self.folders.manifests(browser), |folder| clean(folder.as_os_str()))
                .join(format!("{}.json", self.host_name)),
            registry: None,
        }
    }

    /// The text of the launcher that this program writes.
    fn launcher(&self, browser: &str, socket: Option<String>) -> Result<String> {
        Launcher { program: Program::Akdbx(absolute(&self.program)?), socket }.text(browser, WINDOWS)
    }

    fn socket(socket: Option<&Path>) -> Result<Option<String>> {
        // A pipe has no folder to put before its name.
        socket.map(|socket| if WINDOWS { Ok(text_of(socket)) } else { absolute(socket) }).transpose()
    }

    /// The launcher that akdbx wrote at this path for a browser.
    fn read_launcher(path: &Path, browser: &str) -> Option<Launcher> {
        Launcher::parse(&read_regular(path, LIMIT)?, browser, WINDOWS)
    }

    fn manifest(&self, launcher: &Path, browser: &str) -> Value {
        let (key, caller) = if browser == "firefox" {
            ("allowed_extensions", FIREFOX_EXTENSION_ID)
        } else {
            ("allowed_origins", EXTENSION_ORIGIN)
        };
        json!({"name": self.host_name, "description": "akdbx password manager extension host",
               "path": text_of(launcher), "type": "stdio", key: [caller]})
    }

    fn firefox_package(&self) -> FirefoxPackage {
        firefox::detected_package(&self.folders.home, &self.search_path)
    }

    /// Refuse a Firefox in a sandbox when nothing starts native hosts for it.
    fn check_firefox(&self, browser: &str, options: &InstallOptions<'_>) -> Result<()> {
        let is_linux_firefox = browser == "firefox" && cfg!(target_os = "linux");
        let Some(package) =
            options.firefox_package.or_else(|| is_linux_firefox.then(|| self.firefox_package()))
        else {
            return Ok(());
        };
        if !is_linux_firefox {
            return Err("--firefox-package applies only to Firefox on Linux".into());
        }
        if package == FirefoxPackage::Native {
            return Ok(());
        }
        if options.manifest_dir.is_some() {
            return Err("confined Firefox uses the host Mozilla manifest directory".into());
        }
        firefox::check_bridge(package, &process::run)
    }

    /// Write the launcher and the manifest, and register them. The answer has the browser that the registration is
    /// for, and the files.
    pub fn install<'a>(
        &self,
        browser: &'a str,
        options: &InstallOptions<'_>,
    ) -> Result<(&'a str, HostFiles)> {
        self.check_firefox(browser, options)?;
        let browser = registration_browser(browser);
        let socket = Self::socket(options.socket)?;
        let files = self.files(browser, options.manifest_dir);
        let (launcher, manifest) = (&files.launcher, &files.manifest);
        #[cfg(windows)]
        if self.registered_manifest(browser)?.is_some_and(|registered| !is_same_file(&registered, manifest)) {
            return Err(format!(
                "another {} host is registered for this browser; uninstall it first",
                self.host_name
            ));
        }
        let link = |path: &Path| {
            let path = path.display();
            format!("{path} is a link or not a regular file; akdbx never writes through it. Remove it first")
        };
        match kind(manifest)? {
            Kind::Other => return Err(link(manifest)),
            Kind::File if !owns_manifest(manifest, launcher) => {
                return Err(format!(
                    "another {} manifest exists for this browser; uninstall it first",
                    self.host_name
                ));
            }
            _ => {}
        }
        match kind(launcher)? {
            Kind::Other => return Err(link(launcher)),
            Kind::File if Self::read_launcher(launcher, browser).is_none() => {
                return Err(format!(
                    "{} exists and was not written by akdbx; move it away first",
                    launcher.display()
                ));
            }
            _ => {}
        }
        let text = self.launcher(browser, socket)?;
        make_parent(launcher)?;
        make_parent(manifest)?;
        replace_file(launcher, &text, 0o700)?;
        replace_file(manifest, &json::indented(&self.manifest(launcher, browser), 2), 0o644)?;
        #[cfg(windows)]
        crate::windows::registry::write(&self.registry_key(browser), &text_of(manifest))
            .map_err(|error| crate::relay::os_error_text(&error))?;
        Ok((browser, files))
    }

    /// Point every launcher of this account at this program. All manifests of one browser name the same launcher, so
    /// this serves every profile. Each launcher keeps its socket, unless another one is given.
    pub fn refresh(&self, socket: Option<&Path>) -> Result<Vec<(&'static str, PathBuf)>> {
        self.refresh_after(socket, || {})
    }

    /// `checked` runs between the check of all launchers and the first change.
    fn refresh_after(
        &self,
        socket: Option<&Path>,
        checked: impl FnOnce(),
    ) -> Result<Vec<(&'static str, PathBuf)>> {
        let socket = Self::socket(socket)?;
        let mut found = Vec::new();
        for browser in BROWSERS.into_iter().filter(|browser| registration_browser(browser) == *browser) {
            let path = self.files(browser, None).launcher;
            if kind(&path)? == Kind::Missing {
                continue;
            }
            let before = read_regular(&path, LIMIT).unwrap_or_default();
            let Some(launcher) = Launcher::parse(&before, browser, WINDOWS) else {
                return Err(format!(
                    "{} was not written by akdbx; nothing was changed. Move it away first",
                    path.display()
                ));
            };
            let text = self.launcher(browser, socket.clone().or(launcher.socket))?;
            found.push((browser, path, before, text));
        }
        checked();
        let mut refreshed = Vec::new();
        for (browser, path, before, text) in found {
            if read_regular(&path, LIMIT).as_ref() != Some(&before) {
                return Err(format!("{} changed during the refresh; run refresh again", path.display()));
            }
            if before != text.as_bytes() {
                replace_file(&path, &text, 0o700)?;
            }
            refreshed.push((browser, path));
        }
        Ok(refreshed)
    }

    /// Remove the registration, the manifest and the launcher that akdbx wrote. The answer names what was removed.
    pub fn uninstall(&self, browser: &str, manifest_dir: Option<&Path>) -> Result<Vec<&'static str>> {
        let browser = registration_browser(browser);
        let files = self.files(browser, manifest_dir);
        let mut removed = Vec::new();
        #[cfg(windows)]
        if let Some(registered) = self.registered_manifest(browser)? {
            if !is_same_file(&registered, &files.manifest) {
                return Ok(removed);
            }
            crate::windows::registry::delete(&self.registry_key(browser))
                .map_err(|error| crate::relay::os_error_text(&error))?;
            removed.push("registry");
        }
        if owns_manifest(&files.manifest, &files.launcher) {
            remove(&files.manifest)?;
            removed.push("manifest");
        }
        if Self::read_launcher(&files.launcher, browser).is_some() {
            remove(&files.launcher)?;
            removed.push("launcher");
        }
        Ok(removed)
    }

    pub fn launcher_state(&self, browser: &str) -> Result<LauncherState> {
        let path = self.files(browser, None).launcher;
        if kind(&path)? == Kind::Missing {
            return Ok(LauncherState::Missing);
        }
        let Some(launcher) = Self::read_launcher(&path, registration_browser(browser)) else {
            return Ok(LauncherState::Foreign);
        };
        let real = |path: &Path| fs::canonicalize(path).ok();
        let runs_this = match &launcher.program {
            Program::Akdbx(path) => real(path.as_ref()).is_some_and(|path| Some(path) == real(&self.program)),
            Program::Python { .. } => false,
        };
        Ok(if runs_this { LauncherState::Current } else { LauncherState::Stale })
    }

    /// Whether the registration for a browser is the one that an installation with this socket gives.
    pub fn state(&self, browser: &str, socket: Option<&Path>) -> HostState {
        let mut state = HostState { files: self.files(browser, None), installed: false, manifest_dir: None };
        #[cfg(windows)]
        if !self.find_registration(browser, &mut state) {
            return state;
        }
        let browser = registration_browser(browser);
        let is_installed = || -> Result<bool> {
            let HostFiles { launcher, manifest, .. } = &state.files;
            let text = self.launcher(browser, Self::socket(socket)?)?;
            if read_regular(launcher, LIMIT).as_deref() != Some(text.as_bytes())
                || !owns_manifest(manifest, launcher)
            {
                return Ok(false);
            }
            self.check_firefox(browser, &InstallOptions::default()).map(|()| true)
        };
        state.installed = is_installed().unwrap_or(false);
        state
    }
}

#[cfg(windows)]
impl Installer {
    fn registry_key(&self, browser: &str) -> String {
        format!(r"{}\{}", registry_folder(browser), self.host_name)
    }

    /// The manifest that the registry names for a browser.
    pub fn registered_manifest(&self, browser: &str) -> Result<Option<String>> {
        let registered = crate::windows::registry::read(&self.registry_key(registration_browser(browser)));
        if registered.as_ref().is_some_and(String::is_empty) {
            return Err("invalid native host registry value; expected a manifest path".into());
        }
        Ok(registered)
    }

    /// Find the registered manifest. One in another folder counts only on a local drive and when this installer
    /// wrote it: no network path is opened and no other registration is repaired.
    fn find_registration(&self, browser: &str, state: &mut HostState) -> bool {
        use std::path::{Component, Prefix};
        let Ok(Some(registered)) = self.registered_manifest(browser) else { return false };
        if is_same_file(&registered, &state.files.manifest) {
            return true;
        }
        let path = PathBuf::from(registered);
        let is_local = path.is_absolute()
            && matches!(path.components().next(), Some(Component::Prefix(prefix))
                        if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)));
        let name = |path: &Path| path.file_name().map(|name| name.to_string_lossy().to_lowercase());
        if !is_local
            || name(&path) != name(&state.files.manifest)
            || !owns_manifest(&path, &state.files.launcher)
        {
            return false;
        }
        state.manifest_dir = path.parent().map(Path::to_owned);
        state.files.manifest = path;
        true
    }
}

/// Whether a registered path is this manifest. Windows can tell upper and lower case apart in a folder, so the file
/// system decides about another spelling.
#[cfg(windows)]
fn is_same_file(registered: &str, manifest: &Path) -> bool {
    let folded = |path: &OsStr| clean(path).to_string_lossy().to_lowercase();
    if registered == text_of(manifest) {
        return true;
    }
    if folded(registered.as_ref()) != folded(manifest.as_os_str()) {
        return false;
    }
    let real = |path: &Path| fs::canonicalize(path).ok();
    real(manifest).is_some() && real(manifest) == real(registered.as_ref())
}

#[cfg(test)]
#[path = "install_tests.rs"]
mod tests;
