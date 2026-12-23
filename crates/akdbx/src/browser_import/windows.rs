//! The host on Windows: its registration in the registry of the user, and the request to the capture pipe of the
//! broker.

use super::{
    Browser, Config, HOST_NAME, ImportError, MAX_NATIVE_MESSAGE, Result, Trusted, check_private_url, erase,
    host_identity, host_manifest, invalid, is_same_origin, receipt, refuse,
};
use crate::json::{self, Object, Value, json};
use crate::protocol::{receive_message, send_message};
use crate::totp::query::query_pairs;
use crate::windows::files::{ensure_private_folder, read_private, read_private_optional, write_new};
use crate::windows::names::{CAPTURE_SUFFIX, capture_name, capture_pipe};
use crate::windows::pipe::{connect_capture, own_pipe};
use crate::windows::registry;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const LARGEST_CONFIG: u64 = 4096;
/// The browsers whose hosts share one saved registration.
pub const CHROMIUM_BROWSERS: [&str; 5] = ["helium", "chrome", "edge", "chromium", "brave"];
const FIREFOX: &str = "firefox";

/// How to register the host for one browser.
#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    /// Needed for Chromium browsers.
    pub extension_id: Option<String>,
    pub origin: Option<String>,
    /// The capture pipe of the broker. Without one the host asks the broker of this user and desktop session.
    pub socket: Option<String>,
}

/// Where the files and the keys of the host go.
#[derive(Debug, Clone)]
pub struct Places {
    /// The private folder of akdbx for this user.
    pub data: PathBuf,
    /// The key in the registry of the user with the keys of the browsers' makers.
    pub software: String,
}

impl Places {
    /// The places that the browsers of this user read.
    pub fn of_user() -> Places {
        let data = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("akdbx");
        Places { data, software: "Software".to_owned() }
    }

    fn config(&self, browser: Browser) -> PathBuf {
        self.data.join(match browser {
            Browser::Firefox => "browser-import-firefox.json",
            Browser::Chromium => "browser-import.json",
        })
    }

    /// The manifest and the registry key of a browser.
    fn registration(&self, browser: &str) -> Result<(PathBuf, String)> {
        // Brave reads the key of Chrome, and Helium the one of Chromium.
        let (name, maker) = match browser {
            "chrome" | "brave" => ("chrome", r"Google\Chrome"),
            "edge" => ("edge", r"Microsoft\Edge"),
            "helium" | "chromium" => ("helium", "Chromium"),
            FIREFOX => (FIREFOX, "Mozilla"),
            _ => return refuse("unsupported extension browser"),
        };
        let manifest = self.data.join("browser-import").join(format!("{HOST_NAME}.{name}.json"));
        Ok((manifest, format!(r"{}\{maker}\NativeMessagingHosts\{HOST_NAME}", self.software)))
    }
}

fn kind(browser: &str) -> Browser {
    if browser == FIREFOX { Browser::Firefox } else { Browser::Chromium }
}

/// Where the registration of a browser is saved.
pub fn config_path(browser: Browser) -> PathBuf {
    Places::of_user().config(browser)
}

/// An empty pipe means the one of the default broker, which is found at the time of the capture: its name has the
/// number of the present desktop session in it.
fn check_pipe(config: Config) -> Result<Config> {
    let is_capture = |name: &str| capture_name(name).is_ok_and(|name| name.ends_with(CAPTURE_SUFFIX));
    if config.socket.is_empty() || is_capture(&config.socket) { Ok(config) } else { Err(invalid()) }
}

/// Read a saved registration that only this account can read.
pub fn load_config(path: &Path) -> Result<Config> {
    check_pipe(Config::parse(&read_private(path, LARGEST_CONFIG)?.0)?)
}

/// Send one message of the extension to the capture pipe of the broker.
///
/// Only the native host calls this. An agent must have no way to do the same.
pub fn capture(message: &Value, config: &Config, trusted: Option<&Trusted>) -> Result<()> {
    let message = message.as_object().filter(|message| message.len() == 3).ok_or_else(invalid)?;
    let field = |key: &str| message.get(key).ok_or_else(invalid);
    let (url, source, payloads) = (field("private_url")?, field("source_url")?, field("payloads")?);
    let (origin, _) = config.endpoint(trusted);
    let Some(url) = url.as_str() else { return refuse("invalid unlock URL") };
    let parts = check_private_url(url, &origin)?;
    if parts.path != "/totp" || url.len() > 4096 {
        return Err(invalid());
    }
    let pipe = match trusted.and_then(|trusted| trusted.capture_socket.as_deref()) {
        Some(pipe) => pipe.to_str().ok_or_else(invalid)?.to_owned(),
        None if !config.socket.is_empty() => check_pipe(config.clone())?.socket,
        None => {
            let pipe = own_pipe()?;
            capture_pipe(pipe.to_str().ok_or_else(invalid)?).map_err(|_| invalid())?
        }
    };
    let token =
        query_pairs(&parts.query, true).and_then(|pairs| pairs.into_iter().next()).ok_or_else(invalid)?.1;
    // The request goes only to the configured pipe, never to an address that a web page chose.
    let mut request =
        json!({"type": "totp-capture", "token": token.as_str(), "source_url": source, "payloads": payloads});
    let result = send(&request, &pipe, trusted.map(|trusted| trusted.broker_sid.as_str()));
    erase(&mut request);
    result
}

fn send(request: &Value, pipe: &str, broker: Option<&str>) -> Result<()> {
    if Zeroizing::new(json::compact(request)).len() > MAX_NATIVE_MESSAGE {
        return Err(invalid());
    }
    // This refuses a pipe server of another user or desktop session, or in an isolated setup a pipe that the account
    // of the broker does not own.
    let mut connection = connect_capture(pipe, broker)?;
    connection.set_timeout(Some(IO_TIMEOUT));
    send_message(&mut connection, request).map_err(|_| invalid())?;
    let answer: Object =
        receive_message(&mut connection, Some(Instant::now() + IO_TIMEOUT)).map_err(|_| invalid())?;
    if Value::Object(answer) == receipt() { Ok(()) } else { Err(invalid()) }
}

/// Register the host for one browser. Another registration or file is never replaced.
///
/// `executable` is the program that the browser starts. The manifest names it directly: the command interpreter would
/// read a launcher in the character set of the console, which breaks a path with other characters.
pub fn install_host(
    browser: &str,
    options: &InstallOptions,
    executable: &Path,
    places: &Places,
    trusted: Option<&Trusted>,
) -> Result<()> {
    let install = |message: String| Err(ImportError::Install(message));
    let (id, key, allowed) = host_identity(kind(browser), options.extension_id.as_deref())?;
    // In an isolated setup the trust file decides the capture pipe and, if it names one, the origin.
    let trusted_origin =
        trusted.and_then(|trusted| trusted.origin.as_deref()).filter(|origin| !origin.is_empty());
    let trusted_pipe =
        trusted.and_then(|trusted| trusted.capture_socket.as_deref()).map(Path::to_string_lossy);
    let socket = options.socket.as_deref().filter(|socket| !socket.is_empty());
    // The names of pipes do not depend on the case.
    if let (Some(trusted), Some(socket)) = (&trusted_pipe, socket)
        && socket.to_lowercase() != trusted.to_lowercase()
    {
        return install(format!("the isolated setup uses the capture pipe {trusted}: omit --socket"));
    }
    let origin = options.origin.as_deref().filter(|origin| !origin.is_empty());
    if let (Some(trusted), Some(origin)) = (trusted_origin, origin)
        && !is_same_origin(origin, trusted)
    {
        return install(format!("the isolated setup uses the origin {trusted}: omit --origin"));
    }
    let Some(origin) = origin.or(trusted_origin) else { return install("--origin is required".to_owned()) };
    let base = origin.trim_end_matches('/');
    check_private_url(&format!("{base}/totp?token=configuration-check"), origin)?;
    let socket = socket.unwrap_or_default().to_owned();
    let config = check_pipe(Config { extension_id: id, origin: base.to_owned(), socket })?;
    let executable = std::path::absolute(executable)?;
    if !executable.is_file() {
        return refuse("the program of the import host is missing");
    }
    let (manifest, registry_key) = places.registration(browser)?;
    if registry::read(&registry_key).is_some() || manifest.exists() {
        return refuse("a private import host is already registered for this browser");
    }
    ensure_private_folder(&places.data)?;
    let path = places.config(kind(browser));
    let existing = match read_private_optional(&path, LARGEST_CONFIG)? {
        Some(data) => Some(check_pipe(Config::parse(&data)?)?),
        None => None,
    };
    // In an isolated setup a registration from before it serves the same broker and origin.
    if existing.as_ref().is_some_and(|existing| !existing.serves(&config, trusted)) {
        return refuse("a different private import configuration exists");
    }
    ensure_private_folder(&places.data.join("browser-import"))?;
    let mut created = Vec::new();
    let mut create = |path: PathBuf, value: &Value| -> Result<()> {
        write_new(&path, json::spaced(value).as_bytes(), false)?;
        created.push(path);
        Ok(())
    };
    let mut register = || -> Result<()> {
        if existing.is_none() {
            create(path.clone(), &config.json())?;
        }
        create(manifest.clone(), &host_manifest(&executable, (key, &allowed)))?;
        Ok(registry::write(&registry_key, manifest.to_str().ok_or_else(invalid)?)?)
    };
    let result = register();
    if result.is_err() {
        for path in created.iter().rev() {
            // The failure of the installation is what the user needs to know.
            let _ = std::fs::remove_file(path);
        }
    }
    result
}

/// Remove the registration and the manifest of a browser.
///
/// The shared configuration goes with the last registration, so that a new one can use another origin, extension or
/// pipe.
pub fn uninstall_host(browser: &str, places: &Places) -> Result<()> {
    let (manifest, key) = places.registration(browser)?;
    if registry::read(&key).as_deref() == manifest.to_str() {
        registry::delete(&key)?;
    }
    remove(&manifest)?;
    let is_used = |browser: &str| -> Result<bool> {
        let (manifest, key) = places.registration(browser)?;
        Ok(manifest.exists() || registry::read(&key).is_some())
    };
    let kind = kind(browser);
    let others: &[&str] = if kind == Browser::Firefox { &[FIREFOX] } else { &CHROMIUM_BROWSERS };
    for browser in others {
        if is_used(browser)? {
            return Ok(());
        }
    }
    remove(&places.config(kind))
}

fn remove(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser_import::FIREFOX_ID;
    use crate::testing::private_folder;

    #[test]
    fn a_host_is_registered_once_and_removed_with_its_last_browser() {
        let (_keep, base) = private_folder();
        let software = format!(r"Software\akdbx-test-{}", crate::random::hex(8));
        let places = Places { data: base.join("akdbx"), software: software.clone() };
        let host = std::env::current_exe().unwrap();
        let mut options = InstallOptions { extension_id: Some("a".repeat(32)), ..Default::default() };
        let install =
            |browser: &str, options: &InstallOptions| install_host(browser, options, &host, &places, None);
        let text = |result: Result<()>| result.unwrap_err().to_string();
        assert_eq!(text(install("chrome", &options)), "--origin is required");
        options.origin = Some("https://a.example/".to_owned());
        options.socket = Some(r"\\.\pipe\akdbx-a".to_owned());
        assert!(install("chrome", &options).is_err());
        options.socket = Some(r"\\.\pipe\akdbx-a-capture".to_owned());
        install("chrome", &options).unwrap();
        let config = load_config(&places.config(Browser::Chromium)).unwrap();
        assert_eq!(
            (config.origin.as_str(), config.socket.as_str()),
            ("https://a.example", r"\\.\pipe\akdbx-a-capture")
        );
        let again = "a private import host is already registered for this browser";
        assert_eq!(text(install("brave", &options)), again);
        install("edge", &options).unwrap();
        let other = InstallOptions { origin: Some("https://b.example".to_owned()), ..options.clone() };
        assert_eq!(text(install("chromium", &other)), "a different private import configuration exists");
        let firefox = InstallOptions { extension_id: None, ..options.clone() };
        install("firefox", &firefox).unwrap();
        assert_eq!(load_config(&places.config(Browser::Firefox)).unwrap().extension_id, FIREFOX_ID);
        for (browser, left) in [("firefox", true), ("chrome", true), ("edge", false)] {
            uninstall_host(browser, &places).unwrap();
            assert_eq!(places.config(Browser::Chromium).exists(), left, "{browser}");
        }
        assert!(!places.config(Browser::Firefox).exists());
        for maker in [r"Google\Chrome", r"Microsoft\Edge", "Mozilla"] {
            let maker = format!(r"{software}\{maker}");
            registry::delete(&format!(r"{maker}\NativeMessagingHosts")).unwrap();
            registry::delete(&maker).unwrap();
        }
        for key in [format!(r"{software}\Google"), format!(r"{software}\Microsoft"), software] {
            registry::delete(&key).unwrap();
        }
    }

    #[test]
    fn a_trust_file_decides_the_pipe_and_the_origin() {
        let (_keep, base) = private_folder();
        let places = Places { data: base.join("akdbx"), software: r"Software\akdbx-test-none".to_owned() };
        let trusted = Trusted {
            broker_sid: "S-1-5-21-1-2-3-1001".to_owned(),
            origin: Some("https://a.example".to_owned()),
            capture_socket: Some(r"\\.\pipe\akdbx-iso-capture".into()),
        };
        let refusal = |socket: Option<&str>, origin: Option<&str>| {
            let options = InstallOptions {
                extension_id: Some("a".repeat(32)),
                origin: origin.map(str::to_owned),
                socket: socket.map(str::to_owned),
            };
            install_host("chrome", &options, Path::new("missing"), &places, Some(&trusted))
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            refusal(Some(r"\\.\pipe\akdbx-x-capture"), None),
            r"the isolated setup uses the capture pipe \\.\pipe\akdbx-iso-capture: omit --socket"
        );
        assert_eq!(
            refusal(None, Some("https://b.example")),
            "the isolated setup uses the origin https://a.example: omit --origin"
        );
        let passed = "the program of the import host is missing";
        assert_eq!(refusal(Some(r"\\.\pipe\akdbx-ISO-capture"), Some("https://A.example:443/")), passed);
    }
}
