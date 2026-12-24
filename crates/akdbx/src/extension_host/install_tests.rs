//! The registrations in temporary folders, and on Windows with a host name of their own in the registry. No browser
//! starts here.

use super::*;
use crate::testing::private_folder;
#[cfg(not(windows))]
use std::ffi::OsStr;
use tempfile::TempDir;

struct Lab {
    _keep: TempDir,
    folder: PathBuf,
    host: Installer,
}

impl Lab {
    fn new() -> Lab {
        let (keep, folder) = private_folder();
        let variable = |name: &str| (name != "CHROME_CONFIG_HOME").then(|| folder.join(name).into());
        let folders = Folders::new(folder.join("home"), variable);
        let program = folder.join("ak dbx").join("akdbx");
        fs::create_dir(program.parent().unwrap()).unwrap();
        fs::write(&program, "").unwrap();
        let host = Installer::new(&program, folders, OsString::new());
        Lab {
            _keep: keep,
            host: Installer { host_name: format!("org.akdbx.test_{}", random::hex(8)), ..host },
            folder,
        }
    }

    fn install(&self, browser: &str, manifest_dir: Option<&Path>) -> Result<HostFiles> {
        let options = InstallOptions { manifest_dir, ..InstallOptions::default() };
        self.host.install(browser, &options).map(|(_, files)| files)
    }

    fn launcher(&self, browser: &str) -> PathBuf {
        self.host.files(browser, None).launcher
    }

    fn write_launcher(&self, browser: &str, program: Program, socket: Option<&str>) -> String {
        let launcher = Launcher { program, socket: socket.map(str::to_owned) };
        let text = launcher.text(browser, WINDOWS).unwrap();
        let path = self.launcher(browser);
        make_parent(&path).unwrap();
        fs::write(path, &text).unwrap();
        text
    }

    fn read(&self, browser: &str) -> Launcher {
        Installer::read_launcher(&self.launcher(browser), browser).unwrap()
    }

    fn state(&self, browser: &str) -> LauncherState {
        self.host.launcher_state(browser).unwrap()
    }
}

fn text(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

fn old_program(lab: &Lab) -> Program {
    let package = (!WINDOWS).then(|| text_of(&lab.folder.join("releases").join("1")));
    Program::Python { interpreter: text_of(&lab.folder.join("python")), package }
}

#[test]
fn a_host_is_installed_again_and_removed() {
    for browser in ["chromium", "brave", "helium", "firefox"] {
        for custom in [false, true] {
            let lab = Lab::new();
            let folder = custom.then(|| lab.folder.join("custom location"));
            let folder = folder.as_deref();
            let files = lab.install(browser, folder).unwrap();
            let manifest: Value = serde_json::from_str(&text(&files.manifest)).unwrap();
            assert_eq!(manifest["name"], lab.host.host_name);
            assert_eq!(manifest["path"], text_of(&files.launcher));
            let (key, other, caller) = if browser == "firefox" {
                ("allowed_extensions", "allowed_origins", FIREFOX_EXTENSION_ID)
            } else {
                ("allowed_origins", "allowed_extensions", EXTENSION_ORIGIN)
            };
            assert_eq!(manifest[key], json!([caller]));
            assert!(manifest.get(other).is_none());
            if let Some(folder) = folder {
                assert_eq!(files.manifest.parent(), Some(folder));
            }
            #[cfg(unix)]
            for (path, mode) in [(&files.launcher, 0o700), (&files.manifest, 0o644)] {
                let info = path.symlink_metadata().unwrap();
                assert_eq!(std::os::unix::fs::PermissionsExt::mode(&info.permissions()) & 0o777, mode);
            }
            assert_eq!(files.registry.is_some(), WINDOWS);
            assert_eq!(lab.install(browser, folder), Ok(files.clone()));
            assert_eq!(lab.install(registration_browser(browser), folder), Ok(files.clone()));
            assert_eq!(lab.state(browser), LauncherState::Current);
            assert_eq!(lab.host.refresh(None).unwrap().len(), 1);
            let removed =
                if WINDOWS { &["registry", "manifest", "launcher"][..] } else { &["manifest", "launcher"] };
            assert_eq!(lab.host.uninstall(browser, folder).unwrap(), removed);
            assert!(!files.launcher.exists() && !files.manifest.exists());
            assert!(lab.host.uninstall(browser, folder).unwrap().is_empty());
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn each_browser_has_its_folder() {
    let lab = Lab::new();
    for (browser, folder) in [
        ("chrome", "XDG_CONFIG_HOME/google-chrome/NativeMessagingHosts"),
        ("brave", "XDG_CONFIG_HOME/BraveSoftware/Brave-Browser/NativeMessagingHosts"),
        ("firefox", "home/.mozilla/native-messaging-hosts"),
    ] {
        assert_eq!(lab.host.files(browser, None).manifest.parent(), Some(&*lab.folder.join(folder)));
    }
    assert_eq!(lab.launcher("edge"), lab.folder.join("XDG_DATA_HOME/akdbx/extension-host/edge.sh"));
    let folders = Folders::new("/home/jo".into(), |name| {
        ["CHROME_CONFIG_HOME", "XDG_CONFIG_HOME"].contains(&name).then(|| format!("/{name}/").into())
    });
    assert_eq!(
        folders.manifests("helium"),
        Path::new("/CHROME_CONFIG_HOME/net.imput.helium/NativeMessagingHosts")
    );
    assert_eq!(folders.manifests("edge"), Path::new("/XDG_CONFIG_HOME/microsoft-edge/NativeMessagingHosts"));
    let folders = Folders::new("/home/jo".into(), |_| Some(OsString::new()));
    assert_eq!(folders.manifests("chromium"), Path::new("/home/jo/.config/chromium/NativeMessagingHosts"));
}

#[test]
fn a_file_of_another_program_stays() {
    let lab = Lab::new();
    let HostFiles { launcher, manifest, .. } = lab.host.files("helium", None);
    make_parent(&launcher).unwrap();
    fs::write(&launcher, "#!/bin/sh\necho my own helper\n").unwrap();
    assert!(
        lab.install("helium", None).unwrap_err().contains("was not written by akdbx; move it away first")
    );
    assert!(lab.host.uninstall("helium", None).unwrap().is_empty());
    assert_eq!(text(&launcher), "#!/bin/sh\necho my own helper\n");
    assert!(!manifest.exists());
    fs::remove_file(&launcher).unwrap();
    make_parent(&manifest).unwrap();
    fs::write(&manifest, r#"{"path": "/another/host"}"#).unwrap();
    let error =
        format!("another {} manifest exists for this browser; uninstall it first", lab.host.host_name);
    assert_eq!(lab.install("helium", None), Err(error));
    assert!(!launcher.exists());
    assert!(lab.host.uninstall("helium", None).unwrap().is_empty() && manifest.exists());
}

#[cfg(unix)]
#[test]
fn nothing_is_written_through_a_link() {
    use std::os::unix::fs::symlink;
    let lab = Lab::new();
    let HostFiles { launcher, manifest, .. } = lab.host.files("helium", None);
    let ours = lab.write_launcher("helium", Program::Akdbx("/opt/akdbx".into()), None);
    let elsewhere = lab.folder.join("elsewhere");
    fs::rename(&launcher, &elsewhere).unwrap();
    symlink(&elsewhere, &launcher).unwrap();
    assert!(lab.install("helium", None).unwrap_err().contains("is a link or not a regular file"));
    assert_eq!(lab.state("helium"), LauncherState::Foreign);
    assert!(text(&elsewhere) == ours && !manifest.exists());
    fs::remove_file(&launcher).unwrap();
    make_parent(&manifest).unwrap();
    let named = json!({"path": text_of(&launcher)}).to_string();
    fs::write(&elsewhere, &named).unwrap();
    symlink(&elsewhere, &manifest).unwrap();
    assert!(lab.install("helium", None).unwrap_err().contains("is a link or not a regular file"));
    assert!(text(&elsewhere) == named && !launcher.exists());
    fs::remove_file(&manifest).unwrap();
    lab.install("helium", None).unwrap();
    assert!(!launcher.is_symlink());
}

#[test]
fn a_replaced_file_has_its_own_temporary_file() {
    let (_keep, folder) = private_folder();
    let (target, other) = (folder.join("chrome.sh"), folder.join(".chrome.sh.tmp"));
    fs::write(&other, "another program").unwrap();
    replace_file(&target, "new", 0o700).unwrap();
    assert_eq!((text(&target), text(&other)), ("new".into(), "another program".into()));
    // A folder cannot be replaced by a file.
    fs::create_dir_all(folder.join("folder/inside")).unwrap();
    assert!(replace_file(&folder.join("folder"), "newer", 0o700).is_err());
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 3);
}

#[test]
fn the_state_tells_whether_the_launcher_runs_this_program() {
    let lab = Lab::new();
    assert_eq!(lab.state("chrome"), LauncherState::Missing);
    let own = text_of(&lab.host.program);
    let other = text_of(&lab.folder.join("other"));
    for (program, state) in [
        (Program::Akdbx(own), LauncherState::Current),
        (Program::Akdbx(other.clone()), LauncherState::Stale),
        (old_program(&lab), LauncherState::Stale),
    ] {
        lab.write_launcher("chrome", program, None);
        assert_eq!(lab.state("chrome"), state);
    }
    fs::write(&other, "").unwrap();
    lab.write_launcher("chrome", Program::Akdbx(other), None);
    assert_eq!(lab.state("chrome"), LauncherState::Stale);
    fs::write(lab.launcher("chrome"), "").unwrap();
    assert_eq!(lab.state("chrome"), LauncherState::Foreign);
}

#[test]
fn a_refresh_points_every_launcher_at_this_program() {
    let lab = Lab::new();
    let socket = text_of(&lab.folder.join("run dir").join("akdbx.sock"));
    lab.write_launcher("chrome", old_program(&lab), Some(&socket));
    lab.write_launcher("helium", Program::Akdbx(text_of(&lab.folder.join("missing"))), None);
    let manifest = lab.folder.join("profile.json");
    fs::write(&manifest, lab.host.manifest(&lab.launcher("chrome"), "chrome").to_string()).unwrap();
    let before = text(&manifest);
    let expected = vec![("helium", lab.launcher("helium")), ("chrome", lab.launcher("chrome"))];
    assert_eq!(lab.host.refresh(None).unwrap(), expected);
    let program = Program::Akdbx(text_of(&lab.host.program));
    assert_eq!(lab.read("chrome"), Launcher { program: program.clone(), socket: Some(socket) });
    assert_eq!(lab.read("helium"), Launcher { program, socket: None });
    assert!(text(&manifest) == before && !lab.launcher("edge").exists());
    assert_eq!(lab.host.refresh(None).unwrap(), expected);
    let other = lab.folder.join("other.sock");
    lab.host.refresh(Some(&other)).unwrap();
    assert_eq!(lab.read("helium").socket, Some(text_of(&other)));
}

#[test]
fn a_refresh_changes_nothing_when_one_launcher_is_not_ours() {
    let lab = Lab::new();
    let stale = lab.write_launcher("helium", old_program(&lab), None);
    fs::write(lab.launcher("edge"), "my own helper\n").unwrap();
    let error = lab.host.refresh(None).unwrap_err();
    assert!(
        error.contains("edge.") && error.contains("was not written by akdbx; nothing was changed"),
        "{error}"
    );
    assert_eq!(
        (text(&lab.launcher("helium")), text(&lab.launcher("edge"))),
        (stale, "my own helper\n".into())
    );
}

#[test]
fn a_refresh_never_replaces_a_launcher_that_changed_after_its_check() {
    let lab = Lab::new();
    lab.write_launcher("chrome", old_program(&lab), None);
    let change = || fs::write(lab.launcher("chrome"), "another program\n").unwrap();
    assert!(lab.host.refresh_after(None, change).unwrap_err().contains("changed during the refresh"));
    assert_eq!(text(&lab.launcher("chrome")), "another program\n");
}

#[test]
fn setup_sees_an_installation_for_its_program_and_socket() {
    let lab = Lab::new();
    let socket = lab.folder.join("akdbx.sock");
    let installed = |socket| lab.host.state("chrome", socket).installed;
    assert!(!installed(None));
    lab.host
        .install("chrome", &InstallOptions { socket: Some(&socket), ..InstallOptions::default() })
        .unwrap();
    assert!(installed(Some(&socket)) && !installed(None));
    lab.install("chrome", None).unwrap();
    assert!(installed(None) && !installed(Some(&socket)));
    let manifest = lab.host.files("chrome", None).manifest;
    fs::write(&manifest, "{}").unwrap();
    assert!(!installed(None));
    fs::write(&manifest, lab.host.manifest(&lab.launcher("chrome"), "chrome").to_string()).unwrap();
    assert_eq!(lab.host.uninstall("chrome", None).unwrap().len(), if WINDOWS { 3 } else { 2 });
}

#[test]
fn the_package_of_firefox_is_checked() {
    let lab = Lab::new();
    let install = |browser: &str, package, manifest_dir| {
        let options = InstallOptions { firefox_package: Some(package), manifest_dir, socket: None };
        lab.host.install(browser, &options).map(drop)
    };
    let only = Err("--firefox-package applies only to Firefox on Linux".to_owned());
    assert_eq!(install("chrome", FirefoxPackage::Native, None), only);
    if !cfg!(target_os = "linux") {
        assert_eq!(install("firefox", FirefoxPackage::Native, None), only);
        return;
    }
    let error = install("firefox", FirefoxPackage::Snap, Some(&lab.folder)).unwrap_err();
    assert_eq!(error, "confined Firefox uses the host Mozilla manifest directory");
    assert!(!lab.launcher("firefox").exists());
    install("firefox", FirefoxPackage::Native, None).unwrap();
    assert!(
        lab.host.state("firefox", None).installed
            || firefox::detected_package(&lab.folder, OsStr::new("")) != FirefoxPackage::Native
    );
}

#[cfg(windows)]
#[test]
fn a_registration_in_another_folder_is_used_again() {
    let lab = Lab::new();
    let custom = lab.folder.join("custom location");
    let files = lab.install("chrome", Some(&custom)).unwrap();
    let state = || lab.host.state("chrome", None);
    assert!(state().installed && state().manifest_dir.as_deref() == Some(&*custom));
    // The manifest is still ours after the launcher is gone.
    fs::remove_file(&files.launcher).unwrap();
    assert!(!state().installed && state().manifest_dir.as_deref() == Some(&*custom));
    assert!(lab.host.uninstall("chrome", None).unwrap().is_empty());
    assert!(lab.install("chrome", None).unwrap_err().contains("host is registered for this browser"));
    // Another spelling of the same folder.
    let upper = custom.with_file_name("CUSTOM LOCATION");
    lab.install("chrome", Some(&upper)).unwrap();
    assert_eq!(lab.host.uninstall("chrome", Some(&custom)).unwrap(), ["registry", "manifest", "launcher"]);
    assert_eq!(lab.host.registered_manifest("chrome"), Ok(None));
    let extended = PathBuf::from(format!(r"\\?\{}", custom.display()));
    lab.install("chrome", Some(&extended)).unwrap();
    assert!(state().installed && state().manifest_dir.as_deref() == Some(&*extended));
    lab.host.uninstall("chrome", Some(&extended)).unwrap();
    // A network path is never opened.
    let key = lab.host.registry_key("chrome");
    let name = files.manifest.file_name().unwrap().to_string_lossy().into_owned();
    crate::windows::registry::write(&key, &format!(r"\\server\share\{name}")).unwrap();
    assert!(!state().installed && state().manifest_dir.is_none());
    crate::windows::registry::delete(&key).unwrap();
}
