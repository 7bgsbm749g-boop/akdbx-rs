//! Firefox in a sandbox on Linux: a Snap or Flatpak package starts a native host only through a service of the
//! desktop session.

use crate::cli::process::{Limits, Runner, which_in};
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const SNAP_PROGRAM: &str = "/snap/bin/firefox";
const FLATPAK_NAME: &str = "org.mozilla.firefox";
/// The bus name, the object and the interface of each service that starts native hosts.
const SERVICES: [[&str; 3]; 2] = [
    [
        "org.freedesktop.NativeMessagingProxy",
        "/org/freedesktop/nativemessagingproxy",
        "org.freedesktop.NativeMessagingProxy",
    ],
    [
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.WebExtensions",
    ],
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirefoxPackage {
    Native,
    Snap,
    Flatpak,
}

impl FirefoxPackage {
    pub fn parse(name: &str) -> Option<FirefoxPackage> {
        [FirefoxPackage::Native, FirefoxPackage::Snap, FirefoxPackage::Flatpak]
            .into_iter()
            .find(|package| package.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            FirefoxPackage::Native => "native",
            FirefoxPackage::Snap => "snap",
            FirefoxPackage::Flatpak => "flatpak",
        }
    }
}

/// The package that the `firefox` command starts. A normal one can be there beside a package.
pub fn detected_package(home: &Path, search_path: &OsStr) -> FirefoxPackage {
    if let Some(program) = which_in("firefox", search_path) {
        let resolved = program.canonicalize();
        let is_snap = program.parent() == Path::new(SNAP_PROGRAM).parent()
            || resolved.is_ok_and(|path| path.file_name() == Some(OsStr::new("snap")))
            || starts_snap(&program);
        return if is_snap { FirefoxPackage::Snap } else { FirefoxPackage::Native };
    }
    if Path::new(SNAP_PROGRAM).exists() {
        return FirefoxPackage::Snap;
    }
    let is_active = |base: &Path| base.join("app").join(FLATPAK_NAME).join("current/active").is_dir();
    let is_flatpak = which_in(FLATPAK_NAME, search_path).is_some()
        || is_active(&home.join(".local/share/flatpak"))
        || is_active(Path::new("/var/lib/flatpak"));
    if is_flatpak { FirefoxPackage::Flatpak } else { FirefoxPackage::Native }
}

/// Whether the program is a script that starts the Snap package.
fn starts_snap(program: &Path) -> bool {
    let mut head = Vec::new();
    let read = File::open(program).and_then(|file| file.take(4096).read_to_end(&mut head));
    let name = SNAP_PROGRAM.as_bytes();
    read.is_ok() && head.starts_with(b"#!") && head.windows(name.len()).any(|part| part == name)
}

/// Ask the desktop session whether it can start native hosts for a package. No new right is given to a sandbox.
pub fn check_bridge(package: FirefoxPackage, run: &Runner<'_>) -> Result<(), String> {
    let is_there = |[bus, path, interface]: [&str; 3]| {
        let argv = ["gdbus", "introspect", "--session", "--dest", bus, "--object-path", path, "--xml"];
        run(&argv.map(str::to_owned), Limits::seconds(5)).is_ok_and(|probe| {
            probe.status == 0 && probe.stdout.contains(&format!("<interface name=\"{interface}\">"))
        })
    };
    if SERVICES.into_iter().any(is_there) {
        return Ok(());
    }
    Err(format!(
        "Firefox {} requires the native messaging proxy or WebExtensions portal. Could not verify either with gdbus on \
         this desktop session. Use a standard Firefox build.",
        package.name()
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::cli::process::{Finished, RunError};
    use crate::testing::private_folder;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn the_package_of_the_firefox_command_is_detected() {
        let (_keep, folder) = private_folder();
        let (home, programs) = (folder.join("home"), folder.join("bin"));
        fs::create_dir(&programs).unwrap();
        let detected = || detected_package(&home, programs.as_os_str());
        let program = programs.join("firefox");
        let write = |text: &str| {
            fs::write(&program, text).unwrap();
            fs::set_permissions(&program, PermissionsExt::from_mode(0o700)).unwrap();
        };
        write("#!/bin/sh\nexec /snap/bin/firefox \"$@\"\n");
        assert_eq!(detected(), FirefoxPackage::Snap);
        write("binary /snap/bin/firefox");
        assert_eq!(detected(), FirefoxPackage::Native);
        fs::rename(&program, folder.join("snap")).unwrap();
        symlink(folder.join("snap"), &program).unwrap();
        assert_eq!(detected(), FirefoxPackage::Snap);
        fs::remove_file(&program).unwrap();
        if !Path::new(SNAP_PROGRAM).exists() {
            fs::create_dir_all(home.join(".local/share/flatpak/app/org.mozilla.firefox/current/active"))
                .unwrap();
            assert_eq!(detected(), FirefoxPackage::Flatpak);
        }
    }

    #[test]
    fn one_of_two_services_must_start_native_hosts() {
        for [wanted, _, interface] in SERVICES {
            let run = |argv: &[String], _: Limits| {
                let stdout = format!("<node><interface name=\"{interface}\"></interface></node>");
                let status = i32::from(argv[4] != wanted);
                Ok(Finished { status, stdout, stderr: String::new() })
            };
            assert_eq!(check_bridge(FirefoxPackage::Snap, &run), Ok(()));
        }
        let wrong = |_: &[String], _: Limits| Ok(Finished::default());
        let missing = |argv: &[String], _: Limits| {
            Err(RunError::Start { program: argv[0].clone(), error: std::io::ErrorKind::NotFound.into() })
        };
        for run in [&wrong as &Runner<'_>, &missing] {
            let error = check_bridge(FirefoxPackage::Flatpak, run).unwrap_err();
            assert!(error.starts_with("Firefox flatpak requires the native messaging proxy"), "{error}");
        }
    }
}
