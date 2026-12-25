//! Local ownership of optional Android emulators. No vault or approval operations.
//!
//! A managed emulator runs in a systemd user unit. A client holds a connection to the unit's `ready` socket while it
//! uses the device; after the last one closes, the unit stops when its idle period ends.

use crate::android_route::{AndroidError, Device, Managed};
use crate::json::{self, json};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::path::PathBuf;

pub use lease::{Lease, hold};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Power {
    /// Not managed here: the operator runs the device.
    External,
    /// Managed emulators do not run on this system.
    Unsupported,
    Awake,
    Changing,
    Asleep,
}

impl Power {
    pub fn name(self) -> &'static str {
        match self {
            Power::External => "external",
            Power::Unsupported => "unsupported",
            Power::Awake => "awake",
            Power::Changing => "starting-or-stopping",
            Power::Asleep => "asleep",
        }
    }
}

/// The name of the device's unit. A stable name prevents two clients from starting competing workers.
pub fn unit_name(device: &Device) -> String {
    let managed = device.managed.as_ref().map(Managed::to_json);
    let data = json!([device.name, device.adb, device.port, device.serial, managed]);
    let digest = crate::versions::hex(&Sha256::digest(json::spaced_sorted(&data)));
    format!("akdbx-android-{}", &digest[..20])
}

/// The unit and its private runtime folder.
#[cfg(unix)]
pub fn runtime(device: &Device) -> (String, PathBuf) {
    let unit = unit_name(device);
    let folder = PathBuf::from(format!("/run/user/{}", crate::runtime::own_uid())).join(&unit);
    (unit, folder)
}

#[cfg(target_os = "linux")]
pub fn state(device: &Device) -> Power {
    if device.managed.is_none() { Power::External } else { lease::folder_state(&runtime(device).1) }
}

#[cfg(not(target_os = "linux"))]
pub fn state(device: &Device) -> Power {
    if device.managed.is_none() { Power::External } else { Power::Unsupported }
}

#[cfg(not(target_os = "linux"))]
mod lease {
    use super::*;

    /// Keeps a device awake.
    #[derive(Debug)]
    pub struct Lease(());

    pub fn hold(device: &Device) -> Result<Lease, AndroidError> {
        if device.managed.is_none() {
            return Ok(Lease(()));
        }
        Err(crate::android_route::MANAGED_LINUX_ONLY.into())
    }
}

#[cfg(target_os = "linux")]
mod lease {
    use super::*;
    use crate::android_route::process;
    use crate::protocol::time_limit;
    use std::io::{self, Read};
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::process::Command;
    use std::thread;
    use std::time::{Duration, Instant};

    const START_BUDGET: Duration = Duration::from_secs(210);
    const RECEIVE_TIMEOUT: Duration = Duration::from_secs(10);
    const START_TIMEOUT: Duration = Duration::from_secs(15);
    const SHOW_TIMEOUT: Duration = Duration::from_secs(5);
    /// A started unit makes its folder within this time.
    const FOLDER_TIME: Duration = Duration::from_secs(2);
    const RETRY: Duration = Duration::from_secs(1);
    const CHECK: Duration = Duration::from_millis(250);

    /// Keeps a device awake. Dropping it starts the idle period when no other client holds the device. The
    /// connection does not go to child processes, so a program left in the background cannot keep the device awake.
    #[derive(Debug)]
    pub struct Lease(Option<UnixStream>);

    impl Lease {
        /// The connection to the worker; `None` for a device that is not managed.
        pub fn connection(&self) -> Option<&UnixStream> {
            self.0.as_ref()
        }
    }

    pub(super) fn folder_state(folder: &Path) -> Power {
        if folder.join("ready").metadata().is_ok_and(|info| info.file_type().is_socket()) {
            Power::Awake
        } else if folder.exists() {
            Power::Changing
        } else {
            Power::Asleep
        }
    }

    /// Start the device when it sleeps, and keep it awake until the lease ends.
    pub fn hold(device: &Device) -> Result<Lease, AndroidError> {
        let Some(managed) = &device.managed else { return Ok(Lease(None)) };
        let (unit, folder) = runtime(device);
        let worker = std::env::current_exe()?;
        let mut start = || {
            let mut command = start_command(&unit, &folder, device, managed, &worker);
            Ok(process::run(&mut command, START_TIMEOUT)?.success)
        };
        let mut is_loaded = || {
            let mut command = Command::new("systemctl");
            command.args(["--user", "show", "-p", "LoadState", "--value", &unit]);
            Ok(process::run(&mut command, SHOW_TIMEOUT)?.stdout.trim_ascii() == b"loaded")
        };
        connect(&unit, &folder, &mut start, &mut is_loaded).map(|connection| Lease(Some(connection)))
    }

    pub(super) fn start_command(
        unit: &str,
        folder: &Path,
        device: &Device,
        managed: &Managed,
        worker: &Path,
    ) -> Command {
        let mut command = Command::new("systemd-run");
        command
            .args([
                "--user",
                "--quiet",
                "--collect",
                "--expand-environment=no",
                "--service-type=exec",
                "--unit",
            ])
            .arg(unit)
            .args(["-p", &format!("RuntimeDirectory={unit}"), "-p", "RuntimeDirectoryMode=0700"])
            .args(["-p", "UMask=0077", "-p", "KillMode=mixed", "-p", "TimeoutStopSec=45"])
            .arg(worker)
            .arg(crate::android_worker::COMMAND)
            .arg(folder)
            .args([
                &device.adb,
                &device.port.to_string(),
                &device.serial,
                &json::compact(&managed.to_json()),
            ]);
        command
    }

    /// A connection that the worker answered; `None` while there is no worker.
    fn try_connect(address: &Path) -> io::Result<Option<UnixStream>> {
        let answered = UnixStream::connect(address).and_then(|mut connection| {
            time_limit(connection.set_read_timeout(Some(RECEIVE_TIMEOUT)))?;
            let mut byte = [0];
            let size = connection.read(&mut byte)?;
            Ok((size == 1 && byte == *b"1").then_some(connection))
        });
        match answered {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                ) =>
            {
                Ok(None)
            }
            result => result,
        }
    }

    type Step<'a> = &'a mut dyn FnMut() -> io::Result<bool>;

    pub(super) fn connect(
        unit: &str,
        folder: &Path,
        start: Step<'_>,
        is_loaded: Step<'_>,
    ) -> Result<UnixStream, AndroidError> {
        let refused = |what: &str| Err(format!("{what}; check journalctl --user -u {unit}").into());
        let address = folder.join("ready");
        let deadline = Instant::now() + START_BUDGET;
        let mut started: Option<Instant> = None;
        let mut retry_at = Instant::now();
        let mut start_failed = false;
        loop {
            if let Some(connection) = try_connect(&address)? {
                return Ok(connection);
            }
            let now = Instant::now();
            if now >= deadline {
                return refused("Android startup timed out");
            }
            if !folder.exists() && now >= retry_at {
                if let Some(started) = started {
                    if now - started >= FOLDER_TIME {
                        return refused("Android worker exited");
                    }
                } else if start()? {
                    started = Some(Instant::now());
                } else {
                    // A concurrent start can own the unit before systemd makes the runtime folder. An idle unit can
                    // also wait for its collection after the folder disappears. Try again after either change.
                    if !is_loaded()? && start_failed {
                        return refused("could not start managed Android device");
                    }
                    start_failed = true;
                    retry_at = Instant::now() + RETRY;
                }
            }
            thread::sleep(CHECK);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::testing::private_folder;
    use std::cell::Cell;
    use std::io::Write;
    use std::os::unix::net::UnixListener;
    use std::thread;
    use std::time::Duration;

    fn phone(folder: &std::path::Path) -> Device {
        Device {
            name: "phone".into(),
            adb: "/opt/sdk/platform-tools/adb".into(),
            port: 5043,
            serial: "emulator-5584".into(),
            managed: Some(Managed {
                avd: "test".into(),
                sdk: "/opt/sdk".into(),
                avd_home: folder.display().to_string(),
                idle_seconds: 120,
            }),
        }
    }

    #[test]
    fn a_unit_name_is_stable_for_one_device_and_its_settings() {
        let device = phone("/home/avd".as_ref());
        assert_eq!(unit_name(&device), "akdbx-android-f9b13aa7e020ca7e8769");
        let mut other = device.clone();
        if let Some(managed) = &mut other.managed {
            managed.idle_seconds = 200;
        }
        assert_ne!(unit_name(&other), unit_name(&device));
        assert_eq!(unit_name(&Device { managed: None, ..device }), "akdbx-android-5d542b93fb9e318c0d8d");
    }

    #[test]
    fn the_folder_and_its_socket_give_the_power_state() {
        let (_guard, folder) = private_folder();
        let unit = folder.join("unit");
        assert_eq!(lease::folder_state(&unit), Power::Asleep);
        std::fs::create_dir(&unit).unwrap();
        assert_eq!(lease::folder_state(&unit).name(), "starting-or-stopping");
        let _listener = UnixListener::bind(unit.join("ready")).unwrap();
        assert_eq!(lease::folder_state(&unit), Power::Awake);
        assert_eq!(state(&Device { managed: None, ..phone(&folder) }), Power::External);
    }

    #[test]
    fn a_device_that_is_not_managed_needs_no_lease() {
        let device = Device { managed: None, ..phone("/unused".as_ref()) };
        assert!(hold(&device).unwrap().connection().is_none());
    }

    #[test]
    fn the_unit_runs_the_worker_in_a_private_folder() {
        let device = phone("/home/avd".as_ref());
        let managed = device.managed.as_ref().unwrap();
        let folder = std::path::Path::new("/run/user/1/unit-1");
        let command = lease::start_command("unit-1", folder, &device, managed, "/opt/akdbx".as_ref());
        let arguments: Vec<_> = command.get_args().map(|argument| argument.to_str().unwrap()).collect();
        assert_eq!(command.get_program(), "systemd-run");
        assert_eq!(
            arguments.join(" "),
            "--user --quiet --collect --expand-environment=no --service-type=exec --unit unit-1 \
             -p RuntimeDirectory=unit-1 -p RuntimeDirectoryMode=0700 -p UMask=0077 -p KillMode=mixed \
             -p TimeoutStopSec=45 /opt/akdbx android-worker /run/user/1/unit-1 /opt/sdk/platform-tools/adb 5043 \
             emulator-5584 {\"avd\":\"test\",\"sdk\":\"/opt/sdk\",\"avd_home\":\"/home/avd\",\"idle_seconds\":120}"
        );
    }

    /// A worker that makes its folder and socket and accepts one client.
    fn serve_one(folder: std::path::PathBuf) {
        std::fs::create_dir(&folder).unwrap();
        let listener = UnixListener::bind(folder.join("ready")).unwrap();
        thread::spawn(move || listener.accept().unwrap().0.write_all(b"1"));
    }

    #[test]
    fn an_overlapping_start_waits_for_the_other_worker() {
        for loaded in [true, false] {
            let (_guard, base) = private_folder();
            let folder = base.join("unit");
            let starts = Cell::new(0);
            let mut start = || {
                starts.set(starts.get() + 1);
                if starts.get() == 1 {
                    if loaded {
                        // Another client has the unit already, but its folder is still missing.
                        let folder = folder.clone();
                        thread::spawn(move || {
                            thread::sleep(Duration::from_millis(300));
                            serve_one(folder);
                        });
                    }
                    return Ok(false);
                }
                serve_one(folder.clone());
                Ok(true)
            };
            lease::connect("test-unit", &folder, &mut start, &mut || Ok(loaded)).unwrap();
            assert_eq!(starts.get(), if loaded { 1 } else { 2 });
        }
    }

    #[test]
    fn a_worker_that_does_not_start_or_ends_is_named_with_its_unit() {
        let (_guard, base) = private_folder();
        let folder = base.join("unit");
        let failed = lease::connect("test-unit", &folder, &mut || Ok(false), &mut || Ok(false)).unwrap_err();
        let expected = "could not start managed Android device; check journalctl --user -u test-unit";
        assert_eq!(failed.message(), Some(expected));
        let ended = lease::connect("test-unit", &folder, &mut || Ok(true), &mut || Ok(false)).unwrap_err();
        assert_eq!(ended.message(), Some("Android worker exited; check journalctl --user -u test-unit"));
    }
}
