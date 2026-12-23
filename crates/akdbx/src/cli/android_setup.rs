//! `android setup`: attach a device on Linux and macOS, or make a managed emulator on Linux.
//!
//! The SDK and the data of the device stay outside the vault.

use crate::android_route::{AndroidError, CONFIG_ENV, default_config_path};
use crate::args::Matches;
use crate::json::Value;
use std::path::PathBuf;

/// The file of devices that the local commands use.
pub fn config_path() -> PathBuf {
    let named = std::env::var_os(CONFIG_ENV).filter(|path| !path.is_empty()).map(PathBuf::from);
    let path = named.unwrap_or_else(default_config_path);
    std::path::absolute(&path).unwrap_or(path)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn setup(_: &Matches) -> Result<Value, AndroidError> {
    Err("android setup runs on Linux and macOS; on Windows write the private device file by hand (see the akdbx \
         Android reference)"
        .into())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use here::setup;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod here {
    use super::*;
    use crate::android_route::{
        Adb, Device, MANAGED_LINUX_ONLY, MAX_DEVICES, Managed, is_avd_name, is_device_name, is_serial,
        load_devices, read_private_file,
    };
    use crate::cli::android::peer_check;
    use crate::cli::files::{make_folder, write_new};
    use crate::cli::http;
    use crate::cli::programs::{find, is_program};
    use crate::firefox_signing::zip::Archive;
    use crate::json::{self, Object, json};
    use crate::versions::sha256_hex;
    use rustix::fs::{Access, FlockOperation, Mode, OFlags, access, flock, open};
    use std::ffi::OsStr;
    use std::io::{self, BufRead, IsTerminal, Read, Write};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Component, Path};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    const LINUX: bool = cfg!(target_os = "linux");
    const IMAGE: &str = "system-images;android-35;google_apis_playstore;x86_64";
    const TOOLS_URL: &str =
        "https://dl.google.com/android/repository/commandlinetools-linux-15859902_latest.zip";
    const TOOLS_SHA256: &str = "4e4c464f145a7512b57d088ac6c278c03c9eea610886b35a5e0804e74eedf583";
    const TOOLS_FOLDER: &str = "cmdline-tools";
    const MAX_TOOLS: u64 = 256 * 1024 * 1024;
    const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);
    const ATTACHED_PORT: i64 = 5037;
    const MANAGED_PORT: i64 = 5043;

    type Outcome<T> = Result<T, AndroidError>;

    fn text(path: &Path) -> Outcome<String> {
        path.to_str().map(str::to_owned).ok_or(AndroidError::Failed)
    }

    /// The path from the environment, unless it is empty.
    fn variable(name: &str) -> Option<PathBuf> {
        std::env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from)
    }

    fn home() -> PathBuf {
        crate::paths::home().unwrap_or_default()
    }

    /// The absolute path without symbolic links. Its last parts need not exist.
    fn resolve(path: &Path) -> io::Result<PathBuf> {
        let path = std::path::absolute(path)?;
        let mut found = PathBuf::new();
        for part in path.components() {
            match part {
                Component::ParentDir => drop(found.pop()),
                part => {
                    found.push(part);
                    found = found.canonicalize().unwrap_or(found);
                }
            }
        }
        Ok(found)
    }

    fn sdk(args: &Matches) -> Outcome<PathBuf> {
        let default = if LINUX { "Android/Sdk" } else { "Library/Android/sdk" };
        let sdk = args
            .path("sdk")
            .map(Path::to_owned)
            .or_else(|| variable("ANDROID_HOME"))
            .or_else(|| variable("ANDROID_SDK_ROOT"))
            .unwrap_or_else(|| home().join(default));
        Ok(resolve(&sdk)?)
    }

    /// Run a program to its end, and refuse with `error` when it fails.
    fn check(command: &mut Command, error: AndroidError) -> Outcome<()> {
        if command.status()?.success() { Ok(()) } else { Err(error) }
    }

    /// What to set up.
    enum Choice {
        Attach(String),
        Create,
        Manage(String),
    }

    /// Ask on the terminal. The end of the input is an empty answer.
    fn ask(question: &str) -> Outcome<String> {
        let mut output = io::stdout();
        output.write_all(question.as_bytes()).and_then(|()| output.flush())?;
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        Ok(crate::text::strip(&line).to_owned())
    }

    fn choose(args: &Matches) -> Outcome<Choice> {
        let given = |name: &str| args.text(name).filter(|value| !value.is_empty()).map(str::to_owned);
        if !LINUX && (args.flag("create") || given("manage_avd").is_some()) {
            // Refuse before any download, service call or file write.
            return Err(format!("{MANAGED_LINUX_ONLY} (android setup --attach SERIAL)").into());
        }
        if let Some(serial) = given("attach") {
            return Ok(Choice::Attach(serial));
        }
        if args.flag("create") {
            return Ok(Choice::Create);
        }
        if let Some(avd) = given("manage_avd") {
            return Ok(Choice::Manage(avd));
        }
        if !io::stdin().is_terminal() {
            return Err(if LINUX {
                "select --attach SERIAL, --create, or --manage-avd NAME"
            } else {
                "select --attach SERIAL (managed emulators require Linux)"
            }
            .into());
        }
        let question =
            "Create an on-demand Google Play emulator or attach an existing device? [create/attach] ";
        let answer = if LINUX { ask(question)?.to_lowercase() } else { "attach".to_owned() };
        match answer.as_str() {
            "attach" => {
                let serial = ask(if LINUX {
                    "ADB serial: "
                } else {
                    "Managed emulators require Linux. ADB serial of the device or emulator to attach: "
                })?;
                if serial.is_empty() { Err("no device selected".into()) } else { Ok(Choice::Attach(serial)) }
            }
            "create" => Ok(Choice::Create),
            _ => Err("no device selected".into()),
        }
    }

    pub fn setup(args: &Matches) -> Outcome<Value> {
        let name = args.word("device");
        if !is_device_name(name) {
            return Err("invalid Android device name".into());
        }
        let choice = choose(args)?;
        let sdk = sdk(args)?;
        let attached = matches!(choice, Choice::Attach(_));
        let port = args.int("adb_port").unwrap_or(if attached { ATTACHED_PORT } else { MANAGED_PORT });
        let port = u16::try_from(port).ok().filter(|port| *port >= 1024).ok_or("invalid adb server port")?;
        let device = match &choice {
            Choice::Attach(serial) => attached_device(args, name, serial, port, &sdk)?,
            Choice::Create => managed_device(args, name, name, port, &sdk)?,
            Choice::Manage(avd) => managed_device(args, name, avd, port, &sdk)?,
        };
        let changed = register(&device, &choice)?;
        Ok(json!({"ok": true, "device": name, "changed": changed}))
    }

    fn attached_device(args: &Matches, name: &str, serial: &str, port: u16, sdk: &Path) -> Outcome<Device> {
        if !is_serial(serial) {
            return Err("invalid adb serial".into());
        }
        let adb = args.path("adb").map(Path::to_owned).or_else(|| find("adb"));
        let adb = adb.unwrap_or_else(|| sdk.join("platform-tools/adb"));
        // Homebrew links adb into a versioned folder that an upgrade removes, so macOS keeps the link.
        let adb = if LINUX { resolve(&adb)? } else { crate::paths::absolute(&adb) };
        Ok(Device { name: name.into(), adb: text(&adb)?, port, serial: serial.into(), managed: None })
    }

    fn managed_device(args: &Matches, name: &str, avd: &str, port: u16, sdk: &Path) -> Outcome<Device> {
        if args.is_set("adb") {
            return Err("managed setup uses the SDK platform-tools/adb".into());
        }
        let number = |name: &str| args.int(name).unwrap_or_default();
        let (idle, console) = (number("idle_seconds"), number("emulator_port"));
        if !(120..=3600).contains(&idle)
            || !(5554..=5682).contains(&console)
            || console % 2 != 0
            || [console, console + 1].contains(&port.into())
        {
            return Err("invalid idle interval or emulator ports".into());
        }
        if access("/dev/kvm", Access::READ_OK | Access::WRITE_OK).is_err()
            || std::env::consts::ARCH != "x86_64"
        {
            return Err("managed Google Play images require an x86_64 Linux host with KVM access".into());
        }
        let mut systemctl = Command::new("systemctl");
        systemctl.args(["--user", "show-environment"]).stdout(Stdio::null());
        check(&mut systemctl, AndroidError::Failed)?;
        if !is_avd_name(avd) {
            return Err("invalid managed AVD name".into());
        }
        let registry = args.path("avd_home").map(Path::to_owned).unwrap_or_else(|| {
            let data = variable("XDG_DATA_HOME").unwrap_or_else(|| home().join(".local/share"));
            data.join("akdbx/android/avd")
        });
        let managed = Managed {
            avd: avd.into(),
            sdk: text(sdk)?,
            avd_home: text(&resolve(&registry)?)?,
            idle_seconds: idle as u32,
        };
        Ok(Device {
            name: name.into(),
            adb: text(&sdk.join("platform-tools/adb"))?,
            port,
            serial: format!("emulator-{console}"),
            managed: Some(managed),
        })
    }

    /// Check the device and put it in the file. `false` when the file has it already.
    fn register(device: &Device, choice: &Choice) -> Outcome<bool> {
        let path = config_path();
        let folder = path.parent().ok_or(AndroidError::Failed)?;
        make_folder(folder)?;
        let info = folder.metadata()?;
        if info.uid() != crate::runtime::own_uid() || info.mode() & 0o022 != 0 {
            let error = "Android configuration directory must be owned by you and not writable by others";
            return Err(error.into());
        }
        let beside = |end: &str| {
            let mut name = path.file_name().unwrap_or_default().to_owned();
            name.push(end);
            path.with_file_name(name)
        };
        // One setup at a time, also when two installers start before the file exists.
        let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let lock = open(beside(".lock"), flags, Mode::from_raw_mode(0o600)).map_err(io::Error::from)?;
        flock(&lock, FlockOperation::LockExclusive).map_err(io::Error::from)?;
        let devices = load_devices(Some(&path))?;
        match devices.get(&device.name) {
            Some(previous) if previous == device => return Ok(false),
            Some(previous) => {
                let attached = Device { managed: None, ..device.clone() };
                if !matches!(choice, Choice::Manage(_)) || *previous != attached {
                    return Err("device name already registered with different settings".into());
                }
            }
            None if devices.len() >= MAX_DEVICES => return Err("device limit reached".into()),
            None => {}
        }
        if devices.values().any(|other| other.name != device.name && device.conflicts_with(other)) {
            return Err("another device uses this managed transport or AVD".into());
        }
        if let Some(managed) = &device.managed {
            let (sdk, registry) = (Path::new(&managed.sdk), Path::new(&managed.avd_home));
            if matches!(choice, Choice::Create) {
                provision(sdk, registry, &managed.avd)?;
            }
            if !registry.join(format!("{}.ini", managed.avd)).is_file()
                || !is_program(&sdk.join("emulator/emulator"))
            {
                return Err("AVD registry entry or SDK emulator missing".into());
            }
        }
        if !is_program(Path::new(&device.adb)) {
            return Err("adb executable not found".into());
        }
        if device.managed.is_none() {
            prepare_attached(device)?;
        }
        let mut raw = match read_private_file(&path)? {
            Some(data) => serde_json::from_slice(&data).map_err(|_| AndroidError::Failed)?,
            None => json!({"version": 1, "devices": {}}),
        };
        let mut entry = json!({"adb": device.adb, "adb_server_port": device.port, "serial": device.serial});
        if let Some(managed) = &device.managed {
            entry["managed"] = json!({"sdk": managed.sdk, "avd_home": managed.avd_home, "avd": managed.avd,
                                      "idle_seconds": managed.idle_seconds});
        }
        let devices = raw.get_mut("devices").and_then(Value::as_object_mut).ok_or(AndroidError::Failed)?;
        let devices: &mut Object = devices;
        devices.insert(device.name.clone(), entry);
        // The broker must be able to read the new file before it takes the place of the old one.
        let new = beside(&format!(".{}", crate::random::hex(4)));
        let data = json::indented(&raw, 2) + "\n";
        let result = write_new(&new, data.as_bytes(), 0o600)
            .map_err(AndroidError::from)
            .and_then(|()| load_devices(Some(&new)).map(drop))
            .and_then(|()| Ok(std::fs::rename(&new, &path)?));
        if result.is_err() {
            let _ = std::fs::remove_file(&new);
        }
        result.map(|()| true)
    }

    /// Check that the device is online, and stop it from speaking passwords.
    fn prepare_attached(device: &Device) -> Outcome<()> {
        let adb = Adb::new(device.clone(), peer_check());
        if adb.run(&["get-state"])?.stdout.trim_ascii() != b"device" {
            return Err("the attached device must be online on its existing adb server".into());
        }
        const SETTING: [&str; 2] = ["secure", "speak_password"];
        let put = [&["shell", "settings", "put"][..], &SETTING, &["0"]].concat();
        if !adb.run(&put)?.success {
            return Err(AndroidError::Failed);
        }
        let get = [&["shell", "settings", "get"][..], &SETTING].concat();
        if adb.run(&get)?.stdout.trim_ascii() != b"0" {
            return Err("could not verify Android password privacy setting".into());
        }
        Ok(())
    }

    /// Make the AVD of a managed device, with the SDK packages that it needs.
    fn provision(sdk: &Path, registry: &Path, name: &str) -> Outcome<()> {
        let folder = registry.join(format!("{name}.avd"));
        if registry.join(format!("{name}.ini")).exists() || folder.exists() {
            return Err("AVD already exists; choose --manage-avd to use it without replacing data".into());
        }
        // Google's installer checks the packages, shows their licence and chooses versions that fit together.
        let mut manager = sdk.join(TOOLS_FOLDER).join("latest/bin/sdkmanager");
        if !manager.is_file() {
            // avdmanager finds images relative to its own SDK, whatever ANDROID_HOME says.
            manager = install_tools(sdk)?;
        }
        let avdmanager = manager.with_file_name("avdmanager");
        if !avdmanager.is_file() {
            return Err("avdmanager must be installed beside sdkmanager".into());
        }
        let mut root = OsStr::new("--sdk_root=").to_owned();
        root.push(sdk);
        let failed =
            "sdkmanager could not install the Google Play image; check Java, disk space and SDK license";
        check(Command::new(&manager).arg(root).args(["platform-tools", "emulator", IMAGE]), failed.into())?;
        if !sdk.join("system-images/android-35/google_apis_playstore/x86_64/system.img").is_file() {
            let error = "Google Play image missing after sdkmanager; check the SDK license and rerun setup";
            return Err(error.into());
        }
        make_folder(registry)?;
        let mut create = Command::new(&avdmanager)
            .args(["create", "avd", "--name", name, "--package", IMAGE, "--device", "pixel_6", "--path"])
            .arg(&folder)
            .env("ANDROID_HOME", sdk)
            .env("ANDROID_SDK_ROOT", sdk)
            .env("ANDROID_AVD_HOME", registry)
            .stdin(Stdio::piped())
            .spawn()?;
        if let Some(mut input) = create.stdin.take() {
            // The answer to its question about a custom hardware profile.
            let _ = input.write_all(b"no\n");
        }
        if !create.wait()?.success() {
            return Err(AndroidError::Failed);
        }
        // Some versions of avdmanager switch the Play Store off in the image of a new device.
        let config = folder.join("config.ini");
        let settings = std::fs::read_to_string(&config)?;
        let kept = settings.lines().filter(|line| {
            line.split('=').next().is_some_and(|name| crate::text::strip(name) != "PlayStore.enabled")
        });
        let settings: String =
            kept.chain(["PlayStore.enabled=true"]).map(|line| format!("{line}\n")).collect();
        Ok(std::fs::write(&config, settings)?)
    }

    /// Install Google's pinned command-line tools. Their sdkmanager installs the rest of the SDK.
    fn install_tools(sdk: &Path) -> Outcome<PathBuf> {
        let java = variable("JAVA_HOME").map(|home| home.join("bin/java"));
        if find("java").is_none() && !java.is_some_and(|java| is_program(&java)) {
            let error = "install a Java runtime for sdkmanager, or set JAVA_HOME, then rerun setup";
            return Err(error.into());
        }
        let root = sdk.join(TOOLS_FOLDER);
        std::fs::create_dir_all(&root)?;
        let destination = root.join("latest");
        if destination.exists() {
            let error = "incomplete SDK command-line tools; repair the SDK or select a different --sdk";
            return Err(error.into());
        }
        let archive = download_tools()?;
        let work = root.join(format!(".new-{}", crate::random::hex(4)));
        let result = unpack(&archive, &work)
            .and_then(|()| Ok(std::fs::rename(work.join(TOOLS_FOLDER), &destination)?));
        let _ = std::fs::remove_dir_all(&work);
        result.map(|()| destination.join("bin/sdkmanager"))
    }

    fn download_tools() -> Outcome<Vec<u8>> {
        let response = http::send("GET", TOOLS_URL, None, DOWNLOAD_TIMEOUT);
        let mut response = response.ok().filter(|answer| answer.status == 200).ok_or(AndroidError::Failed)?;
        let mut data = Vec::new();
        response.by_ref().take(MAX_TOOLS + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_TOOLS {
            return Err("SDK tools archive exceeds size limit".into());
        }
        if sha256_hex(&data) != TOOLS_SHA256 {
            return Err("Google SDK command-line tools checksum mismatch".into());
        }
        Ok(data)
    }

    /// Write the files of the archive below a new folder. Its programs become executable.
    fn unpack(archive: &[u8], folder: &Path) -> Outcome<()> {
        let archive = Archive::open(archive).ok_or(AndroidError::Failed)?;
        for entry in &archive.entries {
            let name = Path::new(&entry.name);
            if !name.components().all(|part| matches!(part, Component::Normal(_))) {
                return Err(AndroidError::Failed);
            }
            let path = folder.join(name);
            if entry.name.ends_with('/') {
                std::fs::create_dir_all(&path)?;
            } else {
                std::fs::create_dir_all(path.parent().ok_or(AndroidError::Failed)?)?;
                std::fs::write(&path, archive.read(entry).ok_or(AndroidError::Failed)?)?;
            }
        }
        for program in std::fs::read_dir(folder.join(TOOLS_FOLDER).join("bin"))? {
            std::fs::set_permissions(program?.path(), PermissionsExt::from_mode(0o755))?;
        }
        Ok(())
    }
}
