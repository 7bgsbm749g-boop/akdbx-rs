//! Setting up an attached Android device and running a program for it, with a scripted `adb`.
#![cfg(target_os = "linux")]

use akdbx::json::{Value, json};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::thread;
use tempfile::TempDir;

/// Answers for one connected device, and keeps the port of the server and the arguments.
const ADB: &str = r#"#!/bin/sh
printf '%s %s\n' "$ANDROID_ADB_SERVER_PORT" "$*" >> "$HOME/adb.log"
case "$3 $4 $5" in
  'get-state  ') echo device ;;
  'shell settings get') echo 0 ;;
esac
"#;

struct Home {
    folder: TempDir,
    port: u16,
}

impl Home {
    /// A home folder with `adb`, and a server port of this user.
    fn new() -> Self {
        let folder =
            tempfile::Builder::new().permissions(PermissionsExt::from_mode(0o700)).tempdir().unwrap();
        let adb = folder.path().join("adb");
        // Another process writes the program: a process that another test starts at this moment would hold a copy of an
        // own descriptor, and the system runs no file that is open for writing.
        let source = folder.path().join("adb.source");
        std::fs::write(&source, ADB).unwrap();
        let mut install = Command::new("/usr/bin/install");
        assert!(install.args(["-m", "700"]).args([&source, &adb]).status().unwrap().success());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // The owner of the port is read from an open connection.
        thread::spawn(move || listener.incoming().collect::<Vec<_>>());
        Home { folder, port }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    fn devices(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.path("config/devices.json")).unwrap()).unwrap()
    }

    fn run(&self, words: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_akdbx"))
            .arg("android")
            .args(words)
            .env_clear()
            .env("HOME", self.folder.path())
            .env("PATH", "/usr/bin:/bin")
            .env("AKDBX_ANDROID_DEVICES", self.path("config/devices.json"))
            // The caller's own settings never reach `adb`.
            .env("ANDROID_ADB_SERVER_PORT", "1")
            .output()
            .unwrap()
    }

    fn attach(&self, name: &str, serial: &str) -> Output {
        let (adb, port) = (self.path("adb"), self.port.to_string());
        let adb = adb.to_str().unwrap();
        self.run(&["setup", "--device", name, "--attach", serial, "--adb", adb, "--adb-port", &port])
    }

    /// Attach a device that is not there yet.
    fn add(&self, name: &str, serial: &str) {
        let added = self.attach(name, serial);
        assert_eq!(answer(&added), json!({"ok": true, "device": name, "changed": true}));
    }
}

fn answer(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"))
}

fn refusal(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    answer(output)["error"].as_str().unwrap().to_owned()
}

#[test]
fn an_attached_device_goes_into_a_private_file() {
    let home = Home::new();
    home.add("tablet", "R5CT1234");
    let mode = |name: &str| home.path(name).metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!((mode("config"), mode("config/devices.json")), (0o700, 0o600));
    let adb = home.path("adb").canonicalize().unwrap();
    let tablet = json!({"adb": adb, "adb_server_port": home.port, "serial": "R5CT1234"});
    assert_eq!(home.devices()["devices"], json!({"tablet": tablet}));
    // The speaking of typed passwords is turned off before the device can take one.
    let port = home.port;
    let calls = format!(
        "{port} -s R5CT1234 get-state\n\
         {port} -s R5CT1234 shell settings put secure speak_password 0\n\
         {port} -s R5CT1234 shell settings get secure speak_password\n"
    );
    assert_eq!(std::fs::read_to_string(home.path("adb.log")).unwrap(), calls);
}

#[test]
fn another_setup_keeps_the_devices_that_are_there() {
    let home = Home::new();
    home.add("external", "ABC");
    home.add("tablet", "XYZ");
    let devices = home.devices();
    assert_eq!(devices["devices"].as_object().unwrap().len(), 2);
    let again = home.attach("tablet", "XYZ");
    assert_eq!(answer(&again), json!({"ok": true, "device": "tablet", "changed": false}));
    assert!(refusal(&home.attach("tablet", "OTHER")).contains("already registered"));
    assert_eq!(home.devices(), devices);
}

#[test]
fn a_setup_with_a_wrong_option_changes_nothing() {
    let home = Home::new();
    assert_eq!(refusal(&home.attach("tablet", "a b")), "invalid adb serial");
    let missing = ["setup", "--device", "tablet", "--attach", "XYZ", "--adb", "/none/adb"];
    assert_eq!(refusal(&home.run(&missing)), "adb executable not found");
    assert!(!home.path("config/devices.json").exists());
}

#[test]
fn a_program_runs_with_the_settings_of_its_device() {
    let home = Home::new();
    home.add("tablet", "R5CT1234");
    let script = "echo $ANDROID_SERIAL $ANDROID_ADB_SERVER_PORT $(command -v adb); exit 7";
    let ran = home.run(&["run", "--device", "tablet", "--", "sh", "-c", script]);
    assert_eq!(ran.status.code(), Some(7), "{ran:?}");
    let adb = home.path("adb").canonicalize().unwrap();
    let expected = format!("R5CT1234 {} {}\n", home.port, adb.display());
    assert_eq!(String::from_utf8(ran.stdout).unwrap(), expected);
}

#[test]
fn no_program_starts_without_the_server_of_an_attached_device() {
    let home = Home::new();
    home.add("tablet", "R5CT1234");
    // A port that was free a moment ago has no server.
    let free = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let file = home.path("config/devices.json");
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replace(&home.port.to_string(), &free.to_string())).unwrap();
    let marker = home.path("started");
    let ran = home.run(&["run", "--device", "tablet", "--", "touch", marker.to_str().unwrap()]);
    assert!(refusal(&ran).contains("adb server not running"));
    assert!(!marker.exists());
}

#[test]
fn only_a_registered_managed_device_can_be_woken() {
    let home = Home::new();
    home.add("tablet", "R5CT1234");
    let attached = home.run(&["wake", "--device", "tablet"]);
    assert_eq!(refusal(&attached), "attached devices remain under operator control");
    let unknown = home.run(&["wake", "--device", "phone"]);
    assert!(refusal(&unknown).contains("not registered in the local Android configuration"));
}
