//! The command on a real Windows computer.
//!
//! These tests make a local account and a service, change access lists, the hosts file and the certificates that the
//! computer trusts, and write under Program Files. They run only on a disposable runner of GitHub Actions, as an
//! administrator, with `AKDBX_TEST_WINDOWS_ISOLATED=1` and the release wheel of this version in `AKDBX_TEST_WHEEL`:
//! `cargo test -p akdbx --lib isolate::windows::tests::real -- --ignored --test-threads 1`. The relay is the fake one
//! of the relay's tests, on this computer. All data is synthetic.

use super::super::system::ThisComputer;
use super::*;
use crate::relay::fakes::{DOMAIN, FakeRelay};
use crate::testing::{MASTER, is_wine, private_folder};
use crate::windows::process::own_identity;
use crate::windows::{accounts, services};
use akdbx_kdbx::{Cipher, Kdf, Vault};
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use windows::Win32::System::Services::SERVICE_RUNNING;
use windows::Win32::UI::Shell::DeleteProfileW;
use windows::core::HSTRING;

const HOST: ThisComputer = ThisComputer;

fn is_disposable() -> bool {
    let is_set = |name: &str, value: &str| std::env::var(name).is_ok_and(|found| found == value);
    let is_set = is_set("AKDBX_TEST_WINDOWS_ISOLATED", "1") && is_set("GITHUB_ACTIONS", "true");
    if !is_set {
        eprintln!("skipped: this is not a disposable runner with AKDBX_TEST_WINDOWS_ISOLATED=1");
    }
    is_set
}

fn win(path: &Path) -> WinPath {
    WinPath::new(path.to_str().unwrap())
}

/// Run a tool of the system. A failure is printed, and never stops a clean-up.
fn tool(program: &str, arguments: &[&str]) -> bool {
    let output = Command::new(program).args(arguments).output();
    let is_done = output.as_ref().is_ok_and(|output| output.status.success());
    if !is_done {
        eprintln!("{program} {arguments:?}: {output:?}");
    }
    is_done
}

/// Remove a folder whatever its owners and access lists are.
fn remove(folder: &Path) {
    if folder.exists() {
        let path = folder.to_str().unwrap();
        tool("takeown", &["/F", path, "/R", "/D", "Y"]);
        tool("icacls", &[path, "/grant", "*S-1-5-32-544:F", "/T", "/C", "/Q"]);
        let _ = fs::remove_dir_all(folder);
    }
}

/// Run a step when the test ends, also after a failure.
struct Finally<F: FnMut()>(F);

impl<F: FnMut()> Drop for Finally<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

fn security(path: &Path) -> String {
    HOST.exact(&win(path), Access::Look).unwrap().unwrap().security().unwrap()
}

/// An SDDL without the mark that Windows sets when it passes an entry of a folder on (AI): it is no entry.
fn entries(path: &Path) -> String {
    let sddl = security(path);
    let (owner, list) = sddl.split_once("D:").unwrap();
    let (flags, entries) = list.split_at(list.find('(').unwrap_or(list.len()));
    format!("{owner}D:{}{entries}", flags.replace("AI", ""))
}

fn owner(path: &Path) -> String {
    HOST.exact(&win(path), Access::Look).unwrap().unwrap().owner().unwrap()
}

fn seal(path: &Path, sddl: &str) {
    HOST.exact(&win(path), Access::Change).unwrap().unwrap().set_security(sddl).unwrap();
}

fn data(path: &Path) -> Vec<u8> {
    HOST.exact(&win(path), Access::Read).unwrap().unwrap().read(4096).unwrap()
}

#[test]
#[ignore = "changes the owners of files as an administrator, only on a disposable computer"]
fn undo_fills_the_private_merge_folders_of_another_user() {
    if !is_disposable() {
        return;
    }
    // LocalService stands for the desktop user and NetworkService for the broker account: neither is this user.
    let (user, broker) = ("S-1-5-19", "S-1-5-20");
    let (_folder, folder) = private_folder();
    let program = HOST.program_files().unwrap().join(&format!("akdbx-test-{}", crate::random::hex(4)));
    let _clean = Finally(|| {
        remove(&folder);
        remove(program.as_ref());
    });
    let (served, place) = (folder.join("served"), folder.join("place"));
    let merge = |folder: &Path, name: &str| folder.join(format!(".v.kdbx.akdbx-merge-{name}"));
    let write = |path: &Path, data: &str| {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    };
    write(&served.join("v.kdbx"), "the broker saved this");
    write(&place.join("v.kdbx"), "the user file");
    let (mine, new) = (merge(&place, "1"), merge(&place, "2"));
    for (folder, sid, text) in [
        (merge(&served, "1"), broker, "saved"),
        (merge(&served, "2"), broker, "saved"),
        (mine.clone(), user, "merging"),
    ] {
        let receipt = folder.join("receipt.json");
        write(&receipt, text);
        seal(&receipt, &format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)"));
        seal(&folder, &format!("O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"));
    }
    // An ordinary program of this administrator cannot add a file there.
    assert!(is_wine() || fs::write(mine.join("probe"), "").is_err());
    let before = security(&place.join("v.kdbx"));
    let args = commands::parser().parse(vec!["isolate".into(), "--undo".into(), "--json".into()]).unwrap();
    let (fetch, say) = (|_: &str, _: usize| unreachable!(), |_: &str| {});
    let mut isolation = Isolation::new(&args, Computer { host: &HOST, fetch: &fetch, say: &say });
    isolation.names.root = program.clone();
    user.clone_into(&mut isolation.names.user_sid);
    let path = |path: PathBuf| path.to_str().unwrap().to_owned();
    let record = json!({"served_vault": path(served.join("v.kdbx")), "vault": path(place.join("v.kdbx")),
                        "user_sid": user});
    isolation.copy_back(&mut record.as_object().unwrap().clone()).unwrap();
    let saved: Value =
        serde_json::from_slice(&HOST.read_machine(&isolation.names.record()).unwrap()).unwrap();
    assert_eq!(saved["return_sddl"], *before);
    assert_eq!(data(&place.join("v.kdbx")), b"the broker saved this");
    for folder in [&mine, &new] {
        let receipt = folder.join("receipt.json");
        assert_eq!(
            (data(&receipt), owner(folder), owner(&receipt)),
            (b"saved".to_vec(), user.into(), user.into())
        );
    }
    let mut names = HOST.names(&win(&place)).unwrap();
    names.retain(|name| !name.starts_with("v.before-akdbx-undo-"));
    names.sort();
    assert_eq!(names, [".v.kdbx.akdbx-merge-1", ".v.kdbx.akdbx-merge-2", "v.kdbx"]);
}

fn isolate(words: &[&str]) -> Value {
    let words: Vec<_> = [&["isolate"], words, &["--json"]].concat().into_iter().map(OsString::from).collect();
    let args = commands::parser().parse(words).unwrap();
    let lines = RefCell::new(Vec::new());
    let say = |line: &str| lines.borrow_mut().push(line.to_owned());
    let fetch = |url: &str, _: usize| panic!("a download of {url}");
    let code = run_with(&args, Computer { host: &HOST, fetch: &fetch, say: &say });
    let lines = lines.into_inner();
    assert_eq!(code, 0, "{lines:?}");
    serde_json::from_str(lines.last().unwrap()).unwrap()
}

/// The desktop user's command line, which follows the trust file.
fn command(program: &Path, words: &[&str]) -> Value {
    let output = Command::new(program).args(words).output().unwrap();
    let (answer, error) = (&output.stdout, String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success(), "{words:?}: {} {error}", String::from_utf8_lossy(answer));
    serde_json::from_slice(answer).unwrap()
}

/// Open the page of the broker through the relay, as the phone of the user, and unlock the vault.
fn unlock(program: &Path, relay: &FakeRelay, origin: &str) {
    let status = || command(program, &["status"]);
    let first = status();
    assert_eq!((&first["broker_own_account"], &first["locked"]), (&json!(true), &json!(true)));
    let url = first["unlock_url"].as_str().unwrap();
    let path = url.strip_prefix(origin).unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    while status()["relay"]["connected"] != true {
        assert!(Instant::now() < until, "the broker did not connect to the relay");
        std::thread::sleep(Duration::from_millis(500));
    }
    let host = origin.strip_prefix("https://").unwrap();
    let name = host.split(':').next().unwrap();
    let form = format!("password={MASTER}");
    let post = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nContent-Type: \
         application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
        form.len()
    );
    for request in [format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"), post] {
        let mut phone = relay.phone(name);
        phone.write_all(request.as_bytes()).unwrap();
        let mut answer = Vec::new();
        // The end of the connection can come without the last TLS message.
        let _ = phone.read_to_end(&mut answer);
        assert!(answer.starts_with(b"HTTP/1.0 200"), "{}", String::from_utf8_lossy(&answer));
    }
    assert_eq!(status()["locked"], false);
}

fn new_vault() -> Vec<u8> {
    let kdf = Kdf::Aes { rounds: 1 };
    Vault::create(Some(MASTER), None, Cipher::Aes256, kdf, 4).unwrap().save(false).unwrap()
}

fn groups(vault: &Path) -> Vec<String> {
    let bytes = fs::read(vault).unwrap();
    let vault = Vault::open(&bytes, Some(MASTER), None).unwrap();
    vault.groups().iter().filter_map(|group| group.name(&vault).map(str::to_owned)).collect()
}

fn is_running(service: &str) -> bool {
    services::find(service).unwrap().is_some_and(|service| service.state == SERVICE_RUNNING)
}

/// The fake relay under its name, trusted by this computer, until the test ends.
fn reachable_relay(folder: &Path) -> (std::sync::Arc<FakeRelay>, Finally<impl FnMut() + use<>>) {
    let relay = FakeRelay::start();
    let hosts = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\drivers\etc\hosts");
    let before = fs::read(&hosts).unwrap();
    let certificate = folder.join("relay.pem");
    fs::write(&certificate, relay.control_authority.pem()).unwrap();
    let clean = {
        let (hosts, before) = (hosts.clone(), before.clone());
        Finally(move || {
            tool("certutil", &["-delstore", "Root", "fake relay control"]);
            fs::write(&hosts, &before).unwrap();
        })
    };
    assert!(tool("certutil", &["-addstore", "Root", certificate.to_str().unwrap()]));
    let line = format!("\r\n127.0.0.1 relay.{DOMAIN}\r\n");
    fs::write(&hosts, [&before[..], line.as_bytes()].concat()).unwrap();
    (relay, clean)
}

#[test]
#[ignore = "makes a Windows account and a service, only on a disposable computer"]
fn a_run_and_undo_with_a_real_account_and_service() {
    if !is_disposable() {
        return;
    }
    let wheel = std::env::var("AKDBX_TEST_WHEEL").expect("the release wheel in AKDBX_TEST_WHEEL");
    let own = &own_identity().unwrap().sid;
    let profile = PathBuf::from(HOST.profile(own).unwrap().as_str());
    let account = account_name(&std::env::var("USERNAME").unwrap(), own);
    let root = PathBuf::from(HOST.program_files().unwrap().join("akdbx").as_str());
    let install = root.join(&account);
    let (trust, record) = (
        root.join("trust").join(format!("client-{own}.json")),
        root.join("isolated").join(format!("{own}.json")),
    );
    assert!(!trust.exists() && !record.exists() && !install.exists(), "an earlier test left {root:?}");

    let folder = profile.join(format!("akdbx-isolate-{}", crate::random::hex(3)));
    let vault = folder.join("vault.kdbx");
    let backups = folder.join(".vault.kdbx.akdbx-backups");
    let _clean = Finally(|| {
        if record.exists() {
            let _ = std::panic::catch_unwind(|| isolate(&["--undo"]));
        }
        // The folder of a profile has links back to itself: only the system removes it in a short time.
        if let Some(found) = HOST.lookup(&account) {
            // SAFETY: the text has its null at the end, and the two optional texts are absent.
            let done = unsafe { DeleteProfileW(&HSTRING::from(found.sid), None, None) };
            if let Err(error) = done {
                eprintln!("the profile of {account}: {error}");
            }
        }
        tool("net", &["user", &account, "/delete"]);
        for path in [&install, &profile.with_file_name(&account), &folder] {
            remove(path);
        }
    });
    fs::create_dir(&folder).unwrap();
    crate::windows::files::create_private_folder(&backups).unwrap();
    fs::write(&vault, new_vault()).unwrap();
    fs::write(backups.join("old.kdbx"), "synthetic backup").unwrap();
    let paths = [folder.clone(), vault.clone(), backups.clone(), backups.join("old.kdbx")];
    let before = paths.each_ref().map(|path| entries(path));
    let above = entries(&profile);
    let (relay, _relay) = reachable_relay(&folder);

    let words = ["--vault", vault.to_str().unwrap(), "--no-keyfile", "--wheel", &wheel, "--ssh-agent"];
    let result = isolate(&[&words[..], &["--relay-url", &relay.url()]].concat());
    let origin = result["origin"].as_str().unwrap().to_owned();
    assert_eq!((&result["account"], &result["status"]["locked"]), (&json!(account), &json!(true)));
    assert_eq!(result["ssh_auth_sock"], format!(r"\\.\pipe\{account}-ssh"));
    assert!(is_running(&account));
    let sid = HOST.lookup(&account).unwrap().sid;
    let saved: Value = serde_json::from_slice(&fs::read(&trust).unwrap()).unwrap();
    assert_eq!((&saved["broker_sid"], &saved["unlock_origin"]), (&json!(sid), &json!(origin)));
    assert!(accounts::comment(&account).unwrap().unwrap().contains(ACCOUNT_MARKER));
    assert!(!accounts::is_administrator(&account).unwrap());
    for path in paths.iter().chain([&profile]) {
        assert!(security(path).contains(&sid), "{path:?}");
    }
    let program = install.join("lib").join("akdbx.exe");
    assert!(HOST.machine_problem(&win(&program)).unwrap().is_none());

    unlock(&program, &relay, &origin);
    // A save replaces the file, which then belongs to the broker account.
    command(&program, &["create-group", "--name", "isolate saved"]);
    assert_eq!(owner(&vault), sid);
    // A second run keeps the broker running, and unlocked.
    let trusted = fs::read(&trust).unwrap();
    let again = isolate(&[]);
    let changes = again["changes"].to_string();
    assert!(
        !["install", "create", "start", "trust file"].iter().any(|word| changes.contains(word)),
        "{changes}"
    );
    assert!(is_running(&account) && fs::read(&trust).unwrap() == trusted);
    assert_eq!(command(&program, &["status"])["locked"], false);

    // The vault in place goes back first; the account then has its own copy.
    let moved = isolate(&["--vault-place", "move"]);
    let served = PathBuf::from(moved["served_vault"].as_str().unwrap());
    assert_eq!(entries(&vault), before[1]);
    let list = security(&served);
    assert_eq!(owner(&served), sid);
    assert_eq!(list.matches("(A;").count(), 3, "{list}");
    assert!([&*sid, "SY", "BA"].iter().all(|sid| list.contains(&format!(";;;{sid})"))), "{list}");
    unlock(&program, &relay, &origin);
    command(&program, &["create-group", "--name", "isolate moved"]);
    assert!(!groups(&vault).contains(&"isolate moved".to_owned()));

    assert_eq!(isolate(&["--undo"])["undone"], true);
    assert!(services::find(&account).unwrap().is_none() && !trust.exists() && !record.exists());
    for (path, before) in paths.iter().zip(&before) {
        assert_eq!(entries(path), *before, "{path:?}");
    }
    assert_eq!(entries(&profile), above);
    let groups = groups(&vault);
    assert!(["isolate saved", "isolate moved"].iter().all(|name| groups.contains(&(*name).to_owned())));
}
