//! The command on a scripted computer: folders stand for the system, and no real account, unit or owner changes.

mod files;
mod macos;
mod wheels;

use super::chain::*;
use super::system::PosixEntry;
use super::wheel::Platform;
use super::*;
use crate::cli::commands;
use crate::macos_acl::Entry;
use crate::testing::private_folder;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsString;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use tempfile::TempDir;

const VAULT: &[u8] = b"synthetic encrypted vault";
const TAILSCALE: [&str; 4] = ["--access", "tailscale", "--tailscale-name", "node.tailnet.ts.net"];

fn own_uid() -> u32 {
    crate::runtime::own_uid()
}

fn own_gid() -> u32 {
    rustix::process::getegid().as_raw()
}

fn account_uid() -> u32 {
    own_uid() + 1000
}

fn finished(status: i32, stdout: impl Into<String>, stderr: &str) -> Finished {
    Finished { status, stdout: stdout.into(), stderr: stderr.to_owned() }
}

fn status() -> Value {
    json!({"ok": true, "version": crate::VERSION, "locked": true, "ssh_agent": false})
}

/// A release wheel of this computer's platform.
fn wheel_bytes(version: &str, programs: &[&str]) -> Vec<u8> {
    let mut files = vec![(
        format!("akdbx-{version}.dist-info/METADATA"),
        format!("Metadata-Version: 2.1\nName: akdbx\nVersion: {version}\n"),
    )];
    files.extend(programs.iter().map(|program| {
        (format!("akdbx-{version}.data/scripts/{program}"), format!("program {program} {version}"))
    }));
    crate::zip::compressed(files.iter().map(|(name, data)| (name.as_str(), data.as_bytes()))).unwrap()
}

fn wheel_name(version: &str) -> String {
    format!("akdbx-{version}-py3-none-{}.whl", wheel::platform_tag(Platform::Linux))
}

type Grant = (String, u32, u16, bool);

/// The scripted state of the computer and what the command did to it.
#[derive(Default)]
struct Script {
    account: bool,
    account_uid: u32,
    calls: Vec<String>,
    said: Vec<String>,
    relay: Value,
    user_unit: BTreeMap<String, String>,
    /// The state of the user's own broker after its start.
    started: (&'static str, &'static str),
    environment: String,
    /// The user's service manager answers.
    manager: bool,
    /// Commands that contain one of these texts fail.
    fail: Vec<&'static str>,
    /// The answers in order (`None`: no answer). The last one repeats.
    status: VecDeque<Option<Value>>,
    location: (i32, &'static str, &'static str),
    installed_version: String,
    /// The relay origin that the broker account saved.
    saved_origin: String,
    /// The status fails unless the trust file names this origin.
    expect_origin: Option<String>,
    downloads: HashMap<String, Vec<u8>>,
    grants: Vec<Grant>,
    /// Use the real ACLs of the file system.
    real_acls: bool,
    /// Each entry is there already.
    granted: bool,
    /// Every entry was in the record before it changed.
    unrecorded: usize,
    restored: Vec<(String, u32, bool)>,
    chowns: Vec<(String, u32, u32)>,
    fail_sync: bool,
    /// The planned restart in the record at each write of a unit or a program.
    pending: Vec<(&'static str, bool)>,
    systemd: u32,
    macos: macos::Launchd,
}

struct Lab {
    _folder: TempDir,
    home: PathBuf,
    sync: PathBuf,
    vault: PathBuf,
    wheel: PathBuf,
    paths: Paths,
    is_macos: bool,
    script: RefCell<Script>,
}

struct Outcome {
    code: i32,
    answer: Value,
}

impl Outcome {
    fn lines(&self, key: &str) -> Vec<&str> {
        let lines = self.answer[key].as_array().map(Vec::as_slice).unwrap_or_default();
        lines.iter().filter_map(Value::as_str).collect()
    }

    fn has(&self, key: &str, part: &str) -> bool {
        self.lines(key).iter().any(|line| line.contains(part))
    }

    #[track_caller]
    fn ok(self) -> Outcome {
        assert_eq!((self.code, &self.answer["ok"]), (0, &json!(true)), "{}", self.answer);
        self
    }

    #[track_caller]
    fn refused(self, part: &str) -> Outcome {
        let error = self.answer["error"].as_str().unwrap_or_default();
        assert!(self.code == 2 && error.contains(part), "{part}: {}", self.answer);
        self
    }
}

fn path_of(fd: BorrowedFd<'_>) -> String {
    show(&std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap())
}

impl Rights for Lab {
    fn give(&self, _: BorrowedFd<'_>, _: Option<u32>, _: Option<u32>) -> io::Result<()> {
        Ok(())
    }

    fn give_name(&self, _: BorrowedFd<'_>, name: &OsStr, uid: u32, gid: u32) -> io::Result<()> {
        self.script.borrow_mut().chowns.push((name.to_string_lossy().into_owned(), uid, gid));
        Ok(())
    }

    fn sync(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        let path = path_of(fd);
        let kind = if path.ends_with(".service.tmp") {
            Some("unit")
        } else {
            path.contains("/.venv-new-").then_some("install")
        };
        if let Some(kind) = kind {
            let is_pending = self.record()["restart_pending"] == true;
            self.set(|script| script.pending.push((kind, is_pending)));
        }
        if self.script.borrow().fail_sync { Err(io::Error::from_raw_os_error(libc::EIO)) } else { Ok(()) }
    }

    fn posix_grant(&self, fd: BorrowedFd<'_>, uid: u32, perms: u16, default: bool) -> io::Result<bool> {
        if self.script.borrow().real_acls {
            return ThisComputer.posix_grant(fd, uid, perms, default);
        }
        let path = path_of(fd);
        let kind = match (default, uid == own_uid()) {
            (false, _) => "access",
            (true, true) => "default-user",
            (true, false) => "default",
        };
        let is_recorded = self.record()["granted"]
            .as_array()
            .is_some_and(|items| items.iter().any(|item| item[0] == *path && item[1] == kind));
        let mut script = self.script.borrow_mut();
        script.unrecorded += usize::from(!is_recorded);
        script.grants.push((path, uid, perms, default));
        Ok(!script.granted)
    }

    fn posix_entry(&self, fd: BorrowedFd<'_>, uid: u32, default: bool) -> io::Result<(bool, Option<u16>)> {
        let real = self.script.borrow().real_acls;
        if real { ThisComputer.posix_entry(fd, uid, default) } else { Ok((false, None)) }
    }

    fn posix_mask(&self, fd: BorrowedFd<'_>, default: bool) -> io::Result<Option<u16>> {
        let real = self.script.borrow().real_acls;
        if real { ThisComputer.posix_mask(fd, default) } else { Ok(None) }
    }

    fn posix_restore(
        &self,
        fd: BorrowedFd<'_>,
        uid: u32,
        before: (bool, Option<u16>),
        mask: Option<u16>,
        default: bool,
    ) -> io::Result<bool> {
        if self.script.borrow().real_acls {
            return ThisComputer.posix_restore(fd, uid, before, mask, default);
        }
        self.script.borrow_mut().restored.push((path_of(fd), uid, default));
        Ok(true)
    }

    fn posix_acl(&self, fd: BorrowedFd<'_>) -> io::Result<Option<Vec<PosixEntry>>> {
        ThisComputer.posix_acl(fd)
    }

    fn acl_entries(&self, fd: BorrowedFd<'_>) -> io::Result<Vec<Entry>> {
        self.script.borrow_mut().macos.entries(fd)
    }

    fn acl_add(&self, fd: BorrowedFd<'_>, uid: u32, permissions: u32, flags: u32) -> io::Result<bool> {
        self.script.borrow_mut().macos.add(fd, uid, permissions, flags)
    }

    fn acl_remove(&self, fd: BorrowedFd<'_>, uid: u32, permissions: u32, flags: u32) -> io::Result<bool> {
        self.script.borrow_mut().macos.remove(fd, uid, permissions, flags)
    }

    fn acl_state(&self, fd: BorrowedFd<'_>) -> io::Result<Option<String>> {
        self.script.borrow_mut().macos.state(fd)
    }

    fn put_acl_state(&self, fd: BorrowedFd<'_>, state: Option<&str>) -> io::Result<()> {
        self.script.borrow_mut().macos.put_state(fd, state)
    }

    fn macos_version(&self) -> Option<u32> {
        Some(self.script.borrow().macos.version)
    }

    // JSON stands for the property list.
    fn write_plist(&self, value: &Value) -> std::result::Result<String, String> {
        Ok(json::spaced_sorted(value))
    }

    fn read_plist(&self, data: &[u8]) -> Option<Value> {
        serde_json::from_slice(data).ok()
    }
}

fn folder(path: &Path, mode: u32) {
    make_folders(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn write(path: &Path, data: impl AsRef<[u8]>) {
    std::fs::write(path, data).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

fn mode(path: &Path) -> u32 {
    path.symlink_metadata().unwrap().mode() & 0o7777
}

impl Lab {
    fn linux() -> Lab {
        let lab = Lab::new(false);
        let units = lab.home.join(".config/systemd/user");
        folder(&units, 0o755);
        write(&units.join("akdbx.service"), "# akdbx-setup: written by akdbx setup.\n");
        lab
    }

    fn new(is_macos: bool) -> Lab {
        let (temporary, base) = private_folder();
        let (home, root) = (base.join("home"), base.join("root"));
        let sync = home.join("Sync");
        folder(&home, 0o700);
        folder(&sync, 0o700);
        folder(&root, 0o755);
        let vault = sync.join("vault.kdbx");
        write(&vault, VAULT);
        write(&sync.join(".vault.kdbx.akdbx.lock"), "");
        folder(&sync.join(".vault.kdbx.akdbx-merge-0123"), 0o700);
        write(&sync.join(".vault.kdbx.akdbx-merge-0123/receipt.json"), r#"{"state": "saved"}"#);
        symlink("/etc/passwd", sync.join(".vault.kdbx.akdbx-link")).unwrap();
        write(&sync.join("other.kdbx"), "another vault");
        let wheel = base.join(format!(
            "akdbx-{}-py3-none-{}.whl",
            crate::VERSION,
            wheel::platform_tag(if is_macos { Platform::Macos } else { Platform::Linux })
        ));
        write(&wheel, wheel_bytes(crate::VERSION, &wheel::PROGRAMS));
        let unit = [
            ("LoadState", "loaded"),
            ("UnitFileState", "enabled"),
            ("ActiveState", "active"),
            ("SubState", "running"),
            ("MainPID", "4242"),
        ];
        let script = Script {
            account_uid: account_uid(),
            relay: json!({"ok": true, "enabled": true, "changed": true,
                          "origin": "https://abcdefghijkl.relay.test"}),
            user_unit: unit.map(|(key, value)| (key.to_owned(), value.to_owned())).into(),
            started: ("active", "running"),
            environment: "HOME=/home/alice\nLANG=C.UTF-8\n".to_owned(),
            manager: true,
            status: [Some(status())].into(),
            installed_version: crate::VERSION.to_owned(),
            systemd: 255,
            ..Script::default()
        };
        Lab {
            _folder: temporary,
            paths: Paths::new(&root, is_macos),
            home,
            sync,
            vault,
            wheel,
            is_macos,
            script: script.into(),
        }
    }

    fn user(&self, name: &str) -> Option<User> {
        let user = |uid, gid, home| User { name: name.to_owned(), uid, gid, home, shell: PathBuf::new() };
        let script = self.script.borrow();
        match name {
            "alice" => Some(user(own_uid(), own_gid(), self.home.clone())),
            "root" => Some(user(0, 0, "/root".into())),
            "akdbx-alice" if script.account => {
                Some(user(script.account_uid, own_gid() + 1000, self.paths.homes.join("alice")))
            }
            "_akdbx-alice" => {
                let (uid, gid) = script.macos.account()?;
                Some(user(uid, gid, self.paths.homes.join("alice/home")))
            }
            _ => None,
        }
    }

    /// The scripted system tools.
    fn answer(&self, argv: &[String]) -> Finished {
        let line = argv.join(" ");
        let mut script = self.script.borrow_mut();
        script.calls.push(line.clone());
        if script.fail.iter().any(|part| line.contains(part)) {
            return finished(1, "", "synthetic failure");
        }
        let words: Vec<&str> = argv.iter().map(String::as_str).collect();
        let is_program = |word: &str| word.ends_with("/venv/bin/akdbx");
        if let Some(place) = words.iter().position(|word| is_program(word)) {
            return self.program(&mut script, &words[place + 1..]);
        }
        if self.is_macos {
            return self.launchd(&mut script, &words);
        }
        match words.as_slice() {
            ["/usr/bin/systemctl", "--user", "-M", "alice@", ..] if !script.manager => {
                finished(1, "", "Failed to connect to bus")
            }
            ["/usr/bin/systemctl", "--user", "-M", "alice@", verb @ ..] => {
                let mut set = |values: &[(&str, &str)]| {
                    for (key, value) in values {
                        script.user_unit.insert((*key).to_owned(), (*value).to_owned());
                    }
                };
                match verb {
                    ["show-environment"] => return finished(0, script.environment.clone(), ""),
                    ["show", ..] => {
                        let lines = script.user_unit.iter().map(|(key, value)| format!("{key}={value}\n"));
                        return finished(0, lines.collect::<String>(), "");
                    }
                    ["disable", "--now", ..] => set(&[
                        ("UnitFileState", "disabled"),
                        ("ActiveState", "inactive"),
                        ("SubState", "dead"),
                        ("MainPID", "0"),
                    ]),
                    ["enable", "--runtime", ..] => set(&[("UnitFileState", "enabled-runtime")]),
                    ["enable", ..] => set(&[("UnitFileState", "enabled")]),
                    ["start", "akdbx.service"] => {
                        let (active, sub) = script.started;
                        script.user_unit.insert("ActiveState".into(), active.into());
                        script.user_unit.insert("SubState".into(), sub.into());
                    }
                    _ => panic!("{line}"),
                }
                finished(0, "", "")
            }
            ["/usr/bin/useradd", ..] => {
                script.account = true;
                finished(0, "", "")
            }
            ["/usr/bin/systemctl", verb, ..] => {
                if matches!(*verb, "start" | "restart") {
                    let socket = self.paths.run.join("akdbx-alice/akdbx.sock");
                    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
                    std::fs::write(socket, "").unwrap();
                }
                finished(0, "", "")
            }
            _ => panic!("{line}"),
        }
    }

    /// The installed program.
    fn program(&self, script: &mut Script, words: &[&str]) -> Finished {
        match words {
            ["--version"] => finished(0, format!("akdbx {}\n", script.installed_version), ""),
            ["status"] => {
                if let Some(wanted) = &script.expect_origin {
                    let trust: Value = serde_json::from_str(&read(&self.trust())).unwrap();
                    if trust["unlock_origin"] != **wanted {
                        return finished(1, "", "the broker serves another unlock origin");
                    }
                }
                let answer = if script.status.len() > 1 {
                    script.status.pop_front().unwrap()
                } else {
                    script.status[0].clone()
                };
                match answer {
                    Some(answer) => finished(0, answer.to_string(), ""),
                    None => finished(1, "", "could not connect to the broker"),
                }
            }
            [account::COMMAND, account::RELAY_ORIGIN] => {
                finished(0, format!("{}\n", script.saved_origin), "")
            }
            [account::COMMAND, account::LOCATION, ..] => {
                finished(script.location.0, script.location.1, script.location.2)
            }
            [.., "relay", "enable"] | [.., "relay", "enable", "--relay", _] => {
                finished(0, script.relay.to_string(), "")
            }
            _ => panic!("{words:?}"),
        }
    }

    fn command(&self, words: &[&str], as_root: bool) -> i32 {
        let user: &[&str] = if words.contains(&"--user") { &[] } else { &["--user", "alice"] };
        let words = [&["isolate"], user, words].concat();
        let words: Vec<OsString> = words.into_iter().map(OsString::from).collect();
        let args = commands::parser().parse(words.clone()).unwrap_or_else(|_| panic!("{words:?}"));
        self.with_system(|system| run_with(&args, System { is_root: as_root, ..system.clone() }))
    }

    fn with_system<T>(&self, action: impl FnOnce(&System) -> T) -> T {
        let fetch = |url: &str, _: usize| {
            let name = url.rsplit('/').next().unwrap();
            self.script.borrow().downloads.get(name).cloned().ok_or_else(|| Fault::other("URLError", url))
        };
        action(&System {
            run: &|argv, _| Ok(self.answer(argv)),
            which: &|name| Some(Path::new("/usr/bin").join(name)),
            sleep: &|_| {},
            fetch: &fetch,
            user: &|name| self.user(name),
            group: &|name| self.script.borrow().macos.group(name),
            rights: self,
            systemd: &|| self.script.borrow().systemd,
            say: &|line| self.script.borrow_mut().said.push(line.to_owned()),
            macos: self.is_macos,
            paths: self.paths.clone(),
            root_uid: own_uid(),
            sudo_user: None,
            program: std::env::current_exe().unwrap(),
            is_root: true,
        })
    }

    /// Run with exactly these words.
    fn run_words(&self, words: &[&str]) -> Outcome {
        self.script.borrow_mut().said.clear();
        let code = self.command(&[words, &["--json"]].concat(), true);
        let answer = serde_json::from_str(self.script.borrow().said.last().unwrap()).unwrap();
        Outcome { code, answer }
    }

    /// Run with the wheel of the test.
    fn run(&self, words: &[&str]) -> Outcome {
        self.run_words(&[words, &["--wheel", self.wheel.to_str().unwrap()]].concat())
    }

    fn tailscale(&self, words: &[&str]) -> Outcome {
        self.run(&[&TAILSCALE[..], &["--vault", self.vault.to_str().unwrap()], words].concat())
    }

    fn relay(&self, words: &[&str]) -> Outcome {
        self.run(&[&["--access", "relay", "--vault", self.vault.to_str().unwrap()], words].concat())
    }

    fn undo(&self) -> Outcome {
        self.run_words(&["--undo"])
    }

    fn set<T>(&self, change: impl FnOnce(&mut Script) -> T) -> T {
        change(&mut self.script.borrow_mut())
    }

    fn calls(&self) -> Vec<String> {
        self.script.borrow().calls.clone()
    }

    fn called(&self, part: &str) -> bool {
        self.calls().iter().any(|call| call.contains(part))
    }

    fn grants(&self) -> Vec<Grant> {
        self.script.borrow().grants.clone()
    }

    fn record_path(&self) -> PathBuf {
        self.paths.record(own_uid())
    }

    fn record(&self) -> Value {
        std::fs::read(self.record_path()).map_or(Value::Null, |data| serde_json::from_slice(&data).unwrap())
    }

    fn trust(&self) -> PathBuf {
        self.paths.trust(own_uid())
    }

    fn trusted(&self) -> Value {
        serde_json::from_str(&read(&self.trust())).unwrap()
    }

    fn unit(&self) -> PathBuf {
        self.paths.units.join("akdbx-alice.service")
    }

    fn exec_start(&self) -> String {
        read(&self.unit()).lines().find(|line| line.starts_with("ExecStart=")).unwrap().to_owned()
    }

    /// The vault in the broker account's home.
    fn copy(&self) -> PathBuf {
        self.paths.homes.join("alice/vault/vault.kdbx")
    }

    fn venv(&self) -> PathBuf {
        self.paths.install.join("alice/venv")
    }

    /// The user's vaults that an undo kept aside.
    fn aside(&self) -> Vec<PathBuf> {
        let names = std::fs::read_dir(&self.sync).unwrap().map(|entry| entry.unwrap().path());
        names.filter(|path| show(path).contains("vault.before-akdbx-undo-")).collect()
    }

    fn save_answers(&self, answers: &Value) {
        let config = self.home.join("cfg");
        folder(&config.join("akdbx"), 0o700);
        write(&config.join("akdbx/setup.json"), answers.to_string());
        self.set(|script| script.environment = format!("HOME=x\nXDG_CONFIG_HOME={}\n", config.display()));
    }

    fn is_untouched(&self) -> bool {
        self.grants().is_empty()
            && self.script.borrow().chowns.is_empty()
            && !self.paths.etc.exists()
            && !self.paths.units.exists()
            && !self.paths.install.exists()
            && !self.called("disable")
    }
}

fn unit_before() -> Value {
    json!({"present": true, "enabled": true, "runtime": false, "active": true})
}

#[test]
fn refusals_change_nothing() {
    let sinks = "--secret-sinks and --no-secret-sinks are Windows options: on Linux";
    let named =
        |port| ["--access", "tailscale", "--tailscale-name", "node.tailnet.ts.net", "--tailnet-port", port];
    let cases: [(&[&str], &str); 9] = [
        (&[], "local access cannot be isolated"),
        (&["--access", "relay", "--user", "root"], "the desktop user must not be root"),
        (&["--access", "relay", "--user", "nobody-here"], "no user 'nobody-here'"),
        (&["--access", "tailscale"], "needs --tailscale-name"),
        (&["--access", "tailscale", "--tailscale-name", "Node.x"], "needs --tailscale-name"),
        (&named("0"), "from 1 to 65535"),
        (&named("70000"), "from 1 to 65535"),
        (&["--access", "relay", "--secret-sinks", "/home/alice/sinks.json"], sinks),
        (&["--access", "relay", "--no-secret-sinks"], sinks),
    ];
    let lab = Lab::linux();
    for (words, needle) in cases {
        let outcome = lab.run(&[&["--vault", lab.vault.to_str().unwrap()], words].concat()).refused(needle);
        assert!(outcome.lines("changes").is_empty() && lab.is_untouched(), "{words:?}");
    }
    lab.run_words(&["--undo", "--no-secret-sinks"]).refused(sinks);
    lab.undo().refused("alice has no isolated broker (no ");
    lab.save_answers(&json!({"access": "tunnel", "vault": lab.vault}));
    lab.run(&[]).refused("tunnel access cannot be isolated; use --access tailscale or --access relay");
    lab.set(|script| script.said.clear());
    assert_eq!(lab.command(&TAILSCALE, false), 2);
    assert_eq!(lab.script.borrow().said, [format!("akdbx isolate: {AS_ROOT}")]);
    lab.save_answers(&json!({}));
    lab.run(&TAILSCALE).refused("name the vault with --vault");
}

#[test]
fn a_dry_run_shows_every_change_and_makes_none() {
    let lab = Lab::linux();
    let outcome = lab.tailscale(&["--dry-run"]).ok();
    assert_eq!(outcome.answer["origin"], "https://node.tailnet.ts.net:9443");
    for part in [
        "stop and disable",
        "create the system account akdbx-alice",
        "install akdbx",
        "POSIX ACLs",
        "write the system unit",
        "trust file",
        "enable and restart",
    ] {
        assert!(outcome.has("changes", part), "{part}");
    }
    assert!(lab.is_untouched());
    // Only read-only questions.
    let is_question = |call: &String| call.contains("alice@ show");
    assert!(lab.calls().iter().all(is_question), "{:?}", lab.calls());
    let outcome = lab.relay(&["--dry-run"]).ok();
    assert_eq!(outcome.answer["origin"], "https://NEW-NAME.<relay>");
    assert!(outcome.has("changes", "relay registration") && !lab.called("relay"));
    lab.tailscale(&["--dry-run", "--wheel", "/no/such.whl"]).ok();
    let missing =
        lab.run_words(&["--vault", "/x", "--dry-run", "--wheel", "/no/such.whl", "--access", "relay"]);
    assert_eq!(missing.code, 1);
}

#[test]
fn a_text_run_prints_the_plan_and_the_next_steps() {
    let lab = Lab::linux();
    let vault = lab.vault.to_str().unwrap();
    let words =
        [&TAILSCALE[..], &["--vault", vault, "--dry-run", "--wheel", lab.wheel.to_str().unwrap()]].concat();
    assert_eq!(lab.command(&words, true), 0);
    let said = lab.script.borrow().said.clone();
    assert!(said[0].starts_with("note: this akdbx runs from "), "{}", said[0]);
    assert_eq!(said[1], "would stop and disable alice's own broker (akdbx.service)");
    assert!(said.iter().any(|line| line.starts_with("next: Point Tailscale Serve")));
}

#[test]
fn the_vault_in_place_with_tailscale() {
    let lab = Lab::linux();
    let outcome = lab.tailscale(&[]).ok();
    assert_eq!(outcome.answer["status"], status());
    let unit = read(&lab.unit());
    assert!(unit.starts_with("# akdbx-isolate:"));
    let home = lab.paths.homes.join("alice");
    for line in [
        "User=akdbx-alice",
        "RuntimeDirectory=akdbx-alice",
        "RuntimeDirectoryMode=0711",
        "UMask=0077",
        "NoNewPrivileges=yes",
        "Environment=\"AKDBX_RESTART_HANDOFF=1\"",
        &format!("Environment=\"HOME={}\"", home.display()),
    ] {
        assert!(unit.lines().any(|found| found == line), "{line}");
    }
    let state = show(&home.join("unlock-notifications.json"));
    let program = lab.venv().join("bin/akdbx");
    let socket = lab.paths.run.join("akdbx-alice/akdbx.sock");
    let argv = [
        program.to_str().unwrap(),
        "--socket",
        socket.to_str().unwrap(),
        "--unlock-origin",
        "https://node.tailnet.ts.net:9443",
        "serve",
        lab.vault.to_str().unwrap(),
        "--client-uid",
        &own_uid().to_string(),
        "--no-print-unlock-link",
        "--default-fill-route",
        "extension",
        "--notification-state",
        &state,
    ];
    let words = argv.map(|word| format!("\"{word}\"")).join(" ");
    assert_eq!(lab.exec_start(), format!("ExecStart=\"@{}\" {words}", program.display()));
    let trust = json!({"version": 1, "broker_uid": account_uid(), "socket": socket,
                       "unlock_origin": "https://node.tailnet.ts.net:9443"});
    assert_eq!((lab.trusted(), mode(&lab.trust())), (trust, 0o644));
    // The user's own broker stopped first; then came the account.
    let calls = lab.calls();
    let place = |part: &str| calls.iter().position(|call| call.contains(part)).unwrap();
    assert!(place("--user -M alice@ disable --now akdbx.service") < place("useradd"));
    let last = &calls[calls.len() - 4..];
    assert_eq!(
        last[..3],
        ["daemon-reload", "enable akdbx-alice.service", "restart akdbx-alice.service"]
            .map(|words| format!("/usr/bin/systemctl {words}"))
    );
    assert!(
        last[3].starts_with("/usr/bin/runuser -u alice -- env -i HOME=") && last[3].ends_with("akdbx status")
    );
    // Read and search on the user's folders above; every right and default entries on the vault folder.
    let (sync, vault, grants) = (show(&lab.sync), show(&lab.vault), lab.grants());
    let account = account_uid();
    for grant in [
        (sync.clone(), account, 7, false),
        (sync.clone(), account, 6, true),
        (sync.clone(), own_uid(), 6, true),
        (vault.clone(), account, 6, false),
        (show(&lab.home), account, 5, false),
    ] {
        assert!(grants.contains(&grant), "{grant:?}");
    }
    assert_eq!(lab.script.borrow().unrecorded, 0);
    // The vault's akdbx files, and the files in a merge record, go to the account; links and other files do not.
    let mut names: Vec<_> = lab.script.borrow().chowns.clone();
    names.sort();
    let wanted = [".vault.kdbx.akdbx-merge-0123", ".vault.kdbx.akdbx.lock", "receipt.json"];
    assert_eq!(names, wanted.map(|name| (name.to_owned(), account, own_gid() + 1000)));
    let record = lab.record();
    assert_eq!((&record["vault_place"], &record["served_vault"]), (&json!("keep"), &json!(vault)));
    assert_eq!((&record["user_unit"], &record["restart_pending"]), (&unit_before(), &json!(false)));
    assert!(record["granted"].as_array().unwrap().contains(&json!([sync, "access", null, false, null])));
    assert_eq!(record["vault_before"], json!({"gid": own_gid(), "mode": 0o600, "acl": null}));
    assert_eq!((&record["completed"], &record["python"]), (&json!(true), &json!("/usr/bin/python3")));
    assert_eq!(mode(&lab.record_path()), 0o600);
    let next = outcome.lines("next");
    let place = |part: &str| next.iter().position(|line| line.contains(part)).unwrap();
    assert!(place("tailscale serve --bg --https=9443 \"unix:") < place("run 'akdbx status'"));
    assert!(outcome.has("next", &format!("akdbx --socket {} extension refresh", socket.display())));
    assert!(outcome.has("next", "To pair it with the isolated broker"));
    // The programs are complete and root's.
    for program in wheel::PROGRAMS {
        let path = lab.venv().join("bin").join(program);
        assert_eq!((read(&path), mode(&path)), (format!("program {program} {}", crate::VERSION), 0o755));
    }
}

#[test]
fn an_old_systemd_gets_no_hand_off_marker() {
    let lab = Lab::linux();
    lab.set(|script| script.systemd = 245);
    lab.tailscale(&[]).ok();
    assert!(!read(&lab.unit()).contains("AKDBX_RESTART_HANDOFF"));
}

#[test]
fn a_second_run_keeps_the_record_and_restarts_nothing() {
    let lab = Lab::linux();
    lab.tailscale(&[]).ok();
    let first = lab.record();
    lab.set(|script| (script.granted, script.calls) = (true, Vec::new()));
    let outcome = lab.run_words(&[]).ok();
    for part in ["write the system unit", "trust file", "install", "stop and disable"] {
        assert!(!outcome.has("changes", part), "{part}");
    }
    assert!(outcome.has("changes", "enable and start akdbx-alice.service"));
    assert!(lab.called("/usr/bin/systemctl start akdbx-alice.service"));
    let second = lab.record();
    assert_eq!((&second["granted"], &second["user_unit"]), (&first["granted"], &unit_before()));
    assert!(!outcome.has("next", "Reset broker trust") && !outcome.has("next", "SMS sources"));
}

#[test]
fn a_vault_that_the_broker_saved_gets_no_new_entry_and_no_restart() {
    let lab = Lab::linux();
    lab.tailscale(&[]).ok();
    // A save by the broker gives it the vault file: here the file's owner becomes the broker account.
    lab.set(|script| (script.account_uid, script.grants) = (own_uid(), Vec::new()));
    let outcome = lab.run_words(&[]).ok();
    assert!(!lab.grants().iter().any(|grant| grant.0 == show(&lab.vault)));
    assert!(outcome.has("changes", "enable and start"));
}

#[test]
fn relay_access_takes_the_registration_of_the_broker_account() {
    let lab = Lab::linux();
    let outcome = lab.relay(&["--relay-url", "https://relay.example.test"]).ok();
    assert_eq!(outcome.answer["origin"], "https://abcdefghijkl.relay.test");
    let enable = lab.calls().into_iter().find(|call| call.contains("relay enable")).unwrap();
    assert!(enable.starts_with("/usr/bin/runuser -u akdbx-alice -- env -i HOME="), "{enable}");
    assert!(enable.ends_with(" relay enable --relay https://relay.example.test"), "{enable}");
    assert!(lab.exec_start().ends_with(" \"--relay\"") && !lab.exec_start().contains("--unlock-origin"));
    assert_eq!(lab.trusted()["unlock_origin"], "https://abcdefghijkl.relay.test");
    // A later run keeps the URL; a refused one is not kept.
    lab.set(|script| script.calls.clear());
    lab.run(&[]).ok();
    assert!(lab.called("relay enable --relay https://relay.example.test"));
    lab.set(|script| script.relay = json!({"ok": false, "error": "synthetic relay refusal"}));
    lab.run(&["--relay-url", "https://other.example.test"]).refused(
        "the broker account could not enable its relay: synthetic relay refusal. Fix this and run akdbx isolate \
         again, or run it with --undo to give the broker back.",
    );
    assert_eq!(lab.record()["relay_url"], "https://relay.example.test");
}

#[test]
fn a_move_copies_the_vault_and_its_merge_records_and_keeps_that_copy() {
    let lab = Lab::linux();
    let (key, snapshots) = (lab.home.join("vault.key"), lab.home.join("snapshots"));
    write(&key, "synthetic key file");
    folder(&snapshots, 0o700);
    let locator = ".vault.kdbx.akdbx-admission.json";
    write(&lab.sync.join(locator), json!({"snapshot_directory": snapshots}).to_string());
    let outcome = lab.tailscale(&["--keyfile", key.to_str().unwrap(), "--vault-place", "move"]).ok();
    let copy = lab.copy();
    assert_eq!(outcome.answer["vault"], json!(copy));
    assert_eq!((std::fs::read(&copy).unwrap(), mode(&copy)), (VAULT.to_vec(), 0o600));
    let key_copy = lab.paths.homes.join("alice/key/vault.key");
    assert_eq!(read(&key_copy), "synthetic key file");
    let beside = |name: &str| copy.with_file_name(name);
    assert_eq!(read(&beside(".vault.kdbx.akdbx-merge-0123").join("receipt.json")), r#"{"state": "saved"}"#);
    assert!(beside(locator).exists() && !beside(".vault.kdbx.akdbx.lock").exists());
    assert!(!beside("other.kdbx").exists() && std::fs::read(&lab.vault).unwrap() == VAULT);
    // The bound snapshot folder goes to the account as with keep, and only its folders get an entry.
    let chowns = lab.script.borrow().chowns.clone();
    assert!(chowns.contains(&("snapshots".to_owned(), account_uid(), own_gid() + 1000)));
    assert_eq!(lab.record()["snapshots"], json!([snapshots]));
    let allowed = [show(&lab.home), show(&snapshots), show(lab.home.parent().unwrap())];
    assert!(lab.grants().iter().all(|grant| allowed.contains(&grant.0)));
    let unit = lab.exec_start();
    assert!(unit.contains(&format!("\"{}\"", copy.display())));
    assert!(unit.contains(&format!("\"--keyfile\" \"{}\"", key_copy.display())));
    // The broker saves its copy; a second run without the flags keeps the move and the copy.
    write(&copy, "the broker saved this");
    let outcome = lab.run(&[]).ok();
    assert_eq!((&outcome.answer["vault_place"], &outcome.answer["vault"]), (&json!("move"), &json!(copy)));
    assert_eq!(read(&copy), "the broker saved this");
    assert!(!outcome.lines("changes").iter().any(|change| change.starts_with("copy ")));
}

#[test]
fn a_new_place_gives_the_moved_copy_back_first() {
    let lab = Lab::linux();
    lab.tailscale(&["--vault-place", "move"]).ok();
    write(&lab.copy(), "the broker saved this");
    lab.set(|script| script.calls.clear());
    let outcome = lab.run(&["--vault-place", "keep"]).ok();
    let calls = lab.calls();
    let place = |verb: &str| {
        calls
            .iter()
            .position(|call| *call == format!("/usr/bin/systemctl {verb} akdbx-alice.service"))
            .unwrap()
    };
    assert!(place("stop") < place("restart"));
    assert_eq!((read(&lab.vault), lab.aside().len()), ("the broker saved this".to_owned(), 1));
    assert_eq!(outcome.answer["vault"], json!(lab.vault));
    assert!(lab.grants().contains(&(show(&lab.vault), account_uid(), 6, false)));
    let record = lab.record();
    assert_eq!((&record["vault_place"], &record["moved"]), (&json!("keep"), &json!(false)));
    assert_eq!(record["user_unit"], unit_before());
}

#[test]
fn a_new_vault_gives_the_old_one_back_first() {
    let lab = Lab::linux();
    lab.tailscale(&[]).ok();
    let other = lab.home.join("Other");
    folder(&other, 0o700);
    write(&other.join("new.kdbx"), "another synthetic vault");
    lab.set(|script| script.grants.clear());
    let new = show(&other.join("new.kdbx"));
    let outcome = lab.run(&["--vault", &new]).ok();
    assert!(lab.script.borrow().restored.contains(&(show(&lab.vault), account_uid(), false)));
    assert!(lab.grants().contains(&(show(&other), account_uid(), 7, false)));
    let record = lab.record();
    assert_eq!((&record["vault"], &outcome.answer["vault"]), (&json!(new), &json!(new)));
    // The record holds only the new entries.
    let old = [json!(lab.sync), json!(lab.vault)];
    assert!(!record["granted"].as_array().unwrap().iter().any(|item| old.contains(&item[0])));
    // A new key file is a new placement as well.
    let key = lab.home.join("new.key");
    write(&key, "synthetic key");
    assert!(lab.run(&["--keyfile", key.to_str().unwrap()]).ok().has("changes", "back as it was"));
    assert_eq!(lab.record()["keyfile"], json!(key));
}

#[test]
fn a_new_move_keeps_an_earlier_copy_aside() {
    let lab = Lab::linux();
    lab.tailscale(&["--vault-place", "move"]).ok();
    write(&lab.copy(), "an earlier copy");
    std::fs::remove_file(lab.record_path()).unwrap();
    let outcome = lab.tailscale(&["--vault-place", "move"]).ok();
    assert_eq!(std::fs::read(lab.copy()).unwrap(), VAULT);
    let folder = lab.paths.homes.join("alice");
    let names: Vec<_> = std::fs::read_dir(folder).unwrap().map(|entry| entry.unwrap().path()).collect();
    let aside: Vec<_> = names.iter().filter(|path| show(path).contains("/vault.previous-")).collect();
    assert_eq!((aside.len(), read(&aside[0].join("vault.kdbx"))), (1, "an earlier copy".to_owned()));
    assert!(outcome.has("notes", "is kept as"));
}

#[test]
fn a_home_path_is_the_desktop_users() {
    let lab = Lab::linux();
    let outcome =
        lab.run(&[&TAILSCALE[..], &["--vault", "~/x/../Sync//vault.kdbx", "--dry-run"]].concat()).ok();
    assert_eq!(outcome.answer["vault"], json!(lab.vault));
}

#[test]
fn unsafe_files_are_refused_before_any_change() {
    let lab = Lab::linux();
    let link = lab.home.join("Linked");
    symlink(&lab.sync, &link).unwrap();
    let linked = show(&link.join("vault.kdbx"));
    lab.run(&[&TAILSCALE[..], &["--vault", &linked]].concat()).refused("is a symbolic link or not a folder");
    let line = show(&lab.sync.join("line\nbreak.kdbx"));
    write(line.as_ref(), VAULT);
    lab.run(&[&TAILSCALE[..], &["--vault", &line]].concat()).refused("cannot name these paths");
    std::fs::hard_link(&lab.vault, lab.home.join("second")).unwrap();
    lab.tailscale(&[]).refused("must be a regular file of alice with one link");
    std::fs::remove_file(lab.home.join("second")).unwrap();
    write(&lab.sync.join(".vault.kdbx.akdbx-admission.json"), r#"{"snapshot_directory": "x"}"#);
    lab.tailscale(&[]).refused("beside the vault names no absolute folder");
    write(&lab.sync.join(".vault.kdbx.akdbx-admission.json"), "[]");
    lab.tailscale(&[]).refused("beside the vault is not a valid snapshot locator");
    std::fs::remove_file(lab.sync.join(".vault.kdbx.akdbx-admission.json")).unwrap();
    assert!(lab.is_untouched());
    folder(&lab.paths.units, 0o755);
    write(&lab.unit(), "[Service]\nExecStart=/bin/true\n");
    lab.tailscale(&[]).refused("exists and was not written by akdbx isolate");
    assert_eq!(read(&lab.unit()), "[Service]\nExecStart=/bin/true\n");
    assert!(!lab.called("disable") && !lab.record_path().exists());
}

#[test]
fn a_failure_after_the_stop_leaves_a_record_that_undo_reverses() {
    let lab = Lab::linux();
    lab.set(|script| script.fail = vec!["useradd"]);
    lab.tailscale(&[]).refused("useradd --system").refused("run it with --undo to give the broker back.");
    assert_eq!(lab.record()["user_unit"], unit_before());
    lab.set(|script| (script.fail, script.calls) = (Vec::new(), Vec::new()));
    let outcome = lab.undo().ok();
    assert!(lab.called("alice@ enable akdbx.service") && lab.called("alice@ start akdbx.service"));
    assert!(outcome.answer["undone"] == true && !lab.record_path().exists());
    // A broker that cannot be stopped stops the run.
    lab.set(|script| script.fail = vec!["disable --now akdbx.service"]);
    lab.tailscale(&[]).refused("disable --now");
    assert!(!lab.paths.units.exists() && lab.record_path().exists());
}

#[test]
fn undo_keeps_its_record_until_the_users_broker_runs_again() {
    let lab = Lab::linux();
    lab.tailscale(&[]).ok();
    lab.set(|script| script.fail = vec!["alice@ start"]);
    lab.undo().refused("start akdbx.service").refused(". Run --undo again after the fix.");
    assert!(lab.record_path().exists() && !lab.unit().exists());
    // A simple service starts, then exits.
    lab.set(|script| (script.fail, script.started) = (Vec::new(), ("failed", "failed")));
    lab.undo().refused("did not keep running");
    lab.set(|script| script.started = ("active", "running"));
    lab.undo().ok();
    assert!(!lab.record_path().exists());
}

#[test]
fn undo_gives_back_only_the_states_that_the_users_broker_had() {
    let lab = Lab::linux();
    lab.set(|script| script.user_unit.insert("UnitFileState".into(), "enabled-runtime".into()));
    lab.tailscale(&[]).ok();
    assert!(lab.called("alice@ disable --now --runtime akdbx.service"));
    lab.undo().ok();
    assert!(lab.called("alice@ enable --runtime akdbx.service"));
    let lab = Lab::linux();
    lab.set(|script| script.user_unit.insert("UnitFileState".into(), "disabled".into()));
    lab.tailscale(&[]).ok();
    lab.undo().ok();
    assert!(lab.called("alice@ start akdbx.service") && !lab.called("alice@ enable"));
}

#[test]
fn the_users_service_manager_finds_the_setup_files() {
    let lab = Lab::linux();
    let config = lab.home.join("my cfg");
    folder(&config.join("akdbx"), 0o700);
    let answers = json!({"vault": lab.vault, "access": "tailscale", "tailscale_name": "saved.tailnet.ts.net",
                         "tailnet_port": 8443});
    write(&config.join("akdbx/setup.json"), answers.to_string());
    lab.set(|script| script.environment = format!("XDG_CONFIG_HOME=$'{}'\n", config.display()));
    let outcome = lab.run(&[]).ok();
    assert_eq!(outcome.answer["origin"], "https://saved.tailnet.ts.net:8443");
    assert_eq!(outcome.answer["vault"], json!(lab.vault));
}

#[test]
fn the_cdp_profile_that_setup_saved_goes_to_the_broker() {
    for (browsers, route) in [(json!([]), "cdp"), (json!(["chrome"]), "extension")] {
        let lab = Lab::linux();
        let profile = lab.home.join("chrome-cdp");
        lab.save_answers(&json!({"cdp_profile": profile, "browsers": browsers}));
        let outcome = lab.tailscale(&[]).ok();
        let (unit, profile) = (lab.exec_start(), profile.display());
        assert!(unit.contains(&format!("\"--default-fill-route\" \"{route}\"")));
        for option in ["--password-browser-profile", "--card-browser-profile"] {
            assert!(unit.contains(&format!("\"{option}\" \"{profile}\"")), "{unit}");
        }
        let next = outcome.lines("next");
        let note = next.iter().find(|line| line.contains("Window pins (X11)")).unwrap();
        assert!(note.contains("passes the connection to the broker") && note.contains(&profile.to_string()));
        assert_eq!(note.contains("by default, with the Chrome of"), route == "cdp");
        assert!(outcome.has("next", "The broker account keeps its own SMS sources"));
        // A new route is reported with the same profile, also after a run whose restart failed.
        let other = if route == "cdp" { json!(["chrome"]) } else { json!([]) };
        lab.save_answers(&json!({"cdp_profile": lab.home.join("chrome-cdp"), "browsers": other}));
        lab.set(|script| script.fail = vec!["systemctl restart"]);
        lab.tailscale(&[]).refused("restart");
        lab.set(|script| script.fail.clear());
        let outcome = lab.tailscale(&[]).ok();
        let default = if route == "cdp" { "extension" } else { "cdp" };
        assert_eq!(lab.record()["applied_routes"], json!([lab.home.join("chrome-cdp"), default]));
        assert!(outcome.has("next", "Window pins (X11)"));
    }
}

#[test]
fn the_cdp_option_comes_before_the_setup_answers_and_later_runs_keep_it() {
    let lab = Lab::linux();
    let (saved, chosen) = (lab.home.join("chrome-cdp"), show(&lab.home.join("chrome-option")));
    lab.save_answers(&json!({"cdp_profile": saved, "browsers": []}));
    lab.tailscale(&["--cdp-profile", &chosen]).ok();
    let record = lab.record();
    assert_eq!((&record["cdp_profile"], &record["cdp_from_flag"]), (&json!(chosen), &json!(true)));
    assert_eq!(record["default_route"], "cdp");
    lab.tailscale(&[]).ok();
    assert!(lab.exec_start().contains(&format!("\"--password-browser-profile\" \"{chosen}\"")));
    let outcome = lab.tailscale(&["--no-cdp-profile"]).ok();
    assert!(outcome.has("next", "--no-cdp-profile chose no CDP profile"));
    for _ in 0..2 {
        assert!(lab.exec_start().contains("\"--default-fill-route\" \"extension\""));
        assert!(!lab.exec_start().contains("browser-profile"));
        lab.tailscale(&[]).ok();
    }
}

#[test]
fn a_setup_file_that_cannot_be_read_keeps_the_last_cdp_route() {
    let lab = Lab::linux();
    let profile = lab.home.join("chrome-cdp");
    lab.save_answers(&json!({"cdp_profile": profile, "browsers": []}));
    lab.tailscale(&[]).ok();
    write(&lab.home.join("cfg/akdbx/setup.json"), "not json");
    let outcome = lab.tailscale(&[]).ok();
    assert!(outcome.has("notes", "the saved setup answers in") && !outcome.has("next", "Window pins (X11)"));
    let record = lab.record();
    assert_eq!((&record["cdp_profile"], &record["default_route"]), (&json!(profile), &json!("cdp")));
    lab.save_answers(&json!({"cdp_profile": null, "browsers": ["chrome"]}));
    assert!(lab.tailscale(&[]).ok().has("next", "saved no CDP profile"));
    assert_eq!(lab.record()["cdp_profile"], json!(null));
}

#[test]
fn a_broker_without_the_chrome_connection_gets_the_extension_route() {
    let lab = Lab::linux();
    let profile = lab.home.join("chrome-cdp");
    lab.save_answers(&json!({"cdp_profile": profile, "browsers": []}));
    let old = lab.home.join(wheel_name("0.76.0"));
    write(&old, wheel_bytes("0.76.0", &wheel::PROGRAMS));
    let vault = show(&lab.vault);
    let words = [&TAILSCALE[..], &["--vault", &vault, "--wheel", old.to_str().unwrap()]].concat();
    for more in [&["--dry-run"][..], &[]] {
        let outcome = lab.run_words(&[&words, more].concat()).ok();
        assert!(outcome.has("next", "The installed broker 0.76.0 takes no Chrome connection"));
        assert!(outcome.has("next", "akdbx 0.77.0 or newer") && !outcome.has("next", "Pins use the"));
    }
    assert!(!lab.exec_start().contains("browser-profile"));
    assert_eq!(lab.record()["applied_routes"], json!([null, "extension"]));
    assert!(lab.tailscale(&[]).ok().has("next", "Pins use the CDP route by default"));
}

#[test]
fn a_login_service_without_a_service_manager_is_refused() {
    let lab = Lab::linux();
    lab.set(|script| script.manager = false);
    lab.tailscale(&[]).refused("alice's service manager does not answer");
    assert!(!lab.record_path().exists());
    std::fs::remove_file(lab.home.join(".config/systemd/user/akdbx.service")).unwrap();
    lab.tailscale(&[]).ok();
}

#[test]
fn the_check_waits_for_a_broker_that_answers() {
    let lab = Lab::linux();
    let mut restoring = status();
    restoring["restoring"] = true.into();
    lab.set(|script| script.status = [None, Some(restoring), Some(status())].into());
    let outcome = lab.tailscale(&["--ssh-agent"]).ok();
    assert_eq!(lab.calls().iter().filter(|call| call.ends_with(" status")).count(), 3);
    assert!(outcome.has("notes", "without its SSH agent") && !outcome.has("next", "SSH_AUTH_SOCK"));
    assert!(lab.exec_start().ends_with(" \"--ssh-agent\""));
    let mut with_agent = status();
    (with_agent["ssh_agent"], with_agent["ssh_auth_sock"]) = (true.into(), "/run/x".into());
    lab.set(|script| script.status = [Some(with_agent)].into());
    assert!(lab.run(&[]).ok().has("next", "Use SSH_AUTH_SOCK=/run/x for ssh and Git."));
    lab.run(&["--no-ssh-agent"]).ok();
    assert!(!lab.exec_start().contains("--ssh-agent"));
}

#[test]
fn the_location_check_tells_open_from_save_problems() {
    let lab = Lab::linux();
    let trace = "Traceback\nPermissionError: [Errno 13] Permission denied\n";
    lab.set(|script| script.location = (1, "", trace));
    lab.tailscale(&[]).refused("cannot open the vault or its key file: PermissionError: [Errno 13]");
    assert!(!lab.called("systemctl restart") && lab.record_path().exists());
    lab.set(|script| script.location = (0, "the vault folder is not writable\n", ""));
    let note = "can open the vault but not save it: the vault folder is not writable";
    assert!(lab.run(&[]).ok().has("notes", note));
}

#[test]
fn undo_gives_the_broker_back_to_the_user() {
    let lab = Lab::linux();
    lab.save_answers(&json!({"access": "tailscale", "tailnet_port": 9443, "local_port": 9444}));
    lab.tailscale(&[]).ok();
    lab.set(|script| (script.calls, script.chowns) = Default::default());
    let outcome = lab.undo().ok();
    assert!(!lab.unit().exists() && !lab.trust().exists() && !lab.record_path().exists());
    let restored = lab.script.borrow().restored.clone();
    let sync = show(&lab.sync);
    assert!(restored.contains(&(sync.clone(), account_uid(), false)));
    // The last entry first: the user's default entry goes before the account's, which made the default ACL.
    let place = |uid| restored.iter().position(|item| *item == (sync.clone(), uid, true)).unwrap();
    assert!(place(own_uid()) < place(account_uid()));
    assert!(lab.called("/usr/bin/systemctl disable --now akdbx-alice.service"));
    assert!(lab.called("alice@ enable akdbx.service") && lab.called("alice@ start akdbx.service"));
    let next = outcome.lines("next");
    let back = next.iter().find(|line| line.contains("https://127.0.0.1:9444")).unwrap();
    // Only a port that shows the broker account's socket, or no route, is pointed back.
    assert!(back.starts_with("If sudo tailscale serve status shows port 9443 with \"unix:"));
    assert!(back.contains("or does not show port 9443 at all"));
    assert!(back.ends_with("sudo tailscale serve --bg --https=9443 https://127.0.0.1:9444"));
    assert!(outcome.has("next", "To pair it with your own broker"));
    assert!(outcome.has("next", "sudo userdel akdbx-alice && sudo rm -rf "));
}

#[test]
fn undo_puts_back_a_trust_file_that_was_there_before() {
    let lab = Lab::linux();
    folder(&lab.paths.etc, 0o755);
    let before = "{\"version\": 1, \"an\": \"administrator setup\"}\n";
    write(&lab.trust(), before);
    lab.tailscale(&[]).ok();
    assert_eq!(lab.trusted()["broker_uid"], account_uid());
    lab.undo().ok();
    assert_eq!(read(&lab.trust()), before);
}

#[test]
fn undo_copies_the_moved_vault_back_and_keeps_the_users_old_file() {
    let lab = Lab::linux();
    let snapshots = lab.home.join("snapshots");
    folder(&snapshots, 0o700);
    let locator = json!({"snapshot_directory": snapshots}).to_string();
    write(&lab.sync.join(".vault.kdbx.akdbx-admission.json"), locator);
    lab.tailscale(&["--vault-place", "move"]).ok();
    let beside = |name: &str| lab.copy().with_file_name(name);
    let backup = ".vault.kdbx.akdbx-backup-20261214T101010Z";
    write(&lab.copy(), "the broker saved this");
    write(&beside(backup), "an encrypted backup");
    folder(&beside(".vault.kdbx.akdbx-merge-4567"), 0o700);
    write(&beside(".vault.kdbx.akdbx-merge-4567").join("receipt.json"), "new");
    write(&beside(".vault.kdbx.akdbx-merge-0123").join("receipt.json"), r#"{"state": "checked"}"#);
    let outcome = lab.undo().ok();
    let aside = lab.aside();
    assert_eq!((read(&lab.vault), aside.len()), ("the broker saved this".to_owned(), 1));
    assert_eq!(std::fs::read(&aside[0]).unwrap(), VAULT);
    for (name, text) in [
        (".vault.kdbx.akdbx-merge-4567/receipt.json", "new"),
        (".vault.kdbx.akdbx-merge-0123/receipt.json", r#"{"state": "checked"}"#),
        (backup, "an encrypted backup"),
    ] {
        assert_eq!(read(&lab.sync.join(name)), text);
    }
    assert!(outcome.has("notes", "it is kept as"));
    assert!(lab.script.borrow().restored.iter().any(|item| item.0 == show(&lab.home)));
    // An unchanged copy makes no backup.
    lab.tailscale(&["--vault-place", "move"]).ok();
    lab.undo().ok();
    assert_eq!(lab.aside().len(), 1);
}

#[test]
fn a_new_port_or_access_names_the_old_route_to_remove() {
    let lab = Lab::linux();
    lab.save_answers(&json!({"access": "tailscale", "tailnet_port": 9443, "local_port": 9444}));
    lab.tailscale(&[]).ok();
    let outcome = lab.run(&["--tailnet-port", "8443"]).ok();
    assert!(outcome.has("next", "tailscale serve --https=9443 off"));
    assert!(outcome.has("next", "--https=8443 \"unix:"));
    let outcome = lab.run(&["--access", "relay"]).ok();
    assert!(outcome.has("next", "tailscale serve --https=8443 off"));
    assert_eq!(lab.record()["tailscale_ports"], json!([9443, 8443]));
    // A change back keeps the name and the port.
    let outcome = lab.run(&["--access", "tailscale"]).ok();
    assert_eq!(outcome.answer["origin"], "https://node.tailnet.ts.net:8443");
    let outcome = lab.undo().ok();
    assert!(outcome.has("next", "--bg --https=9443 https://127.0.0.1:9444"));
    assert!(outcome.has("next", "tailscale serve --https=8443 off"));
}

#[test]
fn a_broker_outside_the_login_service_is_refused_before_any_change() {
    let lab = Lab::linux();
    let process = |pid: u32, uid: u32, argv: &[&str]| {
        let folder = lab.paths.proc.join(pid.to_string());
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("status"), format!("Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"))
            .unwrap();
        std::fs::write(folder.join("cmdline"), argv.join("\0") + "\0").unwrap();
    };
    process(4242, own_uid(), &["/usr/bin/python3", "-m", "akdbx.cli", "serve", "x"]);
    process(5000, own_uid(), &["/usr/bin/python3", "-m", "akdbx.cli", "status"]);
    process(5001, own_uid() + 1, &["/home/bob/.local/bin/akdbx", "serve", "/home/bob/vault.kdbx"]);
    process(5003, own_uid(), &["/usr/bin/other", "serve", "akdbx"]);
    lab.tailscale(&["--dry-run"]).ok();
    process(5002, own_uid(), &["/home/alice/.local/bin/akdbx", "--socket", "/tmp/a", "serve", "x"]);
    lab.tailscale(&[]).refused("outside its login service (process 5002)");
    assert!(lab.is_untouched());
}

#[test]
fn a_restart_that_did_not_happen_is_done_by_the_next_run() {
    let lab = Lab::linux();
    lab.set(|script| script.fail = vec!["systemctl restart"]);
    lab.tailscale(&[]).refused("restart");
    let record = lab.record();
    assert_eq!((&record["restart_pending"], &record["completed"]), (&json!(true), &json!(false)));
    lab.set(|script| (script.fail, script.granted, script.calls) = (Vec::new(), true, Vec::new()));
    let outcome = lab.run_words(&[]).ok();
    assert!(lab.called("systemctl restart akdbx-alice.service"));
    assert!(outcome.has("next", "Reset broker trust") && outcome.has("next", "SMS sources"));
    let record = lab.record();
    assert_eq!((&record["restart_pending"], &record["completed"]), (&json!(false), &json!(true)));
}

#[test]
fn a_relay_broker_that_moves_to_a_new_port_is_followed() {
    let moved = "https://abcdefghijkl.relay.test:8443";
    for restored in [false, true] {
        let lab = Lab::linux();
        lab.set(|script| {
            script.saved_origin = moved.to_owned();
            if restored {
                // An answer without a private link does not check the trusted origin.
                let mut open = status();
                (open["locked"], open["relay"]) = (false.into(), json!({"origin": moved}));
                script.status = [Some(open)].into();
            } else {
                script.expect_origin = Some(moved.to_owned());
            }
        });
        let outcome = lab.relay(&[]).ok();
        assert!(outcome.answer["origin"] == moved && outcome.has("next", "run this command again"));
        assert_eq!(
            (&lab.trusted()["unlock_origin"], &lab.record()["origin"]),
            (&json!(moved), &json!(moved))
        );
    }
    let lab = Lab::linux();
    lab.set(|script| {
        script.saved_origin = "https://abcdefghijkl.relay.test".to_owned();
        script.status = [Some(json!({"ok": true, "relay": {"origin": "https://other.relay.test"}}))].into();
    });
    lab.relay(&[]).refused("does not match the saved registration");
    assert_eq!(lab.trusted()["unlock_origin"], "https://abcdefghijkl.relay.test");
}

#[test]
fn a_run_after_an_interrupted_undo_starts_from_the_users_vault() {
    for place in [None, Some("move"), Some("keep")] {
        let lab = Lab::linux();
        lab.tailscale(&["--vault-place", "move"]).ok();
        write(&lab.copy(), "the broker saved this");
        lab.set(|script| script.started = ("failed", "failed"));
        lab.undo().refused("did not keep running");
        assert_eq!(
            (read(&lab.vault), &lab.record()["given_back"]),
            ("the broker saved this".to_owned(), &json!(true))
        );
        write(&lab.vault, "you changed it after the undo");
        lab.set(|script| script.started = ("active", "running"));
        match place {
            None => drop(lab.undo().ok()),
            Some(place) => {
                let outcome = lab.run(&["--vault-place", place]).ok();
                assert!(
                    !outcome.has("changes", "back as it was") && outcome.has("next", "Reset broker trust")
                );
                let record = lab.record();
                assert!(record.get("given_back").is_none() && record["moved"] == (place == "move"));
                if place == "move" {
                    assert_eq!(read(&lab.copy()), "you changed it after the undo");
                }
            }
        }
        assert_eq!((read(&lab.vault), lab.aside().len()), ("you changed it after the undo".to_owned(), 1));
    }
}

#[test]
fn a_first_run_with_another_vault_does_not_take_the_saved_key_file() {
    let lab = Lab::linux();
    let key = lab.home.join("vault.key");
    write(&key, "synthetic key file");
    lab.save_answers(&json!({"vault": lab.vault, "keyfile": key}));
    let other = show(&lab.sync.join("other.kdbx"));
    lab.run(&[&TAILSCALE[..], &["--vault", &other]].concat()).ok();
    assert_eq!(lab.record()["keyfile"], json!(null));
    std::fs::remove_file(lab.record_path()).unwrap();
    lab.tailscale(&[]).ok();
    assert_eq!(lab.record()["keyfile"], json!(key));
    lab.run(&["--no-keyfile"]).ok();
    assert_eq!(lab.record()["keyfile"], json!(null));
}

#[test]
fn the_python_option_has_no_effect_but_the_record_keeps_it() {
    let lab = Lab::linux();
    lab.tailscale(&["--python", "/no/such//python"]).ok();
    lab.run(&[]).ok();
    assert_eq!(lab.record()["python"], "/no/such/python");
}

#[test]
fn an_unsafe_or_foreign_record_is_refused() {
    let lab = Lab::linux();
    lab.tailscale(&[]).ok();
    let path = lab.record_path();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
    lab.undo().refused("must be a regular file of root, writable by root only");
    for text in ["{}", "[]", "x", r#"{"version": 2}"#] {
        write(&path, text);
        lab.undo().refused("is not a record of this version of akdbx isolate");
    }
    write(&path, r#"{"version": 1}"#);
    lab.run(&[]).refused("is not a record of this version of akdbx isolate");
}

#[test]
fn the_folders_of_root_are_readable_by_everyone() {
    let lab = Lab::linux();
    lab.tailscale(&[]).ok();
    for path in [&lab.paths.etc, &lab.paths.install, &lab.paths.install.join("alice"), &lab.venv()] {
        assert_eq!(mode(path), 0o755, "{path:?}");
    }
}
