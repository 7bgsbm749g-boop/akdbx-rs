//! macOS, with scripted `launchctl`, `dscl` and `ps` and access lists in memory. JSON stands for property lists.

use super::super::system::acl;
use super::*;
use std::collections::BTreeSet;

const COMMENT: &str =
    "akdbx-isolate: written by sudo akdbx isolate. Run it again to change it, or with --undo to remove it.";
const ACCOUNT: u32 = 499;

type FileId = (u64, u64);

/// The scripted launchd, account directory and access lists.
#[derive(Default)]
pub struct Launchd {
    pub version: u32,
    loaded: BTreeSet<String>,
    /// Loaded jobs that do not run.
    stopped: BTreeSet<String>,
    /// Jobs that exit right after their start.
    exits: BTreeSet<String>,
    disabled: BTreeSet<String>,
    /// The user has a login session.
    session: bool,
    users: BTreeMap<String, u32>,
    groups: BTreeMap<String, u32>,
    created: BTreeMap<String, BTreeMap<String, String>>,
    processes: Vec<String>,
    entries: HashMap<FileId, Vec<Entry>>,
    /// The entries of this file cannot be removed.
    locked: Option<FileId>,
    /// The entries of this file cannot be read.
    unreadable: Option<FileId>,
}

fn id(path: &Path) -> FileId {
    let info = path.symlink_metadata().unwrap();
    (info.dev(), info.ino())
}

fn id_of(fd: BorrowedFd<'_>) -> FileId {
    let info = rustix::fs::fstat(fd).unwrap();
    (info.st_dev, info.st_ino)
}

fn allow(uid: u32, permissions: u32, flags: u32) -> Entry {
    Entry { kind: acl::ALLOW, uid: Some(uid), permissions, flags }
}

impl Launchd {
    pub fn group(&self, name: &str) -> Option<u32> {
        self.groups.get(name).copied()
    }

    /// The account and its group, when they are complete.
    pub fn account(&self) -> Option<(u32, u32)> {
        let user = self.created.get("/Users/_akdbx-alice")?;
        let number = |key: &str| user.get(key)?.parse().ok();
        user.get("NFSHomeDirectory")?;
        Some((number("UniqueID")?, number("PrimaryGroupID")?))
    }

    pub fn entries(&self, fd: BorrowedFd<'_>) -> io::Result<Vec<Entry>> {
        let id = id_of(fd);
        if self.unreadable == Some(id) {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(self.entries.get(&id).cloned().unwrap_or_default())
    }

    pub fn add(&mut self, fd: BorrowedFd<'_>, uid: u32, permissions: u32, flags: u32) -> io::Result<bool> {
        let entries = self.entries.entry(id_of(fd)).or_default();
        let entry = allow(uid, permissions, flags);
        let is_new = !entries.contains(&entry);
        entries.extend(is_new.then_some(entry));
        Ok(is_new)
    }

    pub fn remove(&mut self, fd: BorrowedFd<'_>, uid: u32, permissions: u32, flags: u32) -> io::Result<bool> {
        if self.locked == Some(id_of(fd)) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        let entries = self.entries.entry(id_of(fd)).or_default();
        let before = entries.len();
        entries.retain(|entry| *entry != allow(uid, permissions, flags));
        Ok(entries.len() < before)
    }

    pub fn state(&self, fd: BorrowedFd<'_>) -> io::Result<Option<String>> {
        let entries = self.entries(fd)?;
        let fields =
            entries.iter().map(|entry| json!([entry.kind, entry.uid, entry.permissions, entry.flags]));
        Ok((!entries.is_empty()).then(|| Value::Array(fields.collect()).to_string()))
    }

    pub fn put_state(&mut self, fd: BorrowedFd<'_>, state: Option<&str>) -> io::Result<()> {
        let fields: Vec<(i32, Option<u32>, u32, u32)> =
            state.map(|state| serde_json::from_str(state).unwrap()).unwrap_or_default();
        let entry = |(kind, uid, permissions, flags)| Entry { kind, uid, permissions, flags };
        self.entries.insert(id_of(fd), fields.into_iter().map(entry).collect());
        Ok(())
    }

    fn start(&mut self, job: &str) {
        if self.exits.contains(job) {
            self.stopped.insert(job.to_owned());
        } else {
            self.stopped.remove(job);
        }
    }
}

fn agent() -> String {
    format!("gui/{}/org.akdbx.broker", own_uid())
}

fn watch() -> String {
    format!("gui/{}/org.akdbx.lock-watch", own_uid())
}

const DAEMON: &str = "system/org.akdbx.alice";

impl Lab {
    pub(super) fn launchd(&self, script: &mut Script, words: &[&str]) -> Finished {
        let gui = format!("gui/{}", own_uid());
        let launchd = &mut script.macos;
        let done = |code: i32| finished(code, "", if code == 0 { "" } else { "synthetic launchd error" });
        let socket = || {
            let socket = self.paths.homes.join("alice/run/s");
            std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
            std::fs::write(socket, "").unwrap();
        };
        match words {
            ["/usr/bin/launchctl", "print", target] if *target == gui => {
                done(if launchd.session { 0 } else { 113 })
            }
            ["/usr/bin/launchctl", "print", target] if !launchd.loaded.contains(*target) => done(113),
            ["/usr/bin/launchctl", "print", target] if launchd.stopped.contains(*target) => {
                finished(0, format!("{target} = {{\n\tstate = not running\n}}\n"), "")
            }
            ["/usr/bin/launchctl", "print", target] => {
                finished(0, format!("{target} = {{\n\tstate = running\n\tpid = 4242\n}}\n"), "")
            }
            ["/usr/bin/launchctl", "print-disabled" | "disable", _] if !launchd.session => done(113),
            ["/usr/bin/launchctl", "print-disabled", _] => {
                let line = |job: &String| format!("\t\"{}\" => disabled\n", job.rsplit('/').next().unwrap());
                let lines: String = launchd.disabled.iter().map(line).collect();
                finished(0, format!("disabled services = {{\n{lines}}}\n"), "")
            }
            ["/usr/bin/launchctl", "bootout", target] => {
                done(if launchd.loaded.remove(*target) { 0 } else { 3 })
            }
            ["/usr/bin/launchctl", "disable", target] => {
                launchd.disabled.insert((*target).to_owned());
                done(0)
            }
            ["/usr/bin/launchctl", "enable", target] => {
                launchd.disabled.remove(*target);
                done(0)
            }
            ["/usr/bin/launchctl", "bootstrap", domain, path] => {
                let plist: Value = serde_json::from_str(&read(path.as_ref())).unwrap();
                let job = format!("{domain}/{}", plist["Label"].as_str().unwrap());
                if !launchd.loaded.insert(job.clone()) {
                    return done(5);
                }
                launchd.start(&job);
                if job == DAEMON {
                    socket();
                }
                done(0)
            }
            ["/usr/bin/launchctl", "kickstart", target] => {
                launchd.start(target);
                done(0)
            }
            ["/usr/bin/dscl", ".", "-list", folder, _] => {
                let table = if *folder == "/Users" { &launchd.users } else { &launchd.groups };
                finished(0, table.iter().map(|(name, id)| format!("{name}   {id}\n")).collect::<String>(), "")
            }
            ["/usr/bin/dscl", ".", "-create", record, key, value] => {
                let fields = launchd.created.entry((*record).to_owned()).or_default();
                fields.insert((*key).to_owned(), (*value).to_owned());
                match (*record, *key) {
                    ("/Users/_akdbx-alice", "UniqueID") => {
                        launchd.users.insert("_akdbx-alice".into(), value.parse().unwrap());
                    }
                    ("/Groups/_akdbx-alice", "PrimaryGroupID") => {
                        launchd.groups.insert("_akdbx-alice".into(), value.parse().unwrap());
                    }
                    _ => {}
                }
                done(0)
            }
            ["/usr/bin/dscacheutil", ..] => done(0),
            ["/usr/bin/ps", ..] => {
                let own = format!("  4242 {} /usr/bin/akdbx serve /Users/alice/vault.kdbx", own_uid());
                let runs = launchd.loaded.contains(&agent()) && !launchd.stopped.contains(&agent());
                let lines = runs.then_some(&own).into_iter().chain(&launchd.processes);
                finished(0, lines.map(|line| format!("{line}\n")).collect::<String>(), "")
            }
            _ => panic!("{words:?}"),
        }
    }

    fn mac() -> Lab {
        let lab = Lab::new(true);
        std::fs::set_permissions(&lab.home, std::fs::Permissions::from_mode(0o755)).unwrap();
        folder(&lab.agents(), 0o755);
        lab.write_agent(&json!({"HOME": lab.home}));
        lab.set(|script| {
            let table =
                |entries: &[(&str, u32)]| entries.iter().map(|(n, id)| ((*n).to_owned(), *id)).collect();
            script.macos = Launchd {
                version: 13,
                loaded: [agent()].into(),
                session: true,
                users: table(&[("root", 0), ("daemon", 1), ("_www", 70), ("nobody", 4_294_967_294)]),
                groups: table(&[("wheel", 0), ("staff", 20)]),
                ..Launchd::default()
            };
        });
        lab
    }

    fn agents(&self) -> PathBuf {
        self.home.join("Library/LaunchAgents")
    }

    fn write_agent(&self, environment: &Value) {
        let plist = json!({"Label": "org.akdbx.broker", "Comment": "Managed by akdbx setup",
                           "EnvironmentVariables": environment});
        write(&self.own_agent(), plist.to_string());
    }

    fn own_agent(&self) -> PathBuf {
        self.agents().join("org.akdbx.broker.plist")
    }

    fn watch(&self) -> PathBuf {
        self.agents().join("org.akdbx.lock-watch.plist")
    }

    fn daemon(&self) -> PathBuf {
        self.paths.units.join("org.akdbx.alice.plist")
    }

    fn base(&self) -> PathBuf {
        self.paths.homes.join("alice")
    }

    fn mac_copy(&self) -> PathBuf {
        self.base().join("home/vault/vault.kdbx")
    }

    fn arguments(&self) -> Vec<String> {
        let plist: Value = serde_json::from_str(&read(&self.daemon())).unwrap();
        serde_json::from_value(plist["ProgramArguments"].clone()).unwrap()
    }

    fn option(&self, name: &str) -> Option<String> {
        let words = self.arguments();
        words.get(words.iter().position(|word| word == name)? + 1).cloned()
    }

    fn launchctl(&self) -> Vec<String> {
        let calls = self.calls();
        calls.iter().filter_map(|call| call.strip_prefix("/usr/bin/launchctl ")).map(str::to_owned).collect()
    }

    fn acl_of(&self, path: &Path) -> Vec<Entry> {
        self.script.borrow().macos.entries.get(&id(path)).cloned().unwrap_or_default()
    }

    fn put_acl(&self, path: &Path, entries: Vec<Entry>) {
        self.set(|script| script.macos.entries.insert(id(path), entries));
    }

    /// Another program puts a new file in place of the vault, with these entries.
    fn replace_vault(&self, entries: Vec<Entry>) {
        // The entries go with the old file.
        self.put_acl(&self.vault, Vec::new());
        let new = self.sync.join("new");
        write(&new, VAULT);
        std::fs::rename(&new, &self.vault).unwrap();
        self.put_acl(&self.vault, entries);
    }

    fn forget_calls(&self) {
        self.set(|script| script.calls.clear());
    }

    fn is_mac_untouched(&self) -> bool {
        !self.paths.etc.exists()
            && !self.paths.units.exists()
            && !self.paths.homes.exists()
            && !self.watch().exists()
            && self.script.borrow().macos.entries.is_empty()
            && self.script.borrow().macos.loaded.contains(&agent())
    }
}

fn restarts(calls: &[String]) -> bool {
    calls.iter().any(|call| call.starts_with("bootout") || call.starts_with("bootstrap"))
}

#[test]
fn a_first_run_makes_the_hidden_account_the_daemon_the_trust_file_and_the_lock_watch() {
    let lab = Lab::mac();
    let outcome = lab.tailscale(&[]).ok();
    let (base, answer) = (lab.base(), &outcome.answer);
    let log = base.join("broker.log");
    assert!(log.is_file() && mode(&log) == 0o600);
    assert_eq!((&answer["unit"], &answer["vault_place"]), (&json!("org.akdbx.alice"), &json!("move")));
    assert_eq!((&answer["account"], &answer["socket"]), (&json!("_akdbx-alice"), &json!(base.join("run/s"))));
    // The highest free number below 500, the same for its group; no shell and no password.
    let created = lab.script.borrow().macos.created.clone();
    let home = show(&base.join("home"));
    let user = [
        ("UniqueID", "499"),
        ("PrimaryGroupID", "499"),
        ("UserShell", "/usr/bin/false"),
        ("NFSHomeDirectory", &home),
        ("RealName", "akdbx broker of alice"),
        ("Password", "*"),
        ("IsHidden", "1"),
    ];
    let user: BTreeMap<_, _> = user.map(|(key, value)| (key.to_owned(), value.to_owned())).into();
    assert_eq!(
        (&created["/Users/_akdbx-alice"], created["/Groups/_akdbx-alice"]["PrimaryGroupID"].as_str()),
        (&user, "499")
    );
    assert_eq!((mode(&base.join("home")), mode(&base)), (0o700, 0o755));
    // The account has its own copy of the vault and its merge records; the user's file is not changed.
    assert_eq!(std::fs::read(lab.mac_copy()).unwrap(), VAULT);
    assert!(lab.mac_copy().with_file_name(".vault.kdbx.akdbx-merge-0123").join("receipt.json").exists());
    assert_eq!(
        (std::fs::read(&lab.vault).unwrap(), &answer["vault"]),
        (VAULT.to_vec(), &json!(lab.mac_copy()))
    );
    let program = lab.venv().join("bin/akdbx");
    let socket = base.join("run/s");
    let daemon: Value = serde_json::from_str(&read(&lab.daemon())).unwrap();
    assert_eq!(
        daemon,
        json!({
            "Label": "org.akdbx.alice", "Comment": COMMENT,
            "UserName": "_akdbx-alice", "GroupName": "_akdbx-alice",
            "ProgramArguments": [
                program, "--socket", socket, "--unlock-origin", "https://node.tailnet.ts.net:9443", "serve",
                lab.mac_copy(), "--client-uid", own_uid().to_string(), "--no-print-unlock-link",
                "--default-fill-route", "extension",
                "--notification-state", base.join("home/unlock-notifications.json"),
            ],
            "WorkingDirectory": "/", "Umask": 0o077,
            "EnvironmentVariables": {"HOME": home, "LANG": "en_US.UTF-8", "PATH": "/usr/bin:/bin"},
            "RunAtLoad": true, "ProcessType": "Standard", "KeepAlive": {"SuccessfulExit": false},
            "ThrottleInterval": 10, "StandardOutPath": log, "StandardErrorPath": log,
        })
    );
    let trust = json!({"version": 1, "broker_uid": ACCOUNT, "socket": socket,
                       "unlock_origin": "https://node.tailnet.ts.net:9443"});
    assert_eq!(lab.trusted(), trust);
    // The user's own broker stops and stays off at login; the daemon starts; then the watch loads.
    let calls = lab.launchctl();
    let place =
        |call: String| calls.iter().position(|found| *found == call).unwrap_or_else(|| panic!("{call}"));
    assert!(place(format!("disable {}", agent())) < place(format!("bootout {}", agent())));
    let daemon = place(format!("bootstrap system {}", lab.daemon().display()));
    assert!(place(format!("enable {DAEMON}")) < daemon);
    assert!(daemon < place(format!("bootstrap gui/{} {}", own_uid(), lab.watch().display())));
    let watch: Value = serde_json::from_str(&read(&lab.watch())).unwrap();
    assert_eq!((&watch["Comment"], &watch["LimitLoadToSessionType"]), (&json!(COMMENT), &json!("Aqua")));
    assert_eq!((&watch["ProgramArguments"], mode(&lab.watch())), (&json!([program, "lock-watch"]), 0o644));
    assert!(outcome.has("next", "run this command again with --cdp-profile DIR"));
    assert!(outcome.has("next", &format!("unix:{}", base.join("run/u").display())));
    let record = lab.record();
    let state = json!({"present": true, "enabled": true, "runtime": false, "active": true, "loaded": true});
    assert_eq!((&record["user_unit"], &record["cdp_profile"]), (&state, &json!(null)));
    assert_eq!(
        [&record["moved"], &record["completed"], &record["watch_reload"]],
        [true, true, false].map(|x| json!(x)).each_ref()
    );
}

#[test]
fn a_cdp_profile_goes_to_the_daemon_and_later_runs_keep_it() {
    let lab = Lab::mac();
    let profile = show(&lab.home.join("chrome-cdp"));
    let outcome = lab.tailscale(&["--cdp-profile", &profile]).ok();
    for option in ["--password-browser-profile", "--card-browser-profile"] {
        assert_eq!(lab.option(option).as_ref(), Some(&profile));
    }
    assert_eq!(lab.option("--default-fill-route").unwrap(), "cdp");
    let next = outcome.lines("next");
    let note = next.iter().find(|line| line.starts_with("Pins use")).unwrap();
    for part in [
        &format!("with the Chrome of {profile}"),
        "akdbx 0.93.0 or newer",
        "Native field pins and Android devices over adb are not available",
    ] {
        assert!(note.contains(part), "{note}");
    }
    // Setup paired the extension: it is the default route now, and the option's profile stays.
    folder(&lab.home.join(".config/akdbx"), 0o700);
    write(&lab.home.join(".config/akdbx/setup.json"), r#"{"cdp_profile": null, "browsers": ["chrome"]}"#);
    lab.run_words(&[]).ok();
    assert_eq!(lab.option("--password-browser-profile"), Some(profile));
    assert_eq!(lab.option("--default-fill-route").unwrap(), "extension");
    let outcome = lab.run_words(&["--no-cdp-profile"]).ok();
    assert_eq!(lab.option("--password-browser-profile"), None);
    assert!(outcome.has("next", "--no-cdp-profile chose no CDP profile"));
    // An older broker cannot take the connection on macOS.
    let old = lab.home.join(format!("akdbx-0.92.0-py3-none-{}.whl", wheel::platform_tag(Platform::Macos)));
    write(&old, wheel_bytes("0.92.0", &wheel::PROGRAMS));
    let words = ["--cdp-profile", "/x", "--wheel", old.to_str().unwrap()];
    for more in [&["--dry-run"][..], &[]] {
        let outcome = lab.run_words(&[&words, more].concat()).ok();
        let line = "The installed broker 0.92.0 takes no Chrome connection";
        assert!(
            outcome
                .lines("next")
                .iter()
                .any(|next| next.starts_with(line) && next.contains("akdbx 0.93.0 or newer"))
        );
    }
    assert_eq!(
        (lab.option("--password-browser-profile"), &lab.record()["applied_routes"]),
        (None, &json!([null, "extension"]))
    );
}

#[test]
fn jobs_that_isolate_did_not_write_are_refused_before_any_change() {
    let lab = Lab::mac();
    let by_hand = json!({"Label": "org.akdbx.lock-watch", "ProgramArguments": ["/x/akdbx", "lock-watch"]});
    write(&lab.watch(), by_hand.to_string());
    lab.tailscale(&[]).refused("was not written by akdbx isolate (a lock watch set up by hand?)");
    assert_eq!(read(&lab.watch()), by_hand.to_string());
    std::fs::remove_file(lab.watch()).unwrap();
    assert!(lab.is_mac_untouched());
    folder(&lab.paths.units, 0o755);
    write(&lab.daemon(), r#"{"Label": "org.akdbx.alice", "Comment": "written by hand"}"#);
    let outcome = lab.tailscale(&[]).refused("was not written by akdbx isolate");
    assert!(outcome.lines("changes").is_empty());
}

#[test]
fn macos_before_13_is_refused() {
    let lab = Lab::mac();
    lab.set(|script| script.macos.version = 12);
    lab.tailscale(&[]).refused("needs macOS 13 or newer");
    assert!(lab.is_mac_untouched());
}

#[test]
fn the_own_broker_must_stay_off_at_login_or_the_run_stops() {
    let lab = Lab::mac();
    lab.set(|script| script.fail = vec!["launchctl disable "]);
    lab.tailscale(&[]).refused("did not keep alice's own broker (org.akdbx.broker) from starting at login");
    assert!(lab.script.borrow().macos.loaded.contains(&agent()) && !lab.daemon().exists());
    lab.set(|script| script.fail.clear());
    lab.undo().ok();
}

#[test]
fn a_stopped_own_broker_is_unloaded_and_undo_does_not_start_it() {
    let lab = Lab::mac();
    lab.set(|script| script.macos.stopped.insert(agent()));
    lab.tailscale(&[]).ok();
    let state = json!({"present": true, "enabled": true, "runtime": false, "active": false, "loaded": true});
    assert_eq!(lab.record()["user_unit"], state);
    assert!(!lab.script.borrow().macos.loaded.contains(&agent()));
    lab.forget_calls();
    lab.undo().ok();
    let calls = lab.launchctl();
    assert!(calls.contains(&format!("enable {}", agent())));
    assert!(!calls.iter().any(|call| call.starts_with("bootstrap gui/")));
}

#[test]
fn a_retried_undo_starts_an_own_broker_that_exited_after_its_start() {
    let lab = Lab::mac();
    lab.tailscale(&[]).ok();
    lab.set(|script| script.macos.exits.insert(agent()));
    lab.undo().refused("did not keep running");
    assert!(lab.record_path().exists());
    lab.set(|script| script.macos.exits.clear());
    lab.forget_calls();
    lab.undo().ok();
    assert!(lab.launchctl().contains(&format!("kickstart {}", agent())));
}

#[test]
fn an_interrupted_lock_watch_update_is_loaded_by_the_next_run() {
    let lab = Lab::mac();
    lab.tailscale(&[]).ok();
    let mut record = lab.record();
    record["watch_reload"] = true.into();
    write(&lab.record_path(), record.to_string());
    lab.forget_calls();
    lab.run_words(&[]).ok();
    let calls = lab.launchctl();
    assert!(calls.contains(&format!("bootout {}", watch())));
    assert!(calls.contains(&format!("bootstrap gui/{} {}", own_uid(), lab.watch().display())));
    assert_eq!(lab.record()["watch_reload"], json!(false));
}

#[test]
fn relay_access_registers_the_broker_account_and_names_its_origin() {
    let lab = Lab::mac();
    let origin = "https://abcdefghijkl.relay.test";
    assert_eq!(lab.relay(&[]).ok().answer["origin"], origin);
    let enable = lab.calls().into_iter().find(|call| call.ends_with("relay enable")).unwrap();
    let home = lab.base().join("home");
    let start = format!("/usr/bin/sudo -n -u _akdbx-alice -- /usr/bin/env -i HOME={} ", home.display());
    assert!(enable.starts_with(&start), "{enable}");
    assert!(lab.arguments().contains(&"--relay".to_owned()) && lab.option("--unlock-origin").is_none());
    assert_eq!(lab.trusted()["unlock_origin"], origin);
    lab.set(|script| script.relay["changed"] = false.into());
    lab.forget_calls();
    let outcome = lab.run_words(&[]).ok();
    assert_eq!((&outcome.answer["access"], &outcome.answer["origin"]), (&json!("relay"), &json!(origin)));
    assert!(!restarts(&lab.launchctl()));
    lab.undo().ok();
    assert!(!lab.trust().exists());
}

#[test]
fn the_account_and_its_group_take_the_highest_number_that_no_account_or_group_has() {
    let lab = Lab::mac();
    lab.set(|script| {
        script.macos.users.extend([("a".to_owned(), 499), ("b".to_owned(), 498)]);
        script.macos.groups.insert("c".to_owned(), 497);
    });
    lab.tailscale(&[]).ok();
    assert_eq!(lab.script.borrow().macos.account(), Some((496, 496)));
    // An earlier run that stopped part way made the group.
    let lab = Lab::mac();
    lab.set(|script| script.macos.groups.insert("_akdbx-alice".to_owned(), 480));
    lab.tailscale(&[]).ok();
    assert_eq!(lab.script.borrow().macos.account(), Some((499, 480)));
    assert!(!lab.script.borrow().macos.created.contains_key("/Groups/_akdbx-alice"));
    let lab = Lab::mac();
    lab.set(|script| script.macos.users.extend((401..500).map(|id| (format!("u{id}"), id))));
    lab.tailscale(&[]).refused("no free ID from 401 to 499");
}

#[test]
fn a_second_run_changes_and_restarts_nothing() {
    let lab = Lab::mac();
    lab.tailscale(&[]).ok();
    lab.forget_calls();
    let outcome = lab.run_words(&[]).ok();
    assert_eq!(outcome.answer["vault"], json!(lab.mac_copy()));
    let changes = outcome.lines("changes");
    let starts = ["write ", "copy ", "create ", "load ", "stop "];
    assert!(
        !changes.iter().any(|change| starts.iter().any(|start| change.starts_with(start))),
        "{changes:?}"
    );
    let calls = lab.launchctl();
    assert!(!restarts(&calls) && calls.contains(&format!("kickstart {DAEMON}")) && !lab.called("-create"));
    // launchd reads a new plist only at a bootstrap, after the old job is gone.
    lab.forget_calls();
    lab.run_words(&["--ssh-agent"]).ok();
    assert!(lab.arguments().contains(&"--ssh-agent".to_owned()));
    let calls = lab.launchctl();
    let out = calls.iter().position(|call| *call == format!("bootout {DAEMON}")).unwrap();
    assert_eq!(calls[out + 1], format!("print {DAEMON}"));
    assert_eq!(calls[out + 2], format!("bootstrap system {}", lab.daemon().display()));
}

#[test]
fn without_a_login_session_the_watch_starts_at_the_next_login() {
    let lab = Lab::mac();
    std::fs::remove_file(lab.own_agent()).unwrap();
    lab.set(|script| (script.macos.session, script.macos.loaded) = Default::default());
    let outcome = lab.tailscale(&[]).ok();
    assert!(lab.watch().exists() && outcome.has("notes", "starts at the next login"));
    assert!(!lab.launchctl().iter().any(|call| call.starts_with("bootstrap gui/")));
}

#[test]
fn without_a_login_session_an_unchecked_own_broker_stops_the_run() {
    let needle = "(no login session); log in as alice and run this again";
    let lab = Lab::mac();
    let log_out = || lab.set(|script| (script.macos.session, script.macos.loaded) = Default::default());
    log_out();
    lab.tailscale(&[]).refused(needle);
    assert!(!lab.record_path().exists() && !lab.paths.homes.exists() && !lab.daemon().exists());
    lab.set(|script| (script.macos.session, script.macos.loaded) = (true, [agent()].into()));
    lab.tailscale(&[]).ok();
    // A completed run turned the login setting off, and the record keeps the state from before it.
    log_out();
    lab.forget_calls();
    lab.run_words(&[]).ok();
    let is_change = |call: &String| call.starts_with("disable ") || call.starts_with("bootout gui/");
    assert!(!lab.launchctl().iter().any(is_change));
    let mut record = lab.record();
    assert_eq!(
        (&record["user_unit"]["enabled"], &record["user_unit"]["active"]),
        (&json!(true), &json!(true))
    );
    // Nothing shows this after a run that did not complete.
    record["completed"] = false.into();
    write(&lab.record_path(), record.to_string());
    lab.forget_calls();
    lab.run_words(&[]).refused(needle);
    assert_eq!(read(&lab.record_path()), record.to_string());
    assert!(lab.launchctl().iter().all(|call| call.starts_with("print")));
    // Nor for a LaunchAgent that the user made after the first run.
    let lab = Lab::mac();
    let own = read(&lab.own_agent());
    std::fs::remove_file(lab.own_agent()).unwrap();
    lab.set(|script| script.macos.loaded.clear());
    lab.tailscale(&[]).ok();
    write(&lab.own_agent(), own);
    lab.set(|script| (script.macos.session, script.macos.loaded) = Default::default());
    let before = read(&lab.record_path());
    lab.run_words(&[]).refused(needle);
    assert_eq!(read(&lab.record_path()), before);
}

#[test]
fn a_dry_run_shows_every_change_and_makes_none() {
    let lab = Lab::mac();
    let outcome = lab.tailscale(&["--dry-run"]).ok();
    for part in [
        "stop alice's own broker",
        "create the hidden account _akdbx-alice",
        "install akdbx",
        "copy ",
        "write the LaunchDaemon",
        "trust file",
        "restart the LaunchDaemon",
        "write the lock watch LaunchAgent",
    ] {
        assert!(outcome.has("changes", part), "{part}");
    }
    assert!(lab.is_mac_untouched());
    let is_question = |call: &String| call.contains("launchctl print") || call.contains("/ps ");
    assert!(lab.calls().iter().all(is_question), "{:?}", lab.calls());
}

#[test]
fn undo_removes_the_watch_and_the_daemon_and_starts_the_users_broker_again() {
    let lab = Lab::mac();
    lab.tailscale(&[]).ok();
    lab.forget_calls();
    let outcome = lab.undo().ok();
    for path in [lab.watch(), lab.daemon(), lab.trust(), lab.record_path()] {
        assert!(!path.exists(), "{path:?}");
    }
    let calls = lab.launchctl();
    let place = |job: &str| calls.iter().position(|call| *call == format!("bootout {job}")).unwrap();
    assert!(place(&watch()) < place(DAEMON));
    {
        let launchd = &lab.script.borrow().macos;
        assert!(launchd.loaded.contains(&agent()) && !launchd.disabled.contains(&agent()));
    }
    assert!(std::fs::read(&lab.vault).unwrap() == VAULT && lab.aside().is_empty());
    let leftovers = outcome.lines("next").pop().unwrap().to_owned();
    assert!(leftovers.contains("sudo dscl . -delete /Users/_akdbx-alice"), "{leftovers}");
    assert!(leftovers.contains(&show(&lab.base())));
    // The broker's saves come back, and a watch that someone else wrote stays.
    lab.tailscale(&[]).ok();
    write(&lab.mac_copy(), "the broker saved this");
    write(&lab.watch(), r#"{"Label": "org.akdbx.lock-watch"}"#);
    lab.forget_calls();
    lab.undo().ok();
    assert_eq!((read(&lab.vault), lab.aside().len()), ("the broker saved this".to_owned(), 1));
    assert!(lab.watch().exists() && !lab.launchctl().contains(&format!("bootout {}", watch())));
}

#[test]
fn keep_leaves_the_vault_in_place_and_undo_removes_each_entry() {
    let lab = Lab::mac();
    let outcome = lab.tailscale(&["--vault-place", "keep"]).ok();
    assert_eq!(outcome.answer["vault"], json!(lab.vault));
    assert!(!lab.mac_copy().exists() && outcome.has("changes", "macOS ACL entries"));
    assert_eq!(lab.option("serve"), Some(show(&lab.vault)));
    // Other accounts can list and search the home folder already.
    assert_eq!(lab.acl_of(&lab.home), []);
    let on_folder =
        [allow(ACCOUNT, acl::FOLDER, 0), allow(ACCOUNT, acl::FILE, acl::FILE_INHERIT | acl::ONLY_INHERIT)];
    assert_eq!(lab.acl_of(&lab.sync), on_folder);
    assert_eq!(lab.acl_of(&lab.vault), [allow(ACCOUNT, acl::FILE, 0)]);
    // A new file of the user in place of the vault has the inherited entry: nothing to add or restart.
    let inherited = allow(ACCOUNT, acl::FILE, acl::INHERITED);
    lab.replace_vault(vec![inherited]);
    lab.forget_calls();
    let outcome = lab.run_words(&[]).ok();
    assert!(!outcome.has("changes", "restart") && !restarts(&lab.launchctl()));
    assert_eq!((lab.acl_of(&lab.sync).len(), lab.acl_of(&lab.vault).len()), (2, 1));
    write(&lab.sync.join("notes.txt"), "synthetic");
    lab.put_acl(&lab.sync.join("notes.txt"), vec![inherited]);
    lab.undo().ok();
    assert!(lab.script.borrow().macos.entries.values().flatten().all(|entry| entry.uid != Some(ACCOUNT)));
    assert_eq!(std::fs::read(&lab.vault).unwrap(), VAULT);
}

#[test]
fn keep_gives_list_and_search_only_where_other_accounts_cannot() {
    let lab = Lab::mac();
    let (shared, private) = (lab.home.join("Shared"), lab.home.join("Shared/Private"));
    folder(&lab.home, 0o700);
    folder(&shared, 0o755);
    folder(&private, 0o700);
    folder(&private.join("Vaults"), 0o700);
    let vault = private.join("Vaults/vault.kdbx");
    write(&vault, VAULT);
    let words = ["--vault-place", "keep", "--vault", vault.to_str().unwrap()];
    lab.run(&[&TAILSCALE[..], &words].concat()).ok();
    let pass = [allow(ACCOUNT, acl::PASS, 0)];
    assert_eq!((lab.acl_of(&lab.home), lab.acl_of(&private)), (pass.to_vec(), pass.to_vec()));
    assert_eq!(lab.acl_of(&shared), []);
    lab.undo().ok();
    assert_eq!((lab.acl_of(&lab.home), lab.acl_of(&private)), (vec![], vec![]));
}

#[test]
fn undo_leaves_an_entry_that_was_there_before() {
    let lab = Lab::mac();
    lab.tailscale(&[]).ok();
    lab.undo().ok();
    let entry = allow(ACCOUNT, acl::FILE, 0);
    lab.put_acl(&lab.vault, vec![entry]);
    lab.tailscale(&["--vault-place", "keep"]).ok();
    // Another program put in a vault without that entry: the next run gives the new file its own.
    lab.replace_vault(Vec::new());
    lab.run_words(&[]).ok();
    assert_eq!(lab.acl_of(&lab.vault), [entry]);
    lab.undo().ok();
    assert_eq!((lab.acl_of(&lab.vault), lab.acl_of(&lab.sync)), (vec![entry], vec![]));
}

#[test]
fn undo_keeps_its_record_until_it_removed_each_inherited_entry() {
    let lab = Lab::mac();
    lab.tailscale(&["--vault-place", "keep"]).ok();
    let made = lab.sync.join("notes.txt");
    write(&made, "synthetic");
    let inherited = allow(ACCOUNT, acl::FILE, acl::INHERITED);
    lab.put_acl(&made, vec![inherited]);
    lab.set(|script| script.macos.locked = Some(id(&made)));
    lab.undo()
        .refused("the broker account keeps its ACL entry on")
        .refused("notes.txt (Operation not permitted)");
    assert!(lab.record_path().exists() && lab.acl_of(&made) == [inherited]);
    // A file whose entries cannot be read is not reported as one that keeps the entry.
    lab.set(|script| (script.macos.locked, script.macos.unreadable) = (None, Some(id(&made))));
    let outcome = lab.undo().refused("could not be checked");
    assert!(!outcome.answer["error"].as_str().unwrap().contains("keeps its ACL entry"));
    assert!(lab.record_path().exists());
    lab.set(|script| script.macos.unreadable = None);
    lab.undo().ok();
    assert!(!lab.record_path().exists() && lab.acl_of(&made).is_empty());
}

#[test]
fn keep_refuses_a_vault_that_the_broker_would_refuse() {
    let lab = Lab::mac();
    let group = Entry { kind: acl::ALLOW, uid: None, permissions: acl::READ, flags: 0 };
    lab.put_acl(&lab.vault, vec![group]);
    let outcome =
        lab.tailscale(&["--vault-place", "keep"]).refused("gives a group or another account access");
    assert!(outcome.lines("changes").is_empty());
    lab.set(|script| script.macos.unreadable = Some(id(&lab.vault)));
    let outcome = lab.tailscale(&["--vault-place", "keep"]).refused("cannot read the ACL of");
    assert!(outcome.lines("changes").is_empty());
}

#[test]
fn keep_refuses_the_home_folder_and_folders_that_privacy_protection_closes() {
    let cases = [
        ("", "directly in your home folder"),
        ("Documents", "privacy protection"),
        ("Desktop", "privacy protection"),
        ("Library/Mobile Documents/com~apple~CloudDocs", "privacy protection"),
    ];
    for (name, needle) in cases {
        let lab = Lab::mac();
        let place = lab.home.join(name);
        folder(&place, 0o755);
        let vault = show(&place.join("vault.kdbx"));
        write(vault.as_ref(), VAULT);
        let words = [&TAILSCALE[..], &["--vault", &vault]].concat();
        lab.run(&[&words[..], &["--vault-place", "keep"]].concat()).refused(needle);
        assert!(lab.is_mac_untouched(), "{name}");
        // A copy can come from any folder.
        assert_eq!(lab.run(&words).ok().answer["vault_place"], "move");
    }
}

#[test]
fn a_bound_snapshot_folder_is_refused_before_any_change() {
    let lab = Lab::mac();
    let snapshots = lab.home.join("snapshots");
    folder(&snapshots, 0o700);
    let locator = json!({"snapshot_directory": snapshots}).to_string();
    write(&lab.sync.join(".vault.kdbx.akdbx-admission.json"), locator);
    lab.tailscale(&[]).refused("bound snapshot folder");
    assert!(lab.is_mac_untouched());
}

#[test]
fn a_broker_outside_the_launch_agent_is_refused_before_any_change() {
    let lab = Lab::mac();
    let uid = own_uid();
    let processes = [
        format!("  5150 {uid} /Users/alice/.venv/bin/python -m akdbx.cli --socket /tmp/s serve v.kdbx"),
        format!("  5151 {} /usr/bin/python3 -m akdbx.cli serve other.kdbx", uid + 1),
        format!("  5152 {uid} /usr/bin/vim serve"),
    ];
    lab.set(|script| script.macos.processes = processes.into());
    lab.tailscale(&[]).refused("outside its LaunchAgent (process 5150)");
    assert!(lab.is_mac_untouched());
}

#[test]
fn the_setup_answers_come_from_the_config_folder_of_the_launch_agent() {
    let lab = Lab::mac();
    let config = lab.home.join("cfg");
    lab.save_answers(
        &json!({"vault": lab.vault, "access": "tailscale", "tailscale_name": "saved.tailnet.ts.net"}),
    );
    lab.write_agent(&json!({"XDG_CONFIG_HOME": config}));
    let outcome = lab.run(&[]).ok();
    assert_eq!(outcome.answer["origin"], "https://saved.tailnet.ts.net:9443");
    assert_eq!(outcome.answer["vault"], json!(lab.mac_copy()));
}
