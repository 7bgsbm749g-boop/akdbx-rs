//! The command on a scripted Windows computer in memory: no account, service, task or file of this computer changes.

mod moves;
#[cfg(windows)]
mod real;
mod routes;
mod runs;
mod undo;

use super::host::{Access, Item, Known, LocalAccount, NewService, Opened, Service, State, rights};
use super::*;
use crate::cli::commands;
use crate::cli::isolate::wheel::{PROGRAMS, Platform, platform_tag};
use crate::cli::process::Finished;
use crate::windows::names::fold_name;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

const USER_SID: &str = "S-1-5-21-1-2-3-1001";
const ACCOUNT_SID: &str = "S-1-5-21-1-2-3-1002";
const OTHER_SID: &str = "S-1-5-21-1-2-3-1003";
const ACCOUNT: &str = "akdbx-alice";
const ORIGIN: &str = "https://abcdefghijkl.relay.test:8443";
const RELAY: &str = "https://relay.example.test";
const PROFILE: &str = r"C:\Users\alice";
const VAULT: &str = r"C:\Users\alice\Sync\vault.kdbx";
const SETUP_ANSWERS: &str = r"C:\Users\alice\AppData\Local\akdbx\setup.json";
const INSTALL: &str = r"C:\Program Files\akdbx\akdbx-alice";
const SETUP_TASK: &str = "akdbx-setup: akdbx broker at logon (starts locked; unlock on its private page).";
/// The access list of a new file: that of the folder above it.
const INHERITED: &str = "O:S-1-5-21-1-2-3-1001D:(A;ID;FA;;;S-1-5-21-1-2-3-1001)";
const PRIVATE_FILE: &str = "O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FA;;;S-1-5-18)";
const PRIVATE_FOLDER: &str =
    "O:S-1-5-21-1-2-3-1001D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;OICI;FA;;;S-1-5-18)";

/// The same key for the names of one file: NTFS keeps the final sigma apart from the other one.
fn key(path: &str) -> String {
    path.split('\u{3c2}').map(fold_name).collect::<Vec<_>>().join("\u{3c2}")
}

fn finished(status: i32, stdout: impl Into<String>, stderr: &str) -> Finished {
    Finished { status, stdout: stdout.into(), stderr: stderr.to_owned() }
}

/// A release wheel for Windows. Each program names its version.
fn wheel_bytes(version: &str) -> Vec<u8> {
    let mut files = vec![(
        format!("akdbx-{version}.dist-info/METADATA"),
        format!("Metadata-Version: 2.1\nName: akdbx\nVersion: {version}\n"),
    )];
    files.extend(PROGRAMS.map(|program| {
        (format!("akdbx-{version}.data/scripts/{program}.exe"), format!("{program} {version}\n"))
    }));
    crate::zip::compressed(files.iter().map(|(name, data)| (name.as_str(), data.as_bytes()))).unwrap()
}

fn wheel_name(version: &str) -> String {
    format!("akdbx-{version}-py3-none-{}.whl", platform_tag(Platform::Windows))
}

/// A file (with data) or a folder.
#[derive(Clone)]
struct Node {
    path: WinPath,
    data: Option<Vec<u8>>,
    owner: String,
    sddl: String,
    /// The explicit entries of accounts: the rights, and whether they go below the folder.
    entries: BTreeMap<String, (u32, bool)>,
    is_link: bool,
}

impl Node {
    fn set(&mut self, sddl: &str) {
        let owner = &sddl[2..sddl.find("D:").unwrap()];
        sddl.clone_into(&mut self.sddl);
        self.owner = if owner == "BA" { "S-1-5-32-544" } else { owner }.to_owned();
    }
}

struct Account {
    sid: String,
    comment: String,
    password: String,
}

struct Registered {
    command: String,
    description: String,
    state: State,
    password: String,
}

#[derive(Debug, Clone, PartialEq)]
struct Logon {
    enabled: bool,
    running: bool,
    user: &'static str,
    description: &'static str,
}

/// The state of the computer and what the command did to it.
struct Script {
    nodes: BTreeMap<String, Node>,
    elevated: bool,
    administrator: bool,
    always_notifies: bool,
    user: &'static str,
    profiles: HashMap<String, WinPath>,
    accounts: BTreeMap<String, Account>,
    services: BTreeMap<String, Registered>,
    /// The state of a service after its start.
    started: State,
    task: Option<Logon>,
    /// The user's own broker stops soon after its start.
    task_stops: bool,
    pipes: Vec<String>,
    relay: Value,
    saved_origin: String,
    /// The answer of the broker account about its files. `None`: it cannot open them.
    location: Option<&'static str>,
    ping: Option<Value>,
    downloads: HashMap<String, Vec<u8>>,
    /// Paths that an ordinary account can change.
    problems: Vec<WinPath>,
    /// Calls that contain this text fail before they do anything.
    fail: Option<String>,
    /// A copy to this path takes its name, then stops before it has its own access list.
    fail_named: Option<WinPath>,
    /// A folder that cannot be removed.
    stuck: Option<WinPath>,
    calls: Vec<String>,
    said: Vec<String>,
    passwords: Vec<String>,
    clock: Duration,
}

impl Script {
    fn node(&self, path: &str) -> Option<&Node> {
        self.nodes.get(&key(path))
    }

    fn put(&mut self, path: &str, data: Option<&[u8]>) {
        let path = WinPath::new(path);
        let node = Node {
            data: data.map(<[u8]>::to_vec),
            owner: USER_SID.to_owned(),
            sddl: INHERITED.to_owned(),
            entries: BTreeMap::new(),
            is_link: false,
            path,
        };
        let place = key(node.path.as_str());
        match self.nodes.get_mut(&place) {
            Some(existing) => existing.data = node.data,
            None => drop(self.nodes.insert(place, node)),
        }
    }

    fn below(&self, folder: &WinPath) -> Vec<String> {
        let prefix = key(folder.as_str()) + "\\";
        self.nodes.keys().filter(|key| key.starts_with(&prefix)).cloned().collect()
    }
}

struct Lab {
    script: RefCell<Script>,
}

struct Outcome {
    code: i32,
    answer: Value,
}

impl Outcome {
    fn lines(&self, key: &str) -> Vec<&str> {
        self.answer[key].as_array().unwrap().iter().filter_map(Value::as_str).collect()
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
    fn refused(self, part: &str) {
        let error = self.answer["error"].as_str().unwrap_or_default();
        assert!(self.code == 2 && error.contains(part), "{part}: {}", self.answer);
    }

    /// The failure that [`Script::fail`] makes: one of the system, not a refusal.
    #[track_caller]
    fn failed(self) {
        let error = self.answer["error"].as_str().unwrap_or_default();
        assert!(self.code == 1 && error.contains("OSError: the computer stopped"), "{}", self.answer);
    }
}

fn missing(path: &WinPath) -> Fault {
    Fault::other(Fault::MISSING, format!("{path} does not exist"))
}

impl Lab {
    /// A desktop user with a vault, its akdbx files and a running broker of the user's own.
    fn new() -> Lab {
        let script = Script {
            nodes: BTreeMap::new(),
            elevated: true,
            administrator: false,
            always_notifies: false,
            user: r"PC\alice",
            profiles: [(USER_SID.to_owned(), WinPath::new(PROFILE))].into(),
            accounts: BTreeMap::new(),
            services: BTreeMap::new(),
            started: State::Running,
            task: Some(Logon { enabled: true, running: true, user: r"PC\alice", description: SETUP_TASK }),
            task_stops: false,
            pipes: vec![format!("akdbx-{USER_SID}-1")],
            relay: json!({"ok": true, "enabled": true, "changed": true, "origin": ORIGIN}),
            saved_origin: ORIGIN.to_owned(),
            location: Some(""),
            ping: None,
            downloads: HashMap::new(),
            problems: Vec::new(),
            fail: None,
            fail_named: None,
            stuck: None,
            calls: Vec::new(),
            said: Vec::new(),
            passwords: Vec::new(),
            clock: Duration::ZERO,
        };
        let lab = Lab { script: script.into() };
        lab.folder(r"C:\Program Files");
        lab.file(VAULT, "kdbx");
        lab.file(&sync(".vault.kdbx.akdbx.lock"), "");
        lab.file(&sync(r".vault.kdbx.akdbx-backups\one.kdbx"), "old");
        lab.file(&sync("notes.txt"), "");
        lab.file(&wheel_path(crate::VERSION), wheel_bytes(crate::VERSION));
        lab
    }

    fn set<T>(&self, change: impl FnOnce(&mut Script) -> T) -> T {
        change(&mut self.script.borrow_mut())
    }

    fn folder(&self, path: &str) {
        let path = WinPath::new(path);
        self.set(|script| {
            for folder in path.folders_above().iter().chain([&path]) {
                if script.node(folder.as_str()).is_none() {
                    script.put(folder.as_str(), None);
                }
            }
        });
    }

    /// Write a file, in folders that are made when they are missing.
    fn file(&self, path: &str, data: impl AsRef<[u8]>) {
        self.folder(WinPath::new(path).parent().as_str());
        self.set(|script| script.put(path, Some(data.as_ref())));
    }

    fn remove(&self, path: &str) {
        let path = WinPath::new(path);
        self.set(|script| {
            for key in script.below(&path) {
                script.nodes.remove(&key);
            }
            script.nodes.remove(&key(path.as_str())).expect("something to remove");
        });
    }

    fn exists(&self, path: &str) -> bool {
        self.script.borrow().node(path).is_some()
    }

    #[track_caller]
    fn node(&self, path: &str) -> Node {
        self.script.borrow().node(path).cloned().unwrap_or_else(|| panic!("no {path}"))
    }

    #[track_caller]
    fn read(&self, path: &str) -> String {
        String::from_utf8(self.node(path).data.expect("a file")).unwrap()
    }

    fn names_in(&self, folder: &str) -> Vec<String> {
        self.names(&WinPath::new(folder)).unwrap()
    }

    fn change_node(&self, path: &str, change: impl FnOnce(&mut Node)) {
        self.set(|script| change(script.nodes.get_mut(&key(path)).unwrap()));
    }

    fn own(&self, path: &str, owner: &str) {
        self.change_node(path, |node| owner.clone_into(&mut node.owner));
    }

    /// The explicit entry of the broker account.
    fn entry(&self, path: &str) -> Option<(u32, bool)> {
        self.node(path).entries.get(ACCOUNT_SID).copied()
    }

    /// Every path with an explicit entry of the broker account.
    fn entries(&self) -> Vec<String> {
        let script = self.script.borrow();
        let nodes = script.nodes.values().filter(|node| node.entries.contains_key(ACCOUNT_SID));
        nodes.map(|node| node.path.to_string()).collect()
    }

    fn record_path() -> String {
        format!(r"C:\Program Files\akdbx\isolated\{USER_SID}.json")
    }

    fn trust_path() -> String {
        format!(r"C:\Program Files\akdbx\trust\client-{USER_SID}.json")
    }

    #[track_caller]
    fn record(&self) -> Value {
        serde_json::from_str(&self.read(&Lab::record_path())).unwrap()
    }

    #[track_caller]
    fn trust(&self) -> Value {
        serde_json::from_str(&self.read(&Lab::trust_path())).unwrap()
    }

    fn command(&self) -> String {
        self.script.borrow().services[ACCOUNT].command.clone()
    }

    fn task(&self) -> Logon {
        self.script.borrow().task.clone().unwrap()
    }

    /// The calls whose text starts with one of these words.
    fn calls(&self, words: &[&str]) -> Vec<String> {
        let script = self.script.borrow();
        let calls = script.calls.iter().filter(|call| words.iter().any(|word| call.starts_with(word)));
        calls.cloned().collect()
    }

    #[track_caller]
    fn place(&self, call: &str) -> usize {
        let script = self.script.borrow();
        let place = script.calls.iter().position(|found| found.starts_with(call));
        place.unwrap_or_else(|| panic!("no {call}: {:?}", script.calls))
    }

    fn change_relay(&self, values: Value) {
        self.set(|script| {
            for (key, value) in values.as_object().unwrap() {
                script.relay[key.as_str()] = value.clone();
            }
        });
    }

    /// Run the command with these words only. The password of the account must appear nowhere.
    #[track_caller]
    fn run(&self, words: &[&str]) -> Outcome {
        let words: Vec<_> =
            ["isolate"].iter().chain(words).chain(["--json"].iter()).map(Into::into).collect();
        let args = commands::parser().parse(words.clone()).unwrap_or_else(|_| panic!("{words:?}"));
        self.set(|script| {
            script.calls.clear();
            script.said.clear();
        });
        let fetch = |url: &str, _: usize| {
            let script = self.script.borrow();
            Ok(script.downloads.get(url).unwrap_or_else(|| panic!("a download of {url}")).clone())
        };
        let say = |line: &str| self.set(|script| script.said.push(line.to_owned()));
        let code = run_with(&args, Computer { host: self, fetch: &fetch, say: &say });
        let script = self.script.borrow();
        let written = script.nodes.values().filter_map(|node| node.data.as_deref());
        let mut texts: Vec<_> = written.map(String::from_utf8_lossy).collect();
        texts.extend(script.said.iter().chain(&script.calls).map(Into::into));
        for password in &script.passwords {
            assert!(password.len() > 40 && !texts.iter().any(|text| text.contains(password)));
        }
        let answer = script.said.last().expect("an answer");
        Outcome { code, answer: serde_json::from_str(answer).unwrap() }
    }

    /// Run with the vault and the wheel, as a first run does.
    #[track_caller]
    fn first(&self, words: &[&str]) -> Outcome {
        let wheel = wheel_path(crate::VERSION);
        self.run(&[&["--vault", VAULT, "--wheel", &wheel], words].concat())
    }

    /// Run again: the relay of the account is enabled already.
    #[track_caller]
    fn again(&self, words: &[&str]) -> Outcome {
        self.change_relay(json!({"changed": false}));
        self.run(words)
    }

    #[track_caller]
    fn undo(&self) -> Outcome {
        self.run(&["--undo"])
    }

    // ----- the parts of the host

    /// Note a call, which can fail.
    fn call(&self, text: String) -> Result<()> {
        let failed = self.check(&text);
        self.set(|script| script.calls.push(text));
        failed
    }

    fn check(&self, text: &str) -> Result<()> {
        match &self.script.borrow().fail {
            Some(part) if text.contains(part.as_str()) => {
                Err(Fault::other("OSError", "the computer stopped"))
            }
            _ => Ok(()),
        }
    }

    fn is_link_free(&self, path: &WinPath) -> bool {
        let script = self.script.borrow();
        let mut places = path.folders_above();
        places.push(path.clone());
        !places.iter().any(|place| script.node(place.as_str()).is_some_and(|node| node.is_link))
    }

    fn sid_of(&self, name: &str) -> String {
        self.script.borrow().accounts[name].sid.clone()
    }

    /// The installed program as the broker account runs it.
    fn program(&self, account: &str, words: &[&str]) -> Finished {
        let script = self.script.borrow();
        match words {
            ["--socket", pipe, "relay", "enable", ..] => {
                assert_eq!(*pipe, format!(r"\\.\pipe\{account}"));
                let status = i32::from(script.relay["ok"] != true);
                finished(status, script.relay.to_string(), "")
            }
            ["isolated-account", "relay-origin"] => finished(0, format!("{}\n", script.saved_origin), ""),
            ["isolated-account", "location", _, USER_SID, ..] => match script.location {
                Some(text) => finished(0, format!("{text}\n"), ""),
                None => finished(1, "", "first line\nPermissionError: no access\n"),
            },
            _ => panic!("{words:?}"),
        }
    }
}

fn sync(name: &str) -> String {
    format!(r"C:\Users\alice\Sync\{name}")
}

fn wheel_path(version: &str) -> String {
    format!(r"C:\Users\alice\Downloads\{}", wheel_name(version))
}

/// An open file or folder.
struct OpenNode<'a> {
    lab: &'a Lab,
    path: WinPath,
    access: Access,
}

impl OpenNode<'_> {
    fn node(&self) -> Node {
        self.lab.node(self.path.as_str())
    }

    fn change(&self, call: String, change: impl FnOnce(&mut Node)) -> Result<()> {
        assert_eq!(self.access, Access::Change, "{call}");
        self.lab.call(call)?;
        self.lab.change_node(self.path.as_str(), change);
        Ok(())
    }
}

impl Item for OpenNode<'_> {
    fn is_folder(&self) -> Result<bool> {
        Ok(self.node().data.is_none())
    }

    fn read(&self, limit: usize) -> Result<Vec<u8>> {
        assert_eq!(self.access, Access::Read);
        self.lab.check(&format!("read {}", self.path))?;
        let data = self.node().data.unwrap();
        if data.len() > limit { Err(Fault::other("ValueError", "the file is too large")) } else { Ok(data) }
    }

    fn owner(&self) -> Result<String> {
        Ok(self.node().owner)
    }

    fn security(&self) -> Result<String> {
        Ok(self.node().sddl)
    }

    fn set_security(&self, sddl: &str) -> Result<()> {
        self.change(format!("set_security {}", self.path), |node| {
            node.set(sddl);
            node.entries.clear();
        })
    }

    fn grant(&self, sid: &str, rights: u32, below: bool) -> Result<()> {
        // The record names each entry before it changes; undo finds akdbx's own files by their names.
        if sid == ACCOUNT_SID && !self.path.as_str().contains(".akdbx") {
            let record = self.lab.record();
            let path = self.path.as_str();
            let granted = record["granted"].as_array().unwrap();
            assert!(granted.iter().any(|item| key(item[0].as_str().unwrap()) == key(path)), "{path}");
        }
        self.change(format!("grant {}", self.path), |node| {
            node.entries.insert(sid.to_owned(), (rights, below));
        })
    }

    fn revoke(&self, sid: &str) -> Result<()> {
        self.change(format!("revoke {}", self.path), |node| {
            node.entries.remove(sid);
        })
    }

    fn has_entry(&self, sid: &str, rights: u32, below: bool) -> Result<bool> {
        let entry = self.node().entries.get(sid).copied();
        Ok(entry.is_some_and(|(mask, scope)| mask & rights == rights && scope == below))
    }
}

impl Host for Lab {
    fn is_elevated(&self) -> Result<bool> {
        Ok(self.script.borrow().elevated)
    }

    fn current_user(&self) -> Result<String> {
        Ok(r"PC\admin".to_owned())
    }

    fn console_user(&self) -> Option<String> {
        Some(r"PC\alice".to_owned())
    }

    fn lookup(&self, name: &str) -> Option<Known> {
        let known = |sid: &str, is_user| Some(Known { sid: sid.to_owned(), is_user });
        match name {
            r"PC\alice" => known(USER_SID, true),
            r"PC\staff" => known(OTHER_SID, false),
            _ => known(&self.script.borrow().accounts.get(name)?.sid, true),
        }
    }

    fn user_name(&self, sid: &str) -> Result<String> {
        assert_eq!(sid, USER_SID);
        Ok(self.script.borrow().user.to_owned())
    }

    fn profile(&self, sid: &str) -> Option<WinPath> {
        self.script.borrow().profiles.get(sid).cloned()
    }

    fn is_administrator(&self, _: &str) -> bool {
        self.script.borrow().administrator
    }

    fn uac_always_notifies(&self) -> bool {
        self.script.borrow().always_notifies
    }

    fn program_files(&self) -> Result<WinPath> {
        Ok(WinPath::new(r"C:\Program Files"))
    }

    fn account(&self, name: &str) -> Result<Option<LocalAccount>> {
        let script = self.script.borrow();
        Ok(script.accounts.get(name).map(|account| LocalAccount { comment: account.comment.clone() }))
    }

    fn create_account(&self, name: &str, password: &Zeroizing<String>, comment: &str) -> Result<()> {
        self.call(format!("create_account {name}"))?;
        self.set(|script| {
            script.passwords.push(password.to_string());
            let account = Account {
                sid: ACCOUNT_SID.to_owned(),
                comment: comment.to_owned(),
                password: password.to_string(),
            };
            assert!(script.accounts.insert(name.to_owned(), account).is_none());
        });
        Ok(())
    }

    fn set_password(&self, name: &str, password: &Zeroizing<String>) -> Result<()> {
        self.call(format!("set_password {name}"))?;
        self.set(|script| {
            script.passwords.push(password.to_string());
            script.accounts.get_mut(name).unwrap().password = password.to_string();
        });
        Ok(())
    }

    fn grant_service_logon(&self, sid: &str) -> Result<()> {
        self.call(format!("grant_service_logon {sid}"))
    }

    fn hide_account(&self, name: &str) -> Result<()> {
        self.call(format!("hide_account {name}"))
    }

    fn service(&self, name: &str) -> Result<Option<Service>> {
        let script = self.script.borrow();
        Ok(script.services.get(name).map(|service| Service {
            command: service.command.clone(),
            description: service.description.clone(),
            state: service.state,
        }))
    }

    fn write_service(&self, service: &NewService<'_>) -> Result<()> {
        self.call(format!("write_service {}", service.name))?;
        self.set(|script| {
            let account = &script.accounts[service.account.strip_prefix(r".\").unwrap()];
            assert_eq!(account.password, **service.password);
            assert_eq!(service.display, format!("akdbx broker of {}", script.user));
            let state = script.services.get(service.name).map_or(State::Stopped, |service| service.state);
            let new = Registered {
                command: service.command.to_owned(),
                description: service.description.to_owned(),
                state,
                password: service.password.to_string(),
            };
            script.services.insert(service.name.to_owned(), new);
        });
        Ok(())
    }

    fn set_service_password(&self, name: &str, account: &str, password: &Zeroizing<String>) -> Result<()> {
        assert_eq!(account, format!(r".\{name}"));
        self.call(format!("set_service_password {name}"))?;
        self.set(|script| script.services.get_mut(name).unwrap().password = password.to_string());
        Ok(())
    }

    fn service_state(&self, name: &str) -> Result<State> {
        Ok(self.script.borrow().services[name].state)
    }

    fn start_service(&self, name: &str) -> Result<()> {
        self.call(format!("start_service {name}"))?;
        self.set(|script| {
            let service = script.services.get_mut(name).unwrap();
            assert_eq!(service.password, script.accounts[name].password);
            service.state = script.started;
        });
        Ok(())
    }

    fn stop_service(&self, name: &str) -> Result<()> {
        self.call(format!("stop_service {name}"))?;
        self.set(|script| script.services.get_mut(name).unwrap().state = State::Stopped);
        Ok(())
    }

    fn delete_service(&self, name: &str) -> Result<()> {
        self.call(format!("delete_service {name}"))?;
        self.set(|script| script.services.remove(name).unwrap());
        Ok(())
    }

    fn task(&self, name: &str) -> Result<Option<host::Task>> {
        assert_eq!(name, "akdbx-broker");
        let task = self.script.borrow().task.clone();
        Ok(task.map(|task| host::Task {
            enabled: task.enabled,
            running: task.running,
            user: task.user.to_owned(),
            description: task.description.to_owned(),
        }))
    }

    fn stop_task(&self, _: &str) -> Result<()> {
        self.call("stop_task".to_owned())?;
        self.set(|script| {
            script.task.as_mut().unwrap().running = false;
            script.pipes.retain(|name| !name.contains(USER_SID));
        });
        Ok(())
    }

    fn enable_task(&self, _: &str, enabled: bool) -> Result<()> {
        self.call(format!("enable_task {enabled}"))?;
        self.set(|script| script.task.as_mut().unwrap().enabled = enabled);
        Ok(())
    }

    fn run_task(&self, _: &str) -> Result<()> {
        self.call("run_task".to_owned())?;
        self.set(|script| script.task.as_mut().unwrap().running = !script.task_stops);
        Ok(())
    }

    fn pipes(&self) -> Vec<String> {
        self.script.borrow().pipes.clone()
    }

    fn run(&self, argv: &[String], _: u64) -> Result<Finished> {
        self.call(format!("run {}", argv.join(" ")))?;
        let [program, option] = argv else { panic!("{argv:?}") };
        assert_eq!(option, "--version");
        Ok(finished(0, self.read(program).strip_prefix("akdbx ").unwrap(), ""))
    }

    fn run_as(
        &self,
        account: &str,
        password: &Zeroizing<String>,
        argv: &[String],
        _: u64,
    ) -> Result<Finished> {
        let words: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
        self.call(format!("run_as {}", words.join(" ")))?;
        assert_eq!(self.script.borrow().accounts[account].password, **password);
        assert_eq!(argv[0], format!(r"C:\Program Files\akdbx\{account}\lib\akdbx.exe"));
        assert!(self.exists(&argv[0]));
        // Windows makes the profile of an account at its first command.
        let sid = self.sid_of(account);
        if self.profile(&sid).is_none() {
            let profile = format!(r"C:\Users\{account}");
            self.folder(&profile);
            self.set(|script| script.profiles.insert(sid, WinPath::new(&profile)));
        }
        Ok(self.program(account, &words))
    }

    fn ping(&self, user: &str, _: &str, broker: &str) -> Result<Option<Value>> {
        assert_eq!((user, broker), (USER_SID, ACCOUNT_SID));
        Ok(self.script.borrow().ping.clone())
    }

    fn sleep(&self, time: Duration) {
        self.set(|script| script.clock += time);
    }

    fn clock(&self) -> Duration {
        self.script.borrow().clock
    }

    fn absolute(&self, path: &str) -> Result<WinPath> {
        let given = WinPath::normal(path);
        Ok(if given.is_absolute() { given } else { WinPath::normal(&format!(r"C:\Users\alice\{path}")) })
    }

    fn exists(&self, path: &WinPath) -> bool {
        Lab::exists(self, path.as_str())
    }

    fn read_file(&self, path: &WinPath, limit: usize) -> Result<Option<Vec<u8>>> {
        let data = self.script.borrow().node(path.as_str()).and_then(|node| node.data.clone());
        Ok(data.map(|mut data| {
            data.truncate(limit + 1);
            data
        }))
    }

    fn read_private(&self, path: &WinPath, limit: usize) -> Result<Vec<u8>> {
        let data = self.script.borrow().node(path.as_str()).and_then(|node| node.data.clone());
        let data = data.ok_or_else(|| missing(path))?;
        if data.len() > limit {
            return Err(Fault::other("ValueError", format!("{path} is too large")));
        }
        Ok(data)
    }

    fn read_machine(&self, path: &WinPath) -> Result<Vec<u8>> {
        if self.script.borrow().problems.contains(path) {
            return Err(host::denied(format!("{path} can be changed by another account")));
        }
        self.read_private(path, STATE_LIMIT)
    }

    fn write_machine(&self, path: &WinPath, data: &[u8]) -> Result<()> {
        self.check(&format!("write_machine {path}"))?;
        self.file(path.as_str(), data);
        Ok(())
    }

    fn remove_file(&self, path: &WinPath) -> Result<()> {
        self.call(format!("remove_file {path}"))?;
        self.remove(path.as_str());
        Ok(())
    }

    fn create_folders(&self, path: &WinPath) -> Result<()> {
        self.call(format!("create_folders {path}"))?;
        self.folder(path.as_str());
        Ok(())
    }

    fn create_file(&self, path: &WinPath, data: &[u8]) -> Result<()> {
        self.call(format!("create_file {path}"))?;
        assert!(!Lab::exists(self, path.as_str()) && Lab::exists(self, path.parent().as_str()));
        self.file(path.as_str(), data);
        Ok(())
    }

    fn remove_tree(&self, path: &WinPath) {
        let is_stuck = self.script.borrow().stuck.as_ref() == Some(path);
        if !is_stuck && Lab::exists(self, path.as_str()) {
            self.remove(path.as_str());
        }
    }

    fn rename(&self, path: &WinPath, new: &WinPath) -> Result<()> {
        self.call(format!("rename {path} to {new}"))?;
        assert!(!Lab::exists(self, new.as_str()));
        self.set(|script| {
            let mut places = script.below(path);
            places.push(key(path.as_str()));
            for place in places {
                let mut node = script.nodes.remove(&place).unwrap();
                let rest = node.path.as_str()[path.as_str().len()..].to_owned();
                node.path = WinPath::new(&format!("{new}{rest}"));
                script.nodes.insert(key(node.path.as_str()), node);
            }
        });
        Ok(())
    }

    fn make_folder(&self, path: &WinPath, sddl: &str) -> Result<()> {
        self.call(format!("make_folder {path}"))?;
        assert!(!Lab::exists(self, path.as_str()) && Lab::exists(self, path.parent().as_str()), "{path}");
        self.folder(path.as_str());
        self.change_node(path.as_str(), |node| node.set(sddl));
        Ok(())
    }

    fn copy_file(&self, source: &WinPath, target: &WinPath, sddl: &str) -> Result<()> {
        self.call(format!("copy_file {source} to {target}"))?;
        assert!(self.is_link_free(source));
        let data = self.node(source.as_str()).data.unwrap();
        self.file(target.as_str(), data);
        let is_stopped = self.script.borrow().fail_named.as_ref() == Some(target);
        self.change_node(target.as_str(), |node| {
            node.set(sddl);
            node.entries.clear();
            if is_stopped {
                node.sddl += "(A;;FA;;;BA)";
            }
        });
        if is_stopped { Err(Fault::other("OSError", "the computer stopped")) } else { Ok(()) }
    }

    fn digest(&self, path: &WinPath) -> Result<[u8; 32]> {
        use sha2::Digest;
        Ok(sha2::Sha256::digest(self.node(path.as_str()).data.unwrap()).into())
    }

    fn write_account_file(&self, path: &WinPath, data: &[u8], sid: &str) -> Result<()> {
        self.call(format!("write_account_file {path} {sid}"))?;
        self.file(path.as_str(), data);
        self.change_node(path.as_str(), |node| {
            node.set(&format!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sid})"));
        });
        Ok(())
    }

    fn machine_problem(&self, path: &WinPath) -> Result<Option<String>> {
        let script = self.script.borrow();
        let is_open = script.problems.contains(path);
        Ok(is_open.then(|| format!("{path} can be changed by an account other than the system")))
    }

    fn exact(&self, path: &WinPath, access: Access) -> Result<Opened<'_>> {
        if !Lab::exists(self, path.as_str()) || !self.is_link_free(path) {
            return Ok(None);
        }
        Ok(Some(Box::new(OpenNode { lab: self, path: path.clone(), access })))
    }

    fn same_file(&self, first: &WinPath, second: &WinPath) -> bool {
        let is_file = |path: &WinPath| Lab::exists(self, path.as_str()) && self.is_link_free(path);
        is_file(first) && is_file(second) && key(first.as_str()) == key(second.as_str())
    }

    fn names(&self, folder: &WinPath) -> Result<Vec<String>> {
        self.check(&format!("names {folder}"))?;
        let script = self.script.borrow();
        if script.node(folder.as_str()).is_none() {
            return Err(missing(folder));
        }
        let place = key(folder.as_str());
        let nodes = script.nodes.values().filter(|node| key(node.path.parent().as_str()) == place);
        Ok(nodes
            .filter(|node| !node.path.name().is_empty())
            .map(|node| node.path.name().to_owned())
            .collect())
    }
}
