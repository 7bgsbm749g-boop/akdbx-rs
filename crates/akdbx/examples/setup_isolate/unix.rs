//! Run `setup` and `isolate` on a scripted computer that the process at the other end of the pipes plays.
//!
//! Each line of the input starts one run. During a run every question about the computer (an external program, an
//! account, a download, an access list of macOS) is one line of the output, and the next line of the input answers it.
//! A line with `code` ends the run. Files are real, in folders that the job names; owners never change.

use akdbx::args::Matches;
use akdbx::cli::commands;
use akdbx::cli::isolate::{self, Fault, Rights};
use akdbx::cli::process::{Finished, Limits, RunError};
use akdbx::cli::setup::host::{Capture, HostFiles, HostState, Parts, SavedRelay, ThisComputer};
use akdbx::cli::setup::{self, Broker, Output, Platform, Status};
use akdbx::json::{Value, json};
use akdbx::users::User;
use rustix::fs::fstat;
use std::ffi::{OsStr, OsString};
use std::io::{self, BufRead, Write};
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn read() -> Option<Value> {
    let mut line = String::new();
    let count = io::stdin().lock().read_line(&mut line).expect("a readable input");
    (count > 0).then(|| serde_json::from_str(&line).expect("a JSON line"))
}

pub fn tell(value: &Value) {
    let mut out = io::stdout().lock();
    writeln!(out, "{value}").and_then(|()| out.flush()).expect("a writable output");
}

pub fn ask(name: &str, arguments: Value) -> Value {
    tell(&json!({"ask": name, "arguments": arguments}));
    read().expect("an answer")
}

pub fn text(value: &Value) -> String {
    value.as_str().expect("a text").to_owned()
}

fn number(value: &Value) -> Option<u32> {
    value.as_u64().and_then(|value| value.try_into().ok())
}

/// The answer, or its `error` text.
fn result(answer: Value) -> Result<Value, String> {
    match answer.get("error") {
        Some(error) => Err(text(error)),
        None => Ok(answer["value"].clone()),
    }
}

fn bytes(value: &Value) -> Vec<u8> {
    let items = value.as_array().expect("a list of bytes");
    items.iter().map(|item| item.as_u64().and_then(|item| item.try_into().ok()).expect("a byte")).collect()
}

fn run(argv: &[String], limits: Limits) -> Result<Finished, RunError> {
    let answer = ask("run", json!([argv, limits.timeout.as_secs(), limits.umask]));
    let status = answer["status"].as_i64().and_then(|status| status.try_into().ok()).expect("a status");
    Ok(Finished { status, stdout: text(&answer["stdout"]), stderr: text(&answer["stderr"]) })
}

pub fn parse(job: &Value) -> Matches {
    let words = job["words"].as_array().expect("the words").iter().map(|word| OsString::from(text(word)));
    commands::parser().parse(words).unwrap_or_else(|exit| panic!("{}", exit.error))
}

struct Scripted;

fn id(fd: BorrowedFd<'_>) -> io::Result<[u64; 2]> {
    let info = fstat(fd)?;
    Ok([info.st_dev as u64, info.st_ino])
}

impl Rights for Scripted {
    fn give(&self, _: BorrowedFd<'_>, _: Option<u32>, _: Option<u32>) -> io::Result<()> {
        Ok(())
    }

    fn give_name(&self, _: BorrowedFd<'_>, name: &OsStr, uid: u32, gid: u32) -> io::Result<()> {
        ask("give", json!([name.to_string_lossy(), uid, gid]));
        Ok(())
    }

    fn sync(&self, _: BorrowedFd<'_>) -> io::Result<()> {
        Ok(())
    }

    fn acl_entries(&self, fd: BorrowedFd<'_>) -> io::Result<Vec<isolate::system::Entry>> {
        let entry = |value: &Value| isolate::system::Entry {
            kind: value[0].as_i64().and_then(|kind| kind.try_into().ok()).expect("a kind"),
            uid: number(&value[1]),
            permissions: number(&value[2]).expect("permissions"),
            flags: number(&value[3]).expect("flags"),
        };
        Ok(ask("entries", json!([id(fd)?])).as_array().expect("a list").iter().map(entry).collect())
    }

    fn acl_add(&self, fd: BorrowedFd<'_>, uid: u32, permissions: u32, flags: u32) -> io::Result<bool> {
        Ok(ask("add", json!([id(fd)?, uid, permissions, flags])) == true)
    }

    fn acl_remove(&self, fd: BorrowedFd<'_>, uid: u32, permissions: u32, flags: u32) -> io::Result<bool> {
        Ok(ask("remove", json!([id(fd)?, uid, permissions, flags])) == true)
    }

    fn acl_state(&self, fd: BorrowedFd<'_>) -> io::Result<Option<String>> {
        Ok(ask("state", json!([id(fd)?])).as_str().map(str::to_owned))
    }

    fn put_acl_state(&self, fd: BorrowedFd<'_>, state: Option<&str>) -> io::Result<()> {
        ask("put_state", json!([id(fd)?, state]));
        Ok(())
    }

    fn macos_version(&self) -> Option<u32> {
        Some(15)
    }

    fn write_plist(&self, value: &Value) -> Result<String, String> {
        Ok(text(&ask("write_plist", json!([value]))))
    }

    fn read_plist(&self, data: &[u8]) -> Option<Value> {
        let answer = ask("read_plist", json!([data]));
        answer.get("value").cloned()
    }
}

fn user(name: &str) -> Option<User> {
    let answer = ask("user", json!([name]));
    let part = |name: &str| number(&answer[name]);
    Some(User {
        name: name.to_owned(),
        uid: part("uid")?,
        gid: part("gid")?,
        home: text(&answer["home"]).into(),
        shell: PathBuf::new(),
    })
}

fn run_isolate(job: &Value) -> i32 {
    let macos = job["macos"] == true;
    let fetch = |url: &str, _: usize| {
        let answer = ask("fetch", json!([url]));
        result(answer).map(|data| bytes(&data)).map_err(|text| Fault::Other { name: "URLError", text })
    };
    let system = isolate::System {
        run: &run,
        which: &|name| Some(Path::new("/usr/bin").join(name)),
        sleep: &|_: Duration| {},
        fetch: &fetch,
        user: &user,
        group: &|name| number(&ask("group", json!([name]))),
        rights: &Scripted,
        systemd: &|| number(&job["systemd"]).unwrap_or(0),
        say: &|line| tell(&json!({"out": format!("{line}\n")})),
        macos,
        paths: isolate::Paths::new(text(&job["root"]).as_ref(), macos),
        root_uid: rustix::process::geteuid().as_raw(),
        sudo_user: None,
        program: text(&job["program"]).into(),
        is_root: true,
    };
    isolate::run_with(&parse(job), system)
}

struct ScriptedParts(ThisComputer);

fn path(value: &Value) -> PathBuf {
    text(value).into()
}

fn optional(answer: Value) -> Result<Option<Vec<u8>>, String> {
    result(answer).map(|data| if data.is_null() { None } else { Some(bytes(&data)) })
}

impl Parts for ScriptedParts {
    fn host_state(&self, browser: &str, program: &Path, socket: Option<&str>) -> HostState {
        let own = self.0.host_state(browser, program, socket).files;
        let state = ask("host_state", json!([browser, socket, own.launcher, own.manifest]));
        let files = HostFiles {
            launcher: path(&state["launcher"]),
            manifest: path(&state["manifest"]),
            registry: state["registry"].as_str().map(str::to_owned),
        };
        HostState { files, installed: state["installed"] == true, manifest_dir: None }
    }

    fn extension_built(&self, browser: &str, folder: &Path) -> bool {
        ask("extension_built", json!([browser, folder])) == true
    }

    fn extension_archive(&self, browser: &str, signed: bool) -> String {
        text(&ask("extension_archive", json!([browser, signed])))
    }

    fn saved_relay(&self) -> Result<Option<SavedRelay>, String> {
        let relay = |relay: Value| SavedRelay {
            name: text(&relay["name"]),
            origin: text(&relay["origin"]),
            enabled: relay["enabled"] == true,
        };
        result(ask("saved_relay", json!([]))).map(|saved| (!saved.is_null()).then(|| relay(saved)))
    }

    fn relay_certificate(&self, name: &str) -> Result<bool, String> {
        result(ask("relay_certificate", json!([name]))).map(|found| found == true)
    }

    fn capture_config(&self) -> PathBuf {
        path(&ask("capture_config", json!([])))
    }

    fn capture_matches(&self, wanted: &Capture<'_>) -> bool {
        let values = json!([wanted.browser, wanted.tool, wanted.origin, wanted.socket, wanted.extension_id]);
        ask("capture_matches", values) == true
    }

    fn capture_manifest_exists(&self, browser: &str) -> bool {
        ask("capture_manifest_exists", json!([browser])) == true
    }

    fn agent_configuration(&self, argv: &[String], values: &[(String, String)]) -> Result<Vec<u8>, String> {
        result(ask("agent_configuration", json!([argv, values]))).map(|data| bytes(&data))
    }

    fn agent_read(&self, path: &Path) -> Result<Option<Vec<u8>>, String> {
        optional(ask("agent_read", json!([path])))
    }

    fn agent_install(&self, path: &Path, data: &[u8], previous: Option<&[u8]>) -> Result<(), String> {
        result(ask("agent_install", json!([path, data, previous]))).map(drop)
    }

    fn windows_vault(&self, vault: &Path, keyfile: Option<&Path>) -> Result<Option<String>, String> {
        result(ask("windows_vault", json!([vault, keyfile]))).map(|text| text.as_str().map(str::to_owned))
    }

    fn read_private(&self, path: &Path, limit: usize) -> Result<Option<Vec<u8>>, String> {
        optional(ask("read_private", json!([path, limit])))
    }

    fn private_folder(&self, path: &Path) -> Result<(), String> {
        result(ask("private_folder", json!([path]))).map(drop)
    }

    fn replace_private(&self, path: &Path, data: &[u8]) -> Result<(), String> {
        result(ask("replace_private", json!([path, data]))).map(drop)
    }

    fn windows_user(&self) -> Option<String> {
        ask("windows_user", json!([])).as_str().map(str::to_owned)
    }
}

fn run_setup(job: &Value) -> i32 {
    let args = parse(job);
    let status = |origin: &str| {
        let answer = ask("status", json!([origin]));
        match answer.get("failed").and_then(Value::as_str) {
            Some("NotRunning") => Status::NotRunning,
            Some(name) => Status::Failed(Box::leak(name.to_owned().into_boxed_str())),
            None => Status::Answer(answer["value"].as_object().expect("an object").clone()),
        }
    };
    let which = |name: &str| ask("which", json!([name])).as_str().map(str::to_owned);
    let environment: std::collections::HashMap<_, _> = job["environment"]
        .as_object()
        .expect("variables")
        .iter()
        .map(|(k, v)| (k.clone(), text(v)))
        .collect();
    let home = path(&job["home"]);
    let parts = ScriptedParts(ThisComputer { environment: environment.clone(), home: home.clone() });
    let system = setup::System {
        run: &run,
        status: &status,
        which: &which,
        sleep: &|_: Duration| {},
        parts: &parts,
        environment,
        home,
        program: path(&job["program"]),
        platform: match job["platform"].as_str() {
            Some("windows") => Platform::Windows,
            Some("macos") => Platform::Macos,
            _ => Platform::Linux,
        },
        uid: rustix::process::geteuid().as_raw(),
    };
    let broker = Broker {
        socket: args.path("socket").map_or_else(|| path(&job["socket"]), Path::to_owned),
        socket_explicit: args.is_set("socket"),
        origin: job["origin"].as_str().map(str::to_owned),
    };
    let output =
        Output { out: &|text| tell(&json!({"out": text})), err: &|text| tell(&json!({"err": text})) };
    let answers = || ask("line", json!([])).as_str().map(str::to_owned);
    let answers: &dyn Fn() -> Option<String> = &answers;
    setup::run_with(&args, broker, system, &output, (job["interactive"] == true).then_some(answers))
}

pub fn main() {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    while let Some(job) = read() {
        let code = match job["command"].as_str() {
            Some("isolate") => run_isolate(&job),
            Some("isolate-windows") => super::windows::run(&job),
            _ => run_setup(&job),
        };
        tell(&json!({"code": code}));
    }
}
