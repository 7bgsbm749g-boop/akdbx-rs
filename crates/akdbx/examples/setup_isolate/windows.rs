//! `isolate` for Windows on a scripted computer. Also the files are those of the process at the other end.

use super::unix::{ask, parse, tell, text};
use akdbx::cli::isolate::Fault;
use akdbx::cli::isolate::windows::host::{
    Access, Host, Item, Known, LocalAccount, NewService, Opened, Service, State, Task,
};
use akdbx::cli::isolate::windows::path::WinPath;
use akdbx::cli::isolate::windows::{Computer, run_with};
use akdbx::cli::process::Finished;
use akdbx::json::{Value, json};
use base64::prelude::*;
use std::time::Duration;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Fault>;

const NAMES: [&str; 5] = ["FileNotFoundError", "PermissionError", "ValueError", "OSError", "TimeoutExpired"];

/// Ask the computer. An answer can be a failure with its name and text.
fn answer(name: &str, arguments: Value) -> Result<Value> {
    let mut answer = ask(name, arguments);
    let Some(error) = answer.get("error") else { return Ok(answer["value"].take()) };
    let text = text(&error[1]);
    if error[0] == "Refusal" {
        return Err(Fault::Refused(text));
    }
    let name = NAMES.iter().find(|name| error[0] == **name).expect("a known failure");
    Err(Fault::Other { name, text })
}

/// Ask for something that cannot fail.
fn sure(name: &str, arguments: Value) -> Value {
    answer(name, arguments).unwrap_or_else(|fault| panic!("{name}: {fault:?}"))
}

fn done(name: &str, arguments: Value) -> Result<()> {
    answer(name, arguments).map(drop)
}

fn optional(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn bytes(value: &Value) -> Vec<u8> {
    BASE64_STANDARD.decode(text(value)).expect("base64")
}

fn data(data: &[u8]) -> Value {
    BASE64_STANDARD.encode(data).into()
}

fn state(value: &Value) -> State {
    match value.as_u64() {
        Some(1) => State::Stopped,
        Some(4) => State::Running,
        _ => State::Changing,
    }
}

fn finished(value: &Value) -> Finished {
    let status = value[0].as_i64().and_then(|status| status.try_into().ok()).expect("a status");
    Finished { status, stdout: text(&value[1]), stderr: text(&value[2]) }
}

struct Scripted;

struct File(String);

impl Item for File {
    fn is_folder(&self) -> Result<bool> {
        Ok(answer("is_directory", json!([self.0]))? == true)
    }

    fn read(&self, limit: usize) -> Result<Vec<u8>> {
        answer("read_handle", json!([self.0, limit])).map(|value| bytes(&value))
    }

    fn owner(&self) -> Result<String> {
        answer("owner", json!([self.0])).map(|value| text(&value))
    }

    fn security(&self) -> Result<String> {
        answer("security", json!([self.0])).map(|value| text(&value))
    }

    fn set_security(&self, sddl: &str) -> Result<()> {
        done("set_security", json!([self.0, sddl]))
    }

    fn grant(&self, sid: &str, rights: u32, below: bool) -> Result<()> {
        done("change_entries", json!([self.0, sid, rights, if below { 3 } else { 0 }, true]))
    }

    fn revoke(&self, sid: &str) -> Result<()> {
        done("change_entries", json!([self.0, sid, 0, 0, false]))
    }

    fn has_entry(&self, sid: &str, rights: u32, below: bool) -> Result<bool> {
        Ok(answer("has_entry", json!([self.0, sid, rights, if below { 3 } else { 0 }]))? == true)
    }
}

impl Host for Scripted {
    fn is_elevated(&self) -> Result<bool> {
        Ok(answer("elevated", json!([]))? == true)
    }

    fn current_user(&self) -> Result<String> {
        answer("current_user", json!([])).map(|name| text(&name))
    }

    fn console_user(&self) -> Option<String> {
        optional(&sure("console_user", json!([])))
    }

    fn lookup(&self, name: &str) -> Option<Known> {
        let found = sure("lookup", json!([name]));
        (!found.is_null()).then(|| Known { sid: text(&found[0]), is_user: found[1] == 1 })
    }

    fn user_name(&self, sid: &str) -> Result<String> {
        answer("user_name", json!([sid])).map(|name| text(&name))
    }

    fn profile(&self, sid: &str) -> Option<WinPath> {
        optional(&sure("profile", json!([sid]))).map(|path| WinPath::new(&path))
    }

    fn is_administrator(&self, user: &str) -> bool {
        sure("is_administrator", json!([user])) == true
    }

    fn uac_always_notifies(&self) -> bool {
        sure("uac_always_notify", json!([])) == true
    }

    fn program_files(&self) -> Result<WinPath> {
        answer("program_files", json!([])).map(|path| WinPath::new(&text(&path)))
    }

    fn account(&self, name: &str) -> Result<Option<LocalAccount>> {
        let found = answer("account", json!([name]))?;
        Ok((!found.is_null()).then(|| LocalAccount { comment: text(&found["comment"]) }))
    }

    fn create_account(&self, name: &str, password: &Zeroizing<String>, comment: &str) -> Result<()> {
        done("create_account", json!([name, password.as_str(), comment]))
    }

    fn set_password(&self, name: &str, password: &Zeroizing<String>) -> Result<()> {
        done("set_password", json!([name, password.as_str()]))
    }

    fn grant_service_logon(&self, sid: &str) -> Result<()> {
        done("grant_service_logon", json!([sid]))
    }

    fn hide_account(&self, name: &str) -> Result<()> {
        done("hide_account", json!([name]))
    }

    fn service(&self, name: &str) -> Result<Option<Service>> {
        let found = answer("service", json!([name]))?;
        Ok((!found.is_null()).then(|| Service {
            command: text(&found["command"]),
            description: text(&found["description"]),
            state: state(&found["state"]),
        }))
    }

    fn write_service(&self, new: &NewService<'_>) -> Result<()> {
        let NewService { name, display, description, command, account, password } = *new;
        done("write_service", json!([name, display, description, command, account, password.as_str()]))
    }

    fn set_service_password(&self, name: &str, account: &str, password: &Zeroizing<String>) -> Result<()> {
        done("set_service_password", json!([name, account, password.as_str()]))
    }

    fn service_state(&self, name: &str) -> Result<State> {
        answer("service_state", json!([name])).map(|value| state(&value))
    }

    fn start_service(&self, name: &str) -> Result<()> {
        done("start_service", json!([name]))
    }

    fn stop_service(&self, name: &str) -> Result<()> {
        done("stop_service", json!([name]))
    }

    fn delete_service(&self, name: &str) -> Result<()> {
        done("delete_service", json!([name]))
    }

    fn task(&self, name: &str) -> Result<Option<Task>> {
        let found = answer("task", json!([name]))?;
        Ok((!found.is_null()).then(|| Task {
            enabled: found["enabled"] == true,
            running: found["running"] == true,
            user: text(&found["user"]),
            description: text(&found["description"]),
        }))
    }

    fn stop_task(&self, name: &str) -> Result<()> {
        done("stop_task", json!([name]))
    }

    fn enable_task(&self, name: &str, enabled: bool) -> Result<()> {
        done("enable_task", json!([name, enabled]))
    }

    fn run_task(&self, name: &str) -> Result<()> {
        done("run_task", json!([name]))
    }

    fn pipes(&self) -> Vec<String> {
        sure("pipes", json!([])).as_array().expect("a list").iter().map(text).collect()
    }

    fn run(&self, argv: &[String], seconds: u64) -> Result<Finished> {
        answer("run", json!([argv, seconds])).map(|value| finished(&value))
    }

    fn run_as(
        &self,
        account: &str,
        password: &Zeroizing<String>,
        argv: &[String],
        seconds: u64,
    ) -> Result<Finished> {
        answer("run_as", json!([account, password.as_str(), argv, seconds])).map(|value| finished(&value))
    }

    fn ping(&self, user: &str, pipe: &str, broker: &str) -> Result<Option<Value>> {
        answer("ping", json!([user, pipe, broker])).map(|value| (!value.is_null()).then_some(value))
    }

    fn sleep(&self, time: Duration) {
        sure("sleep", json!([time.as_secs_f64()]));
    }

    fn clock(&self) -> Duration {
        Duration::from_secs_f64(sure("clock", json!([])).as_f64().expect("a time"))
    }

    fn absolute(&self, path: &str) -> Result<WinPath> {
        answer("absolute", json!([path])).map(|path| WinPath::new(&text(&path)))
    }

    fn exists(&self, path: &WinPath) -> bool {
        sure("exists", json!([path.as_str()])) == true
    }

    fn read_file(&self, path: &WinPath, limit: usize) -> Result<Option<Vec<u8>>> {
        let found = answer("read_file", json!([path.as_str(), limit]))?;
        Ok((!found.is_null()).then(|| bytes(&found)))
    }

    fn read_private(&self, path: &WinPath, limit: usize) -> Result<Vec<u8>> {
        answer("read_private", json!([path.as_str(), limit])).map(|value| bytes(&value))
    }

    fn read_machine(&self, path: &WinPath) -> Result<Vec<u8>> {
        answer("read_machine", json!([path.as_str()])).map(|value| bytes(&value))
    }

    fn write_machine(&self, path: &WinPath, content: &[u8]) -> Result<()> {
        done("write_machine", json!([path.as_str(), data(content)]))
    }

    fn remove_file(&self, path: &WinPath) -> Result<()> {
        done("remove_machine", json!([path.as_str()]))
    }

    fn create_folders(&self, path: &WinPath) -> Result<()> {
        done("create_folders", json!([path.as_str()]))
    }

    fn create_file(&self, path: &WinPath, content: &[u8]) -> Result<()> {
        done("create_file", json!([path.as_str(), data(content)]))
    }

    fn remove_tree(&self, path: &WinPath) {
        sure("remove_tree", json!([path.as_str()]));
    }

    fn rename(&self, path: &WinPath, new: &WinPath) -> Result<()> {
        done("rename", json!([path.as_str(), new.as_str()]))
    }

    fn make_folder(&self, path: &WinPath, sddl: &str) -> Result<()> {
        done("make_folder", json!([path.as_str(), sddl]))
    }

    fn copy_file(&self, source: &WinPath, target: &WinPath, sddl: &str) -> Result<()> {
        done("copy_file", json!([source.as_str(), target.as_str(), sddl]))
    }

    fn digest(&self, path: &WinPath) -> Result<[u8; 32]> {
        answer("digest", json!([path.as_str()])).map(|value| bytes(&value).try_into().expect("a digest"))
    }

    fn write_account_file(&self, path: &WinPath, content: &[u8], sid: &str) -> Result<()> {
        done("write_account_file", json!([path.as_str(), data(content), sid]))
    }

    fn machine_problem(&self, path: &WinPath) -> Result<Option<String>> {
        answer("machine_problem", json!([path.as_str()])).map(|value| optional(&value))
    }

    fn exact(&self, path: &WinPath, access: Access) -> Result<Opened<'_>> {
        let found =
            answer("exact", json!([path.as_str(), access == Access::Change, access == Access::Read]))?;
        Ok((found == true).then(|| Box::new(File(path.to_string())) as Box<dyn Item>))
    }

    fn same_file(&self, first: &WinPath, second: &WinPath) -> bool {
        sure("same_file", json!([first.as_str(), second.as_str()])) == true
    }

    fn names(&self, folder: &WinPath) -> Result<Vec<String>> {
        let names = answer("names", json!([folder.as_str()]))?;
        Ok(names.as_array().expect("a list").iter().map(text).collect())
    }
}

pub fn run(job: &Value) -> i32 {
    let fetch = |url: &str, limit: usize| answer("fetch", json!([url, limit])).map(|value| bytes(&value));
    let say = |line: &str| tell(&json!({"out": format!("{line}\n")}));
    run_with(&parse(job), Computer { host: &Scripted, fetch: &fetch, say: &say })
}
