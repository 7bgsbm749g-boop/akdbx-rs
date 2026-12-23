//! Runs the program with a scripted broker on a private socket.

use akdbx::json::{Value, json};
use akdbx::protocol::{receive_message, send_message};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use tempfile::TempDir;

pub struct Run {
    pub status: i32,
    pub output: String,
    pub error: String,
    /// The requests other than `ping`.
    pub requests: Vec<Value>,
}

impl Run {
    pub fn answer(&self) -> Value {
        serde_json::from_str(&self.output).expect("a JSON answer")
    }
}

/// Run a command. The broker answers `ping` with the capabilities, and then each request with the next answer. It
/// closes the connection when there is none.
pub fn run_with(
    folder: &TempDir,
    capabilities: Value,
    answers: &[Value],
    words: &[&str],
    input: &[u8],
) -> Run {
    let socket = folder.path().join("s");
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, PermissionsExt::from_mode(0o600)).unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let mut answers = std::collections::VecDeque::from(answers.to_vec());
    let kept = requests.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let request = Value::Object(receive_message(&mut stream, None).unwrap());
            let answer = if request["action"] == "ping" {
                let mut answer = json!({"ok": true});
                answer.as_object_mut().unwrap().extend(capabilities.as_object().unwrap().clone());
                Some(answer)
            } else {
                kept.lock().unwrap().push(request);
                answers.pop_front()
            };
            if let Some(answer) = answer {
                send_message(&mut stream, &answer).unwrap();
            }
        }
    });
    let uid = rustix::process::getuid().as_raw().to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_akdbx"))
        .args(["--broker-uid", &uid, "--unlock-origin", "https://unlock.test", "--socket"])
        .arg(&socket)
        .args(words)
        .env_clear()
        .env("HOME", folder.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that refuses early does not read its input.
    let _ = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output().unwrap();
    let requests = requests.lock().unwrap().clone();
    Run {
        status: output.status.code().unwrap(),
        output: String::from_utf8(output.stdout).unwrap(),
        error: String::from_utf8(output.stderr).unwrap(),
        requests,
    }
}

pub fn folder() -> TempDir {
    tempfile::Builder::new().permissions(PermissionsExt::from_mode(0o700)).tempdir().unwrap()
}

pub fn run(capabilities: Value, answers: &[Value], words: &[&str]) -> Run {
    run_with(&folder(), capabilities, answers, words, b"")
}
