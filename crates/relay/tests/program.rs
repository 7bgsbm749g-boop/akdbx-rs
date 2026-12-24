//! The program: its options, its settings, its log and its end.

#[path = "support/program.rs"]
#[allow(dead_code, reason = "each test program uses a part")]
mod program;
mod support;

use program::{HOST, command};
use std::process::Output;

fn run(arguments: &[&str], settings: &[(&str, &str)]) -> (Option<i32>, String, String) {
    let Output { status, stdout, stderr } = command(settings).args(arguments).output().unwrap();
    let text = |data| String::from_utf8(data).unwrap().replace("\r\n", "\n");
    (status.code(), text(stdout), text(stderr))
}

#[test]
fn options_and_settings() {
    let version = format!("akdbx-relay {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(run(&["--version"], &[]), (Some(0), version, String::new()));
    let (status, text, _) = run(&["--help"], &[]);
    assert!(status == Some(0) && text.starts_with("usage: akdbx-relay ") && text.contains("--check-config"));
    let (status, _, error) = run(&["--nope"], &[]);
    assert_eq!(status, Some(2));
    assert!(error.ends_with("akdbx-relay: error: unrecognized arguments: --nope\n"), "{error}");

    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("relay.env");
    std::fs::write(&file, "# settings\nAKDBX_RELAY_ADVERTISED_PORT=9000\nAKDBX_RELAY_DOMAIN='a.example'\n")
        .unwrap();
    let file = file.to_str().unwrap();
    // The environment goes before the file.
    let (status, text, _) = run(&["--env-file", file, "--check-config"], &[("ADVERTISED_PORT", "443")]);
    assert_eq!(status, Some(0));
    assert!(text.contains("control API https://relay.a.example:443 "), "{text}");
    let (status, _, error) = run(&["--check-config"], &[("CONTROL_PORT", "1")]);
    assert_eq!(status, Some(2));
    assert!(error.starts_with("akdbx-relay: AKDBX_RELAY_CONTROL_PORT"), "{error}");
    let (status, _, error) = run(&["--env-file", "/does/not/exist", "--check-config"], &[]);
    assert_eq!(status, Some(1));
    assert!(error.starts_with("akdbx-relay: could not read /does/not/exist: "), "{error}");
}

#[test]
fn a_wrong_certificate_ends_the_start() {
    let folder = tempfile::tempdir().unwrap();
    let path = |name: &str| folder.path().join(name).to_str().unwrap().to_owned();
    let (chain, key, state) = (path("chain.pem"), path("key.pem"), path("state/relay.sqlite3"));
    let pair = support::Authority::new().pair("other.akdbx.link", 30);
    std::fs::write(&chain, pair.0).unwrap();
    std::fs::write(&key, pair.1).unwrap();
    let files = [("CONTROL_CERT_FILE", chain.as_str()), ("CONTROL_KEY_FILE", &key), ("STATE_PATH", &state)];
    let (status, _, error) = run(&[], &files);
    assert_eq!(status, Some(2));
    assert!(error.ends_with(&format!("the control certificate does not name {HOST}\n")), "{error}");
}

#[cfg(unix)]
#[test]
fn a_signal_ends_the_program() {
    use program::{Program, free_port};
    use rustix::process::Signal;
    for signal in [Signal::TERM, Signal::INT] {
        let folder = tempfile::tempdir().unwrap();
        let program = Program::start(folder.path(), free_port(), &[]);
        let (status, log) = program.stop(signal);
        assert!(status.success() && log.contains("shutting down"), "{status} {log}");
    }
}
