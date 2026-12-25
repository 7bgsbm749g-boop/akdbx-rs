//! The launchers with this test program as the `akdbx` next to them.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs};

const STAND_IN: &str = "AKDBX_LAUNCHER_TEST_STAND_IN";
const PROGRAMS: [(&str, &str); 2] = [
    (env!("CARGO_BIN_EXE_akdbx-browser-import"), "browser-import-program"),
    (env!("CARGO_BIN_EXE_akdbx-extension-host"), "extension-host-program"),
];

fn main() {
    if env::var_os(STAND_IN).is_some() {
        stand_in();
    }
    let folder = env::temp_dir().join(format!("akdbx launchers {}", std::process::id()));
    fs::create_dir_all(folder.join("other")).unwrap();
    for (built, role) in PROGRAMS {
        let launcher =
            copy(Path::new(built), &folder, Path::new(built).file_stem().unwrap().to_str().unwrap());
        starts_the_neighbour_only(&launcher, &folder.join("other"));
        copy(&env::current_exe().unwrap(), &folder, "akdbx");
        passes_everything_on(&launcher, role);
        #[cfg(unix)]
        follows_a_link(&launcher, role, &folder.join("other"));
        #[cfg(unix)]
        replaces_the_process(&launcher);
        #[cfg(windows)]
        ends_with_the_launcher(&launcher);
        remove(&folder.join(format!("akdbx{}", env::consts::EXE_SUFFIX)));
    }
    fs::remove_dir_all(&folder).unwrap();
    println!("launcher tests passed");
}

/// Print the arguments and the standard input, and end with a status of its own.
fn stand_in() -> ! {
    let mut out = std::io::stdout();
    writeln!(out, "{} {:?}", std::process::id(), env::args_os().skip(1).collect::<Vec<_>>()).unwrap();
    out.flush().unwrap();
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    out.write_all(&input).unwrap();
    std::process::exit(23);
}

fn copy(program: &Path, folder: &Path, name: &str) -> PathBuf {
    let to = folder.join(format!("{name}{}", env::consts::EXE_SUFFIX));
    fs::copy(program, &to).unwrap();
    to
}

/// Remove a program. Windows keeps the file for a moment after the end of its process.
fn remove(program: &Path) {
    let until = Instant::now() + Duration::from_secs(20);
    while let Err(error) = fs::remove_file(program) {
        assert!(cfg!(windows) && Instant::now() < until, "{error}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn command(launcher: &Path) -> Command {
    let mut command = Command::new(launcher);
    command.env(STAND_IN, "1").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    command
}

fn starts_the_neighbour_only(launcher: &Path, other: &Path) {
    copy(&env::current_exe().unwrap(), other, "akdbx");
    let result =
        command(launcher).env("PATH", other).current_dir(other).stdin(Stdio::null()).output().unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).starts_with("akdbx could not be started: "));
}

fn passes_everything_on(launcher: &Path, role: &str) {
    #[allow(unused_mut)]
    let mut words: Vec<OsString> =
        ["", "a b", "q\"uote", r"end\", "--flag=é", "*"].map(OsString::from).to_vec();
    #[cfg(unix)]
    words.push(std::os::unix::ffi::OsStringExt::from_vec(vec![0xff, b'x']));
    let mut child = command(launcher).args(&words).spawn().unwrap();
    // More than a pipe holds, with bytes that a text mode would change.
    let input = b"\r\n\x1a\0".repeat(100_000);
    let mut stdin = child.stdin.take().unwrap();
    let copy = input.clone();
    let writer = std::thread::spawn(move || stdin.write_all(&copy).unwrap());
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", String::from_utf8_lossy(&output.stderr));
    words.insert(0, role.into());
    let end = output.stdout.iter().position(|byte| *byte == b'\n').unwrap() + 1;
    let line = String::from_utf8(output.stdout[..end].to_vec()).unwrap();
    assert_eq!(line.split_once(' ').unwrap().1, format!("{words:?}\n"));
    assert!(output.stdout[end..] == input);
}

#[cfg(unix)]
fn follows_a_link(launcher: &Path, role: &str, other: &Path) {
    fs::remove_file(other.join("akdbx")).unwrap();
    let link = other.join("link");
    std::os::unix::fs::symlink(launcher, &link).unwrap();
    let output = command(&link).stdin(Stdio::null()).output().unwrap();
    assert_eq!(output.status.code(), Some(23));
    assert!(String::from_utf8_lossy(&output.stdout).contains(role));
    fs::remove_file(link).unwrap();
}

#[cfg(unix)]
fn replaces_the_process(launcher: &Path) {
    let child = command(launcher).stdin(Stdio::null()).spawn().unwrap();
    let id = child.id();
    let output = child.wait_with_output().unwrap();
    assert!(output.stdout.starts_with(format!("{id} ").as_bytes()));
}

/// The program holds the standard output, which closes only when the program ends too.
#[cfg(windows)]
fn ends_with_the_launcher(launcher: &Path) {
    use std::io::BufRead;
    let mut child = command(launcher).spawn().unwrap();
    // Keep the input open: the program would wait for its end forever.
    let input = child.stdin.take();
    let mut output = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    assert!(!line.starts_with(&format!("{} ", child.id())));
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(output.read(&mut [0; 16]).unwrap(), 0);
    drop(input);
}
