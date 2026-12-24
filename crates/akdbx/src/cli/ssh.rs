//! `ssh`: list and create SSH keys of the vault, and set up SSH and the signing of Git.
//!
//! Every command prints public data only: public keys, fingerprints and paths. The private keys stay in the
//! broker, which signs through its ssh-agent endpoint.

use super::files::write_private;
use super::output::{Step, say, warn};
use super::external::{self, text};
use super::receipt::Fields;
use super::request::{Call, RequestError, Requests};
use crate::args::Matches;
use crate::json::{self, Object, Value, json, refused};
use crate::relay::equals;
use crate::ssh_agent::PROTOCOL as AGENT_PROTOCOL;
use crate::ssh_keys::SSH_PROTOCOL;
use crate::text::strip;
use crate::versions::sha256_hex;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Output;

const PROGRAM_NAME: &str = "git-ssh-sign";
const PROGRAM_MARKER: &str = "# Written by 'akdbx ssh git-setup'.";
const SIGNERS_NAME: &str = "allowed_signers";
/// The time for a new key: its file is saved and merged first, in seconds.
const GENERATE_TIMEOUT: u64 = 240;
/// The longest text of a failed Git command that is shown, in characters.
const MAX_ERROR: usize = 300;

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    let answer = match args.word("ssh_command") {
        "git-setup" => git_setup(args, broker).unwrap_or_else(refused),
        "env" => {
            return Ok(match agent(broker) {
                Ok((_, endpoint)) => {
                    say(&env_line(&endpoint, args.word("shell")));
                    0
                }
                Err(error) => {
                    warn(&error);
                    1
                }
            });
        }
        "list" => ask(broker, json!({"action": "ssh-list"}), None),
        _ => {
            let request = json!({"action": "ssh-generate", "ssh_key_protocol": SSH_PROTOCOL,
                "title": args.word("title"), "group": args.word("group"), "username": args.word("username"),
                "key_type": args.word("key_type")});
            ask(broker, request, Some(GENERATE_TIMEOUT))
        }
    };
    say(&json::indented_sorted(&answer, 2));
    Ok(if answer["ok"] == true { 0 } else { 1 })
}

fn ask(broker: &dyn Requests, request: Value, timeout: Option<u64>) -> Value {
    let Value::Object(request) = request else { unreachable!("a request is an object") };
    match broker.call(request, Call { timeout, ..Default::default() }) {
        Ok(response) => response.into(),
        Err(RequestError::NotRunning) => refused("broker is not running"),
        Err(_) if timeout.is_some() => refused("broker request failed; check ssh list before any retry"),
        Err(_) => refused("broker request failed"),
    }
}

/// The status of a broker with an SSH agent, and the agent's endpoint.
fn agent(broker: &dyn Requests) -> Result<(Object, String), String> {
    let capabilities = broker.ping().map_err(|error| match error {
        RequestError::NotRunning => "broker is not running; start it with --ssh-agent",
        _ => "broker connection or capability check failed",
    })?;
    if !capabilities.succeeded() || !equals(capabilities.get("ssh_agent_protocol"), AGENT_PROTOCOL as u64) {
        return Err("broker lacks the SSH agent; update the broker to 0.59.0 or newer".into());
    }
    let runs = capabilities.is_true("ssh_agent");
    if !runs && capabilities.is_true("broker_own_account") {
        // The setup of such a broker writes its start command, so a restart by hand does not add the agent.
        return Err(
            "the broker in its own account runs without its SSH agent; an administrator runs akdbx isolate \
                    again with --ssh-agent (0.83.0 or newer on Windows), or starts the broker with serve \
                    --ssh-agent"
                .into(),
        );
    }
    match capabilities.string("ssh_auth_sock").map(str::to_owned).filter(|_| runs) {
        Some(endpoint) => Ok((capabilities, endpoint)),
        None => Err("the broker runs without its SSH agent; restart it with 'akdbx serve --ssh-agent' (or \
                     AKDBX_SSH_AGENT=1)"
            .into()),
    }
}

// ----- the texts for a shell -----

/// One word for a POSIX shell or fish, in quotes only when it needs them.
fn shell_word(value: &str) -> String {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"@%+=:,./-_".contains(&byte);
    if !value.is_empty() && value.bytes().all(plain) {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\"'\"'"))
    }
}

fn env_line(endpoint: &str, shell: &str) -> String {
    match shell {
        "powershell" => format!("$env:SSH_AUTH_SOCK = '{}'", endpoint.replace('\'', "''")),
        "fish" => format!("set -gx SSH_AUTH_SOCK {};", shell_word(endpoint)),
        _ => format!("SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;", shell_word(endpoint)),
    }
}

fn quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// A path as Git reads it: with `/` on Windows too.
fn git_path(path: &Path) -> String {
    let path = path.to_string_lossy();
    if cfg!(windows) { path.replace('\\', "/") } else { path.into_owned() }
}

/// On Windows, only the system's OpenSSH client reaches a named pipe; the one of Git does not.
fn ssh_keygen() -> Option<String> {
    if !cfg!(windows) {
        return Some(external::find("ssh-keygen")?.to_string_lossy().into_owned());
    }
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let native = Path::new(&root).join("System32").join("OpenSSH").join("ssh-keygen.exe");
    native.is_file().then(|| git_path(&native))
}

/// The program that Git runs to sign: ssh-keygen with the broker's agent.
///
/// Git for Windows runs it with its own `sh`. A native ssh-keygen.exe that starts from there never sees the end of
/// a piped message, so on Windows the message of `verify` and `check-novalidate` goes to a file first.
fn signing_program(endpoint: &str, keygen: &str, windows: bool) -> String {
    let command = format!("{} \"$@\"", quoted(keygen));
    let run = if windows {
        [
            "case \"$2\" in",
            "  verify|check-novalidate)",
            "    message=$(mktemp) || exit 1",
            "    cat > \"$message\"",
            &format!("    {command} < \"$message\""),
            "    status=$?",
            "    rm -f \"$message\"",
            "    ;;",
            "  *)",
            &format!("    {command}"),
            "    status=$?",
            "    ;;",
            "esac",
        ]
        .join("\n")
    } else {
        format!("{command}\nstatus=$?")
    };
    let hint = "  echo \"akdbx: SSH signing failed. If the vault is locked, run 'akdbx status' for the unlock link; \
                'akdbx ssh list' shows which keys the agent offers.\" >&2";
    // Without a key in the agent, ssh-keygen would ask for a passphrase on the terminal: fail at once instead.
    let keygen = Path::new(keygen);
    let suffix = keygen.extension().map_or(String::new(), |suffix| format!(".{}", suffix.to_string_lossy()));
    let add = keygen.with_file_name(format!("ssh-add{suffix}"));
    let check = if add.is_file() {
        let add = quoted(&add.to_string_lossy().replace('\\', "/"));
        let test = "if [ \"$1\" = \"-Y\" ] && [ \"$2\" = \"sign\" ] && !";
        format!("{test} {add} -L > /dev/null 2>&1 < /dev/null; then\n{hint}\n  exit 1\nfi\n")
    } else {
        String::new()
    };
    let endpoint = quoted(endpoint);
    format!(
        "#!/bin/sh\n\
         {PROGRAM_MARKER}\n\
         # Git runs it as gpg.ssh.program. It signs with the akdbx SSH agent;\n\
         # the private key stays in the broker.\n\
         SSH_AUTH_SOCK={endpoint}\n\
         export SSH_AUTH_SOCK\n\
         {check}{run}\n\
         if [ \"$status\" -ne 0 ] && [ \"$1\" = \"-Y\" ] && [ \"$2\" = \"sign\" ]; then\n\
         {hint}\n\
         fi\n\
         exit \"$status\"\n"
    )
}

// ----- the setup of Git -----

/// The folder for the program and the signers. A relative configuration folder does not count.
fn private_folder() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    match base {
        Some(base) if !cfg!(windows) && !base.is_absolute() => {
            crate::paths::home().unwrap_or_default().join(".config").join("akdbx")
        }
        _ => crate::paths::config_folder(),
    }
}

/// Git in the chosen repository and scope.
struct Git<'a> {
    repository: Option<&'a Path>,
    global: bool,
}

/// An allowed-signers file of the user.
#[derive(Debug, PartialEq, Eq)]
enum Signers {
    /// Git uses this file already.
    Kept(String),
    /// The configuration has conditional includes, so which file applies is not known.
    Conditional,
}

impl Git<'_> {
    fn run(&self, arguments: &[&str]) -> io::Result<Output> {
        let mut line: Vec<OsString> = Vec::new();
        if let Some(repository) = self.repository {
            line.extend(["-C".into(), repository.into()]);
        }
        line.extend(arguments.iter().map(OsString::from));
        external::capture("git", line)
    }

    fn set(&self, name: &str, value: &str) -> Result<(), String> {
        let scope = if self.global { "--global" } else { "--local" };
        let output = self.run(&["config", scope, name, value]);
        let error = match output {
            Ok(output) if output.status.success() => return Ok(()),
            Ok(output) => text(&output.stderr),
            Err(_) => String::new(),
        };
        let error: String = strip(&error).chars().take(MAX_ERROR).collect();
        Err(format!("git config {name} failed: {error}"))
    }

    fn email(&self) -> String {
        let output = self.run(&["config", "user.email"]).ok().filter(|output| output.status.success());
        output.map_or(String::new(), |output| strip(&text(&output.stdout)).to_owned())
    }

    /// The scope and the text of each setting that Git reports.
    fn settings(&self, arguments: &[&str]) -> Vec<(String, String)> {
        let line = [&["config", "--show-scope"], arguments].concat();
        let Some(output) = self.run(&line).ok().filter(|output| output.status.success()) else {
            return Vec::new();
        };
        let row = |row: &str| {
            let (scope, value) = row.split_once('\t').unwrap_or((row, ""));
            (scope.to_owned(), value.to_owned())
        };
        text(&output.stdout).lines().map(row).collect()
    }

    /// The allowed-signers file that Git uses already for this setup, other than `own`.
    ///
    /// Git reports each value with its scope. The setup of a repository sees the values that apply there. A global
    /// setup cannot see a value that a conditional include applies only in some folders.
    fn configured_signers(&self, own: &Path) -> Option<Signers> {
        let applies = |scope: &str| !self.global || scope == "system" || scope == "global";
        if self.global {
            let includes = self.settings(&["--name-only", "--get-regexp", r"^includeif\."]);
            if includes.iter().any(|(scope, _)| applies(scope)) {
                return Some(Signers::Conditional);
            }
        }
        let mut values = self.settings(&["--get-all", "gpg.ssh.allowedSignersFile"]);
        values.retain(|(scope, value)| !strip(value).is_empty() && applies(scope));
        // Git uses the last value.
        let last = strip(&values.pop()?.1).to_owned();
        let plain = |path: &str| path.replace('\\', "/");
        (plain(&last) != plain(&own.to_string_lossy())).then_some(Signers::Kept(last))
    }
}

/// The key with this fingerprint or title that the agent offers.
fn select<'a>(keys: &'a [Value], wanted: &str) -> Result<&'a Object, String> {
    let keys: Vec<&Object> = keys.iter().filter_map(Value::as_object).collect();
    let having = |name: &str| -> Vec<&Object> {
        keys.iter().filter(|key| key.string(name) == Some(wanted)).copied().collect()
    };
    let mut matches = having("fingerprint");
    // The same key in several entries is one key; an entry that the agent offers comes first.
    matches.sort_by_key(|key| !key.is_true("agent"));
    matches.truncate(1);
    if matches.is_empty() {
        matches = having("title");
    }
    match matches[..] {
        [] => Err("no key has that fingerprint or title".into()),
        [key] if key.is_true("agent") => Ok(key),
        [key] => {
            let reason = key.string("reason").unwrap_or("unknown reason");
            Err(format!("the agent does not offer this key: {reason}"))
        }
        _ => Err("several keys have that title; use the fingerprint".into()),
    }
}

fn git_setup(args: &Matches, broker: &dyn Requests) -> Result<Value, String> {
    let (capabilities, endpoint) = agent(broker)?;
    if !capabilities.is_false("locked") {
        return Err("vault locked; unlock it first (akdbx status shows the link)".into());
    }
    let listed =
        broker.request(json!({"action": "ssh-list"})).map_err(|_| "broker request failed".to_owned())?;
    if !listed.succeeded() {
        return Err(listed.string("error").unwrap_or("SSH key list failed").to_owned());
    }
    let key = select(listed.items("keys").map_or(&[], Vec::as_slice), args.word("key"))?;
    let field = |name: &str| key.string(name).ok_or("SSH key list failed");
    let (fingerprint, public_key) = (field("fingerprint")?, field("public_key")?);
    if external::find("git").is_none() {
        return Err("git is not installed".into());
    }
    let missing = if cfg!(windows) { "; install the Windows OpenSSH client" } else { "" };
    let keygen =
        ssh_keygen().ok_or_else(|| format!("ssh-keygen (OpenSSH 8.2 or newer) is not installed{missing}"))?;
    let git = Git { repository: args.path("repo"), global: args.flag("global_scope") };
    if !git.global && !git.run(&["rev-parse", "--git-dir"]).is_ok_and(|output| output.status.success()) {
        return Err("not a Git repository; use --repo PATH or --global".into());
    }

    let folder = private_folder();
    let write = |path: &Path, content: &str, mode| {
        write_private(path, content.as_bytes(), mode)
            .map_err(|_| format!("{} could not be written", path.display()))
    };
    // One program for each endpoint, so the repositories of different brokers keep their own.
    let program = folder.join(format!("{PROGRAM_NAME}-{}", &sha256_hex(endpoint.as_bytes())[..12]));
    if program.exists() {
        let content = std::fs::read(&program).unwrap_or_default();
        if !text(&content).contains(PROGRAM_MARKER) {
            let program = program.display();
            return Err(format!("{program} exists and was not written by akdbx; move it and run again"));
        }
    }
    write(&program, &signing_program(&endpoint, &keygen, cfg!(windows)), 0o700)?;

    let email = args.text("email").map_or_else(|| git.email(), str::to_owned);
    let line = format!("{email} namespaces=\"git\" {public_key}");
    let own = folder.join(SIGNERS_NAME);
    // A file that the user set already, for example with the keys of teammates, stays as it is.
    let kept = if email.is_empty() { None } else { git.configured_signers(&own) };
    let signers = (!email.is_empty() && kept.is_none()).then_some(&own);
    if let Some(signers) = signers {
        let existing = match std::fs::read_to_string(signers) {
            Ok(existing) => existing,
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(_) => return Err(format!("{} could not be read", signers.display())),
        };
        let mut lines: Vec<&str> = existing.lines().collect();
        if !lines.contains(&line.as_str()) {
            lines.push(&line);
            write(signers, &(lines.join("\n") + "\n"), 0o600)?;
        }
    }

    let (sign_commits, sign_tags) = (args.flag("sign_commits"), args.flag("sign_tags"));
    let mut settings = vec![
        ("gpg.format", "ssh".to_owned()),
        ("user.signingkey", format!("key::{public_key}")),
        ("gpg.ssh.program", git_path(&program)),
    ];
    if let Some(signers) = signers {
        settings.push(("gpg.ssh.allowedSignersFile", git_path(signers)));
    }
    settings.push(("commit.gpgsign", sign_commits.to_string()));
    if sign_tags {
        settings.push(("tag.gpgsign", "true".to_owned()));
    }
    let mut done = Vec::new();
    for (name, value) in &settings {
        if let Err(error) = git.set(name, value) {
            let mut answer = refused(error);
            answer["set"] = json!(done);
            return Ok(answer);
        }
        done.push(*name);
    }
    let mut answer = json!({"ok": true, "scope": if git.global { "global" } else { "repository" },
        "fingerprint": fingerprint, "public_key": public_key, "program": program.to_string_lossy(),
        "allowed_signers": signers.map(|signers| signers.to_string_lossy()), "sign_commits": sign_commits,
        "sign_tags": sign_tags, "set": done});
    if let Some(kept) = kept {
        let (kept, note) = match kept {
            Signers::Kept(path) => {
                (json!(path), "Git already uses that allowed-signers file; akdbx did not change it. ")
            }
            Signers::Conditional => (
                Value::Null,
                "Your Git config has conditional includes (includeIf), so akdbx cannot tell which allowed-signers \
                 file applies where and set none. ",
            ),
        };
        answer["allowed_signers_kept"] = kept;
        answer["note"] = json!(format!(
            "{note}Add this line to the allowed-signers file you use so git verify-commit accepts the key: {line}"
        ));
    }
    Ok(answer)
}
