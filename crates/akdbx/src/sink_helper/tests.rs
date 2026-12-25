use super::unix::Host;
use super::*;
use crate::runtime::own_uid;
use crate::testing::private_folder;
use std::fs::{self, Permissions};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

const SECRET: &str = "SynthSink-0f1e2d3c4b5a69788796a5b4c3d2e1f0";

fn output(argument: &str) -> String {
    let output = Command::new("id").arg(argument).output().unwrap();
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

static USER: LazyLock<String> = LazyLock::new(|| output("-un"));
static GROUP: LazyLock<String> = LazyLock::new(|| output("-gn"));

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

fn definition(target: &Path, changes: Value) -> Value {
    let mut value = json!({
        "writer": "direct", "field": "client_secret", "entry_origin": "https://login.example.com",
        "path": target, "key": "APP_CLIENT_SECRET", "owner": *USER, "group": *GROUP, "mode": "0600",
    });
    value.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
    value
}

fn write_config(folder: &Path, config: &Value) -> PathBuf {
    let path = folder.join("sinks.json");
    fs::write(&path, config.to_string()).unwrap();
    mode(&path, 0o600);
    path
}

fn load(path: &Path, trusted: &[u32]) -> Result<Config> {
    load_config(path.to_str().unwrap(), trusted)
}

struct Lab {
    _keep: TempDir,
    base: PathBuf,
    sink: Sink,
    path: PathBuf,
}

/// A sink of this account. The rules for owners need an ordinary account, so there is none for the superuser.
fn lab(changes: Value) -> Option<Lab> {
    if own_uid() == 0 {
        return None;
    }
    let (keep, base) = private_folder();
    let path = base.join("svc/app.env");
    fs::create_dir(base.join("svc")).unwrap();
    mode(&base.join("svc"), 0o700);
    let config = json!({"version": 1, "sinks": {"app-env": definition(&path, changes)}});
    let config = load(&write_config(&base, &config), &[own_uid()]).unwrap();
    Some(Lab { _keep: keep, base, sink: config.sinks[0].clone(), path })
}

macro_rules! lab {
    ($($changes:tt)*) => {
        match lab(json!({$($changes)*})) {
            Some(lab) => lab,
            None => return,
        }
    };
}

fn write(sink: &Sink, value: &str) -> Result<bool> {
    Host::system().write_sink(sink, value, || {})
}

fn files(folder: &Path) -> Vec<String> {
    let mut names: Vec<_> =
        fs::read_dir(folder).unwrap().map(|item| item.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    names
}

#[test]
fn a_write_keeps_other_lines_and_replaces_the_file() {
    let lab = lab!();
    fs::write(&lab.path, "PORT=8080\n# comment\nAPP_CLIENT_SECRET=old\nGITHUB_CLIENT_ID=abc").unwrap();
    mode(&lab.path, 0o640);
    assert_eq!(write(&lab.sink, SECRET), Ok(true));
    let wanted = format!("PORT=8080\n# comment\nAPP_CLIENT_SECRET={SECRET}\nGITHUB_CLIENT_ID=abc");
    assert_eq!(fs::read_to_string(&lab.path).unwrap(), wanted);
    assert_eq!(mode_of(&lab.path), 0o600);
    // The same content is not written again, but a wrong mode is repaired.
    assert_eq!(write(&lab.sink, SECRET), Ok(false));
    mode(&lab.path, 0o640);
    assert_eq!(write(&lab.sink, SECRET), Ok(true));
    // Others may have changed the other lines.
    mode(&lab.path, 0o660);
    assert_eq!(write(&lab.sink, SECRET), Err(refusal::FILE_WRITABLE));
    assert_eq!(files(&lab.base.join("svc")), ["app.env"]);
}

#[test]
fn an_access_list_is_checked_before_the_value_is_written() {
    fn folders_only(fd: std::os::fd::BorrowedFd<'_>) -> bool {
        let info = rustix::fs::fstat(fd).unwrap();
        let file = info.st_mode & 0o170000 == 0o100000;
        assert!(!file || info.st_size == 0);
        !file
    }
    let lab = lab!();
    let host = Host { private_acl: folders_only, ..Host::system() };
    assert_eq!(host.write_sink(&lab.sink, SECRET, || {}), Err(refusal::ACL));
    assert!(files(&lab.base.join("svc")).is_empty());
}

#[test]
fn a_missing_key_or_file_is_added() {
    let lab = lab!();
    assert_eq!(write(&lab.sink, SECRET), Ok(true));
    assert_eq!(fs::read_to_string(&lab.path).unwrap(), format!("APP_CLIENT_SECRET={SECRET}\n"));
    fs::write(&lab.path, "PORT=1").unwrap();
    assert_eq!(write(&lab.sink, SECRET), Ok(true));
    assert_eq!(fs::read_to_string(&lab.path).unwrap(), format!("PORT=1\nAPP_CLIENT_SECRET={SECRET}\n"));
}

#[test]
fn only_plain_assignments_are_edited() {
    let render = |text: &str| {
        render(text.as_bytes(), "APP_CLIENT_SECRET", "y")
            .map(|data| String::from_utf8(data.to_vec()).unwrap())
    };
    for (text, error) in [
        ("APP_CLIENT_SECRET=old PORT=8080\n", refusal::FILE_LINES),
        ("APP_CLIENT_SECRET=old # note\n", refusal::FILE_LINES),
        (": <<EOF\nAPP_CLIENT_SECRET=old\nEOF\n", refusal::FILE_LINES),
        ("echo hi\nA=1\n", refusal::FILE_LINES),
        // systemd would ignore an exported assignment.
        ("export APP_CLIENT_SECRET=x\n", refusal::FILE_EXPORT),
        ("APP_CLIENT_SECRET=a\nAPP_CLIENT_SECRET=b\n", refusal::FILE_KEY_TWICE),
        ("A=1\r\n", refusal::FILE_QUOTES),
        ("NOTE=\"first\nAPP_CLIENT_SECRET=inside a quoted value\"\n", refusal::FILE_QUOTES),
        ("A='x\nB=y'\n", refusal::FILE_QUOTES),
        ("A=x \\\n", refusal::FILE_QUOTES),
        ("# don't edit\nA=1\n", refusal::FILE_QUOTES),
    ] {
        assert_eq!(render(text), Err(error), "{text}");
    }
    assert_eq!(super::render(b"\xff\xfe", "A", "y"), Err(refusal::FILE_TEXT));
    assert_eq!(render("  APP_CLIENT_SECRET=old  \n").unwrap(), "  APP_CLIENT_SECRET=y\n");
    // U+2028 is not a line break for the programs that read these files.
    assert_eq!(
        render("OTHER=a\u{2028}APP_CLIENT_SECRET=x\n").unwrap(),
        "OTHER=a\u{2028}APP_CLIENT_SECRET=x\nAPP_CLIENT_SECRET=y\n"
    );
    assert_eq!(
        render("APP_CLIENT_SECRET_OLD=x\n").unwrap(),
        "APP_CLIENT_SECRET_OLD=x\nAPP_CLIENT_SECRET=y\n"
    );
}

#[test]
fn unsafe_paths_are_refused_and_nothing_is_written() {
    let lab = lab!();
    let outside = lab.base.join("outside.env");
    fs::write(&outside, "KEEP=1\n").unwrap();
    symlink(&outside, &lab.path).unwrap();
    assert_eq!(write(&lab.sink, SECRET), Err(refusal::FILE_KIND));
    fs::remove_file(&lab.path).unwrap();
    fs::hard_link(&outside, &lab.path).unwrap();
    assert_eq!(write(&lab.sink, SECRET), Err(refusal::FILE_OWNER));
    let at = |path: &Path| Sink { path: path.to_str().unwrap().to_owned(), ..lab.sink.clone() };
    let (real, linked, open) = (lab.base.join("real"), lab.base.join("linked"), lab.base.join("open"));
    fs::create_dir(&real).unwrap();
    symlink(&real, &linked).unwrap();
    assert_eq!(write(&at(&linked.join("app.env")), SECRET), Err(refusal::FOLDER));
    // Others can write the folder, or a folder above it.
    fs::create_dir_all(open.join("inner")).unwrap();
    mode(&open.join("inner"), 0o700);
    mode(&open, 0o777);
    for folder in [&open, &open.join("inner")] {
        assert_eq!(write(&at(&folder.join("app.env")), SECRET), Err(refusal::FOLDER_OWNER));
        assert!(!folder.join("app.env").exists());
    }
    assert_eq!(fs::read_to_string(&outside).unwrap(), "KEEP=1\n");
    assert!(!real.join("app.env").exists());
    let foreign = Sink { owner: "root".into(), ..lab.sink.clone() };
    assert_eq!(write(&foreign, SECRET), Err(refusal::DIRECT_OWNER));
    let missing = Sink { owner: "akdbx-no-such-user".into(), ..lab.sink.clone() };
    assert_eq!(write(&missing, SECRET), Err(refusal::ACCOUNT_MISSING));
}

#[test]
fn a_file_that_changes_during_the_write_is_kept() {
    // The check of the new file's access list is a moment between the read and the replacement.
    fn change(fd: std::os::fd::BorrowedFd<'_>) -> bool {
        let info = rustix::fs::fstat(fd).unwrap();
        let link = fs::read_link(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&fd))).unwrap();
        if info.st_mode & 0o170000 == 0o100000 && link.to_string_lossy().ends_with(".tmp") {
            fs::write(link.with_file_name("app.env"), "OTHER=writer\n").unwrap();
        }
        true
    }
    if !cfg!(target_os = "linux") {
        return;
    }
    let lab = lab!();
    let host = Host { private_acl: change, ..Host::system() };
    assert_eq!(host.write_sink(&lab.sink, SECRET, || panic!("no restart")), Err(refusal::FILE_CHANGED));
    assert_eq!(fs::read_to_string(&lab.path).unwrap(), "OTHER=writer\n");
    assert_eq!(files(&lab.base.join("svc")), ["app.env"]);
}

#[test]
fn values_that_need_quotes_are_refused() {
    let lab = lab!();
    let long = "x".repeat(4097);
    for value in
        ["", "~/token", "a:~/b", "a b", "a\nb", "a\"b", "a'b", "a$b", "a#b", "a`b", "a\\b", &long, "\u{e9}"]
    {
        assert_eq!(write(&lab.sink, value), Err(refusal::VALUE), "{value}");
    }
    assert!(!lab.path.exists());
    assert_eq!(write(&lab.sink, &long[1..]), Ok(true));
}

#[test]
fn invalid_definitions_are_refused() {
    let file = Path::new("/srv/app/app.env");
    assert!(validate_sink("app-env", &definition(file, json!({}))).is_ok());
    for name in ["../evil", "UPPER", "", "-a", "a-", &"a".repeat(65)] {
        assert_eq!(validate_sink(name, &definition(file, json!({}))), Err(refusal::NAME), "{name}");
    }
    for change in [
        json!({"path": "relative/app.env"}),
        json!({"path": "/tmp/../etc/passwd"}),
        json!({"path": "/tmp/x/"}),
        json!({"path": "//tmp/x"}),
        json!({"path": "/"}),
        json!({"key": "BAD KEY"}),
        json!({"mode": "0666"}),
        json!({"mode": "4600"}),
        json!({"mode": "0400"}),
        json!({"mode": 384}),
        json!({"writer": "sudo"}),
        json!({"entry_origin": "http://login.example.com"}),
        json!({"entry_origin": "https://login.example.com:0"}),
        json!({"field": "Pass word"}),
        json!({"field": "password"}),
        json!({"field": "akdbx_x"}),
        json!({"extra": 1}),
    ] {
        let value = definition(file, change.clone());
        assert_eq!(validate_sink("ok", &value), Err(refusal::DEFINITION), "{change}");
    }
    for restart in [
        json!({}),
        json!([]),
        json!({"argv": []}),
        json!({"argv": ["systemctl", "restart", "x"]}),
        json!({"argv": ["/opt/a=b/restart"]}),
        json!({"argv": ["/bin/true", ""]}),
        json!({"argv": ["/bin/true"], "env": {"PATH": "/tmp"}}),
        json!({"argv": ["/bin/true"], "env": null}),
        json!({"argv": ["/bin/true"], "user": "Bad User"}),
        json!({"argv": ["/bin/true"], "shell": true}),
    ] {
        let value = definition(file, json!({"restart": restart.clone()}));
        assert_eq!(validate_sink("ok", &value), Err(refusal::RESTART), "{restart}");
    }
}

#[test]
fn untrusted_configuration_files_are_refused() {
    let lab = lab!();
    let mine = &[own_uid()];
    let path = lab.base.join("sinks.json");
    mode(&path, 0o622);
    assert_eq!(load(&path, mine), Err(refusal::CONFIG_UNTRUSTED));
    mode(&path, 0o600);
    symlink(&path, lab.base.join("link.json")).unwrap();
    assert_eq!(load(&lab.base.join("link.json"), mine), Err(refusal::CONFIG_UNAVAILABLE));
    assert_eq!(load(&lab.base.join("absent.json"), mine), Err(refusal::CONFIG_UNAVAILABLE));
    assert_eq!(load_config("sinks.json", mine), Err(refusal::CONFIG_PATH));
    // Only root may own the configuration of the helper.
    assert!(load(&path, &[0]).is_err());
    mode(&lab.base, 0o777);
    assert_eq!(load(&path, mine), Err(refusal::CONFIG_FOLDER));
    mode(&lab.base, 0o700);
    fs::write(&path, " ".repeat(MAX_CONFIG + 1)).unwrap();
    assert_eq!(load(&path, mine), Err(refusal::CONFIG_UNTRUSTED));
}

#[test]
fn a_configuration_has_only_known_parts() {
    let read = |value: Value| parse_config(value.to_string().as_bytes());
    let helper = definition(Path::new("/srv/app.env"), json!({"writer": "root-helper"}));
    assert_eq!(read(json!({"version": 1, "sinks": {"a": helper.clone()}})), Err(refusal::HELPER_NEEDED));
    let good = json!({"version": 1.0, "sinks": {"a": helper}, "helper_socket": "/run/s", "broker_uids": [7]});
    let config = read(good).unwrap();
    assert_eq!((config.sink("a").is_some(), config.broker_uids.contains(&7)), (true, true));
    assert_eq!(parse_config(b"{"), Err(refusal::CONFIG_JSON));
    for (value, error) in [
        (json!([]), refusal::CONFIG_FORM),
        (json!({"version": 2, "sinks": {}}), refusal::CONFIG_FORM),
        (json!({"version": 1}), refusal::CONFIG_FORM),
        (json!({"version": 1, "sinks": {}, "more": 1}), refusal::CONFIG_FORM),
        (json!({"version": 1, "sinks": {}, "helper_socket": "run"}), refusal::HELPER_PATH),
        (json!({"version": 1, "sinks": {}, "broker_uids": [0]}), refusal::BROKER_UIDS),
        (json!({"version": 1, "sinks": {}, "broker_uids": [true]}), refusal::BROKER_UIDS),
        (json!({"version": 1, "sinks": {}, "broker_uids": null}), refusal::BROKER_UIDS),
    ] {
        assert_eq!(read(value.clone()), Err(error), "{value}");
    }
}

#[test]
fn the_helper_of_root_never_restarts_as_root() {
    fn accounts(name: &str) -> Option<u32> {
        match name {
            "root" | "toor" => Some(0),
            "missing" => None,
            _ => Some(own_uid()),
        }
    }
    let lab = lab!("restart": {"argv": ["/bin/true"], "env": {"LD_PRELOAD": "/tmp/x.so"}});
    let root = Host { euid: 0, user: accounts, ..Host::system() };
    let with_user = |user: Option<&str>| {
        let restart = Restart { user: user.map(str::to_owned), ..lab.sink.restart.clone().unwrap() };
        Sink { restart: Some(restart), ..lab.sink.clone() }
    };
    for (user, error) in
        [("root", refusal::RESTART_ROOT), ("toor", refusal::RESTART_ROOT), ("missing", refusal::RESTART_USER)]
    {
        // The refusal comes before the value is written.
        assert_eq!(root.deliver(&with_user(Some(user)), SECRET), Err(error));
        assert!(!lab.path.exists());
    }
    // By default it is the sink owner. The variables apply only after the change of the account.
    let path = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    let sink = with_user(None);
    assert_eq!(
        root.restart_plan(&sink).unwrap().unwrap(),
        [
            "/usr/sbin/runuser",
            "-u",
            &USER,
            "--",
            "/usr/bin/env",
            "-i",
            path,
            "LD_PRELOAD=/tmp/x.so",
            "/bin/true"
        ]
    );
    assert_eq!(root.restart_environment(&sink), [("PATH", &path[5..])]);
    let host = Host::system();
    assert_eq!(host.restart_environment(&sink)[1], ("LD_PRELOAD", "/tmp/x.so"));
    assert_eq!(host.restart_plan(&with_user(Some("root"))), Err(refusal::RESTART_OTHER));
    assert_eq!(host.restart_plan(&with_user(Some(&USER))).unwrap().unwrap(), ["/bin/true"]);
}

#[test]
fn a_restart_runs_with_its_fixed_command_and_environment() {
    let deliver = |lab: &Lab| Host::system().deliver(&lab.sink, SECRET);
    let (_keep, base) = private_folder();
    let out = base.join("restarted");
    let script = "printf '%s %s %s' \"$MARK\" \"$PWD\" \"$(ls /proc/self/fd | wc -l)\" > \"$OUT\"";
    let lab = lab!("restart": {"argv": ["/bin/sh", "-c", script], "env": {"MARK": "restarted", "OUT": out}});
    assert_eq!(deliver(&lab), Ok(Some(true)));
    let written = fs::read_to_string(&out).unwrap();
    assert!(written.starts_with("restarted / "), "{written}");
    if cfg!(target_os = "linux") {
        // The standard descriptors and the one of the listed folder, and none of this process.
        assert_eq!(written, "restarted / 4");
    }
    assert_eq!(deliver(&lab!("restart": {"argv": ["/bin/false"]})), Ok(Some(false)));
    assert_eq!(deliver(&lab!("restart": {"argv": ["/no/such/program"]})), Ok(Some(false)));
    assert_eq!(deliver(&lab!()), Ok(None));
}

#[test]
fn a_restart_runs_while_the_sink_is_locked() {
    let lab = lab!();
    if !Path::new("/usr/bin/flock").exists() {
        return;
    }
    // The probe finds the lock taken, and then ends with 7.
    let folder = lab.base.join("svc");
    let script = format!("/usr/bin/flock -n -E 7 {} true; test $? -eq 7", folder.display());
    let argv = ["/bin/sh", "-c", &script].map(str::to_owned).into();
    let sink = Sink { restart: Some(Restart { argv, user: None, env: Vec::new() }), ..lab.sink };
    assert_eq!(Host::system().deliver(&sink, SECRET), Ok(Some(true)));
}

#[test]
fn a_restart_that_takes_too_long_ends_with_its_children() {
    let (_keep, base) = private_folder();
    let marker = base.join("late");
    let script = "(sleep 1; touch \"$M\") & wait";
    let lab = lab!("restart": {"argv": ["/bin/sh", "-c", script], "env": {"M": marker}});
    let host = Host { restart_timeout: 0.3, ..Host::system() };
    assert_eq!(host.deliver(&lab.sink, SECRET), Ok(Some(false)));
    thread::sleep(Duration::from_millis(1200));
    assert!(!marker.exists());
}

#[test]
fn a_busy_sink_is_refused_after_a_short_wait() {
    let lab = lab!();
    let folder = fs::File::open(lab.base.join("svc")).unwrap();
    rustix::fs::flock(&folder, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let host = Host { lock_timeout: 0.2, ..Host::system() };
    assert_eq!(host.write_sink(&lab.sink, SECRET, || {}), Err(refusal::BUSY));
    assert!(!lab.path.exists());
}

fn exchange(config: &Config, request: &[u8]) -> Value {
    let (mut server, mut client) = UnixStream::pair().unwrap();
    thread::scope(|scope| {
        // A long request does not fit in the socket, and the helper does not read it to its end.
        scope.spawn(|| (&client).write_all(request).and_then(|()| client.shutdown(Shutdown::Write)));
        serve_connection(&Host::system(), &mut server, config);
        drop(server);
    });
    let mut reply = String::new();
    // A request that was not read to its end resets the connection after the reply.
    let _ = client.read_to_string(&mut reply);
    assert!(reply.ends_with('\n') && !reply.contains(SECRET), "{reply}");
    serde_json::from_str(&reply).unwrap()
}

#[test]
fn the_helper_checks_the_peer_the_sink_and_the_field() {
    let lab = lab!();
    let other = lab.path.with_file_name("other.env");
    let config = json!({
        "version": 1, "helper_socket": "/run/akdbx-test.sock", "broker_uids": [own_uid()], "sinks": {
            "app-env": definition(&lab.path, json!({"writer": "root-helper"})),
            "direct-env": definition(&other, json!({})),
        }
    });
    let mut config = load(&write_config(&lab.base, &config), &[own_uid()]).unwrap();
    let good = json!({
        "sink_protocol": 1, "sink": "app-env", "field": "client_secret", "value": SECRET,
        "sink_digest": sink_digest(&config.sinks[0]),
    });
    let send = |config: &Config, request: &Value| exchange(config, format!("{request}\n").as_bytes());
    assert_eq!(send(&config, &good), json!({"ok": true, "restarted": null}));
    assert_eq!(fs::read_to_string(&lab.path).unwrap(), format!("APP_CLIENT_SECRET={SECRET}\n"));
    for (key, value, error) in [
        ("sink", json!("../app-env"), refusal::UNKNOWN),
        ("sink", json!("direct-env"), refusal::UNKNOWN),
        ("sink", json!(["app-env"]), refusal::UNKNOWN),
        ("field", json!("other"), refusal::FIELD),
        ("sink_protocol", json!(2), refusal::REQUEST),
        ("sink_protocol", json!(true), refusal::REQUEST),
        ("sink_protocol", json!(1.0), refusal::REQUEST),
        ("extra", json!(1), refusal::REQUEST),
        ("value", json!("a b"), refusal::VALUE),
        ("value", json!(5), refusal::VALUE),
        ("sink_digest", json!("0".repeat(64)), refusal::DIGEST),
    ] {
        let mut bad = good.clone();
        bad[key] = value;
        assert_eq!(send(&config, &bad), json::refused(error.0), "{key}");
    }
    assert!(!other.exists());
    let long = format!("{}\n", " ".repeat(20_000));
    assert_eq!(exchange(&config, long.as_bytes()), json::refused("request too large"));
    assert_eq!(exchange(&config, b"{}\n{}"), json::refused("unexpected request data"));
    assert_eq!(exchange(&config, b"[]\n \n"), json::refused("invalid request"));
    let failed = json::refused("sink helper failed; nothing confirmed");
    assert_eq!(exchange(&config, b"{\n"), failed);
    config.broker_uids = [own_uid() + 1].into();
    assert_eq!(send(&config, &good), json::refused("caller is not an allowed broker"));
}

#[test]
fn only_root_runs_the_helper() {
    if own_uid() != 0 {
        assert_eq!(main(), 2);
    }
}
