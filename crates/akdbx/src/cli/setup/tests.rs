//! Every stage with a temporary home, synthetic files and scripted programs: no browser, network or service.

use super::host::{Capture, HostState, SavedRelay};
use super::*;
use crate::cli::commands;
use crate::extension_host::build::EXTENSION_KEY;
use crate::extension_route::FIREFOX_EXTENSION_ID;
use crate::relay::fakes::{Authority, now};
use crate::testing::private_folder;
use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::OnceLock;
use tempfile::TempDir;

const RELAY: &str = "https://k3x7q2mbn5vd.akdbx.link:8443";
const MOVED: &str = "https://k3x7q2mbn5vd.akdbx.link";
const UNLOCK_URL: &str = "https://localhost:9443/?token=synthetic";

type Tool = Box<dyn Fn(&[String]) -> Finished>;

/// The scripted programs and parts.
struct Script {
    calls: RefCell<Vec<(Vec<String>, Option<u32>)>>,
    enabled: Cell<bool>,
    tools: RefCell<HashMap<&'static str, Tool>>,
    /// The state of the broker before a start of the service.
    status: RefCell<Status>,
    answer: Value,
    /// The status requests that find no broker after its start.
    slow: Cell<u32>,
    /// The first answered request finds that the relay moved.
    moves: Cell<bool>,
    relay: RefCell<Option<SavedRelay>>,
    host: ThisComputer,
    links: RefCell<Vec<(PathBuf, PathBuf)>>,
}

struct Lab {
    _folder: TempDir,
    base: PathBuf,
    home: PathBuf,
    vault: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    program: PathBuf,
    environment: HashMap<String, String>,
    which: Vec<&'static str>,
    platform: Platform,
    script: Script,
}

struct Outcome {
    code: i32,
    out: String,
    err: String,
    answer: Value,
}

impl Outcome {
    fn stage(&self, name: &str) -> &Value {
        &self.answer["stages"][name]
    }

    fn states(&self, names: &[&str]) -> Vec<&str> {
        names.iter().map(|name| self.stage(name)["state"].as_str().unwrap()).collect()
    }

    #[track_caller]
    fn ok(self) -> Outcome {
        assert!(self.code == 0 && self.answer["ok"] == true, "{} {}", self.answer, self.err);
        self
    }

    fn steps(&self) -> Vec<&str> {
        self.answer["user_steps"].as_array().unwrap().iter().filter_map(Value::as_str).collect()
    }

    fn has_step(&self, part: &str) -> bool {
        self.steps().iter().any(|step| step.contains(part))
    }

    #[track_caller]
    fn error(&self, stage: &str, part: &str) {
        let stage = self.stage(stage);
        assert!(stage["state"] == "failed" && stage["error"].as_str().unwrap().contains(part), "{stage}");
    }
}

fn done(stdout: impl Into<String>) -> Finished {
    Finished { status: 0, stdout: stdout.into(), stderr: String::new() }
}

fn failed(stderr: &str) -> Finished {
    Finished { status: 1, stdout: String::new(), stderr: stderr.to_owned() }
}

fn write(path: &Path, text: impl AsRef<[u8]>, mode: u32) {
    folder(path.parent().unwrap());
    std::fs::write(path, text).unwrap();
    chmod(path, mode);
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
}

/// Make private folders, whatever the umask.
fn folder(path: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path).unwrap();
}

fn mode(path: &Path) -> u32 {
    path.symlink_metadata().unwrap().permissions().mode() & 0o777
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

/// A manifest of an extension build.
fn manifest(browser: &str) -> String {
    let manifest = if browser == "firefox" {
        json!({"browser_specific_settings": {"gecko": {"id": FIREFOX_EXTENSION_ID}}})
    } else {
        json!({"key": EXTENSION_KEY})
    };
    manifest.to_string()
}

fn built_format(path: &Path) -> &'static str {
    let text = read(&path.join("manifest.json"));
    if text == manifest("firefox") { "firefox" } else { "chrome" }
}

/// A key and certificates for `localhost` and 127.0.0.1, and for `localhost` only.
fn certificates() -> &'static [String; 3] {
    static MADE: OnceLock<[String; 3]> = OnceLock::new();
    MADE.get_or_init(|| {
        let key = crate::relay::new_key();
        let authority = Authority::new("setup test");
        let chain = |names: &[&str]| authority.chain(&key, names, now() - 86400, now() + 86400);
        [
            crate::relay::key_to_pem(&key).to_string(),
            chain(&["localhost", "127.0.0.1"]),
            chain(&["localhost"]),
        ]
    })
}

impl Script {
    fn commands(&self) -> Vec<Vec<String>> {
        self.calls.borrow().iter().map(|(argv, _)| argv.clone()).collect()
    }

    /// The commands of `systemctl --user`.
    fn systemctl(&self) -> Vec<String> {
        let commands = self.commands();
        let own = commands.iter().filter(|argv| argv[0] == "/usr/bin/systemctl" && argv[1] == "--user");
        own.map(|argv| argv[2..].join(" ")).collect()
    }

    fn is_started(&self) -> bool {
        self.commands().iter().any(|argv| argv.contains(&"start".to_owned()))
    }

    fn run(&self, argv: &[String], limits: Limits) -> Finished {
        self.calls.borrow_mut().push((argv.to_vec(), limits.umask));
        let has = |word: &str| argv.iter().any(|argument| argument == word);
        let after = |word: &str| {
            let place = argv.iter().position(|argument| argument == word);
            place.and_then(|place| argv.get(place + 1)).cloned()
        };
        let name = argv[0].rsplit('/').next().unwrap();
        if let Some(tool) = self.tools.borrow().get(name) {
            return tool(argv);
        }
        match name {
            "akdbx" if has("relay") => done(json!({"ok": true, "origin": RELAY}).to_string()),
            "akdbx" if has("install") => {
                let files = self.host.host_state(&after("--browser").unwrap(), argv[0].as_ref(), None).files;
                if files.manifest.exists() {
                    return failed(r#"{"ok": false, "error": "another host is registered"}"#);
                }
                write(&files.launcher, "launcher", 0o700);
                write(&files.manifest, "{}", 0o600);
                done(r#"{"ok": true}"#)
            }
            "akdbx" if has("build") => {
                let browser = after("--browser").unwrap_or("chrome".into());
                let folder = PathBuf::from(after("--output").unwrap());
                write(&folder.join("manifest.json"), manifest(&browser), 0o600);
                write(&folder.join("config.js"), "current", 0o600);
                done(r#"{"ok": true}"#)
            }
            "systemctl" if argv[2] == "is-enabled" => match self.enabled.get() {
                true => done("enabled\n"),
                false => Finished { status: 1, ..done("disabled\n") },
            },
            "systemctl" => {
                self.enabled.set(self.enabled.get() || argv[2] == "enable");
                done("")
            }
            _ => done(""),
        }
    }

    fn status(&self, origin: &str) -> Status {
        let status = self.status.borrow().clone();
        if status != Status::NotRunning || !self.is_started() {
            return status;
        }
        let move_relay = || {
            let mut relay = self.relay.borrow_mut();
            relay.as_mut().unwrap().origin = MOVED.to_owned();
        };
        if self.slow.get() > 0 {
            self.slow.set(self.slow.get() - 1);
            if self.slow.get() == 0 {
                // The broker saved the move; its socket listens next.
                move_relay();
            }
            return Status::NotRunning;
        }
        if self.moves.take() {
            move_relay();
            return Status::Failed("ValueError");
        }
        if self.relay.borrow().is_some() {
            assert_eq!(origin, MOVED);
        }
        Status::Answer(self.answer.as_object().unwrap().clone())
    }
}

impl Parts for Script {
    fn host_state(&self, browser: &str, program: &Path, socket: Option<&str>) -> HostState {
        let state = self.host.host_state(browser, program, socket);
        HostState { installed: std::fs::read(&state.files.manifest).is_ok_and(|text| text == b"{}"), ..state }
    }

    fn extension_built(&self, browser: &str, folder: &Path) -> bool {
        let is = |name: &str, text: &str| {
            std::fs::read(folder.join(name)).is_ok_and(|data| data == text.as_bytes())
        };
        is("manifest.json", &manifest(browser)) && is("config.js", "current")
    }

    fn extension_archive(&self, browser: &str, signed: bool) -> String {
        self.host.extension_archive(browser, signed)
    }

    fn saved_relay(&self) -> Result<Option<SavedRelay>, String> {
        Ok(self.relay.borrow().clone())
    }

    fn relay_certificate(&self, _: &str) -> Result<bool, String> {
        Ok(true)
    }

    fn capture_config(&self) -> PathBuf {
        self.host.home.join(".config/akdbx/browser-import.json")
    }

    fn capture_matches(&self, _: &Capture<'_>) -> bool {
        false
    }

    fn agent_configuration(
        &self,
        argv: &[String],
        environment: &[(String, String)],
    ) -> Result<Vec<u8>, String> {
        Ok(json!([argv, environment]).to_string().into())
    }

    fn agent_read(&self, path: &Path) -> Result<Option<Vec<u8>>, String> {
        Ok(std::fs::read(path).ok())
    }

    fn agent_install(&self, path: &Path, data: &[u8], _: Option<&[u8]>) -> Result<(), String> {
        write(path, data, 0o600);
        Ok(())
    }

    fn private_folder(&self, path: &Path) -> Result<(), String> {
        make_folder(path, true, true)
    }

    fn replace_private(&self, path: &Path, data: &[u8]) -> Result<(), String> {
        write(path, data, 0o600);
        Ok(())
    }

    fn windows_vault(&self, _: &Path, _: Option<&Path>) -> Result<Option<String>, String> {
        Ok(None)
    }

    fn link(&self, source: &Path, target: &Path) -> Result<(), String> {
        self.links.borrow_mut().push((source.to_owned(), target.to_owned()));
        self.host.link(source, target)
    }
}

impl Lab {
    fn new() -> Lab {
        let (temporary, base) = private_folder();
        let home = base.join("home");
        for name in [".config", ".local", ".claude", ".codex"] {
            folder(&home.join(name));
        }
        let (vault, program) = (base.join("vaults/synthetic.kdbx"), base.join("prefix/bin/akdbx"));
        let (cert, key) = (base.join("cert.pem"), base.join("key.pem"));
        write(&vault, "synthetic encrypted vault", 0o600);
        write(&program, "program", 0o700);
        write(&base.join("prefix/share/akdbx/skills/akdbx/SKILL.md"), "skill", 0o600);
        write(&cert, &certificates()[1], 0o600);
        write(&key, &certificates()[0], 0o600);
        let environment = HashMap::from([("DISPLAY".to_owned(), ":7".to_owned())]);
        let script = Script {
            calls: RefCell::default(),
            enabled: false.into(),
            tools: RefCell::default(),
            status: Status::NotRunning.into(),
            answer: json!({"ok": true, "locked": true, "version": VERSION, "unlock_url": UNLOCK_URL,
                           "fill_routes": ["cdp", "extension"], "default_fill_route": "extension"}),
            slow: 0.into(),
            moves: false.into(),
            relay: None.into(),
            host: ThisComputer { environment: HashMap::new(), home: home.clone() },
            links: RefCell::default(),
        };
        let which = vec!["systemctl"];
        let platform = Platform::Linux;
        Lab {
            _folder: temporary,
            base,
            home,
            vault,
            cert,
            key,
            program,
            environment,
            which,
            platform,
            script,
        }
    }

    fn with_system<T>(&self, action: impl FnOnce(System<'_>) -> T) -> T {
        let which = |name: &str| self.which.contains(&name).then(|| format!("/usr/bin/{name}"));
        action(System {
            run: &|argv, limits| Ok(self.script.run(argv, limits)),
            status: &|origin| self.script.status(origin),
            which: &which,
            sleep: &|_| {},
            parts: &self.script,
            environment: self.environment.clone(),
            home: self.home.clone(),
            program: self.program.clone(),
            platform: self.platform,
            uid: 1000,
        })
    }

    fn set(&mut self, name: &str, value: &str) {
        self.environment.insert(name.to_owned(), value.to_owned());
    }

    fn parse(&self, words: &[&str]) -> (Matches, Broker) {
        let at = words
            .iter()
            .take_while(|word| word.starts_with("--unlock-origin") || word.starts_with("--socket"));
        let global = at.count();
        let words = [&words[..global], &["setup"], &words[global..]].concat();
        let words: Vec<OsString> = words.into_iter().map(OsString::from).collect();
        let args =
            commands::parser().parse(words.clone()).unwrap_or_else(|exit| panic!("{words:?} {}", exit.error));
        let own = self.base.join("run/akdbx/akdbx.sock");
        let broker = Broker {
            socket: args.path("socket").map_or(own, Path::to_owned),
            socket_explicit: args.is_set("socket"),
            origin: args.text("unlock_origin").map(str::to_owned),
        };
        (args, broker)
    }

    /// Run with exactly these words, and with these answers at a terminal.
    fn run_words(&self, words: &[&str], answers: Option<&[&str]>) -> Outcome {
        self.script.calls.borrow_mut().clear();
        let (args, broker) = self.parse(words);
        let (out, err) = (RefCell::new(String::new()), RefCell::new(String::new()));
        let output = Output {
            out: &|text| out.borrow_mut().push_str(text),
            err: &|text| err.borrow_mut().push_str(text),
        };
        let rest = RefCell::new(answers.unwrap_or_default().iter());
        let ask = || rest.borrow_mut().next().map(|answer| format!("{answer}\n"));
        let ask: &dyn Fn() -> Option<String> = &ask;
        let code = self.with_system(|system| run_with(&args, broker, system, &output, answers.map(|_| ask)));
        assert_eq!(rest.borrow().len(), 0, "{}", out.borrow());
        let (out, err) = (out.into_inner(), err.into_inner());
        let answer = if args.flag("json") { serde_json::from_str(&out).unwrap() } else { Value::Null };
        Outcome { code, out, err, answer }
    }

    /// Run without questions, with the vault and the certificate.
    fn run(&self, words: &[&str]) -> Outcome {
        self.run_global(&[], words)
    }

    fn run_global(&self, global: &[&str], words: &[&str]) -> Outcome {
        let [vault, cert, key] = [&self.vault, &self.cert, &self.key].map(|path| path.to_str().unwrap());
        let own = ["--yes", "--json", "--vault", vault, "--tls-cert", cert, "--tls-key", key];
        self.run_words(&[global, &own, words].concat(), None)
    }

    /// Answer the questions about the certificate with flags.
    fn ask(&self, answers: &[&str]) -> Outcome {
        let [cert, key] = [&self.cert, &self.key].map(|path| path.to_str().unwrap());
        self.run_words(&["--tls-cert", cert, "--tls-key", key], Some(answers))
    }

    fn unit(&self) -> PathBuf {
        self.home.join(".config/systemd/user/akdbx.service")
    }

    fn state(&self) -> PathBuf {
        self.home.join(".config/akdbx/setup.json")
    }

    fn saved(&self) -> Value {
        serde_json::from_str(&read(&self.state())).unwrap()
    }

    fn save(&self, state: &Value) {
        write(&self.state(), state.to_string(), 0o600);
    }

    fn data(&self, name: &str) -> PathBuf {
        self.home.join(".local/share/akdbx").join(name)
    }
}

fn dirs(outcome: &Outcome) -> HashMap<String, PathBuf> {
    serde_json::from_value(outcome.stage("fill")["extension_dirs"].clone()).unwrap()
}

#[test]
fn a_run_without_questions_sets_up_every_selected_stage() {
    let mut lab = Lab::new();
    for (name, value) in [
        ("WAYLAND_DISPLAY", "wayland-3"),
        ("XDG_SESSION_TYPE", "wayland"),
        ("HYPRLAND_INSTANCE_SIGNATURE", "fixture"),
        ("XDG_CURRENT_DESKTOP", "Hyprland"),
    ] {
        lab.set(name, value);
    }
    let outcome = lab.run(&["--start-at-login", "--browser", "chrome", "--link-skill"]).ok();
    let state =
        outcome.states(&["system", "vault", "page", "access", "login", "fill", "features", "skill", "final"]);
    assert_eq!(state, ["ok", "ok", "ok", "ok", "changed", "changed", "ok", "changed", "ok"]);
    assert_eq!(outcome.stage("vault")["writes"], true);
    assert_eq!(outcome.stage("page")["names"], json!(["localhost", "127.0.0.1"]));
    let access = json!({"state": "ok", "access": "local", "origin": "https://localhost:9443"});
    assert_eq!(*outcome.stage("access"), access);
    assert_eq!(outcome.stage("system")["desktop"], "Wayland desktop (XWayland DISPLAY=:7)");
    let program = lab.program.display();
    let exec = format!(
        "ExecStart=\"@{program}\" \"{program}\" \"--unlock-origin\" \"https://localhost:9443\" \"serve\" \"{}\" \
         \"--no-print-unlock-link\" \"--tls-cert\" \"{}\" \"--tls-key\" \"{}\" \"--default-fill-route\" \"extension\"",
        lab.vault.display(),
        lab.cert.display(),
        lab.key.display()
    );
    let unit = [
        "# akdbx-setup: written by akdbx setup. Run akdbx setup again to change it.",
        "[Unit]",
        "Description=akdbx KeePass autofill broker (starts locked; unlock on its private page)",
        "PartOf=graphical-session.target",
        "After=graphical-session-pre.target",
        "",
        "[Service]",
        "Type=simple",
        &exec,
        "UnsetEnvironment=AKDBX_UNLOCK_ORIGIN",
        "UMask=0077",
        "Restart=on-failure",
        "RestartSec=10",
        "RestartPreventExitStatus=2",
        "",
        "[Install]",
        "WantedBy=graphical-session.target",
        "",
    ];
    assert_eq!((read(&lab.unit()), mode(&lab.unit())), (unit.join("\n"), 0o600));
    assert_eq!(
        lab.script.systemctl(),
        [
            "daemon-reload",
            "is-enabled akdbx.service",
            "enable akdbx.service",
            "unset-environment XAUTHORITY",
            "import-environment DISPLAY WAYLAND_DISPLAY XDG_CURRENT_DESKTOP HYPRLAND_INSTANCE_SIGNATURE \
             XDG_SESSION_TYPE",
            "start akdbx.service",
        ]
    );
    assert!(lab.home.join(".config/google-chrome/NativeMessagingHosts/org.akdbx.extension.json").is_file());
    assert_eq!(built_format(&lab.data("extension")), "chrome");
    assert!(outcome.has_step("Confirm only https://localhost:9443") && outcome.has_step("Load unpacked"));
    let source = lab.base.join("prefix/share/akdbx/skills/akdbx");
    for agent in [".claude", ".codex"] {
        assert_eq!(lab.home.join(agent).join("skills/akdbx").read_link().unwrap(), source);
    }
    let broker = &outcome.answer["broker"];
    assert_eq!((&broker["unlock_url"], &broker["running"]), (&json!(UNLOCK_URL), &json!(true)));
    let saved = lab.saved();
    assert_eq!(mode(&lab.state()), 0o600);
    assert_eq!((&saved["vault"], &saved["browsers"]), (&json!(lab.vault), &json!(["chrome"])));
    assert_eq!(saved["start_at_login"], true);
}

#[test]
fn a_second_run_changes_nothing() {
    let lab = Lab::new();
    let options = ["--yes", "--json", "--start-at-login", "--browser", "edge", "--link-skill"];
    lab.run(&options[2..]).ok();
    let outcome = lab.run_words(&options, None).ok();
    assert_eq!(outcome.states(&["login", "fill", "skill"]), ["changed", "done", "done"]);
    *lab.script.status.borrow_mut() = Status::Answer(lab.script.answer.as_object().unwrap().clone());
    let outcome = lab.run_words(&options, None).ok();
    assert_eq!(outcome.states(&["login", "fill", "skill"]), ["done", "done", "done"]);
    assert_eq!(lab.script.commands().len(), 1);
    assert_eq!(lab.script.systemctl(), ["is-enabled akdbx.service"]);
    // A folder of another build is written again.
    write(&lab.data("extension/config.js"), "older", 0o600);
    lab.run_words(&options, None).ok();
    assert_eq!(read(&lab.data("extension/config.js")), "current");
}

#[test]
fn a_dry_run_changes_nothing() {
    let lab = Lab::new();
    let [vault, cert, key] = [&lab.vault, &lab.cert, &lab.key].map(|path| path.to_str().unwrap());
    let words = ["--dry-run", "--json", "--vault", vault, "--tls-cert", cert, "--tls-key", key];
    let more = ["--start-at-login", "--browser", "chrome", "--link-skill"];
    let outcome = lab.run_words(&[&words[..], &more].concat(), None).ok();
    assert_eq!(outcome.answer["dry_run"], true);
    assert_eq!(outcome.states(&["login", "fill", "skill"]), ["planned"; 3]);
    assert!(lab.script.commands().is_empty() && !lab.unit().exists() && !lab.state().exists());
    assert!(!lab.home.join(".claude/skills").exists() && !lab.data("").exists());
    assert!(
        outcome.err.contains("(dry run: nothing changes)") && outcome.err.contains("Will write the systemd")
    );
}

#[test]
fn a_run_needs_a_terminal_yes_or_a_dry_run() {
    let lab = Lab::new();
    let outcome = lab.run_words(&["--vault", "/x.kdbx"], None);
    assert!(outcome.code == 2 && outcome.err.contains("add --yes") && lab.script.commands().is_empty());
    // The end of the input.
    let outcome = lab.run_words(&[], Some(&[]));
    assert!(outcome.code == 130 && outcome.err.contains("Run it again to continue"));
    assert!(lab.script.commands().is_empty());
}

#[test]
fn each_extension_format_gets_its_folder() {
    for browsers in [&["firefox"][..], &["firefox", "chrome"]] {
        let lab = Lab::new();
        let given = lab.home.join("custom-addon");
        let mut words = vec!["--extension-dir", given.to_str().unwrap()];
        words.extend(browsers.iter().flat_map(|browser| ["--browser", browser]));
        let outcome = lab.run(&words).ok();
        assert_eq!(outcome.stage("fill")["extension_dir"], json!(given));
        let folders = dirs(&outcome);
        assert_eq!(folders.len(), browsers.len());
        for (browser, path) in folders {
            let separate = browsers.len() > 1 && browser == "firefox";
            assert_eq!(path, if separate { lab.home.join("custom-addon-firefox") } else { given.clone() });
            assert_eq!(built_format(&path), browser);
        }
    }
}

#[test]
fn a_second_browser_keeps_the_folder_of_the_first() {
    for (given, first, second) in [
        (None, "firefox", "chrome"),
        (Some("custom-addon"), "firefox", "chrome"),
        (Some(".local/share/akdbx/extension"), "firefox", "chrome"),
        (Some(".local/share/akdbx/extension-firefox"), "chrome", "firefox"),
    ] {
        let lab = Lab::new();
        let given = given.map(|given| lab.home.join(given));
        let mut words = vec!["--browser", first];
        words.extend(given.iter().flat_map(|given| ["--extension-dir", given.to_str().unwrap()]));
        let before = dirs(&lab.run(&words).ok())[first].clone();
        assert!(given.is_none_or(|given| given == before));
        let folders = dirs(&lab.run(&["--browser", first, "--browser", second]).ok());
        assert!(folders[first] == before && folders[second] != before, "{folders:?}");
        for (browser, path) in &folders {
            assert_eq!(built_format(path), browser);
        }
    }
}

#[test]
fn saved_folders_of_the_other_format_are_kept_apart() {
    // An earlier version saved the default folder, which now holds a Firefox build.
    for alias in [false, true] {
        let lab = Lab::new();
        let base = lab.data("extension");
        write(&base.join("manifest.json"), manifest("firefox"), 0o600);
        let mut state = json!({"version": "0.44.0", "browsers": [], "extension_dir": base});
        let link = lab.home.join("firefox-alias");
        if alias {
            symlink(&base, &link).unwrap();
            state["firefox_extension_dir"] = json!(link);
        }
        lab.save(&state);
        let folders = dirs(&lab.run(&["--browser", "chrome", "--browser", "firefox"]).ok());
        assert_eq!(folders["firefox"], if alias { link } else { base.clone() });
        assert_ne!(folders["chrome"].canonicalize().unwrap(), base.canonicalize().unwrap());
        assert_eq!(built_format(&base), "firefox");
    }
    // A link that leads to itself does not stop the setup of another browser.
    let lab = Lab::new();
    let link = lab.home.join("broken-firefox");
    symlink(&link, &link).unwrap();
    lab.save(&json!({"browsers": ["firefox"], "firefox_extension_dir": link}));
    let folders = dirs(&lab.run(&["--browser", "chrome"]).ok());
    assert_eq!(built_format(&folders["chrome"]), "chrome");
}

#[test]
fn a_new_wayland_session_needs_no_new_unit() {
    let mut lab = Lab::new();
    lab.set("XDG_SESSION_TYPE", "x11");
    lab.run(&["--start-at-login"]).ok();
    assert!(read(&lab.unit()).contains("Environment=\"DISPLAY=:7\""));
    let link = lab.unit().with_file_name("default.target.wants").join("akdbx.service");
    folder(link.parent().unwrap());
    symlink(lab.unit(), &link).unwrap();
    lab.set("WAYLAND_DISPLAY", "wayland-1");
    lab.run(&["--start-at-login"]).ok();
    assert!(lab.script.systemctl().contains(&"reenable akdbx.service".to_owned()));
    let text = read(&lab.unit());
    assert!(!text.contains("wayland-1") && text.contains("WantedBy=graphical-session.target"));
    lab.set("WAYLAND_DISPLAY", "wayland-3");
    lab.run(&["--start-at-login"]).ok();
    assert_eq!(read(&lab.unit()), text);
}

#[test]
fn only_the_flags_of_a_run_without_questions_select_a_change() {
    let lab = Lab::new();
    let profile = lab.base.join("cdp-profile");
    let saved = json!({"vault": lab.vault, "tls_cert": lab.cert, "tls_key": lab.key, "start_at_login": true,
                       "browsers": ["chrome"], "cdp_profile": profile, "capture_host": true, "link_skill": true,
                       "access": "relay", "capture_browser": "edge", "capture_dir": lab.base.join("capture"),
                       "capture_extension_id": "b".repeat(32)});
    lab.save(&saved);
    let outcome = lab.run_words(&["--yes", "--json"], None);
    assert!(lab.script.commands().is_empty() && !lab.unit().exists() && !profile.exists());
    assert_eq!(
        outcome.states(&["access", "login", "fill", "skill"]),
        ["todo", "skipped", "skipped", "skipped"]
    );
    assert_eq!(outcome.stage("features")["capture_host"], false);
    // The answers that this run did not decide stay saved for the next run with questions.
    let again = lab.saved();
    let kept = saved.as_object().unwrap().iter().filter(|(key, _)| *key != "access");
    for (key, value) in kept {
        assert_eq!(again[key], *value, "{key}");
    }
}

#[test]
fn a_login_change_keeps_the_saved_fill_values_and_the_ssh_agent() {
    let lab = Lab::new();
    let profile = lab.base.join("cdp-profile");
    let shown = profile.to_str().unwrap();
    lab.run(&["--start-at-login", "--browser", "chrome", "--cdp-profile", shown, "--ssh-agent"]).ok();
    assert_eq!(mode(&profile), 0o700);
    let first = read(&lab.unit());
    let options =
        format!("\"--password-browser-profile\" \"{shown}\" \"--card-browser-profile\" \"{shown}\"");
    assert!(first.contains(&options) && first.contains("\"--default-fill-route\" \"extension\""));
    assert!(first.contains("\"--no-print-unlock-link\" \"--ssh-agent\""));
    let outcome = lab.run_words(&["--yes", "--json", "--start-at-login"], None).ok();
    assert_eq!((read(&lab.unit()), outcome.states(&["fill"])), (first, vec!["skipped"]));
    let serve = outcome.answer["broker"]["serve_command"].as_str().unwrap();
    assert!(serve.contains("--default-fill-route extension"));
    assert!(!lab.script.systemctl().contains(&"daemon-reload".to_owned()));
    lab.run(&["--start-at-login", "--no-ssh-agent"]).ok();
    assert!(!read(&lab.unit()).contains("--ssh-agent"));
}

#[test]
fn a_declined_change_is_never_saved_as_selected() {
    let lab = Lab::new();
    let vault = lab.vault.to_str().unwrap();
    // The vault, no key file, local, login, the browser, no profile, no capture, the skill; then decline everything.
    lab.ask(&[vault, "", "1", "y", "chrome", "", "", "y", "n", "n", "n", "n", "n"]);
    let saved = lab.saved();
    assert_eq!((&saved["start_at_login"], &saved["browsers"]), (&json!(false), &json!([])));
    assert_eq!(saved["link_skill"], false);
}

#[test]
fn questions_have_defaults_and_confirmations() {
    let lab = Lab::new();
    let vault = lab.vault.to_str().unwrap();
    // Write and enable the unit, do not start it; install the host and build the extension.
    let outcome =
        lab.ask(&[vault, "", "9", "1", "maybe", "y", "helium, other", "", "", "n", "y", "y", "n", "y", "y"]);
    assert_eq!(outcome.code, 0, "{}", outcome.out);
    for part in [
        "RECOMMENDED for remote use",
        "STRONGLY DISCOURAGED",
        "Answer a number from 1 to 5.",
        "Answer y or n.",
        "Ignored unknown browser 'other'.",
        "systemctl --user start akdbx.service",
    ] {
        assert!(outcome.out.contains(part), "{part}");
    }
    let systemctl = lab.script.systemctl();
    assert!(systemctl.contains(&"enable akdbx.service".to_owned()) && !lab.script.is_started());
    assert!(
        lab.home.join(".config/net.imput.helium/NativeMessagingHosts/org.akdbx.extension.json").is_file()
    );
}

#[test]
fn a_foreign_unit_is_never_replaced() {
    let lab = Lab::new();
    let text = "[Service]\nExecStart=/usr/bin/true\n";
    write(&lab.unit(), text, 0o600);
    let outcome = lab.run(&["--start-at-login"]);
    assert_eq!((outcome.code, read(&lab.unit())), (1, text.to_owned()));
    outcome.error("login", "a unit that setup did not write exists");
    assert!(lab.script.commands().is_empty());
}

#[test]
fn a_broker_that_may_run_is_never_started() {
    let lab = Lab::new();
    for status in
        [Status::Answer(lab.script.answer.as_object().unwrap().clone()), Status::Failed("PermissionError")]
    {
        let running = if matches!(status, Status::Answer(_)) { json!(true) } else { json!("unknown") };
        *lab.script.status.borrow_mut() = status;
        let outcome = lab.run(&["--start-at-login"]).ok();
        assert!(outcome.answer["broker"]["running"] == running && !lab.script.is_started());
    }
}

#[test]
fn unselected_and_skipped_stages_change_nothing() {
    let lab = Lab::new();
    let outcome = lab.run(&[]).ok();
    assert_eq!(outcome.states(&["login", "fill", "skill"]), ["skipped"; 3]);
    let broker = &outcome.answer["broker"];
    assert_eq!((&broker["ready"], &broker["running"]), (&json!(true), &json!(false)));
    assert!(outcome.has_step("Start the broker in a terminal") && lab.script.commands().is_empty());
    let outcome = lab.run(&["--browser", "chrome", "--skip", "fill", "--skip", "system"]).ok();
    assert_eq!(
        (outcome.stage("fill"), outcome.stage("system")),
        (&json!({"state": "skipped"}), &json!({"state": "skipped"}))
    );
    assert!(lab.script.commands().is_empty());
}

#[test]
fn the_vault_is_checked_and_never_created() {
    let mut lab = Lab::new();
    let outcome = lab.run_words(&["--yes", "--json"], None);
    outcome.error("vault", "--vault");
    let keyfile = lab.base.join("absent.key");
    lab.run(&["--keyfile", keyfile.to_str().unwrap()]).error("vault", "the key file does not exist");
    lab.run(&["--keyfile", lab.base.to_str().unwrap()]).error("vault", "key file must be a regular file");
    lab.run(&["--no-keyfile"]).ok();
    let folder_path = lab.vault.parent().unwrap().to_owned();
    chmod(&folder_path, 0o770);
    let outcome = lab.run(&[]).ok();
    assert_eq!(outcome.stage("vault")["writes"], false);
    assert!(outcome.stage("vault")["writes_problem"].as_str().unwrap().contains("another user"));
    chmod(&folder_path, 0o700);
    lab.vault = folder_path.join("folder.kdbx");
    folder(&lab.vault);
    lab.run(&[]).error("vault", "unsafe vault file");
    lab.vault = lab.base.join("missing/new.kdbx");
    let outcome = lab.run(&[]);
    outcome.error("vault", "never creates");
    assert!(!lab.vault.exists() && outcome.code == 1 && outcome.answer["broker"]["ready"] == false);
}

#[test]
fn the_certificate_is_checked_as_the_broker_does() {
    let lab = Lab::new();
    chmod(&lab.key, 0o640);
    lab.run(&[]).error("page", "mode 0600");
    chmod(&lab.key, 0o600);
    write(&lab.cert, &certificates()[2], 0o600);
    lab.run(&[]).ok();
    let words = ["--access", "tailscale", "--tailscale-name", "node.tailnet.ts.net"];
    lab.run(&words).error("page", "does not name 127.0.0.1 (it names localhost)");
    // One file without the other is refused before any stage.
    let cert = lab.cert.to_str().unwrap();
    let outcome = lab.run_words(&["--yes", "--json", "--tls-cert", cert], None);
    assert!(outcome.code == 2 && outcome.answer["ok"] == false && lab.script.commands().is_empty());
    assert!(outcome.answer["error"].as_str().unwrap().contains("--tls-cert and --tls-key together"));
    assert!(outcome.err.contains("\nakdbx setup: refused: give --tls-cert and --tls-key together"));
}

#[test]
fn mkcert_issues_a_certificate_only_after_the_user_installed_its_authority() {
    let mut lab = Lab::new();
    lab.which = vec!["mkcert"];
    let (vault, ca) = (lab.vault.to_str().unwrap().to_owned(), lab.base.join("ca"));
    let root = ca.to_str().unwrap().to_owned();
    let mkcert = move |argv: &[String]| {
        if argv[1] == "-CAROOT" {
            return done(format!("{root}\n"));
        }
        write(argv[2].as_ref(), &certificates()[1], 0o600);
        write(argv[4].as_ref(), &certificates()[0], 0o600);
        done("")
    };
    lab.script.tools.borrow_mut().insert("mkcert", Box::new(mkcert));
    let words = ["--yes", "--json", "--vault", &vault, "--create-cert"];
    let ask_root = ["/usr/bin/mkcert", "-CAROOT"].map(str::to_owned).to_vec();
    let outcome = lab.run_words(&words, None);
    assert_eq!((lab.script.commands(), outcome.states(&["page"])), (vec![ask_root.clone()], vec!["todo"]));
    assert!(outcome.has_step("Run /usr/bin/mkcert -install yourself"));
    write(&ca.join("rootCA.pem"), "public", 0o600);
    // Without the flag the certificate is only planned.
    let outcome = lab.run_words(&words[..4], None);
    assert_eq!((lab.script.commands(), outcome.states(&["page"])), (vec![ask_root.clone()], vec!["todo"]));
    assert_eq!(outcome.answer["broker"]["ready"], false);
    let outcome = lab.run_words(&words, None).ok();
    assert_eq!(outcome.states(&["page"]), ["ok"]);
    let tls = lab.home.join(".config/akdbx/tls");
    let [cert, key] =
        ["localhost.pem", "localhost-key.pem"].map(|name| tls.join(name).to_str().unwrap().to_owned());
    let issue = ["/usr/bin/mkcert", "-cert-file", &cert, "-key-file", &key, "localhost", "127.0.0.1"];
    let issue = issue.map(str::to_owned).to_vec();
    assert_eq!(*lab.script.calls.borrow(), [(ask_root, None), (issue, Some(0o077))]);
    assert_eq!(mode(&tls), 0o700);
}

#[test]
fn tailscale_access_gives_the_command_and_never_runs_it() {
    let lab = Lab::new();
    let outcome = lab.run(&["--access", "tailscale"]);
    outcome.error("access", "Self.DNSName");
    assert!(lab.script.commands().is_empty());
    let words = ["--access", "tailscale", "--tailscale-name", "node.tailnet.ts.net", "--start-at-login"];
    let outcome = lab.run(&words).ok();
    assert!(!lab.script.commands().iter().any(|argv| argv[0].contains("tailscale")));
    let access = outcome.stage("access");
    assert_eq!(
        (&access["origin"], &access["state"]),
        (&json!("https://node.tailnet.ts.net:9443"), &json!("todo"))
    );
    let steps = outcome.steps();
    let step = steps.iter().find(|step| step.contains("tailscale serve --bg")).unwrap();
    let place = |part: &str| step.find(part).unwrap_or_else(|| panic!("{part}: {step}"));
    // The check comes first, so that a route on that port is never replaced.
    assert!(place("first run tailscale serve status") < place("run tailscale serve --bg"));
    for part in [
        "choose another --tailnet-port instead of replacing it",
        "update or remove --unlock-origin or AKDBX_UNLOCK_ORIGIN if it names the old port",
        "run tailscale serve --bg --https=9443 https://127.0.0.1:9444 yourself",
        "tailscale serve status must show https://node.tailnet.ts.net:9443 (tailnet only)",
        "no Funnel",
    ] {
        place(part);
    }
    assert!(outcome.has_step("AKDBX_UNLOCK_ORIGIN=https://node.tailnet.ts.net:9443"));
    let unit = read(&lab.unit());
    assert!(unit.contains("\"--unlock-origin\" \"https://node.tailnet.ts.net:9443\""));
    assert!(unit.contains("\"--local-port\" \"9444\""));
    let name = &words[2..4];
    let outcome = lab.run(&[&["--access", "tunnel"], name].concat()).ok();
    assert_eq!(outcome.stage("access")["origin"], "https://node.tailnet.ts.net:8443");
    assert!(outcome.has_step("tailscale funnel --bg --https=8443 https://127.0.0.1:9444"));
    assert!(outcome.has_step("tailscale funnel --https=8443 off"));
    let outcome = lab.run(&[&["--access", "tunnel", "--tailnet-port", "9443"], name].concat());
    outcome.error("access", "Funnel accepts only");
    // A proxy that decrypts is not configured.
    let outcome = lab.run(&["--access", "decrypting"]).ok();
    let access = outcome.stage("access");
    assert_eq!((&access["access"], &access["origin"]), (&json!("local"), &json!("https://localhost:9443")));
    assert!(access["warnings"][0].as_str().unwrap().contains("can read the master password"));
}

#[test]
fn an_explicit_origin_gives_the_tailnet_name_and_port() {
    let lab = Lab::new();
    let origin = ["--unlock-origin=https://node.tailnet.ts.net:8443"];
    let outcome = lab.run_global(&origin, &["--access", "tailscale"]).ok();
    assert_eq!(outcome.stage("access")["origin"], "https://node.tailnet.ts.net:8443");
    assert!(outcome.has_step("tailscale serve --bg --https=8443 https://127.0.0.1:9444"));
    for (flag, value) in [("--tailnet-port", "9443"), ("--tailscale-name", "other.ts.net")] {
        let outcome = lab.run_global(&origin, &["--access", "tailscale", flag, value]);
        let error = outcome.answer["error"].as_str().unwrap();
        assert!(
            outcome.code == 2 && error.starts_with(&format!("{flag} {value} does not match the explicit"))
        );
        assert!(lab.script.commands().is_empty());
    }
    let outcome = lab.run_global(&["--unlock-origin=https://localhost:9443"], &["--access", "tailscale"]);
    outcome.error("access", "loopback unlock origin");
}

#[test]
fn relay_access_registers_the_broker() {
    let mut lab = Lab::new();
    lab.set("AKDBX_UNLOCK_ORIGIN", "https://node.tailnet.ts.net:9443");
    let vault = lab.vault.to_str().unwrap();
    let url = "https://relay.example.test:8443";
    let words =
        ["--yes", "--json", "--vault", vault, "--access", "relay", "--start-at-login", "--relay-url", url];
    let outcome = lab.run_words(&words, None).ok();
    let enable = [lab.program.to_str().unwrap(), "relay", "enable", "--relay", url].map(str::to_owned);
    assert!(lab.script.commands().contains(&enable.to_vec()));
    assert_eq!(outcome.states(&["page", "access", "login"]), ["skipped", "changed", "changed"]);
    let access = outcome.stage("access");
    assert_eq!(access["origin"], RELAY);
    // The broker ignores the variable, but other commands use it.
    let warning = "AKDBX_UNLOCK_ORIGIN is https://node.tailnet.ts.net:9443, not the relay origin";
    assert!(access["warnings"][0].as_str().unwrap().starts_with(warning));
    assert!(outcome.has_step("Unset AKDBX_UNLOCK_ORIGIN"));
    let unit = read(&lab.unit());
    for (part, is_there) in [
        ("\"--relay\"", true),
        ("\"--no-print-unlock-link\"", true),
        ("UnsetEnvironment=AKDBX_UNLOCK_ORIGIN", true),
        ("--tls-cert", false),
        ("--unlock-origin", false),
    ] {
        assert_eq!(unit.contains(part), is_there, "{part}");
    }
}

#[test]
fn later_stages_use_the_relay_origin_that_the_started_broker_saved() {
    for slow in [true, false] {
        let lab = Lab::new();
        let relay =
            SavedRelay { name: "k3x7q2mbn5vd.akdbx.link".into(), origin: RELAY.into(), enabled: true };
        *lab.script.relay.borrow_mut() = Some(relay);
        // The broker answers late, or moves while its status is checked.
        lab.script.slow.set(if slow { 3 } else { 0 });
        lab.script.moves.set(!slow);
        let words = ["--yes", "--json", "--vault", lab.vault.to_str().unwrap(), "--access", "relay"];
        let more = ["--start-at-login", "--browser", "chrome"];
        let outcome = lab.run_words(&[&words[..], &more].concat(), None).ok();
        assert_eq!(outcome.answer["broker"]["origin"], MOVED);
        assert_eq!(
            (outcome.states(&["access"]), &outcome.answer["broker"]["running"]),
            (vec!["done"], &json!(true))
        );
        assert!(outcome.has_step("Confirm only https://k3x7q2mbn5vd.akdbx.link,"));
        assert!(!lab.script.commands().iter().any(|argv| argv.contains(&"--unlock-origin".to_owned())));
    }
}

#[test]
fn an_explicit_socket_is_in_every_command() {
    let lab = Lab::new();
    let global = format!("--socket={}", lab.base.join("s p/broker.sock").display());
    let outcome = lab.run_global(&[&global], &["--start-at-login", "--browser", "chrome"]).ok();
    let socket = lab.base.join("s p/broker.sock").display().to_string();
    assert!(read(&lab.unit()).contains(&format!("\"--socket\" \"{socket}\"")));
    let commands = lab.script.commands();
    let own: Vec<_> = commands.iter().filter(|argv| argv[0].ends_with("/akdbx")).collect();
    assert!(own.len() == 2 && own.iter().all(|argv| argv[1..3] == ["--socket".to_owned(), socket.clone()]));
    let serve = outcome.answer["broker"]["serve_command"].as_str().unwrap();
    assert!(serve.contains(&format!("--socket '{socket}'")));
}

#[test]
fn the_capture_host_is_built_then_registered_with_its_extension_id() {
    let lab = Lab::new();
    let tool = lab.program.with_file_name("akdbx-browser-import").display().to_string();
    let capture = lab.data("capture-extension");
    let shown = capture.display().to_string();
    let outcome = lab.run(&["--capture-host"]).ok();
    assert_eq!(lab.script.commands(), [[tool.clone(), "build-extension".into(), shown]]);
    assert_eq!((outcome.states(&["features"]), mode(capture.parent().unwrap())), (vec!["todo"], 0o700));
    assert!(outcome.has_step("--capture-extension-id"));
    write(&capture.join("manifest.json"), "{}", 0o600);
    let id = "a".repeat(32);
    lab.run_words(&["--yes", "--json", "--capture-host", "--capture-extension-id", &id], None).ok();
    let socket = lab.base.join("run/akdbx/akdbx-unlock.sock").display().to_string();
    let origin = "https://localhost:9443";
    let install = [
        "install-host",
        "--extension-id",
        &id,
        "--origin",
        origin,
        "--socket",
        &socket,
        "--browser",
        "chrome",
    ];
    assert_eq!(lab.script.commands(), [[&[tool.as_str()][..], &install].concat()]);
    // A failed build fails the stage.
    std::fs::remove_dir_all(&capture).unwrap();
    lab.script.tools.borrow_mut().insert("akdbx-browser-import", Box::new(|_| failed("synthetic problem\n")));
    let outcome = lab.run(&["--capture-host"]);
    assert_eq!((outcome.code, outcome.states(&["features"])), (1, vec!["failed"]));
    assert!(outcome.stage("features")["errors"][0].as_str().unwrap().ends_with(": synthetic problem"));
}

#[test]
fn the_cdp_route_makes_a_private_profile() {
    let lab = Lab::new();
    let profile = lab.base.join("a b/cdp");
    let outcome = lab.run(&["--cdp-profile", profile.to_str().unwrap(), "--start-at-login"]).ok();
    assert_eq!(mode(&profile), 0o700);
    assert!(outcome.has_step(&format!("umask 077; google-chrome '--user-data-dir={}'", profile.display())));
    assert!(
        outcome.has_step("--remote-debugging-port=0") && !read(&lab.unit()).contains("--default-fill-route")
    );
}

#[test]
fn an_extension_host_of_someone_else_is_refused() {
    let lab = Lab::new();
    let path = lab.home.join(".config/microsoft-edge/NativeMessagingHosts/org.akdbx.extension.json");
    write(&path, r#"{"path": "/somewhere/else.sh"}"#, 0o600);
    let outcome = lab.run(&["--browser", "edge"]);
    assert_eq!((outcome.code, outcome.states(&["fill"])), (1, vec!["failed"]));
    assert_eq!(
        outcome.stage("fill")["errors"][0],
        "install the native-messaging host for edge: another host is registered"
    );
}

#[test]
fn skill_links_never_replace_a_folder_or_another_link() {
    let lab = Lab::new();
    folder(&lab.home.join(".claude/skills/akdbx"));
    folder(&lab.home.join(".codex/skills"));
    symlink(&lab.base, lab.home.join(".codex/skills/akdbx")).unwrap();
    let outcome = lab.run(&["--link-skill"]);
    assert_eq!((outcome.code, outcome.states(&["skill"])), (1, vec!["failed"]));
    assert!(lab.home.join(".claude/skills/akdbx").symlink_metadata().unwrap().is_dir());
    assert_eq!(lab.home.join(".codex/skills/akdbx").read_link().unwrap(), lab.base);
    let (source, target) = (lab.base.join("source"), lab.base.join("agent-skills"));
    write(&source.join("SKILL.md"), "skill", 0o600);
    let words = ["--skill-dir", target.to_str().unwrap(), "--skill-source", source.to_str().unwrap()];
    let outcome = lab.run(&[&["--link-skill"], &words[..]].concat()).ok();
    let links = json!([{"path": target.join("akdbx"), "state": "changed"}]);
    assert_eq!(
        (target.join("akdbx").read_link().unwrap(), &outcome.stage("skill")["links"]),
        (source, &links)
    );
}

#[test]
fn a_blocked_link_is_reported_and_not_replaced() {
    let lab = Lab::new();
    let blocked = json!({"ok": true, "locked": true, "unlock_blocked": true, "unlock_url": UNLOCK_URL});
    *lab.script.status.borrow_mut() = Status::Answer(blocked.as_object().unwrap().clone());
    let outcome = lab.run(&[]).ok();
    let broker = &outcome.answer["broker"];
    assert!(broker["unlock_blocked"] == true && broker.get("unlock_url").is_none());
    assert!(outcome.has_step("new-unlock-link --user-confirmed") && lab.script.commands().is_empty());
}

#[test]
fn answers_that_are_not_private_are_not_used() {
    let lab = Lab::new();
    lab.save(&json!({"vault": lab.vault}));
    for (mode, text) in [(0o640, None), (0o600, Some("[]")), (0o600, Some("no json"))] {
        chmod(&lab.state(), mode);
        if let Some(text) = text {
            write(&lab.state(), text, mode);
        }
        let outcome = lab.run_words(&["--dry-run", "--json"], None);
        assert!(
            outcome.err.contains("Note: the saved answers in ") && outcome.err.contains(" are not used (")
        );
        outcome.error("vault", "no vault");
    }
}

#[test]
fn windows_gets_a_logon_task_and_directory_junctions() {
    let mut lab = Lab::new();
    lab.platform = Platform::Windows;
    lab.which = vec!["schtasks"];
    let local = lab.base.join("Local");
    folder(&local);
    for (name, value) in
        [("LOCALAPPDATA", local.to_str().unwrap()), ("USERDOMAIN", "PC"), ("USERNAME", "Ann & Bo")]
    {
        lab.set(name, value);
    }
    let tasks = |answer: &'static str| -> Tool {
        Box::new(move |argv| match argv[1].as_str() {
            "/Query" if answer.is_empty() => failed(""),
            "/Query" => done(answer),
            _ => done(""),
        })
    };
    lab.script.tools.borrow_mut().insert("schtasks", tasks(""));
    let outcome = lab.run(&["--start-at-login", "--link-skill"]).ok();
    let file = local.join("akdbx/akdbx-broker.task.xml");
    let data: Vec<u16> = std::fs::read(&file)
        .unwrap()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let xml = String::from_utf16(&data).unwrap();
    assert!(xml.starts_with("\u{feff}<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"));
    assert_eq!(xml.matches("<UserId>PC\\Ann &amp; Bo</UserId>").count(), 2);
    assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
    assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
    let (ours, command, arguments) = login::task_action(&xml);
    assert_eq!((ours, command.as_deref()), (true, lab.program.to_str()));
    assert!(
        arguments.unwrap().starts_with("windows-background --unlock-origin https://localhost:9443 serve ")
    );
    let commands: Vec<_> = lab.script.commands().iter().map(|argv| argv[1..].join(" ")).collect();
    let create = format!("/Create /TN akdbx-broker /XML {}", file.display());
    assert_eq!(commands, ["/Query /TN akdbx-broker /XML", &create, "/Run /TN akdbx-broker"]);
    assert!(local.join("akdbx/setup.json").is_file());
    assert_eq!(lab.script.links.borrow().len(), 2);
    assert!(outcome.err.contains("directory junction"));
    lab.script.tools.borrow_mut().insert("schtasks", tasks("<Task><Description>mine</Description></Task>"));
    let outcome = lab.run(&["--start-at-login"]);
    outcome.error("login", "a task that setup did not make exists");
    assert_eq!(lab.script.commands().len(), 1);
    assert!(!login::task_action("<Task/>").0);
}

#[test]
fn macos_gets_a_launch_agent() {
    let mut lab = Lab::new();
    lab.platform = Platform::Macos;
    lab.set("AKDBX_LOCK_TIMEOUT", "600");
    lab.script
        .tools
        .borrow_mut()
        .insert("launchctl", Box::new(|argv| if argv[1] == "print" { failed("") } else { done("") }));
    // The scripted broker never runs: the loaded job did not answer.
    let outcome = lab.run(&["--start-at-login"]);
    outcome.error("login", "the LaunchAgent loaded but the broker did not answer");
    let plist = lab.home.join("Library/LaunchAgents/org.akdbx.broker.plist");
    let words: Value = serde_json::from_str(&read(&plist)).unwrap();
    let words: Vec<String> = serde_json::from_value(words[0].clone()).unwrap();
    assert_eq!(words[words.len() - 2..], ["--lock-timeout", "600"]);
    let shown = plist.to_str().unwrap();
    let commands: Vec<_> = lab.script.commands().iter().map(|argv| argv.join(" ")).collect();
    let bootstrap = format!("/bin/launchctl bootstrap gui/1000 {shown}");
    assert_eq!(commands, ["/bin/launchctl print gui/1000/org.akdbx.broker", &bootstrap]);
    let outcome = lab.run(&["--cdp-profile", "/x"]);
    assert!(
        outcome.code == 2
            && outcome.answer["error"].as_str().unwrap().contains("does not configure the CDP route")
    );
}

#[test]
fn a_dollar_sign_in_the_program_path_stays_in_the_unit() {
    let program = "/py $HOME ${USER} 100%/akdbx";
    let argv = [program, "serve", "/$vault.kdbx"].map(str::to_owned);
    let text = login::unit_text(&argv, &[("DISPLAY", ":1")], false).unwrap();
    let exec = text.lines().find(|line| line.starts_with("ExecStart=")).unwrap();
    // Only the arguments take variables, never the path of the program.
    let wanted = "ExecStart=\"@/py $HOME ${USER} 100%%/akdbx\" \"/py $$HOME $${USER} 100%%/akdbx\" \"serve\" \
                  \"/$$vault.kdbx\"";
    assert_eq!(exec, wanted);
    assert!(
        text.contains("\nAfter=graphical-session.target\n") && text.contains("\nWantedBy=default.target\n")
    );
    assert!(login::unit_text(&["a\nb".to_owned()], &[], false).is_err());
}
