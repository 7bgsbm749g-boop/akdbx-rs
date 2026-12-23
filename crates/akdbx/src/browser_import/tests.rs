use super::*;
use crate::runtime::own_uid;
use crate::testing::private_folder;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::thread;

const ORIGIN: &str = "https://node.example:9443";

fn id() -> String {
    "a".repeat(32)
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn config(origin: &str, socket: &str) -> Config {
    Config { extension_id: id(), origin: origin.into(), socket: socket.into() }
}

fn trusted(socket: &str) -> Trusted {
    let origin = Some("https://box.example.test".to_owned());
    Trusted { broker_uid: 4242, origin, capture_socket: Some(socket.into()) }
}

fn frame(data: &[u8]) -> Vec<u8> {
    [&(data.len() as u32).to_le_bytes(), data].concat()
}

fn session(input: &[u8], config: Option<&Config>, caller: &str, capture: Capture<'_>) -> Value {
    let mut output = Vec::new();
    native_session(&mut &input[..], &mut output, config, caller, capture).unwrap();
    assert_eq!(frame(&output[4..]), output);
    serde_json::from_slice(&output[4..]).unwrap()
}

#[test]
fn a_session_captures_one_message_of_the_registered_extension() {
    let config = config(ORIGIN, "/none");
    let caller = format!("chrome-extension://{}/", id());
    let failure = json!({"ok": false, "error": NOT_CONFIRMED});
    let message = frame(br#"{"synthetic": "only"}"#);
    let captured = session(&message, Some(&config), &caller, &|message, _| {
        assert_eq!(*message, json!({"synthetic": "only"}));
        Ok(())
    });
    assert_eq!(captured, receipt());
    let never: Capture<'_> = &|_, _| panic!("a capture");
    let too_large = (MAX_NATIVE_MESSAGE as u32 + 1).to_le_bytes();
    for input in [&b""[..], &too_large, &frame(b"{"), &frame(b""), &message[..10]] {
        assert_eq!(session(input, Some(&config), &caller, never), failure);
    }
    for caller in ["chrome-extension://evil/", "", FIREFOX_ID] {
        assert_eq!(session(&message, Some(&config), caller, never), failure);
    }
    assert_eq!(session(&message, None, &caller, never), failure);
    // The reason of a failure stays private.
    assert_eq!(session(&message, Some(&config), &caller, &|_, _| refuse("private")), failure);
    let firefox = Config { extension_id: FIREFOX_ID.into(), ..config };
    assert_eq!(session(&message, Some(&firefox), FIREFOX_ID, &|_, _| Ok(())), receipt());
    assert_eq!(session(&message, Some(&firefox), "akdbx@akdbx.org", never), failure);
}

#[test]
fn a_start_by_a_browser_is_recognized() {
    let caller = |arguments: &[&str]| {
        native_caller(&arguments.iter().map(|argument| (*argument).to_owned()).collect::<Vec<_>>())
    };
    assert_eq!(caller(&[]), Some((Browser::Chromium, String::new())));
    let chrome = "chrome-extension://x/";
    assert_eq!(caller(&[chrome, "--parent-window=1"]), Some((Browser::Chromium, chrome.into())));
    assert_eq!(caller(&["/a/manifest.json", FIREFOX_ID]), Some((Browser::Firefox, FIREFOX_ID.into())));
    assert_eq!(caller(&["/a/manifest.json"]), None);
    assert_eq!(caller(&["install-host", "/a"]), None);
}

#[test]
fn the_extension_is_written_only_to_a_new_folder() {
    let (_keep, base) = private_folder();
    let folder = base.join("extension");
    build_extension(&folder, Browser::Chromium).unwrap();
    assert_eq!(mode(&folder), 0o700);
    for (name, data) in EXTENSION_FILES {
        assert_eq!(fs::read(folder.join(name)).unwrap(), data);
    }
    let manifest = read_json(&folder.join("manifest.json"));
    assert_eq!(manifest["permissions"], json!(["activeTab", "scripting", "nativeMessaging"]));
    assert!(manifest.get("host_permissions").is_none());
    assert!(matches!(
        build_extension(&folder, Browser::Chromium),
        Err(ImportError::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists
    ));
    build_extension(&base.join("firefox"), Browser::Firefox).unwrap();
    let mut firefox = read_json(&base.join("firefox/manifest.json"));
    assert_eq!(firefox["browser_specific_settings"]["gecko"]["id"], FIREFOX_ID);
    firefox.as_object_mut().unwrap().shift_remove("browser_specific_settings");
    assert_eq!(firefox, manifest);
}

#[test]
fn only_a_private_configuration_is_read() {
    let (_keep, base) = private_folder();
    let path = base.join("browser-import.json");
    let wanted = config("https://example.test", "/synthetic/socket");
    let save = |text: &str| {
        fs::write(&path, text).unwrap();
        set_mode(&path, 0o600);
    };
    save(&json::spaced(&wanted.json()));
    assert_eq!(load_config(&path).unwrap(), wanted);
    set_mode(&path, 0o644);
    assert!(load_config(&path).is_err());
    let (id, long) = (id(), " ".repeat(4097));
    for text in [
        format!(r#"{{"extension_id": "{id}", "origin": "x"}}"#),
        format!(r#"{{"extension_id": "{id}", "origin": "x", "socket": "y", "more": "z"}}"#),
        format!(r#"{{"extension_id": "{id}", "origin": "x", "socket": 1}}"#),
        format!(r#"{{"extension_id": "{id}a", "origin": "x", "socket": "y"}}"#),
        format!("{}{long}", json::spaced(&wanted.json())),
        "[]".into(),
    ] {
        save(&text);
        assert!(load_config(&path).is_err(), "{text}");
    }
    save(&json::spaced(&wanted.json()));
    symlink(&path, base.join("link")).unwrap();
    assert!(load_config(&base.join("link")).is_err());
    assert!(matches!(
        load_config(&base.join("absent")),
        Err(ImportError::Io(error)) if error.kind() == io::ErrorKind::NotFound
    ));
}

/// Answer one request on a socket. Return the request.
fn answer(socket: &Path, response: &'static str) -> thread::JoinHandle<String> {
    let _ = fs::remove_file(socket);
    let listener = UnixListener::bind(socket).unwrap();
    set_mode(socket, 0o600);
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut chunk = [0; 4096];
        loop {
            let size = stream.read(&mut chunk).unwrap();
            request.extend_from_slice(&chunk[..size]);
            let text = String::from_utf8_lossy(&request);
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head.split("Content-Length: ").nth(1).unwrap().split("\r\n").next().unwrap();
                if body.len() >= length.parse().unwrap() {
                    break;
                }
            }
            assert!(size > 0);
        }
        // The client may end early.
        let _ = stream.write_all(response.as_bytes());
        String::from_utf8(request).unwrap()
    })
}

const CONFIRMED: &str = "HTTP/1.1 200 OK\r\nContent-Length: 53\r\n\r\n\
                         {\"ok\":true, \"state\":\"awaiting-private-confirmation\"}\n";

#[test]
fn a_capture_goes_to_the_configured_socket() {
    let (_keep, base) = private_folder();
    let socket = base.join("u");
    let config = config(ORIGIN, &socket.to_string_lossy());
    let url = format!("{ORIGIN}/totp?token=abc");
    let message = |url: &str| json!({"private_url": url, "source_url": "https://example.test/\u{e9}", "payloads": ["x"]});
    let server = answer(&socket, CONFIRMED);
    capture(&message(&url), &config, None).unwrap();
    let body = r#"{"source_url":"https://example.test/\u00e9","payloads":["x"]}"#;
    assert_eq!(
        server.join().unwrap(),
        format!(
            "POST /totp/capture?token=abc HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: identity\r\n\
             Content-Length: {}\r\nContent-Type: application/json\r\n\r\n{body}",
            body.len()
        )
    );
    for response in [
        "HTTP/1.1 409 Conflict\r\nContent-Length: 53\r\n\r\n{\"ok\":true, \"state\":\"awaiting-private-confirmation\"}\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}",
        "HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n",
        "",
    ] {
        let server = answer(&socket, response);
        assert!(capture(&message(&url), &config, None).is_err(), "{response}");
        server.join().unwrap();
    }
    // Nothing connects for these.
    let _listener = answer(&socket, CONFIRMED);
    for url in [
        "https://evil.test:9443/totp?token=abc",
        "https://node.example/totp?token=abc",
        "http://node.example:9443/totp?token=abc",
        "https://user@node.example:9443/totp?token=abc",
        "https://node.example:9443/other?token=abc",
        "https://node.example:9443/totp?token=",
        "https://node.example:9443/totp?token=a&token=b",
        "https://node.example:9443/totp?token=a&x=b",
        "https://node.example:9443/totp?token=a b",
        "https://node.example:9443/totp?token=a#b",
        "https://node.example:9443/totp",
    ] {
        assert!(capture(&message(url), &config, None).is_err(), "{url}");
    }
    assert!(capture(&message(&format!("{url}{}", "x".repeat(4096))), &config, None).is_err());
    let mut large = message(&url);
    large["payloads"] = json!("x".repeat(MAX_NATIVE_MESSAGE));
    assert!(capture(&large, &config, None).is_err());
    let mut more = message(&url);
    more["more"] = json!(1);
    assert!(capture(&more, &config, None).is_err());
    let error = |config: &Config, trusted: Option<&Trusted>| {
        capture(&message(&url), config, trusted).unwrap_err().to_string()
    };
    set_mode(&socket, 0o666);
    assert_eq!(error(&config, None), "broker socket must have mode 0600");
    set_mode(&socket, 0o600);
    // The administrator's socket counts, not the registered one.
    let other = Trusted {
        broker_uid: own_uid(),
        origin: Some(ORIGIN.into()),
        capture_socket: Some(base.join("file")),
    };
    fs::write(base.join("file"), "").unwrap();
    assert_eq!(error(&config, Some(&other)), "broker path is not a Unix socket");
}

#[test]
fn an_isolated_setup_decides_the_endpoint() {
    let old = config("https://old.example.test", "/tmp/akdbx-1000/akdbx-unlock.sock");
    let new = config("https://box.example.test", "/run/akdbx-alice/akdbx-unlock.sock");
    let isolated = trusted("/run/akdbx-alice/akdbx-unlock.sock");
    assert_eq!(old.endpoint(Some(&isolated)), (new.origin.clone(), PathBuf::from(&new.socket)));
    assert_eq!(old.endpoint(None), (old.origin.clone(), PathBuf::from(&old.socket)));
    let without_origin = Trusted { origin: None, ..isolated.clone() };
    assert_eq!(old.endpoint(Some(&without_origin)).0, old.origin);
    assert!(!old.serves(&new, None) && old.serves(&old, None));
    assert!(old.serves(&new, Some(&isolated)));
    // Another extension is still another registration.
    assert!(!old.serves(&Config { extension_id: "b".repeat(32), ..new }, Some(&isolated)));
}

struct Setup {
    _keep: tempfile::TempDir,
    base: PathBuf,
    executable: PathBuf,
    config: PathBuf,
    manifests: PathBuf,
}

impl Setup {
    fn new() -> Setup {
        let (keep, base) = private_folder();
        let executable = base.join("akdbx-browser-import");
        fs::write(&executable, "#!/bin/sh\nexit 1\n").unwrap();
        set_mode(&executable, 0o700);
        let config = base.join("configuration/akdbx/browser-import.json");
        let manifests = base.join("browser/NativeMessagingHosts");
        Setup { _keep: keep, base, executable, config, manifests }
    }

    fn places(&self) -> Places<'_> {
        Places { executable: &self.executable, manifest_dir: &self.manifests, config: &self.config }
    }

    fn options(&self) -> InstallOptions {
        InstallOptions {
            extension_id: Some(id()),
            origin: Some(ORIGIN.to_owned() + "/"),
            socket: Some(self.base.join("u")),
            manifest_dir: None,
        }
    }

    fn install(&self, options: &InstallOptions, trusted: Option<&Trusted>) -> Result<()> {
        install_host(Browser::Chromium, options, &self.places(), trusted)
    }

    fn refusal(&self, options: &InstallOptions, trusted: Option<&Trusted>) -> String {
        self.install(options, trusted).unwrap_err().to_string()
    }

    fn manifest(&self) -> PathBuf {
        self.manifests.join("org.akdbx.private_import.json")
    }
}

#[test]
fn an_installation_is_private_and_replaces_nothing() {
    let setup = Setup::new();
    setup.install(&setup.options(), None).unwrap();
    assert_eq!((mode(&setup.config), mode(&setup.manifest())), (0o600, 0o600));
    let socket = setup.base.join("u");
    assert_eq!(load_config(&setup.config).unwrap(), config(ORIGIN, &socket.to_string_lossy()));
    let manifest = read_json(&setup.manifest());
    if cfg!(target_os = "linux") {
        let wanted = json!({
            "name": HOST_NAME, "description": "Private akdbx authenticator import",
            "path": setup.executable.to_string_lossy(), "type": "stdio",
            "allowed_origins": [format!("chrome-extension://{}/", id())],
        });
        assert_eq!(fs::read_to_string(setup.manifest()).unwrap(), json::spaced(&wanted));
    }
    let matches = |origin: &str, id: Option<&str>| {
        registration_matches(Browser::Chromium, &setup.places(), origin, &socket, id)
    };
    assert!(matches(ORIGIN, None) && matches("https://node.example:9443/", Some(&id())));
    assert!(!matches("https://localhost:9444", None) && !matches(ORIGIN, Some(&"b".repeat(32))));
    assert_eq!(setup.refusal(&setup.options(), None), "native manifest already exists");
    assert_eq!(read_json(&setup.manifest()), manifest);

    // A second browser shares the configuration, another extension cannot.
    let second = InstallOptions { manifest_dir: Some(setup.base.join("second")), ..setup.options() };
    setup.install(&second, None).unwrap();
    let third = InstallOptions {
        manifest_dir: Some(setup.base.join("third")),
        extension_id: Some("b".repeat(32)),
        ..setup.options()
    };
    assert_eq!(setup.refusal(&third, None), "a different private import configuration exists");
    assert!(fs::read_dir(setup.base.join("third")).unwrap().next().is_none());
    set_mode(&setup.manifest(), 0o620);
    assert!(!matches(ORIGIN, None));
}

#[test]
fn firefox_has_its_own_manifest() {
    let setup = Setup::new();
    let options = InstallOptions { extension_id: None, ..setup.options() };
    install_host(Browser::Firefox, &options, &setup.places(), None).unwrap();
    let manifest = read_json(&setup.manifest());
    assert_eq!(manifest["allowed_extensions"], json!([FIREFOX_ID]));
    assert!(manifest.get("allowed_origins").is_none());
    assert_eq!(
        install_host(Browser::Firefox, &setup.options(), &setup.places(), None).unwrap_err().to_string(),
        "incorrect Firefox add-on ID"
    );
    assert_eq!(setup.refusal(&options, None), "invalid Chromium extension ID");
}

#[test]
fn a_refused_installation_leaves_no_file() {
    let setup = Setup::new();
    let folder = setup.base.join("manifests");
    fs::create_dir(&folder).unwrap();
    set_mode(&folder, 0o775);
    let options = InstallOptions { manifest_dir: Some(folder.clone()), ..setup.options() };
    assert_eq!(setup.refusal(&options, None), "registration directory is writable by other users");
    assert!(!setup.config.exists());
    set_mode(&folder, 0o755);
    let wrong_program = Places { executable: Path::new("/bin/sh"), ..setup.places() };
    assert_eq!(
        install_host(Browser::Chromium, &options, &wrong_program, None).unwrap_err().to_string(),
        "run the installed akdbx-browser-import console script"
    );
    let options = InstallOptions { origin: Some("http://node.example".into()), ..options };
    assert_eq!(
        setup.refusal(&options, None),
        "configured unlock origin must be an HTTPS origin without path, query, or credentials"
    );
    if own_uid() != 0 {
        // The manifest cannot be written: the new configuration goes away again.
        set_mode(&folder, 0o500);
        let options = InstallOptions { origin: Some(ORIGIN.into()), ..options };
        assert!(setup.install(&options, None).is_err());
        assert!(setup.config.parent().unwrap().exists() && !setup.config.exists());
    }
}

#[test]
fn an_isolated_setup_refuses_another_endpoint_before_any_file() {
    let setup = Setup::new();
    let isolated = trusted("/run/akdbx-alice/akdbx-unlock.sock");
    let options = InstallOptions { origin: None, ..setup.options() };
    assert_eq!(
        setup.refusal(&options, Some(&isolated)),
        "the isolated setup uses the capture socket /run/akdbx-alice/akdbx-unlock.sock: omit --socket"
    );
    let options = InstallOptions { socket: None, ..setup.options() };
    assert_eq!(
        setup.refusal(&options, Some(&isolated)),
        "the isolated setup uses the origin https://box.example.test: omit --origin"
    );
    let result = setup.install(&options, None);
    assert_eq!(
        command_result(&result),
        (2, "Installation not completed: --origin and --socket are required. No file was written.".into())
    );
    assert!(!setup.base.join("configuration").exists() && !setup.manifests.exists());
    let options = InstallOptions { origin: None, ..options };
    setup.install(&options, Some(&isolated)).unwrap();
    let saved = load_config(&setup.config).unwrap();
    assert_eq!(saved, config("https://box.example.test", "/run/akdbx-alice/akdbx-unlock.sock"));
}
