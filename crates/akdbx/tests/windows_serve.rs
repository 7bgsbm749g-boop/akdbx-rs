//! The whole broker on Windows: the program serves a synthetic vault, and its other commands use the pipe.
#![cfg(windows)]

use akdbx::broker::{Broker, Settings};
use akdbx::local_https::LoopbackHttpsServer;
use akdbx::protocol::{receive_message, send_message};
use akdbx::web::{LocalPage, Parts, start_local_unlock_server};
use akdbx::windows::files::{create_private_folder, read_private, write_new};
use akdbx::windows::handle::long_path;
use akdbx::windows::names::capture_pipe;
use akdbx::windows::pipe::{Listener, connect_capture};
use akdbx_kdbx::{Cipher, Kdf, NewEntry, Vault};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Output, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const PROGRAM: &str = env!("CARGO_BIN_EXE_akdbx");
const MASTER: &str = "synthetic master";

fn is_wine() -> bool {
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::core::{s, w};
    // SAFETY: the names have their end marks, and this library is loaded in every process.
    unsafe {
        GetModuleHandleW(w!("ntdll.dll"))
            .is_ok_and(|library| GetProcAddress(library, s!("wine_get_version")).is_some())
    }
}

/// Whether the tests run on a Wine that has no process mitigation policies. The broker does not start without them.
fn cannot_serve() -> bool {
    let refused = || {
        let lab = Lab::new();
        lab.refused(lab.command(&["serve"]).arg(&lab.vault)).starts_with("could not block other programs")
    };
    let cannot = is_wine() && refused();
    if cannot {
        eprintln!("skipped: this Wine has no process mitigation policies, so the broker does not start");
    }
    cannot
}

/// A private folder with a synthetic vault and a certificate, and the name of a pipe.
struct Lab {
    folder: PathBuf,
    vault: PathBuf,
    certificate: PathBuf,
    key: PathBuf,
    pipe: String,
    port: u16,
    _temporary: TempDir,
}

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port()
}

fn synthetic_vault() -> Vec<u8> {
    let mut vault =
        Vault::create(Some(MASTER), None, Cipher::Aes256, Kdf::Aes { rounds: 1 }, 4).expect("a vault");
    let root = vault.root_group().unwrap();
    let password = "synthetic password";
    let url = "https://example.test";
    let entry = NewEntry {
        title: "Synthetic",
        username: "synthetic-user",
        password,
        url: Some(url),
        ..Default::default()
    };
    vault.add_entry(root, entry);
    vault.save(false).unwrap()
}

impl Lab {
    fn new() -> Lab {
        let temporary = tempfile::tempdir().unwrap();
        let folder = long_path(temporary.path()).unwrap().join("private");
        create_private_folder(&folder).unwrap();
        let signed = rcgen::generate_simple_self_signed(["127.0.0.1".to_owned()]).unwrap();
        let file = |name: &str, data: &[u8]| {
            let path = folder.join(name);
            write_new(&path, data, false).unwrap();
            path
        };
        let name: String = temporary.path().file_name().unwrap().to_str().unwrap().to_owned();
        let name: String = name.chars().filter(char::is_ascii_alphanumeric).collect();
        Lab {
            vault: file("synthetic.kdbx", &synthetic_vault()),
            certificate: file("cert.pem", signed.cert.pem().as_bytes()),
            key: file("key.pem", signed.signing_key.serialize_pem().as_bytes()),
            pipe: format!(r"\\.\pipe\akdbx-test-{}-{name}", std::process::id()),
            port: free_port(),
            folder,
            _temporary: temporary,
        }
    }

    fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    fn command(&self, words: &[&str]) -> Command {
        let mut command = Command::new(PROGRAM);
        // The state of the broker belongs to this test.
        command.env("LOCALAPPDATA", &self.folder).stdin(Stdio::null());
        command.args(["--socket", &self.pipe, "--unlock-origin", &self.origin()]).args(words);
        command
    }

    fn serve_command(&self, more: &[&str]) -> Command {
        let mut command = self.command(&["serve"]);
        command.arg(&self.vault).arg("--tls-cert").arg(&self.certificate).arg("--tls-key").arg(&self.key);
        command.args(more);
        command
    }

    /// Start the broker, and return once it serves its pipe.
    fn serve(&self, more: &[&str]) -> Server {
        let mut process =
            self.serve_command(more).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        let mut server = Server { errors: BufReader::new(process.stderr.take().unwrap()), process };
        let mut text = String::new();
        while !text.contains("Broker ready at") {
            assert_ne!(server.errors.read_line(&mut text).unwrap(), 0, "the broker ended: {text}");
        }
        assert!(text.contains(&format!("Broker ready at {}; Ctrl-C locks it.", self.pipe)), "{text}");
        for _ in 0..200 {
            if self.ask(&["status"]).0 == 0 {
                return server;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the pipe does not answer");
    }

    /// The exit status and the answer of a command.
    fn ask(&self, words: &[&str]) -> (i32, Value) {
        let Output { status, stdout, .. } = self.command(words).output().unwrap();
        (status.code().unwrap(), serde_json::from_slice(&stdout).unwrap_or_default())
    }

    /// Send one HTTPS request to the private page, and return its status and its text.
    fn page(&self, url: &str, form: Option<&str>) -> (u16, String) {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(&self.certificate).unwrap()).unwrap();
        #[allow(deprecated)] // The replacement needs another cryptography library.
        let provider = rustls::crypto::ring::default_provider();
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut stream = StreamOwned::new(ClientConnection::new(Arc::new(config), name).unwrap(), tcp);
        let (origin, target) = (self.origin(), url.strip_prefix(&self.origin()).expect("the page's origin"));
        let head = format!("Host: 127.0.0.1:{}\r\nOrigin: {origin}\r\nConnection: close\r\n", self.port);
        let request = match form {
            None => format!("GET {target} HTTP/1.1\r\n{head}\r\n"),
            Some(form) => format!(
                "POST {target} HTTP/1.1\r\n{head}Content-Type: application/x-www-form-urlencoded\r\n\
                 Content-Length: {}\r\n\r\n{form}",
                form.len()
            ),
        };
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = Vec::new();
        // The server can close the connection without the last message of TLS.
        let _ = stream.read_to_end(&mut answer);
        let answer = String::from_utf8_lossy(&answer).into_owned();
        let status = answer.split(' ').nth(1).unwrap_or_default().parse().expect("a status");
        (status, answer)
    }

    fn submit(&self, url: &str, password: &str) -> u16 {
        self.page(url, Some(&format!("password={}", password.replace(' ', "+")))).0
    }

    /// The exit status and the messages of a broker that does not start.
    fn refused(&self, command: &mut Command) -> String {
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty());
        String::from_utf8_lossy(&output.stderr).replace("\r\n", "\n")
    }
}

/// A running broker, which ends with this value.
struct Server {
    process: Child,
    errors: BufReader<ChildStderr>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("no text: {value}"))
}

#[test]
fn the_program_serves_and_searches_a_vault() {
    if cannot_serve() {
        return;
    }
    let lab = Lab::new();
    let _server = lab.serve(&["--ssh-agent"]);
    let (_, locked) = lab.ask(&["status"]);
    assert_eq!(
        (&locked["locked"], &locked["target_fill_delivery"]),
        (&json!(true), &json!("win32-char-v1")),
        "{locked}"
    );
    assert_eq!(locked["ssh_agent"], true);
    let link = text(&locked["unlock_url"]);
    let (status, page) = lab.page(link, None);
    assert!(status == 200 && page.contains("Master password") && page.contains("Cache-Control: no-store"));
    assert_eq!(lab.submit(link, MASTER), 200);
    let (code, found) = lab.ask(&["search", "example.test"]);
    assert_eq!((code, &found["entries"][0]["username"]), (0, &json!("synthetic-user")));
    assert!(!found.to_string().contains("synthetic password"));
    // The default files of a pipe with a chosen name. Without a subscription the broker writes no state.
    let state = lab.folder.join("akdbx");
    let name = lab.pipe.rsplit('\\').next().unwrap();
    assert!(!state.join(format!("{name}.unlock-notifications.json")).exists());
}

#[test]
fn three_failures_block_the_link_also_after_a_restart() {
    if cannot_serve() {
        return;
    }
    let mut lab = Lab::new();
    let state = lab.folder.join("state").join("unlock-notifications.json");
    let more = ["--notification-state", state.to_str().unwrap()];
    let flag = state.with_file_name("unlock-notifications.json.unlock-blocked");
    let saved = || serde_json::from_slice::<Value>(&read_private(&flag, 1024).unwrap().0).unwrap();

    let server = lab.serve(&more);
    let (_, locked) = lab.ask(&["status"]);
    assert_eq!((&locked["unlock_link_protocol"], &locked["unlock_blocked"]), (&json!(1), &Value::Null));
    let old = text(&locked["unlock_url"]).to_owned();
    let (code, refused) = lab.ask(&["new-unlock-link", "--user-confirmed"]);
    assert!(code == 1 && text(&refused["error"]).contains("not blocked"), "{refused}");
    let statuses = ["wrong-0", "wrong-1", "wrong-2"].map(|password| lab.submit(&old, password));
    assert_eq!(statuses, [401, 401, 403]);
    assert_eq!(lab.submit(&old, MASTER), 403);
    let (_, blocked) = lab.ask(&["status"]);
    assert_eq!((&blocked["locked"], &blocked["unlock_blocked"]), (&json!(true), &json!(true)));
    assert_eq!((&blocked["unlock_url"], text(&blocked["unlock_origin"])), (&Value::Null, &*lab.origin()));
    let answer = json!({"ok": false, "error": "vault locked", "unlock_blocked": true});
    assert_eq!(lab.ask(&["search", "example.test"]), (1, answer));
    drop(server);
    assert_eq!(saved(), json!({"blocked": true}));

    // The old port can still belong to closed connections.
    lab.port = free_port();
    let _server = lab.serve(&more);
    let (_, blocked) = lab.ask(&["status"]);
    assert_eq!((&blocked["unlock_blocked"], &blocked["unlock_url"]), (&json!(true), &Value::Null));
    let (code, receipt) = lab.ask(&["new-unlock-link", "--user-confirmed"]);
    assert_eq!((code, &receipt["ok"], &receipt["locked"]), (0, &json!(true), &json!(true)));
    let fresh = text(&receipt["unlock_url"]);
    assert_eq!(lab.submit(&format!("{}{}", lab.origin(), &old[old.find("/?").unwrap()..]), MASTER), 404);
    assert_eq!(lab.submit(fresh, MASTER), 200);
    let (_, open) = lab.ask(&["status"]);
    assert_eq!((&open["locked"], &open["unlock_blocked"]), (&json!(false), &Value::Null));
    assert_eq!(saved(), json!({"blocked": false}));
}

#[test]
fn a_broker_that_cannot_start_says_why_and_nothing_private() {
    if cannot_serve() {
        return;
    }
    let lab = Lab::new();
    let pages = "could not start Windows HTTPS unlock; check origin, local port, TLS files, permissions, and that \
                 no other broker uses this pipe\n";
    let without = lab.refused(lab.command(&["serve"]).arg(&lab.vault));
    assert_eq!(without, pages);
    assert_eq!(lab.refused(&mut lab.serve_command(&["--local-port", "1"])), pages);
    let mut other = Lab::new();
    other.pipe += "-capture";
    assert_eq!(other.refused(&mut other.serve_command(&[])), pages);

    let client = lab.refused(&mut lab.serve_command(&["--client-uid", "1000"]));
    assert_eq!(client, "--client-uid: the client UID must be another, non-root user (Linux or macOS)\n");
    let client = lab.refused(&mut lab.serve_command(&["--client-sid", "S-1-5-18"]));
    let expected = "--client-sid: the client SID must name another Windows user account (S-1-5-21-...)\n";
    assert_eq!(client, expected);

    let state = lab.folder.join("state.json");
    let flag = lab.folder.join("state.json.unlock-blocked");
    write_new(&flag, br#"{"blocked": 0}"#, false).unwrap();
    let refused = lab.refused(&mut lab.serve_command(&["--notification-state", state.to_str().unwrap()]));
    let expected = format!(
        "refusing to start: the saved unlock-link block {} cannot be trusted. {} must be a folder that only this \
         user, SYSTEM and administrators can access, and the file must be private to this user. Fix the \
         permissions, or start with --notification-state FILE in a private folder.\n",
        flag.display(),
        lab.folder.display()
    );
    assert_eq!(refused, expected);
}

/// A broker in this process with its private page, unlocked through that page.
struct Local {
    broker: Arc<Broker>,
    server: LoopbackHttpsServer,
}

impl Local {
    fn open(lab: &Lab, pipe: Option<&str>) -> Local {
        let broker = Broker::start(Settings::default()).unwrap();
        let page = LocalPage {
            public_base_url: &lab.origin(),
            certificate: Some(&lab.certificate),
            private_key: Some(&lab.key),
            capture_socket: pipe.map(Path::new),
            ..LocalPage::default()
        };
        let (server, link) =
            start_local_unlock_server(&broker, lab.vault.clone(), None, page, Parts::default()).unwrap();
        assert_eq!(lab.submit(&link, MASTER), 200);
        Local { broker, server }
    }

    fn ask(&self, request: Value) -> Value {
        self.broker.dispatch(request.as_object().unwrap(), None)
    }

    /// Ask for a private page that changes the entry of the synthetic vault.
    fn prepare(&self, action: &str) -> Value {
        let found = &self.ask(json!({"action": "search", "query": "Synthetic"}))["entries"][0];
        let metadata: Value =
            ["title", "username", "url", "group"].iter().map(|name| (*name, found[name].clone())).collect();
        self.ask(json!({"action": action, "handle": found["handle"], "metadata": metadata}))
    }
}

#[test]
fn a_setup_from_the_browser_comes_through_the_capture_pipe() {
    let lab = Lab::new();
    // The longest name of a broker pipe: that of its capture pipe is longer.
    let pipe = format!("{:x<width$}", lab.pipe, width = r"\\.\pipe\akdbx-".len() + 160);
    let capture = capture_pipe(&pipe).unwrap();
    let mut local = Local::open(&lab, Some(&pipe));
    let prepared = local.prepare("setup-totp");
    let token = text(&prepared["private_url"]).split_once("token=").expect("a token").1;
    let send = |source: &str| {
        let mut connection = connect_capture(&capture, None).unwrap();
        let setup = "otpauth://totp/Example:synthetic-user?secret=JBSWY3DPEHPK3PXP&issuer=Example";
        let request = json!({
            "type": "totp-capture", "token": token, "source_url": source, "payloads": [setup]
        });
        send_message(&mut connection, &request).unwrap();
        Value::Object(receive_message(&mut connection, None).unwrap())
    };
    let good = "https://example.test/setup";
    let before = std::fs::read(&lab.vault).unwrap();
    assert_eq!(send("https://evil.test/setup"), json!({"ok": false}));
    assert_eq!(send(good), json!({"ok": true, "state": "awaiting-private-confirmation"}));
    assert_eq!(send(good), json!({"ok": false}), "one setup for each page");
    assert_eq!(std::fs::read(&lab.vault).unwrap(), before, "nothing is saved before the user confirms it");
    local.server.shutdown();
    // The name is free again.
    Listener::new(&capture).unwrap();
    local.broker.close_notifications();
}

#[test]
fn the_private_pages_save_a_password_and_an_authenticator() {
    let lab = Lab::new();
    let mut local = Local::open(&lab, None);
    assert_eq!(local.ask(json!({"action": "ping"}))["writes_available"], true);
    let save = |action: &str, form: &str| {
        let prepared = local.prepare(action);
        let (status, page) = lab.page(text(&prepared["private_url"]), Some(form));
        // Wine can give 0 as the number of a volume that it knows, so the vault seems to be another file.
        let other_volume =
            ["vault changed on disk", "check vault/key changes"].iter().any(|text| page.contains(text));
        if is_wine() && status == 409 && other_volume {
            eprintln!("skipped: this Wine changed the number of the volume, so the broker does not save");
            return None;
        }
        assert_eq!(status, 200, "{page}");
        Some(prepared)
    };
    let form = "password=synthetic+update&confirmation=synthetic+update&confirmed=yes";
    let Some(password) = save("update-password", form) else { return };
    let status = local.ask(json!({"action": "write-status", "write_handle": password["write_handle"]}));
    assert_eq!(status["state"], "saved", "{status}");
    if save("setup-totp", "setup=JBSWY3DPEHPK3PXP&confirmed=yes").is_none() {
        return;
    }

    let saved = Vault::open(&std::fs::read(&lab.vault).unwrap(), Some(MASTER), None).unwrap();
    let entry = saved.entries().into_iter().find(|entry| entry.title(&saved) == Some("Synthetic")).unwrap();
    assert_eq!(entry.password(&saved), Some("synthetic update"));
    assert!(entry.field(&saved, "otp").is_some_and(|setup| setup.starts_with("otpauth://totp/")));
    local.server.shutdown();
    local.broker.close_notifications();
}
