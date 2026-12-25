use super::*;
use crate::ssh_keys::tests::{new_key, vault_with_keys};
use crate::ssh_keys::{RSA_SHA2_512, load_private_key};
use crate::testing::{Bench, private_folder};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn broker() -> Bench {
    Bench::with(vault_with_keys)
}

fn offered(broker: &Broker) -> Vec<(Vec<u8>, String)> {
    let reply = answer(broker, &[REQUEST_IDENTITIES]);
    assert_eq!(reply[4], IDENTITIES_ANSWER);
    let mut reader = Reader(&reply[5..]);
    let count = reader.number().unwrap();
    let keys = (0..count).map(|_| {
        let blob = reader.string().unwrap().to_vec();
        (blob, String::from_utf8(reader.string().unwrap().to_vec()).unwrap())
    });
    let keys = keys.collect();
    assert!(reader.is_empty());
    keys
}

fn sign_request(blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    let mut message = vec![SIGN_REQUEST];
    message.extend(strings(&[blob, data]));
    message.extend(flags.to_be_bytes());
    message
}

fn failure() -> Vec<u8> {
    vec![0, 0, 0, 1, FAILURE]
}

#[test]
fn the_agent_offers_and_signs_only_with_usable_keys() {
    let test = broker();
    let keys = offered(&test.broker);
    let titles: Vec<&str> = keys.iter().map(|(_, title)| title.as_str()).collect();
    assert_eq!(titles, ["Ed25519 encrypted", "ECDSA PEM", "RSA plain"]);
    for ((blob, _), algorithm) in keys.iter().zip(["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"]) {
        let reply = answer(&test.broker, &sign_request(blob, b"synthetic data", RSA_SHA2_512));
        assert_eq!(reply[4], SIGN_RESPONSE);
        let signature = Reader(&reply[5..]).string().unwrap();
        assert_eq!(Reader(signature).string(), Some(algorithm.as_bytes()));
    }
    // A key that the settings withhold gets the plain failure, like an unknown one.
    let keys = test.broker.ssh.keys(&test.broker).unwrap();
    let withheld: Vec<&[u8]> =
        keys.iter().filter(|key| !key.offered() && !key.blob.is_empty()).map(|key| &key.blob[..]).collect();
    assert_eq!(withheld.len(), 4);
    for blob in withheld.into_iter().chain([&b"x"[..], b""]) {
        assert_eq!(answer(&test.broker, &sign_request(blob, b"x", 0)), failure());
    }
}

#[test]
fn every_other_message_is_refused() {
    let test = broker();
    let (blob, _) = offered(&test.broker).remove(0);
    let request = sign_request(&blob, b"x", 0);
    let longer = [&request[..], b"x"].concat();
    let mut messages =
        vec![vec![], vec![REQUEST_IDENTITIES, 0], longer, request[..request.len() - 2].to_vec()];
    // Add, remove and lock keys.
    messages.extend([17, 18, 19, 22, 23, 25, 27].map(|kind| vec![kind, 0, 0, 0, 0]));
    for message in messages {
        assert_eq!(answer(&test.broker, &message), failure());
    }
}

#[test]
fn a_locked_vault_has_no_keys() {
    let test = broker();
    let (blob, _) = offered(&test.broker).remove(0);
    test.broker.lock();
    assert_eq!(offered(&test.broker), []);
    assert_eq!(answer(&test.broker, &sign_request(&blob, b"x", 0)), failure());
    assert_eq!(test.ask(json!({"action": "ssh-list"}))["error"], "vault locked");
}

#[test]
fn a_signature_is_use_of_the_vault_and_a_list_is_not() {
    let test = broker();
    let (blob, _) = offered(&test.broker).remove(0);
    let soon = Instant::now() + Duration::from_secs(5);
    let deadline = || test.broker.session.state().deadline.unwrap();
    test.broker.session.state().deadline = Some(soon);
    offered(&test.broker);
    assert_eq!(test.ask(json!({"action": "ssh-list"}))["ok"], true);
    assert_eq!(answer(&test.broker, &sign_request(b"x", b"x", 0)), failure());
    assert_eq!(deadline(), soon);
    assert_eq!(answer(&test.broker, &sign_request(&blob, b"x", 0))[4], SIGN_RESPONSE);
    assert!(deadline() > soon + Duration::from_secs(60));
}

#[test]
fn the_socket_is_private_single_and_removed_at_the_end() {
    let test = broker();
    let (_folder, path) = private_folder();
    let endpoint = default_endpoint(&path.join("r/broker.sock"));
    let mut server = AgentServer::start(&endpoint, test.broker.clone()).unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!((mode(&endpoint), mode(&path.join("r"))), (0o600, 0o700));
    let second = AgentServer::start(&endpoint, test.broker.clone()).err().unwrap().to_string();
    assert_eq!(second, "SSH agent endpoint did not start: socket is already managed by another process");
    let mut client = UnixStream::connect(&endpoint).unwrap();
    for _ in 0..2 {
        client.write_all(&[0, 0, 0, 1, REQUEST_IDENTITIES]).unwrap();
        let mut length = [0; 4];
        client.read_exact(&mut length).unwrap();
        let mut reply = vec![0; u32::from_be_bytes(length) as usize];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply[0], IDENTITIES_ANSWER);
    }
    // A message beyond the limit ends the connection without an answer.
    client.write_all(&(MAX_MESSAGE as u32 + 1).to_be_bytes()).unwrap();
    assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
    server.stop();
    assert!(!endpoint.exists());
    // A program that another test starts now has a copy of the lock until it runs.
    let limit = Instant::now() + Duration::from_secs(5);
    while let Err(error) = AgentServer::start(&endpoint, test.broker.clone()) {
        assert!(Instant::now() < limit, "{error}");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(!endpoint.exists());
}

#[test]
fn a_client_beyond_the_limit_is_closed() {
    let test = broker();
    let (_folder, path) = private_folder();
    let endpoint = path.join("a.sock");
    let _server = AgentServer::start(&endpoint, test.broker.clone()).unwrap();
    let mut clients: Vec<UnixStream> = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let mut client = UnixStream::connect(&endpoint).unwrap();
        client.write_all(&[0, 0, 0, 1, 99]).unwrap();
        client.read_exact(&mut [0; 5]).unwrap();
        clients.push(client);
    }
    let mut late = UnixStream::connect(&endpoint).unwrap();
    late.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    assert_eq!(late.read(&mut [0; 1]).unwrap_or(0), 0);
    // A client that leaves makes room.
    drop(clients);
    let served = (0..200).any(|_| {
        std::thread::sleep(Duration::from_millis(10));
        let mut client = UnixStream::connect(&endpoint).unwrap();
        client.write_all(&[0, 0, 0, 1, 99]).is_ok() && client.read_exact(&mut [0; 5]).is_ok()
    });
    assert!(served);
}

/// `ssh-add` and `ssh-keygen` use the agent. The test needs both programs, and only its own socket and files.
#[test]
fn openssh_uses_the_agent() {
    let present =
        |tool: &str| Command::new(tool).arg("-?").stderr(Stdio::null()).stdout(Stdio::null()).status();
    if present("ssh-add").is_err() || present("ssh-keygen").is_err() {
        return;
    }
    let test = broker();
    let (_folder, path) = private_folder();
    let endpoint = path.join("a.sock");
    let _server = AgentServer::start(&endpoint, test.broker.clone()).unwrap();
    let run = |tool: &str, arguments: &[&str], input: Stdio| {
        let mut command = Command::new(tool);
        command
            .args(arguments)
            .env("SSH_AUTH_SOCK", &endpoint)
            .env("HOME", &path)
            .env("SSH_ASKPASS_REQUIRE", "never");
        command.current_dir(&path).stdin(input).output().unwrap()
    };
    let listed = run("ssh-add", &["-L"], Stdio::null());
    let listed = String::from_utf8(listed.stdout).unwrap();
    let keys = test.broker.ssh.keys(&test.broker).unwrap();
    let expected: Vec<String> = keys
        .iter()
        .filter(|key| key.offered())
        .map(|key| format!("{} {}", key.public_key, key.title))
        .collect();
    assert_eq!(listed.lines().collect::<Vec<_>>(), expected);
    // The vault decides which keys exist.
    let (_, file) = new_key();
    fs::write(path.join("extra"), file.as_bytes()).unwrap();
    fs::set_permissions(path.join("extra"), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_private_key(file.as_bytes(), None).is_ok());
    assert!(!run("ssh-add", &["extra"], Stdio::null()).status.success());
    assert!(!run("ssh-add", &["-D"], Stdio::null()).status.success());
    fs::write(path.join("data"), "synthetic signed data\n").unwrap();
    for line in listed.lines() {
        fs::write(path.join("key.pub"), format!("{line}\n")).unwrap();
        fs::write(path.join("signers"), format!("someone@example.test {line}\n")).unwrap();
        let _ = fs::remove_file(path.join("data.sig"));
        let signed = run("ssh-keygen", &["-Y", "sign", "-n", "file", "-f", "key.pub", "data"], Stdio::null());
        assert!(signed.status.success(), "{line}");
        let verify =
            ["-Y", "verify", "-f", "signers", "-I", "someone@example.test", "-n", "file", "-s", "data.sig"];
        let data = fs::File::open(path.join("data")).unwrap();
        assert!(run("ssh-keygen", &verify, data.into()).status.success(), "{line}");
    }
}
