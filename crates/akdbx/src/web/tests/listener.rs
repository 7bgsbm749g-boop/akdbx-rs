use super::*;
use crate::web::{UnixPageServer, start_unlock_server};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Instant;

fn start(folder: &Path, socket: &Path) -> Result<(UnixPageServer, String), String> {
    let broker = Broker::start(Settings::default()).unwrap();
    let parts = Parts { names: CodenameStore::new(&folder.join("names")), ..Setup::default().parts };
    start_unlock_server(&broker, folder.join("vault.kdbx"), None, socket, "https://node.example", parts)
        .map_err(|error| error.to_string())
}

fn get(socket: &Path, path: &str) -> Option<Answer> {
    let mut client = UnixStream::connect(socket).unwrap();
    client.write_all(&message("GET", path, &[("Tailscale-User-Login", LOGIN)], b"")).unwrap();
    let mut data = Vec::new();
    client.read_to_end(&mut data).unwrap();
    Answer::read(&data)
}

fn private(path: &Path) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, PermissionsExt::from_mode(0o700)).unwrap();
}

#[test]
fn the_server_takes_only_a_private_socket_of_its_own() {
    let (_guard, folder) = private_folder();
    let error = start(&folder, Path::new("run/s")).err().unwrap();
    assert_eq!(error, "unlock socket path must be absolute");
    let socket = folder.join("run/s");
    let (server, url) = start(&folder, &socket).unwrap();
    assert_eq!(socket.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(get(&socket, &local(&url)).unwrap().status, 200);
    let second = start(&folder, &socket).err().unwrap();
    assert!(second.contains("already managed"), "{second}");
    drop(server);
    assert!(!socket.exists());
    // A socket that a dead process left is replaced, and a live one of another program is not.
    drop(UnixListener::bind(&socket).unwrap());
    let (mut server, url) = start(&folder, &socket).unwrap();
    assert_eq!(get(&socket, &local(&url)).unwrap().status, 200);
    // At the end the server leaves a socket that took the place of its own.
    std::fs::remove_file(&socket).unwrap();
    let other = UnixListener::bind(&socket).unwrap();
    server.shutdown();
    drop(server);
    assert!(socket.exists());
    assert!(start(&folder, &socket).is_err());
    drop(other);
}

#[test]
fn the_folders_above_the_socket_must_be_safe() {
    let (_guard, folder) = private_folder();
    private(&folder.join("real"));
    symlink(folder.join("real"), folder.join("alias")).unwrap();
    let error = start(&folder, &folder.join("alias/run/s")).err().unwrap();
    assert!(error.contains("unsafe or missing runtime ancestor"), "{error}");
    let open = folder.join("open");
    private(&open);
    std::fs::set_permissions(&open, PermissionsExt::from_mode(0o777)).unwrap();
    let error = start(&folder, &open.join("run/s")).err().unwrap();
    assert!(error.contains("runtime ancestor is replaceable by another user"), "{error}");
    assert!(!open.join("run").exists());
}

#[test]
fn a_listener_with_a_full_queue_is_not_taken_for_a_dead_one() {
    let (_guard, folder) = private_folder();
    let run = folder.join("run");
    private(&run);
    let socket = run.join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    rustix::net::listen(&listener, 0).unwrap();
    let waiting = UnixStream::connect(&socket).unwrap();
    let started = Instant::now();
    assert!(start(&folder, &socket).err().unwrap().contains("cannot prove"));
    assert!(started.elapsed() < Duration::from_secs(3) && socket.exists());
    drop(waiting);
}

#[test]
fn connections_over_the_limit_wait_until_one_ends() {
    let (_guard, folder) = private_folder();
    let socket = folder.join("run/s");
    let (_server, url) = start(&folder, &socket).unwrap();
    let mut idle: Vec<UnixStream> =
        (0..super::super::MAX_CONNECTIONS).map(|_| UnixStream::connect(&socket).unwrap()).collect();
    let mut next = UnixStream::connect(&socket).unwrap();
    next.write_all(&message("GET", &local(&url), &[("Tailscale-User-Login", LOGIN)], b"")).unwrap();
    next.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    assert!(next.read(&mut [0]).is_err(), "the answer waits for a free place");
    idle.pop();
    next.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut data = Vec::new();
    next.read_to_end(&mut data).unwrap();
    assert_eq!(Answer::read(&data).unwrap().status, 200);
}
