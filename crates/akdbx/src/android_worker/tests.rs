//! The worker with synthetic adb and emulator programs. Both are shell scripts that run this test program again, so
//! that real processes own the sockets.

use super::*;
use crate::testing::{private_folder, write_program};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;

const ROLE: &str = "AKDBX_TEST_WORKER_ROLE";
const PLACE: &str = "AKDBX_TEST_WORKER_PLACE";

fn stop() -> (Stop, UnixStream) {
    let (receiver, sender) = UnixStream::pair().unwrap();
    (Stop(receiver), sender)
}

/// The synthetic programs: a server that records its requests, and an emulator that listens on its port.
#[test]
fn synthetic_program() {
    let (Ok(role), Ok(place)) = (std::env::var(ROLE), std::env::var(PLACE)) else { return };
    match role.as_str() {
        "server" => {
            let listener = UnixListener::bind(&place).unwrap();
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut size = [0; 4];
                let mut text = String::new();
                if stream.read_exact(&mut size).is_ok() {
                    text.push_str(str::from_utf8(&size).unwrap());
                    let mut request = vec![0; usize::from_str_radix(&text, 16).unwrap()];
                    stream.read_exact(&mut request).unwrap();
                    text.push_str(str::from_utf8(&request).unwrap());
                }
                if !text.is_empty() {
                    let log = Path::new(&place).with_file_name("log");
                    let mut log = std::fs::OpenOptions::new().append(true).create(true).open(log).unwrap();
                    log.write_all(format!("request {text}\n").as_bytes()).unwrap();
                }
            }
        }
        "emulator" => {
            let _listener = TcpListener::bind(("127.0.0.1", place.parse::<u16>().unwrap())).unwrap();
            thread::sleep(Duration::from_secs(60));
        }
        other => panic!("unknown role {other}"),
    }
}

/// Two free ports next to each other, for the emulator's console and its adb. They are below the ports that the
/// system gives to connections of other tests.
fn free_pair() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let place = std::process::id().wrapping_mul(64).wrapping_add(NEXT.fetch_add(2, Ordering::Relaxed));
        let port = 12_000 + (place % 20_000) as u16;
        if ensure_free(port).is_ok() && ensure_free(port + 1).is_ok() {
            return port;
        }
    }
}

fn free_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port()
}

struct Setup {
    folder: PathBuf,
    adb: String,
    managed: Managed,
    console: u16,
    _guard: tempfile::TempDir,
}

impl Setup {
    /// `answer` is the shell code that answers `adb shell`; `boot` is the emulator's code before it listens.
    fn new(answer: &str, boot: &str) -> Setup {
        let (guard, folder) = private_folder();
        let console = free_pair();
        let program = std::env::current_exe().unwrap();
        let again = format!("'{}' --exact android_worker::tests::synthetic_program", program.display());
        let log = folder.join("log");
        let write = |path: &Path, text: String| write_program(path, &text);
        let adb = folder.join("adb-program");
        let common = format!("#!/bin/sh\necho \"$(basename \"$0\") $*\" >> '{}'\n", log.display());
        write(
            &adb,
            format!(
                "{common}[ \"$3\" = nodaemon ] || {{ {answer}\nexit; }}\n\
                 [ \"$ADB_SERVER_SOCKET $ADB_EMU$ADB_USB$ADB_MDNS\" = \"$2 000\" ] || exit 1\n\
                 {ROLE}=server {PLACE}='{}' exec {again}\n",
                folder.join("adb").display()
            ),
        );
        let emulator = folder.join("emulator");
        std::fs::create_dir(&emulator).unwrap();
        write(
            &emulator.join("emulator"),
            format!("{common}{boot}\n{ROLE}=emulator {PLACE}={} exec {again}\n", console + 1),
        );
        let managed = Managed {
            avd: "test".into(),
            sdk: folder.to_str().unwrap().into(),
            avd_home: folder.to_str().unwrap().into(),
            idle_seconds: 120,
        };
        Setup { adb: adb.to_str().unwrap().into(), folder, managed, console, _guard: guard }
    }

    fn run(&self, idle: Duration, stop: &Stop) -> Result<()> {
        let repeat = Repeat { booting: Duration::from_millis(300), serving: Duration::from_millis(100) };
        let serial = format!("emulator-{}", self.console);
        let job = Job {
            folder: &self.folder,
            adb: &self.adb,
            port: free_port(),
            serial: &serial,
            managed: &self.managed,
            idle,
            repeat,
        };
        run(&job, stop)
    }

    fn log(&self) -> Vec<String> {
        let text = std::fs::read_to_string(self.folder.join("log")).unwrap_or_default();
        text.lines().map(str::to_owned).collect()
    }

    fn wait_for(&self, name: &str) {
        for _ in 0..600 {
            if self.folder.join(name).exists() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("{name} did not appear: {:?}", self.log());
    }
}

const BOOTED: &str = "[ \"$6\" = getprop ] && echo 1 || echo 0";

#[test]
fn a_worker_boots_registers_serves_and_stops_its_children() {
    let setup = Setup::new(BOOTED, ":");
    let (stop, _sender) = stop();
    let console = setup.console;
    thread::scope(|scope| {
        let worker = scope.spawn(|| setup.run(Duration::from_millis(200), &stop));
        setup.wait_for("ready");
        let mut client = UnixStream::connect(setup.folder.join("ready")).unwrap();
        client.read_exact(&mut [0]).unwrap();
        // The lease keeps the device, and health checks attach the emulator again.
        thread::sleep(Duration::from_millis(1500));
        assert!(!worker.is_finished());
        drop(client);
        worker.join().unwrap().unwrap();
    });
    let log = setup.log();
    let endpoint = format!("localfilesystem:{}", setup.folder.join("adb").display());
    let shell = format!("adb-program -L {endpoint} -s emulator-{console} shell");
    let request = format!("host:emulator:{}", console + 1);
    let registered = format!("request {:04x}{request}", request.len());
    let expected = [
        format!("adb-program -L {endpoint} nodaemon server"),
        format!(
            "emulator -avd test -port {console} -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader \
             -accel on -cores 2 -memory 2048 -feature -Vulkan -no-metrics"
        ),
        registered.clone(),
        format!("{shell} getprop sys.boot_completed"),
        format!("{shell} settings put secure speak_password 0"),
        format!("{shell} settings get secure speak_password"),
    ];
    assert_eq!(log[..6], expected);
    assert!(log.len() > 6 && log[6..].iter().all(|line| *line == registered), "{log:?}");
    assert!(!setup.folder.join("ready").exists());
    // Both programs ended.
    assert!(UnixStream::connect(setup.folder.join("adb")).is_err());
    ensure_free(console + 1).unwrap();
}

#[test]
fn a_worker_ends_at_the_signal() {
    let setup = Setup::new(BOOTED, ":");
    let (stop, mut sender) = stop();
    thread::scope(|scope| {
        let worker = scope.spawn(|| setup.run(Duration::from_secs(600), &stop));
        setup.wait_for("ready");
        sender.write_all(b"x").unwrap();
        assert!(matches!(worker.join().unwrap(), Err(WorkerError::Stopped)));
    });
    assert!(!setup.folder.join("ready").exists());
    ensure_free(setup.console + 1).unwrap();
}

#[test]
fn a_worker_refuses_a_device_that_does_not_start_as_expected() {
    let (stop, _sender) = stop();
    let ended = |answer: &str, boot: &str| {
        loop {
            let setup = Setup::new(answer, boot);
            let error = setup.run(Duration::from_millis(100), &stop).unwrap_err();
            assert!(!setup.folder.join("ready").exists());
            // A process that another test starts can hold a copy of the socket that checked the port.
            if !matches!(&error, WorkerError::Io(error) if error.kind() == io::ErrorKind::AddrInUse) {
                break error.to_string();
            }
        }
    };
    // The device lets accessibility services speak passwords.
    assert_eq!(ended("echo 1", ":"), "could not verify Android password privacy setting");
    assert_eq!(ended(BOOTED, "exit 1"), "emulator failed to boot; check KVM, image, AVD and ports");

    let mut setup = Setup::new(BOOTED, ":");
    setup.adb = "/bin/false".into();
    let error = setup.run(Duration::from_millis(100), &stop).unwrap_err().to_string();
    assert_eq!(error, "private adb server did not start");
}

#[test]
fn a_running_listener_is_never_adopted() {
    let owner = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = owner.local_addr().unwrap().port();
    assert!(ensure_free(port).is_err());
    drop(owner);
    // A program that another test starts at this moment has a copy of the listener until it runs.
    let until = Instant::now() + Duration::from_secs(5);
    while ensure_free(port).is_err() {
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_owner_of_a_listener_is_found_in_the_kernel_tables() {
    let owner = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = owner.local_addr().unwrap().port();
    let own = std::process::id();
    assert!(owns_listener(own, port).unwrap());
    // A port that is only connected or bound has no listener.
    let client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    assert!(!owns_listener(own, client.local_addr().unwrap().port()).unwrap());
    let mut other = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    assert!(!owns_listener(other.id(), port).unwrap());
    other.kill().unwrap();
    other.wait().unwrap();

    let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   \
                 0: 0100007F:15D1 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1\n   \
                 1: 0100007F:15D1 0100007F:9999 01 00000000:00000000 00:00000000 00000000  1000        0 4243 1\n   \
                 2: short\n";
    assert_eq!(listening_inodes(table, 5585), ["socket:[4242]"]);
    assert!(listening_inodes(table, 5584).is_empty());
}

#[test]
fn the_notification_port_is_held_alone_and_without_a_listener() {
    // Another test can take a free port first.
    let (port, held) = (0..50)
        .find_map(|_| {
            let port = free_port();
            reserve(port).ok().map(|held| (port, held))
        })
        .unwrap();
    assert!(!held.is_empty() && held.iter().all(|socket| socket.as_raw_fd() >= 0));
    // The standard listener may reuse addresses, and still cannot take the port.
    assert_eq!(TcpListener::bind(("127.0.0.1", port)).unwrap_err().kind(), io::ErrorKind::AddrInUse);
    let refused = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
    if held.len() == 2 {
        assert_eq!(TcpListener::bind(("::1", port)).unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }
    for (error, missing) in [
        (Errno::AFNOSUPPORT, true),
        (Errno::ADDRNOTAVAIL, true),
        (Errno::MFILE, false),
        (Errno::ADDRINUSE, false),
    ] {
        assert_eq!(has_no_ipv6(error), missing);
    }
}

#[test]
fn leases_hold_the_worker_until_the_last_one_ends() {
    let (_guard, folder) = private_folder();
    let listener = UnixListener::bind(folder.join("ready")).unwrap();
    let (stop, _sender) = stop();
    thread::scope(|scope| {
        let connect = || {
            let mut client = UnixStream::connect(folder.join("ready")).unwrap();
            let mut byte = [0];
            client.read_exact(&mut byte).unwrap();
            assert_eq!(&byte, b"1");
            client
        };
        let worker = scope.spawn(|| serve(&listener, Duration::from_millis(400), &stop, &mut || Ok(true)));
        let (first, second) = (connect(), connect());
        drop(first);
        thread::sleep(Duration::from_millis(900));
        assert!(!worker.is_finished());
        drop(second);
        worker.join().unwrap().unwrap();
    });
    let unhealthy = serve(&listener, Duration::from_secs(60), &stop, &mut || Ok(false)).unwrap_err();
    assert_eq!(unhealthy.to_string(), "Android emulator or adb exited");
}

#[test]
fn only_the_started_server_may_own_the_private_socket() {
    let (_guard, folder) = private_folder();
    let address = folder.join("adb");
    let _listener = UnixListener::bind(&address).unwrap();
    // This process owns the socket, not the child.
    let mut child = Guarded::start("/bin/sleep".as_ref(), &["30"], &[]).unwrap();
    let changed = private_adb(&address, &mut child).unwrap_err();
    assert_eq!(changed.to_string(), "private adb server changed");
}

#[test]
fn bad_arguments_end_the_worker() {
    assert_eq!(main(&[]), 1);
    let settings = r#"{"avd":"a","sdk":"/s","avd_home":"/h","idle_seconds":1}"#;
    let arguments = ["/unused", "/unused/adb", "5043", "emulator-5584", settings].map(str::to_owned);
    assert_eq!(main(&arguments), 1);
}
