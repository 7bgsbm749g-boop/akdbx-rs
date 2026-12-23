use super::*;
use crate::json::{Object, json};
use crate::target::TargetPins;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{SocketAddr as UnixAddress, UnixListener};
use std::process::{Child, Command, Stdio};
use std::time::Instant;
use x11rb::COPY_DEPTH_FROM_PARENT;
use x11rb::protocol::xproto::{CreateWindowAux, InputFocus, PropMode, WindowClass};

/// A disposable X server of one test. It never uses a display that exists already.
struct Server {
    process: Child,
    name: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        // Its own signal lets the server remove its socket and lock files.
        // SAFETY: the process is a child that nobody waited for yet, so the ID is still its own.
        unsafe { libc::kill(self.process.id() as i32, libc::SIGTERM) };
        let _ = self.process.wait();
    }
}

impl Server {
    /// `None` without Xvfb, unless the environment requires it.
    fn start(cookie_file: Option<&Path>) -> Option<Self> {
        let mut command = Command::new("Xvfb");
        command.args(["-displayfd", "1", "-screen", "0", "640x480x24", "-nolisten", "tcp"]);
        if let Some(file) = cookie_file {
            command.arg("-auth").arg(file);
        }
        let started = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
        let mut process = match started {
            Ok(process) => process,
            Err(_) if std::env::var("AKDBX_REQUIRE_XVFB").as_deref() != Ok("1") => {
                eprintln!("skipped: Xvfb is not installed");
                return None;
            }
            Err(error) => panic!("Xvfb: {error}"),
        };
        let mut number = String::new();
        BufReader::new(process.stdout.take().unwrap()).read_line(&mut number).unwrap();
        Some(Server { process, name: format!(":{}", number.trim().parse::<u32>().expect("a display")) })
    }
}

/// A client with two windows, the first of them active.
struct Client {
    display: Display,
    windows: [Window; 2],
}

impl Client {
    fn new(display: Display) -> Self {
        let x = &display.connection;
        let root = x.setup().roots[display.screen].root;
        let owner = atom(x, b"_NET_WM_PID");
        let windows = [10, 160].map(|left| {
            let window = x.generate_id().unwrap();
            let events = CreateWindowAux::new().event_mask(EventMask::KEY_PRESS | EventMask::KEY_RELEASE);
            let (depth, class) = (COPY_DEPTH_FROM_PARENT, WindowClass::INPUT_OUTPUT);
            x.create_window(depth, window, root, left, 10, 100, 100, 0, class, 0, &events).unwrap();
            let name = |property, value: &[u8]| {
                x.change_property8(PropMode::REPLACE, window, property, AtomEnum::STRING, value).unwrap();
            };
            name(AtomEnum::WM_CLASS, b"synthetic\0Synthetic\0");
            name(AtomEnum::WM_CLIENT_MACHINE, &hostname().unwrap());
            let pid = [std::process::id()];
            x.change_property32(PropMode::REPLACE, window, owner, AtomEnum::CARDINAL, &pid).unwrap();
            x.map_window(window).unwrap();
            window
        });
        let client = Client { display, windows };
        client.activate(0);
        client
    }

    fn activate(&self, index: usize) {
        let x = &self.display.connection;
        let root = x.setup().roots[self.display.screen].root;
        let active = atom(x, b"_NET_ACTIVE_WINDOW");
        let window = self.windows[index];
        x.change_property32(PropMode::REPLACE, root, active, AtomEnum::WINDOW, &[window]).unwrap();
        x.set_input_focus(InputFocus::PARENT, window, x11rb::CURRENT_TIME).unwrap();
        x.sync().unwrap();
    }

    /// The window, the kind and the keysym of each key event since the last call.
    fn keys(&self) -> Vec<(Window, bool, u32)> {
        let x = &self.display.connection;
        x.sync().unwrap();
        let first = x.setup().min_keycode;
        let count = x.setup().max_keycode - first + 1;
        let mapping = x.get_keyboard_mapping(first, count).unwrap().reply().unwrap();
        let width = usize::from(mapping.keysyms_per_keycode);
        let symbol = |event: &KeyPressEvent| {
            let shift = usize::from(event.state.contains(KeyButMask::SHIFT));
            mapping.keysyms[usize::from(event.detail - first) * width + shift]
        };
        let mut found = Vec::new();
        while let Some(event) = x.poll_for_event().unwrap() {
            match event {
                Event::KeyPress(event) => found.push((event.event, true, symbol(&event))),
                Event::KeyRelease(event) => found.push((event.event, false, symbol(&event))),
                _ => {}
            }
        }
        found
    }
}

fn atom(x: &RustConnection, name: &[u8]) -> Atom {
    x.intern_atom(false, name).unwrap().reply().unwrap().atom
}

fn lab() -> Option<(Server, Client)> {
    let server = Server::start(None)?;
    let client = Client::new(Display::own(&server.name).unwrap());
    Some((server, client))
}

fn pid() -> u32 {
    std::process::id()
}

const YES: Check<'_> = &|| true;

/// The presses and releases of a text in one window.
fn pairs(window: Window, symbols: &[u32]) -> Vec<(Window, bool, u32)> {
    symbols.iter().flat_map(|symbol| [(window, true, *symbol), (window, false, *symbol)]).collect()
}

#[test]
fn keys_reach_only_the_pinned_window() {
    let Some((server, client)) = lab() else { return };
    let typer = X11Typer::default();
    let display = Some(server.name.as_str());
    let pin = typer.capture(pid(), client.windows[0].into(), display).unwrap();
    assert_eq!((pin.window, pin.focus), (client.windows[0], client.windows[0]));
    assert_eq!(pin.wm_class, (b"synthetic".to_vec(), b"Synthetic".to_vec()));
    let steps = [Step::Text("aA! $"), Step::Tab, Step::Text("'`\\")];
    typer.deliver(&pin, &steps, YES, Some(YES)).unwrap();
    let text = |text: &str| text.chars().map(u32::from).collect::<Vec<_>>();
    let expected = [text("aA! $"), vec![TAB], text("'`\\")].concat();
    assert_eq!(client.keys(), pairs(client.windows[0], &expected));

    // A character that the keyboard does not have refuses the whole text before its first key.
    for character in ["ab\u{1f5dd}", "ab\u{4e00}", "ab\n"] {
        let result = typer.deliver(&pin, &[Step::Text(character)], YES, None);
        assert_eq!(result, Err(DeliveryError { started: false }));
    }
    assert!(client.keys().is_empty());
}

#[test]
fn a_window_that_is_not_active_or_not_of_the_process_is_refused() {
    let Some((server, client)) = lab() else { return };
    let typer = X11Typer::default();
    let display = Some(server.name.as_str());
    let [first, second] = client.windows.map(u64::from);
    let capture = |pid, window| typer.capture(pid, window, display);
    let pin = capture(pid(), first).unwrap();
    assert!(capture(pid(), second).is_err());
    assert!(capture(1, first).is_err() && capture(std::os::unix::process::parent_id(), first).is_err());
    assert!(capture(pid(), 0xffff_fff0).is_err() && capture(pid(), 1 << 40).is_err());
    client.activate(1);
    assert!(capture(pid(), first).is_err());
    let refused = Err(DeliveryError { started: false });
    assert_eq!(typer.deliver(&pin, &[Step::Text("synthetic")], YES, None), refused);
    client.activate(0);
    assert!(capture(pid(), first).is_ok());

    let x = &client.display.connection;
    let class = |value: &[u8]| {
        let (window, class) = (client.windows[0], AtomEnum::WM_CLASS);
        x.change_property8(PropMode::REPLACE, window, class, AtomEnum::STRING, value).unwrap();
        x.sync().unwrap();
    };
    class(b"other\0Synthetic\0");
    assert_eq!(typer.deliver(&pin, &[Step::Text("synthetic")], YES, None), refused);
    for value in [&b"synthetic"[..], b"synthetic\0", b"\0Synthetic\0"] {
        class(value);
        assert!(capture(pid(), first).is_err());
    }
    class(b"synthetic\0Synthetic\0");
    x.unmap_window(client.windows[0]).unwrap();
    x.sync().unwrap();
    assert!(capture(pid(), first).is_err());
    assert!(client.keys().is_empty());
}

/// Changes the active window between the last check and each key.
struct Switching<'a>(X11Session, &'a Client);

impl Session for Switching<'_> {
    type Identity = Identity;
    type Key = Key;

    fn open(_: u32, _: u64, _: Option<&str>) -> Result<Self> {
        Err(UNAVAILABLE)
    }

    fn place(identity: &Identity) -> (u32, u64, Option<&str>) {
        X11Session::place(identity)
    }

    fn identity(&self) -> &Identity {
        self.0.identity()
    }

    fn check(&mut self) -> Result<()> {
        self.0.check()
    }

    fn prepare(&mut self, steps: &[Step<'_>]) -> Result<Zeroizing<Vec<Key>>> {
        self.0.prepare(steps)
    }

    fn send_pair(&mut self, key: &Key) -> Result<()> {
        self.1.activate(1);
        self.0.send_pair(key)
    }
}

#[test]
fn a_new_foreground_window_never_gets_a_key() {
    let Some((server, client)) = lab() else { return };
    let display = Some(server.name.as_str());
    let window = client.windows[0].into();
    let pin = X11Typer::default().capture(pid(), window, display).unwrap();
    let open = || Ok(Switching(X11Session::open(pid(), window, display)?, &client));
    let steps = [Step::Text("synthetic")];
    let result = deliver(open, &pin, &steps, YES, None, &Clock::monotonic());
    assert_eq!(result, Err(DeliveryError { started: true }));
    assert_eq!(client.keys(), pairs(client.windows[0], &['s' as u32]));
}

#[test]
fn a_focus_change_shows_also_after_it_was_undone() {
    let Some((server, client)) = lab() else { return };
    let mut session = X11Session::open(pid(), client.windows[0].into(), Some(&server.name)).unwrap();
    session.check().unwrap();
    client.activate(1);
    client.activate(0);
    assert!(session.check().is_err());
}

fn cookie_entry(display: &str, cookie: &[u8]) -> Vec<u8> {
    let mut entry = LOCAL.to_be_bytes().to_vec();
    for field in [&hostname().unwrap(), display.as_bytes(), COOKIE, cookie] {
        entry.extend((field.len() as u16).to_be_bytes());
        entry.extend(field);
    }
    entry
}

#[test]
fn a_cookie_file_gives_the_entry_of_the_display() {
    let host = hostname().unwrap();
    let find = |data: &[u8], display| find_cookie(data, LOCAL, &host, display).map(|cookie| cookie.to_vec());
    let file = [cookie_entry("7", b"seven"), cookie_entry("", b"any"), cookie_entry("8", b"eight")].concat();
    assert_eq!(find(&file, 7).unwrap(), b"seven");
    assert_eq!(find(&file, 8).unwrap(), b"eight");
    assert_eq!(find(&file, 9).unwrap(), b"any");
    // A damaged entry ends the file.
    assert_eq!(find(&file[..file.len() - 1], 8).unwrap(), b"any");
    assert_eq!(find(&file[..3], 7), None);
    assert!(find_cookie(&file, INTERNET, &host, 7).is_none() && find_cookie(&file, LOCAL, b"x", 7).is_none());
}

#[test]
fn a_display_name_has_one_form() {
    let parse =
        |name| DisplayName::parse(name).map(|name| (name.protocol, name.host, name.number, name.screen));
    assert_eq!(parse(":101"), Some((None, "", 101, 0)));
    assert_eq!(parse("unix/:1.2"), Some((Some("unix"), "", 1, 2)));
    assert_eq!(parse("tcp/::1:0"), Some((Some("tcp"), "::1", 0, 0)));
    for name in ["", "101", ":", ":1.", ":a", "tcp/:0", "x/:0", "a b:0", ":1.2.3", ":-1", ":99999999999"] {
        assert_eq!(parse(name), None, "{name}");
    }
    assert!(Display::slot("tcp/localhost:1", SLOT_DEADLINE).is_err());
    assert!(Display::slot("localhost:1", SLOT_DEADLINE).is_err());
}

#[test]
fn the_server_of_a_slot_names_its_cookie() {
    let (_keep, folder) = crate::testing::private_folder();
    let file = folder.join("cookies");
    std::fs::write(&file, cookie_entry("", &crate::random::bytes::<16>())).unwrap();
    let mode = |mode| std::fs::set_permissions(&file, PermissionsExt::from_mode(mode)).unwrap();
    mode(0o600);
    let Some(server) = Server::start(Some(&file)) else { return };
    let number = DisplayName::parse(&server.name).unwrap().number;
    // The server refuses a client without the cookie.
    let (stream, _) = DefaultStream::from_unix_stream(local_stream(number).unwrap()).unwrap();
    assert!(Display::finish(stream, 0, None, None).is_err());
    let client = Client::new(Display::open(Some(&server.name)).unwrap());
    X11Typer::default().capture(pid(), client.windows[0].into(), Some(&server.name)).unwrap();
    // A cookie file that others can write is refused.
    mode(0o666);
    assert!(Display::open(Some(&server.name)).is_err());
}

#[test]
fn a_socket_of_another_user_is_no_server() {
    let (left, _right) = UnixStream::pair().unwrap();
    assert_eq!(peer_of(&left, own_uid()).unwrap(), pid());
    assert!(peer_of(&left, own_uid() + 1).is_err());
}

#[test]
fn a_silent_server_ends_at_the_deadline() {
    let listener = (900..1000).find_map(|number| {
        let path = format!("{SOCKETS}{number}");
        let free = !Path::new(&path).exists();
        let address = UnixAddress::from_abstract_name(path).unwrap();
        Some((number, UnixListener::bind_addr(&address).ok().filter(|_| free)?))
    });
    let (number, _listener) = listener.expect("a free socket name");
    let start = Instant::now();
    assert!(Display::slot(&format!(":{number}"), Duration::from_millis(300)).is_err());
    assert!((Duration::from_millis(300)..Duration::from_secs(5)).contains(&start.elapsed()));
}

const CLIENT_DISPLAY: &str = "AKDBX_TEST_CLIENT_DISPLAY";

/// The program of [`Slot`]: a client of the named display until its input ends. Then it prints the text that its
/// first window got.
#[test]
#[ignore = "runs as the child process of another test"]
fn client_process() {
    let Ok(display) = std::env::var(CLIENT_DISPLAY) else { return };
    let client = Client::new(Display::own(&display).unwrap());
    eprintln!("window {}", client.windows[0]);
    std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
    let keys = client.keys();
    let presses = keys.iter().filter(|key| key.1 && key.0 == client.windows[0]);
    let text: String = presses.filter_map(|key| char::from_u32(key.2)).collect();
    eprintln!("text {text}");
}

/// Another process with a window, which runs with the profile argument of a slot's Chrome.
struct Slot {
    process: Child,
    output: BufReader<std::process::ChildStderr>,
    window: u32,
}

impl Slot {
    fn start(server: &Server, profile: &Path) -> Self {
        let mut process = Command::new(std::env::current_exe().unwrap())
            .args(["target::x11::tests::client_process", "--exact", "--ignored", "--nocapture", "--"])
            .arg(format!("--user-data-dir={}", profile.display()))
            .env(CLIENT_DISPLAY, &server.name)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = BufReader::new(process.stderr.take().unwrap());
        let window = Self::line(&mut output, "window ").parse().unwrap();
        Slot { process, output, window }
    }

    fn line(output: &mut impl BufRead, start: &str) -> String {
        let mut lines = output.lines().map(|line| line.unwrap());
        lines.find_map(|line| line.strip_prefix(start).map(str::to_owned)).expect("a line of the client")
    }

    fn finish(mut self) -> String {
        drop(self.process.stdin.take());
        let text = Self::line(&mut self.output, "text ");
        self.process.wait().unwrap();
        text
    }
}

fn object(value: crate::json::Value) -> Object {
    value.as_object().cloned().unwrap()
}

/// The display of a slot comes from its Chrome, also when the broker's own display is another one.
#[test]
fn a_slot_pin_finds_the_display_and_fills_there() {
    let (Some(other), Some(server)) = (Server::start(None), Server::start(None)) else { return };
    let (_keep, root) = crate::testing::private_folder();
    let profile = root.join("slot2");
    std::fs::create_dir(&profile).unwrap();
    let chrome = Slot::start(&server, &profile);
    let pid = chrome.process.id();
    let lock = format!("{}-{pid}", String::from_utf8(hostname().unwrap()).unwrap());
    std::os::unix::fs::symlink(lock, profile.join("SingletonLock")).unwrap();

    let names = [other.name.clone(), server.name.clone()];
    assert_eq!(locate(&names, pid, "slot2").unwrap(), server.name);
    // No display, or the same one twice, is no answer.
    let missing = BrowserSlots::not_running("slot2");
    assert_eq!(locate(&names[..1], pid, "slot2").unwrap_err(), missing);
    assert_eq!(locate(&[names[1].clone(), names[1].clone()], pid, "slot2").unwrap_err(), missing);

    let typer = X11Typer { servers: Box::new(move || names.to_vec()), ..Default::default() };
    let mut pins = TargetPins::new(Clock::monotonic(), Some(BrowserSlots::new(&root).unwrap()));
    let request = |window: u32| {
        object(json!({"action": "pin-target", "pid": pid, "window": window, "target_protocol": 1,
                      "browser_slot": "slot2"}))
    };
    let answer = pins.pin(&typer, &request(chrome.window)).unwrap();
    assert_eq!(answer["browser_slot"], "slot2");
    let token = object(json!({"target": answer["target"], "target_protocol": 1}));
    let pin = pins.consume(&token).unwrap();
    assert_eq!(pin.display.as_deref(), Some(server.name.as_str()));
    typer.deliver(&pin, &[Step::Text("012345")], YES, Some(YES)).unwrap();
    assert!(pins.pin(&typer, &request(chrome.window + 1)).is_err());
    assert_eq!(chrome.finish(), "012345");
    // The pinned process is gone.
    let refused = Err(DeliveryError { started: false });
    assert_eq!(typer.deliver(&pin, &[Step::Text("012345")], YES, None), refused);
}

#[test]
fn a_process_has_one_identity() {
    let own = process_identity(pid()).unwrap();
    assert_eq!(own, process_identity(pid()).unwrap());
    assert!(own.start.bytes().all(|c| c.is_ascii_digit()));
    assert!(process_identity(1).is_err() && process_identity(u32::MAX).is_err());
}
