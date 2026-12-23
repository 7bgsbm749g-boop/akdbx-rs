use super::*;
use parking_lot::Mutex;
use std::cell::{Cell, RefCell};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::sync::Arc;

const PIN: (u32, u64) = (123, 456);

/// A typer that records its requests.
#[derive(Default)]
struct Recorder {
    captured: Mutex<Vec<Option<String>>>,
}

impl Typer for Recorder {
    type Identity = (u32, u64);

    fn capture(&self, pid: u32, window: u64, display: Option<&str>) -> Result<(u32, u64), TargetError> {
        self.captured.lock().push(display.map(str::to_owned));
        Ok((pid, window))
    }

    fn locate(&self, _pid: u32, _name: &str) -> Result<String, SlotError> {
        Ok(":101".to_owned())
    }

    fn deliver(
        &self,
        _identity: &(u32, u64),
        _steps: &[Step<'_>],
        _ready: Check<'_>,
        _guard: Option<Check<'_>>,
    ) -> Result<(), DeliveryError> {
        Ok(())
    }
}

fn request(value: Value) -> Object {
    value.as_object().cloned().unwrap()
}

fn pin_request() -> Object {
    request(json!({"action": "pin-target", "pid": PIN.0, "window": PIN.1, "target_protocol": 1}))
}

fn clock() -> (Arc<Mutex<f64>>, Clock) {
    let now = Arc::new(Mutex::new(0.0));
    let read = now.clone();
    (now, Clock::new(move || *read.lock()))
}

const REFUSED: PinError = PinError::Target(TargetError::Unavailable);

#[test]
fn a_pin_works_once_and_in_time() {
    let (now, clock) = clock();
    let typer = Recorder::default();
    let mut pins = TargetPins::new(clock, None);
    let mut pin = || {
        let answer = pins.pin(&typer, &pin_request()).unwrap();
        let expected = json!({"ok": true, "target": answer["target"], "pid": PIN.0, "window": PIN.1,
                              "expires_in": 30, "target_delivery": DELIVERY});
        assert_eq!(answer, expected);
        request(json!({"target": answer["target"], "target_protocol": 1}))
    };
    let (first, second, third) = (pin(), pin(), pin());
    assert_eq!(pins.consume(&first), Ok(PIN));
    assert!(pins.consume(&first).is_err());
    // A request with a wrong protocol spends the pin too.
    let mut wrong = second.clone();
    wrong.insert("target_protocol".into(), json!(true));
    assert!(pins.consume(&wrong).is_err() && pins.consume(&second).is_err());
    *now.lock() = PIN_TTL;
    assert!(pins.consume(&third).is_err());
    assert!(pins.consume(&request(json!({"target_protocol": 1}))).is_err());
}

#[test]
fn a_pin_request_is_exact() {
    let typer = Recorder::default();
    let mut pins = TargetPins::new(clock().1, None);
    for (key, value) in [
        ("pid", json!(true)),
        ("pid", json!(0)),
        ("pid", json!(-5)),
        ("pid", json!(1.0)),
        ("window", json!(1)),
        ("window", json!(1u64 << 32)),
        ("window", json!("456")),
        ("target_protocol", json!(true)),
        ("target_protocol", json!(2)),
        ("extra", json!(1)),
    ] {
        let mut request = pin_request();
        request.insert(key.into(), value);
        assert_eq!(pins.pin(&typer, &request), Err(REFUSED), "{key}");
    }
    let mut request = pin_request();
    request.shift_remove("pid");
    assert_eq!(pins.pin(&typer, &request), Err(REFUSED));
    assert!(typer.captured.lock().is_empty());
}

#[test]
fn the_number_of_pins_has_a_limit() {
    let (now, clock) = clock();
    let typer = Recorder::default();
    let mut pins = TargetPins::new(clock, None);
    for _ in 0..MAX_PINS {
        pins.pin(&typer, &pin_request()).unwrap();
    }
    assert_eq!(pins.pin(&typer, &pin_request()), Err(REFUSED));
    *now.lock() = PIN_TTL;
    pins.pin(&typer, &pin_request()).unwrap();
    assert_eq!(pins.pins.len(), 1);
    pins.clear();
    assert!(pins.pins.is_empty());
}

#[cfg(target_os = "linux")]
fn slot_error(result: Result<Value, PinError>) -> String {
    match result {
        Err(PinError::Slot(error)) => error.0,
        other => panic!("not a slot refusal: {other:?}"),
    }
}

/// A process that runs with the arguments of a slot's Chrome.
#[cfg(target_os = "linux")]
struct SlotChrome(std::process::Child);

#[cfg(target_os = "linux")]
impl SlotChrome {
    fn start(profile: &Path) -> Self {
        use std::io::Read;
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
        let mut child = std::process::Command::new("sh")
            .args(["-c", "echo; read end", "sh"])
            .arg(format!("--user-data-dir={}", profile.display()))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // One byte shows that the process has its final arguments.
        child.stdout.take().unwrap().read_exact(&mut [0]).unwrap();
        let lock = format!("{}-{}", host.trim_end(), child.id());
        std::os::unix::fs::symlink(lock, profile.join("SingletonLock")).unwrap();
        SlotChrome(child)
    }
}

#[cfg(target_os = "linux")]
impl Drop for SlotChrome {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_slot_pin_uses_the_display_of_that_slot() {
    let (_keep, root) = crate::testing::private_folder();
    for name in ["slot2", "slot3"] {
        std::fs::create_dir(root.join(name)).unwrap();
    }
    let chrome = SlotChrome::start(&root.join("slot2"));
    let typer = Recorder::default();
    let slot = |name: Value, pid: u32| {
        let mut request = pin_request();
        request.insert(FIELD.into(), name);
        request.insert("pid".into(), json!(pid));
        request
    };
    let mut plain = TargetPins::new(clock().1, None);
    assert_eq!(slot_error(plain.pin(&typer, &slot(json!("slot2"), 5))), SLOT_UNSUPPORTED);
    assert_eq!(slot_error(plain.pin(&typer, &slot(json!("../slot2"), 5))), SLOT_INVALID);

    let mut pins = TargetPins::new(clock().1, Some(BrowserSlots::new(&root).unwrap()));
    assert_eq!(slot_error(pins.pin(&typer, &slot(json!(2), 5))), SLOT_INVALID);
    let unknown = "browser slot unknown: slot7 (slots: slot2, slot3)";
    assert_eq!(slot_error(pins.pin(&typer, &slot(json!("slot7"), 5))), unknown);
    let stopped = BrowserSlots::not_running("slot3").0;
    assert_eq!(slot_error(pins.pin(&typer, &slot(json!("slot3"), 5))), stopped);
    let pid = chrome.0.id();
    assert_eq!(pins.pin(&typer, &slot(json!("slot2"), pid + 1)), Err(REFUSED));
    assert!(typer.captured.lock().is_empty());
    let answer = pins.pin(&typer, &slot(json!("slot2"), pid)).unwrap();
    assert_eq!((&answer[FIELD], &answer["pid"]), (&json!("slot2"), &json!(pid)));
    assert_eq!(*typer.captured.lock(), [Some(":101".to_owned())]);
    pins.pin(&typer, &pin_request()).unwrap();
    assert_eq!(typer.captured.lock().last(), Some(&None));
}

/// What a fake session does and records.
#[derive(Default)]
struct Script {
    checks: Cell<usize>,
    /// The check that fails.
    switch_at: usize,
    unmapped: bool,
    sent: RefCell<String>,
    send_fails: bool,
}

struct Fake<'a>(&'a Script, u32);

impl Session for Fake<'_> {
    type Identity = u32;
    type Key = char;

    fn open(_: u32, _: u64, _: Option<&str>) -> Result<Self, TargetError> {
        Err(TargetError::Unavailable)
    }

    fn place(_: &u32) -> (u32, u64, Option<&str>) {
        (0, 0, None)
    }

    fn identity(&self) -> &u32 {
        &self.1
    }

    fn check(&mut self) -> Result<(), TargetError> {
        self.0.checks.set(self.0.checks.get() + 1);
        require(self.0.checks.get() != self.0.switch_at)
    }

    fn prepare(&mut self, steps: &[Step<'_>]) -> Result<Zeroizing<Vec<char>>, TargetError> {
        require(!self.0.unmapped)?;
        let text = |step: &Step<'_>| match step {
            Step::Text(text) => (*text).to_owned(),
            Step::Tab => "\t".to_owned(),
        };
        Ok(Zeroizing::new(steps.iter().map(text).collect::<String>().chars().collect()))
    }

    fn send_pair(&mut self, key: &char) -> Result<(), TargetError> {
        require(!self.0.send_fails)?;
        self.0.sent.borrow_mut().push(*key);
        Ok(())
    }
}

const STEPS: &[Step<'_>] = &[Step::Text("abc"), Step::Tab, Step::Text("xyz")];

/// Deliver with a session of identity 7. Returns whether it started, for a failure, and what was sent.
fn run(script: &Script, pinned: u32, ready: Check<'_>, guard: Option<Check<'_>>) -> (Option<bool>, String) {
    let clock = Clock::new(|| 0.0);
    let result = deliver(|| Ok(Fake(script, 7)), &pinned, STEPS, ready, guard, &clock);
    (result.err().map(|error| error.started), script.sent.borrow().clone())
}

#[test]
fn a_change_stops_the_remaining_keys() {
    let all = "abc\txyz".to_owned();
    assert_eq!(run(&Script::default(), 7, &|| true, Some(&|| true)), (None, all));
    assert_eq!(run(&Script::default(), 8, &|| true, None), (Some(false), String::new()));
    for (switch_at, started, sent) in [(1, false, ""), (2, false, ""), (3, true, "a"), (4, true, "a")] {
        let script = Script { switch_at, ..Default::default() };
        assert_eq!(run(&script, 7, &|| true, None), (Some(started), sent.to_owned()));
    }
    // The last check comes after the last key.
    let script = Script { switch_at: 16, ..Default::default() };
    assert_eq!(run(&script, 7, &|| true, None), (Some(true), "abc\txyz".to_owned()));
    let script = Script { unmapped: true, ..Default::default() };
    assert_eq!(run(&script, 7, &|| true, None), (Some(false), String::new()));
    let script = Script { send_fails: true, ..Default::default() };
    assert_eq!(run(&script, 7, &|| true, None), (Some(true), String::new()));
}

#[test]
fn the_caller_counts_until_the_first_key_and_the_guard_until_the_end() {
    let script = Script::default();
    assert_eq!(run(&script, 7, &|| false, None), (Some(false), String::new()));
    let script = Script::default();
    assert_eq!(run(&script, 7, &|| script.sent.borrow().is_empty(), None).0, None);
    // The caller leaves between the preflight and the first key.
    let asked = Cell::new(0);
    let once = || asked.replace(asked.get() + 1) == 0;
    assert_eq!(run(&Script::default(), 7, &once, None), (Some(false), String::new()));
    let script = Script::default();
    let guard = || script.sent.borrow().len() < 2;
    assert_eq!(run(&script, 7, &|| true, Some(&guard)), (Some(true), "ab".to_owned()));
    // It must hold also after the last key.
    let script = Script::default();
    let guard = || script.sent.borrow().len() < STEPS.len() + 4;
    assert_eq!(run(&script, 7, &|| true, Some(&guard)), (Some(true), "abc\txyz".to_owned()));
}

#[test]
fn a_long_fill_ends_at_its_deadline() {
    let script = Script::default();
    let sent = Arc::new(Mutex::new(0.0));
    let read = sent.clone();
    let clock = Clock::new(move || *read.lock());
    let ready = || {
        *sent.lock() += 1.5;
        true
    };
    // Every question to the caller costs 1.5 seconds; it is asked twice, so the time ends after the first key.
    let result = deliver(|| Ok(Fake(&script, 7)), &7, STEPS, &ready, None, &clock);
    assert_eq!(result, Ok(()));
    let guard = || {
        *sent.lock() += 1.0;
        true
    };
    let script = Script::default();
    let result = deliver(|| Ok(Fake(&script, 7)), &7, STEPS, &|| true, Some(&guard), &clock);
    assert_eq!(result, Err(DeliveryError { started: true }));
    assert_eq!(*script.sent.borrow(), "ab");
}
