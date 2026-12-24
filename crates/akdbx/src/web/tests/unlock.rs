use super::*;
use crate::hardware_key::{HardwareKeyError, NO_KEY, NOT_TOUCHED};
use crate::persistence::SaveError;
use crate::unlock_keys::UnlockKeys;
use std::sync::mpsc;
use std::thread;

const RIGHT: &str = "right master";

fn only_right(password: &str) -> Result<(), OpenError> {
    if password == RIGHT { Ok(()) } else { Err(OpenError::Credentials) }
}

/// A broker that records each password it tried.
fn recording() -> (Lab, Arc<Mutex<Vec<String>>>) {
    let tried = Arc::<Mutex<Vec<String>>>::default();
    let record = tried.clone();
    let lab = Lab::locked(move |password| {
        record.lock().push(password.to_owned());
        only_right(password)
    });
    (lab, tried)
}

#[test]
fn one_link_unlocks_once_for_a_caller_with_a_login() {
    let lab = Lab::locked(only_right);
    let link = lab.link();
    let form = encode(&[("password", RIGHT)]);
    assert_eq!(lab.send("GET", &link, &[], b"").status, 404);
    assert_eq!(lab.send("POST", &link, &[("Content-Type", FORM)], form.as_bytes()).status, 404);
    assert_eq!(lab.post("/?token=invalid", &[("password", RIGHT)]).status, 404);
    assert!(lab.broker.locked());
    let page = lab.get(&link);
    check_page(&page);
    page.check(200, &["Unlock vault</h1>", "role=\"progressbar\"", "role=\"status\"", "data-unlock-form"]);
    let wrong = lab.post(&link, &[("password", "wrong guess")]);
    check_page(&wrong);
    wrong.check(401, &["2 attempts left", "role=\"alert\"", "data-unlock-form"]);
    assert!(!wrong.has("wrong guess") && lab.broker.locked());
    let open = lab.post(&link, &[("password", RIGHT)]);
    check_page(&open);
    open.check(200, &["Vault unlocked", "The broker is ready."]);
    assert!(!open.has(RIGHT) && !lab.broker.locked());
    assert_eq!(lab.get(&link).status, 404);
    // The new link of the open broker says that nothing is to do.
    lab.get(&lab.link()).check(200, &["The broker is ready."]);
    lab.post(&lab.link(), &[("password", "x")]).check(200, &["The broker is ready."]);
}

#[test]
fn a_form_that_no_page_sends_is_no_attempt() {
    let (lab, tried) = recording();
    let link = lab.link();
    for body in [
        "",
        "password=",
        "other=value",
        "password=a&password=b",
        "password",
        "password=wrong%zz",
        "password=%",
        "password=wrong%4",
        "password=wrong%%41",
        "password=a%FFb",
        "password=a%C3b",
        "password=a&show_key_setup=yes",
    ] {
        assert_eq!(lab.post_raw(&link, FORM, body.as_bytes()).status, 400, "{body}");
    }
    let long = format!("password={}", "x".repeat(16 * 1024));
    assert_eq!(lab.post_raw(&link, FORM, long.as_bytes()).status, 400);
    assert!(tried.lock().is_empty() && lab.remaining() == 3);
    let odd = "right \u{fffd} é";
    lab.post(&link, &[("password", odd)]);
    assert_eq!(*tried.lock(), [odd]);
}

#[test]
fn the_third_failure_blocks_the_link_for_the_right_password_too() {
    let (lab, tried) = recording();
    let link = lab.link();
    for status in [401, 401, 403] {
        assert_eq!(lab.post(&link, &[("password", "wrong")]).status, status);
    }
    let blocked = lab.post(&link, &[("password", RIGHT)]);
    check_page(&blocked);
    blocked.check(403, &["Unlock link blocked", "Ask your agent for a new unlock link"]);
    assert!(!blocked.has("<form"));
    assert_eq!(lab.get(&link).status, 403);
    assert_eq!(tried.lock().len(), 3);
    let locked = lab.ask(json!({"action": "search", "query": "x"}));
    assert_eq!(locked, json!({"ok": false, "error": "vault locked", "unlock_blocked": true}));
    let fresh = lab.ask(json!({"action": "new-unlock-link", "user_confirmed": true}));
    let fresh = local(fresh["unlock_url"].as_str().unwrap());
    assert_eq!((lab.get(&link).status, lab.get(&fresh).status), (404, 200));
    assert_eq!(lab.post(&fresh, &[("password", RIGHT)]).status, 200);
}

#[test]
fn errors_of_the_vault_file_count_as_no_attempt() {
    let lab = Lab::locked(|_| Err(SaveError::Io(io::Error::other("synthetic disk error")).into()));
    for _ in 0..4 {
        let page = lab.post(&lab.link(), &[("password", RIGHT)]);
        page.check(503, &["Could not open the vault."]);
        assert!(!page.has("synthetic"));
    }
    assert!(lab.remaining() == 3 && lab.broker.locked());
}

#[test]
fn parallel_guesses_never_exceed_the_three_attempts_and_run_one_at_a_time() {
    let (entered, starts) = mpsc::channel();
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let running = Arc::<Mutex<usize>>::default();
    let lab = Lab::locked(move |_| {
        assert!(running.try_lock().is_some(), "one key derivation at a time");
        let _running = running.lock();
        entered.send(()).unwrap();
        let _ = gate.lock().recv();
        Err(OpenError::Credentials)
    });
    let link = lab.link();
    let (finished, statuses) = mpsc::channel();
    let found = thread::scope(|scope| {
        for _ in 0..8 {
            let (lab, link, finished) = (&lab, &link, finished.clone());
            // The answer to a guess never waits for the scope's own thread.
            let pages = Pages(Site {
                broker: lab.broker.clone(),
                local_origin: None,
                parts: lab.pages.0.parts.clone(),
            });
            scope.spawn(move || {
                let headers = [("Tailscale-User-Login", LOGIN), ("Content-Type", FORM)];
                let mut wire = Wire::new(message("POST", link, &headers, b"password=wrong"));
                pages.handle(&mut wire);
                finished.send(Answer::read(&wire.output).unwrap().status).unwrap();
            });
        }
        starts.recv().unwrap();
        let mut found: Vec<u16> = (0..5).map(|_| statuses.recv().unwrap()).collect();
        assert_eq!(found, [429; 5], "guesses beyond the link's attempts end at once");
        drop(release);
        found.extend((0..3).map(|_| statuses.recv().unwrap()));
        found
    });
    assert_eq!(found[5..].iter().filter(|status| **status == 401).count(), 2);
    assert_eq!(found[5..].iter().filter(|status| **status == 403).count(), 1);
    assert_eq!(starts.try_iter().count(), 2);
    assert!(lab.broker.unlock_blocked());
}

#[test]
fn a_request_that_is_not_whole_or_whose_time_is_over_never_reaches_the_vault() {
    let (lab, tried) = recording();
    let link = lab.link();
    let headers = [("Tailscale-User-Login", LOGIN), ("Content-Type", FORM)];
    let mut whole = message("POST", &link, &headers, b"password=right+master");
    let wire = Wire::new(whole.clone());
    wire.expired.store(true, Ordering::SeqCst);
    assert_eq!(lab.serve(wire), None);
    whole.truncate(whole.len() - 1);
    assert_eq!(lab.serve(Wire::new(whole)).unwrap().status, 400);
    assert!(tried.lock().is_empty() && lab.remaining() == 3);
}

#[test]
fn a_request_that_expires_behind_another_unlock_gives_its_attempt_back() {
    let (lab, tried) = recording();
    let link = lab.link();
    let headers = [("Tailscale-User-Login", LOGIN), ("Content-Type", FORM)];
    let wire = Wire::new(message("POST", &link, &headers, b"password=wrong"));
    let expired = wire.expired.clone();
    let unlocks = lab.broker.link().unwrap().lock_unlocks();
    thread::scope(|scope| {
        let pages =
            Pages(Site { broker: lab.broker.clone(), local_origin: None, parts: lab.pages.0.parts.clone() });
        let mut wire = wire;
        let request = scope.spawn(move || {
            pages.handle(&mut wire);
            wire.output
        });
        let reserved = || lab.broker.link().unwrap().reserve_attempt();
        // The waiting request holds one of the three attempts.
        loop {
            let held: Vec<_> = std::iter::from_fn(reserved).collect();
            for attempt in &held {
                lab.broker.link().unwrap().cancel_attempt(*attempt);
            }
            if held.len() == 2 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        expired.store(true, Ordering::SeqCst);
        drop(unlocks);
        assert!(request.join().unwrap().is_empty());
        assert_eq!(std::iter::from_fn(reserved).count(), 3);
    });
    assert!(tried.lock().is_empty());
}

#[test]
fn the_page_names_the_broker_and_the_login_as_text() {
    let lab = Lab::locked(only_right);
    lab.pages.0.parts.names.apply("set", Some("Büro <b>"));
    let page = lab.send("GET", &lab.link(), &[("Tailscale-User-Login", "owner<x>@example.test")], b"");
    let line = "<p>Unlock the vault on <strong><bdi>Büro &lt;b&gt;</bdi></strong> as \
                <strong>owner&lt;x&gt;@example.test</strong>.</p>";
    // The headers of a request are Latin-1, and the name comes from the broker's own file.
    page.check(200, &[line]);
}

#[test]
fn a_page_of_an_old_link_never_shows_the_new_token() {
    let broker = Arc::<Mutex<Option<Arc<Broker>>>>::default();
    let (known, fresh) = (broker.clone(), Arc::<Mutex<Option<String>>>::default());
    let made = fresh.clone();
    // The link is blocked and replaced after the request passed its check, while its page is built.
    let hardware_key = move || {
        if let Some(broker) = known.lock().take() {
            let link = broker.link().unwrap();
            for _ in 0..3 {
                link.record_failure(&broker, link.reserve_attempt().unwrap());
            }
            *made.lock() = link.new_link(&broker).unwrap();
        }
        true
    };
    let lab = Lab::with(Setup {
        is_open: false,
        parts: Parts { hardware_key: Box::new(hardware_key), ..Setup::default().parts },
        ..Setup::default()
    });
    *broker.lock() = Some(lab.broker.clone());
    let link = lab.link();
    let page = lab.get(&link);
    // This vault has no challenge for a hardware key when nothing asked for one.
    let Some(fresh) = fresh.lock().clone() else { return assert!(!page.has("name=\"hardware\"")) };
    page.check(200, &[token_of(&link)]);
    assert!(!page.has(token_of(&fresh)));
    assert_eq!(lab.post(&link, &[("password", MASTER)]).status, 404);
}

/// Whether each open had a password, and the size of its response.
type Opened = Arc<Mutex<Vec<(bool, usize)>>>;

/// A locked broker whose hardware key gives these results, one for each attempt.
fn with_hardware_key(results: Vec<Result<(), OpenError>>) -> (Lab, Opened) {
    let asked = Arc::<Mutex<Vec<(bool, usize)>>>::default();
    let (record, results) = (asked.clone(), Mutex::new(results.into_iter()));
    let opener = move |_: &Path, _: Option<&str>, _: Option<&Path>, keys: Option<&UnlockKeys>| {
        let keys = keys.expect("the page's keys");
        record.lock().push((keys.broker_key, keys.responses.len()));
        results.lock().next().unwrap()?;
        let vault = Vault::create(Some("x"), None, Cipher::Aes256, Kdf::Aes { rounds: 1 }, 4).unwrap();
        Ok(OpenVault { vault: vault.into(), store: None })
    };
    let parts = Parts { opener: Box::new(opener), hardware_key: Box::new(|| true), ..Setup::default().parts };
    (Lab::with(Setup { is_open: false, parts, ..Setup::default() }), asked)
}

#[test]
fn a_hardware_key_that_gives_no_answer_uses_no_attempt() {
    let silent = HardwareKeyError("the hardware key has no challenge-response slot set up");
    let failures = [NO_KEY, NOT_TOUCHED, silent].map(|error| Err(OpenError::HardwareKey(error)));
    let changed = Err(OpenError::ChallengeChanged);
    let (lab, asked) = with_hardware_key(
        failures.into_iter().chain([changed, Err(OpenError::Credentials), Ok(())]).collect(),
    );
    let link = lab.link();
    let fields = [("password", "p"), ("hardware", "on"), ("hardware_route", "broker")];
    for text in
        ["No hardware key was found on", "was not touched in time", "did not answer: the hardware key has"]
    {
        lab.post(&link, &fields).check(409, &[text, "did not count"]);
    }
    let answer = "ab".repeat(20);
    let answered = [("password", "p"), ("hardware", "on"), ("challenge", "00ff"), ("response", &answer)];
    let page = lab.post(&link, &answered);
    page.check(409, &["The vault changed after this page opened"]);
    assert!(!page.has(&answer) && lab.remaining() == 3);
    lab.post(&link, &fields).check(401, &["Check your master password, key file and hardware key"]);
    assert_eq!(lab.remaining(), 2);
    assert_eq!(lab.post(&link, &answered).status, 200);
    assert_eq!(asked.lock()[..], [(true, 0), (true, 0), (true, 0), (false, 1), (true, 0), (false, 1)]);
}

#[test]
fn an_uploaded_key_file_opens_the_vault_and_is_never_written() {
    let key: Vec<u8> = b"\0synthetic key file\r\n--".iter().copied().chain(0..=255).collect();
    for password in [Some(MASTER), None] {
        let lab = Lab::with(Setup { is_open: false, password, keyfile: Some(&key), ..Setup::default() });
        let link = lab.link();
        lab.get(&link).check(200, &["name=\"keyfile\" type=\"file\"", "enctype=\"multipart/form-data\""]);
        let typed = password.unwrap_or_default().as_bytes();
        let post = |file: &[u8]| {
            let (kind, body) = multipart(&[("password", typed), ("keyfile", file)]);
            lab.post_raw(&link, &kind, &body)
        };
        assert_eq!(post(b"another synthetic key").status, 401);
        post(&key).check(200, &["Vault unlocked"]);
        let saved = lab
            .ask(json!({"action": "save-secret", "secret_save_protocol": 1, "secret": "new value",
            "metadata": {"title": "New", "username": "u", "url": "https://new.example.test/", "group": ""}}));
        assert_eq!(saved["state"], "saved", "{saved}");
        assert!(Vault::open(&lab.bytes(), password, Some(&key)).is_ok());
        let mut folders = vec![lab.folder.clone()];
        while let Some(folder) = folders.pop() {
            for item in std::fs::read_dir(folder).unwrap() {
                let path = item.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    let data = std::fs::read(&path).unwrap();
                    assert!(!data.windows(key.len()).any(|part| part == key), "{path:?}");
                }
            }
        }
    }
}

#[test]
fn the_brokers_own_key_file_never_replaces_the_password() {
    let key = [7; 32];
    let lab = Lab::with(Setup { is_open: false, keyfile: Some(&key), own_keyfile: true, ..Setup::default() });
    let link = lab.link();
    let page = lab.get(&link);
    assert!(page.status == 200 && !page.has("name=\"keyfile\""));
    assert_eq!(lab.post(&link, &[("password", "")]).status, 400);
    let (kind, body) = multipart(&[("password", MASTER.as_bytes()), ("keyfile", &key)]);
    assert_eq!(lab.post_raw(&link, &kind, &body).status, 400);
    assert!(lab.broker.locked() && lab.remaining() == 3);
    assert_eq!(lab.post(&link, &[("password", MASTER)]).status, 200);
}
