//! `relay enable`, `status`, `rotate` and `disable`: set up the akdbx relay for the private pages.
//!
//! An answer never has the relay secret or the private key.

use super::locate;
use super::output::{Step, say, warn};
use super::receipt::Fields;
use super::request::{RequestError, Requests};
use crate::args::Matches;
use crate::json::{self, Object, Value, json};
use crate::relay::{
    CertificateInfo, Endpoint, EndpointFactory, Error, FolderError, LockError, Patience, RelayError,
    RelayStore, enable, rotate, same_relay,
};
use crate::{clock, text};
use regex::Regex;
use std::sync::LazyLock;

static ORIGIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^https://[a-z0-9.-]{1,253}(:[0-9]{1,5})?$").expect("a valid expression"));
/// What a new origin needs from the user of a browser extension.
pub(super) const EXTENSION_FOLLOWS: &str = "A browser extension at version 0.3.0 or later follows the new origin by itself \
                                 at its next connection: no rebuild, no reload. An older extension needs akdbx \
                                 extension build again and a reload.";
const EXPLICIT_ORIGIN: &str = "--unlock-origin or AKDBX_UNLOCK_ORIGIN is set: serve and the CLI use that origin, \
                               not the relay";

/// The answer and the status. The error is a relay folder that is not used.
type Answer = Result<(Value, i32), FolderError>;

/// `explicit_origin`: an option, the environment or the administrator names the origin of the private pages.
pub fn run(args: &Matches, broker: &dyn Requests, explicit_origin: bool) -> Step<i32> {
    let (answer, status) = match (locate::trusted(), RelayStore::of_account()) {
        (Err(error), _) => (json::refused(format!("isolated setup: {error}")), 2),
        (Ok(Some(_)), _) => isolated(args, broker),
        (Ok(None), None) => (json::refused("the relay directory is unknown"), 1),
        (Ok(None), Some(store)) => {
            Relay { store, endpoint: &Endpoint::parse, patience: Patience::default(), explicit_origin }
                .answer(args, broker)
        }
    };
    say(&json::indented(&answer, 2));
    Ok(status)
}

/// The relay settings belong to the broker's own account, so this user sees only the state of the broker.
fn isolated(args: &Matches, broker: &dyn Requests) -> (Value, i32) {
    let command = args.word("relay_command");
    if command != "status" {
        let refusal = format!(
            "the broker runs in its own account (isolated setup): run 'akdbx relay {command}' as that account"
        );
        return (json::refused(refusal), 2);
    }
    (json!({"ok": true, "isolated": true, "broker": broker_state(broker)}), 0)
}

fn fail(message: impl Into<String>, status: i32) -> Answer {
    Ok((json::refused(message), status))
}

fn object(value: Value) -> Object {
    match value {
        Value::Object(object) => object,
        _ => unreachable!("built as an object"),
    }
}

fn add_certificate(result: &mut Object, certificate: &CertificateInfo) {
    result.extend(certificate.facts().map(|(name, value)| (name.to_owned(), value)));
}

fn add_warnings(result: &mut Object, warnings: Vec<String>) {
    if !warnings.is_empty() {
        result.insert("warning".into(), warnings.join("; ").into());
    }
}

/// A failed call. Only the wait of a rate limit is more than its text.
fn failure(error: &RelayError) -> Object {
    let mut result = object(json::refused(error.to_string()));
    if let Some(wait) = error.retry_after {
        result.insert("retry_after".into(), wait.into());
    }
    result
}

/// The relay settings of this account.
pub struct Relay<'a> {
    pub store: RelayStore,
    pub endpoint: EndpointFactory<'a>,
    pub patience: Patience<'a>,
    pub explicit_origin: bool,
}

impl Relay<'_> {
    pub fn answer(&self, args: &Matches, broker: &dyn Requests) -> (Value, i32) {
        let answer = match args.word("relay_command") {
            "enable" => self.enable(args.word("relay_url")),
            "disable" => self.disable(args.flag("forget")),
            "rotate" => self.rotate(),
            _ => self.status(broker),
        };
        answer.unwrap_or_else(|error| match error {
            FolderError::Refused(reason) => {
                (json::refused(format!("the relay directory cannot be trusted: {reason}")), 2)
            }
            FolderError::Io(_) => (json::refused(format!("the relay directory cannot be used: {error}")), 1),
        })
    }

    /// Tells the user about a wait for the relay.
    fn patience(&self) -> Patience<'_> {
        Patience { notify: Some(&|text| warn(&format!("akdbx relay: {text}"))), ..self.patience }
    }

    /// Why this setup does not use the relay's origin.
    fn origin_warning(&self) -> Option<String> {
        self.explicit_origin.then(|| format!("{EXPLICIT_ORIGIN}; unset it to use the relay"))
    }

    fn enable(&self, url: &str) -> Answer {
        let endpoint = match (self.endpoint)(url) {
            Ok(endpoint) => endpoint,
            Err(error) => return fail(error.to_string(), 2),
        };
        let store = &self.store;
        let _held = match store.lock() {
            Ok(held) => held,
            Err(LockError::Folder(error)) => return Err(error),
            Err(LockError::Busy) => {
                let config = store.load()?;
                let Some(config) =
                    config.filter(|config| config.enabled && same_relay(&config.relay, &endpoint.url))
                else {
                    return fail(
                        "another akdbx process (a running broker) uses the relay directory; stop it and run 'akdbx \
                         relay enable' again",
                        1,
                    );
                };
                let result = json!({"ok": true, "enabled": true, "changed": false, "name": config.name,
                    "origin": config.origin(), "relay": config.relay,
                    "next": "A running broker already uses the relay."});
                return Ok((result, 0));
            }
        };
        if store.load_rotation()?.is_some() {
            return fail("an earlier 'akdbx relay rotate' did not finish; run 'akdbx relay rotate' again", 1);
        }
        let mut refreshed = None;
        let enabled = match enable(store, &endpoint, self.endpoint, self.patience(), &mut refreshed) {
            Ok(enabled) => enabled,
            Err(Error::Store(error)) => return Err(error),
            Err(Error::Endpoint(error)) => return fail(error.to_string(), 1),
            Err(Error::Relay(error)) => {
                let mut result = failure(&error);
                if let Ok(Some(saved)) = store.load() {
                    result.insert("registered".into(), true.into());
                    result.insert("name".into(), saved.name.into());
                    let next = "The registration is saved; run 'akdbx relay enable' again to finish.";
                    result.insert("next".into(), next.into());
                }
                return Ok((result.into(), 1));
            }
        };
        let (config, origin) = (&enabled.config, enabled.config.origin());
        let mut result = object(json!({"ok": true, "enabled": true, "changed": true,
            "registered_now": enabled.created, "name": config.name, "origin": origin, "relay": config.relay}));
        add_certificate(&mut result, &enabled.certificate);
        result.insert("directory".into(), store.folder.directory.display().to_string().into());
        let mut next = format!(
            "Restart the broker with only the vault (no --unlock-origin, --tls-cert, --tls-key or --local-port): \
             akdbx serve VAULT. Its private pages then open at {origin} on any device, and every akdbx command \
             uses that origin. The relay forwards encrypted traffic and cannot read it. {EXTENSION_FOLLOWS}"
        );
        let (changes, warning) =
            refreshed.map_or_else(Default::default, |refresh| (refresh.changes, refresh.warning));
        if !changes.is_empty() {
            next += " The origin changed: restart a running broker.";
        }
        result.insert("next".into(), next.into());
        if !changes.is_empty() {
            result.insert("moved".into(), changes.into());
        }
        add_warnings(&mut result, warning.into_iter().chain(self.origin_warning()).collect());
        Ok((result.into(), 0))
    }

    /// Switch to a new name. A running broker must restart to use it, so its lock refuses this.
    fn rotate(&self) -> Answer {
        let store = &self.store;
        let _held = match store.lock() {
            Ok(held) => held,
            Err(LockError::Folder(error)) => return Err(error),
            Err(LockError::Busy) => {
                return fail(
                    "a running broker uses the relay; stop it, run 'akdbx relay rotate' again, then start it",
                    1,
                );
            }
        };
        let rotation = match rotate(store, self.endpoint, self.patience()) {
            Ok(rotation) => rotation,
            Err(Error::Store(error)) => return Err(error),
            Err(Error::Endpoint(error)) => return fail(error.to_string(), 1),
            Err(Error::Relay(error)) => {
                let mut result = failure(&error);
                if let Ok(Some(_)) = store.load_rotation() {
                    result.insert("registered".into(), true.into());
                    let next = "The new name is saved; run 'akdbx relay rotate' again to finish. It registers no \
                                other name. The broker keeps the current name until then.";
                    result.insert("next".into(), next.into());
                }
                return Ok((result.into(), 1));
            }
        };
        let (config, origin) = (&rotation.config, rotation.config.origin());
        let mut result = object(json!({"ok": true, "rotated": true, "resumed": rotation.resumed,
            "name": config.name, "origin": origin, "previous_origin": rotation.previous.origin(),
            "relay": config.relay, "enabled": config.enabled}));
        add_certificate(&mut result, &rotation.certificate);
        let next = format!(
            "Start the broker again (akdbx serve VAULT) and unlock the vault at {origin}. The old name is no \
             longer used. {EXTENSION_FOLLOWS}"
        );
        result.insert("next".into(), next.into());
        let disabled = "the relay is disabled: run 'akdbx relay enable' to use the new name";
        let disabled = (!config.enabled).then(|| disabled.to_owned());
        add_warnings(&mut result, disabled.into_iter().chain(self.origin_warning()).collect());
        Ok((result.into(), 0))
    }

    fn disable(&self, forget: bool) -> Answer {
        let store = &self.store;
        let unregistered = json!({"ok": true, "enabled": false, "registered": false});
        if forget {
            // The repair for untrusted or malformed files, so it never reads them. Only the folder is checked;
            // the files are deleted in it by their fixed names.
            if !store.folder.exists()? {
                return Ok((unregistered, 0));
            }
            let held = match store.lock() {
                Ok(held) => held,
                Err(LockError::Folder(error)) => return Err(error),
                Err(LockError::Busy) => {
                    return fail(
                        "a running broker uses the relay; stop it, then run 'akdbx relay disable --forget'",
                        1,
                    );
                }
            };
            store.forget()?;
            held.release();
            store.remove_folder()?;
            let result = json!({"ok": true, "enabled": false, "registered": false, "forgot": true,
                "next": "The name, secret, key and certificate are deleted. 'akdbx relay enable' registers a new \
                         name. Restart a running broker to stop using the relay."});
            return Ok((result, 0));
        }
        let mut config = store.load()?;
        if config.is_none() && !store.folder.exists()? {
            return Ok((unregistered, 0));
        }
        if let Some(config) = config.as_mut().filter(|config| config.enabled) {
            config.enabled = false;
            store.save(config)?;
        }
        let mut result = object(json!({"ok": true, "enabled": false, "registered": config.is_some()}));
        if let Some(config) = config {
            result.insert("name".into(), config.name.into());
        }
        let next = "The files are kept; 'akdbx relay enable' uses the same name again. Restart a running broker \
                    to stop using the relay.";
        result.insert("next".into(), next.into());
        Ok((result.into(), 0))
    }

    fn status(&self, broker: &dyn Requests) -> Answer {
        let store = &self.store;
        let Some(config) = store.load()? else {
            let result = json!({"ok": true, "registered": false, "enabled": false,
                "next": "Run 'akdbx relay enable' to open the private pages from any device."});
            return Ok((result, 0));
        };
        let origin = config.origin();
        let mut result = object(json!({"ok": true, "registered": true, "enabled": config.enabled,
            "name": config.name, "origin": origin, "public_port": config.public_port, "relay": config.relay,
            "directory": store.folder.directory.display().to_string()}));
        let rotating = store.load_rotation()?.is_some();
        if rotating {
            result.insert("rotation_pending".into(), true.into());
        }
        match store.certificate(&config.name)? {
            None => {
                result.insert("certificate".into(), false.into());
            }
            Some(certificate) => {
                add_certificate(&mut result, &certificate);
                let expired = certificate.not_after as f64 <= clock::wall();
                result.insert("certificate_expired".into(), expired.into());
            }
        }
        let state = broker_state(broker);
        let used = state.get("origin").and_then(Value::as_str);
        let next = if rotating {
            Some(
                "An earlier 'akdbx relay rotate' did not finish: stop the broker and run it again."
                    .to_owned(),
            )
        } else if state.is_true("uses_relay") && !config.enabled {
            Some("The running broker still uses the relay until it restarts.".to_owned())
        } else if state.is_false("uses_relay") && config.enabled && !self.explicit_origin {
            Some("Restart the broker to use the relay.".to_owned())
        } else if let Some(used) = used.filter(|used| state.is_true("uses_relay") && *used != origin) {
            Some(format!(
                "The running broker still uses {used}; restart it to use {origin}. {EXTENSION_FOLLOWS}"
            ))
        } else if state.contains_key("moved") {
            Some(format!("The broker moved to this origin at its start. {EXTENSION_FOLLOWS}"))
        } else {
            None
        };
        result.insert("broker".into(), state.into());
        if let Some(next) = next {
            result.insert("next".into(), next.into());
        }
        if self.explicit_origin && config.enabled {
            result.insert("warning".into(), EXPLICIT_ORIGIN.into());
        }
        Ok((result.into(), 0))
    }
}

/// What the running broker says about its relay connection.
fn broker_state(broker: &dyn Requests) -> Object {
    let response = match broker.request(json!({"action": "relay-status"})) {
        Ok(response) => response,
        Err(RequestError::NotRunning) => return object(json!({"running": false})),
        Err(error) => {
            // The broker can run although its socket or answer failed a check, so it is not reported as stopped.
            let error = format!("the broker check failed ({})", error.name());
            return object(json!({"running": "unknown", "error": error}));
        }
    };
    if !response.succeeded() {
        return object(json!({"running": true, "uses_relay": "unknown",
            "error": "the broker did not report its relay state (an older version?)"}));
    }
    let relay = response.get("relay").and_then(Value::as_object);
    let connected = relay.and_then(|relay| relay.get("connected")?.as_bool());
    let mut state = object(json!({"running": true, "uses_relay": connected.is_some()}));
    if let Some(connected) = connected {
        state.insert("connected".into(), connected.into());
        if let Some(error) = relay.and_then(|relay| relay.string("renewal_error")) {
            state.insert("renewal_error".into(), text::truncate(error, 300).into());
        }
    }
    let moved = relay.and_then(|relay| relay.items("moved")).map_or(&[][..], Vec::as_slice);
    let moved: Vec<_> =
        moved.iter().take(4).filter_map(Value::as_str).map(|change| text::truncate(change, 200)).collect();
    if !moved.is_empty() {
        state.insert("moved".into(), moved.into());
    }
    if let Some(origin) = response.string("active_origin").filter(|origin| ORIGIN.is_match(origin)) {
        state.insert("origin".into(), origin.into());
    }
    state
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::cli::commands;
    use crate::cli::request::Call;
    use crate::relay::fakes::FakeRelay;
    use crate::testing::private_folder;
    use std::path::Path;

    struct Scripted(Option<Value>);

    impl Requests for Scripted {
        fn call(&self, payload: Object, _call: Call<'_>) -> Result<Object, RequestError> {
            assert_eq!(Value::Object(payload), json!({"action": "relay-status"}));
            let answer = self.0.clone().ok_or(RequestError::NotRunning)?;
            Ok(object(answer))
        }
    }

    fn run_with(fake: &FakeRelay, folder: &Path, words: &[&str], broker: Option<Value>) -> (Value, i32) {
        let args = commands::parser()
            .parse(["relay"].iter().chain(words).map(Into::into))
            .unwrap_or_else(|exit| panic!("{}", exit.error));
        let relay = Relay {
            store: RelayStore::new(folder),
            endpoint: &|url| fake.endpoint_for(url),
            patience: Patience { sleep: &|_| {}, notify: None },
            explicit_origin: false,
        };
        relay.answer(&args, &Scripted(broker))
    }

    #[test]
    fn a_broker_gets_a_name_changes_it_and_forgets_it() {
        let (_keep, folder) = private_folder();
        let folder = folder.join("relay");
        let fake = FakeRelay::start();
        let url = fake.url();
        let run = |words: &[&str]| run_with(&fake, &folder, words, None);
        assert_eq!(run(&["status"]).0["registered"], false);
        assert_eq!(run(&["rotate"]).1, 1);
        let (enabled, status) = run(&["enable", "--relay", &url]);
        assert_eq!((status, &enabled["registered_now"]), (0, &json!(true)));
        let secret = std::fs::read_to_string(folder.join("relay.json")).unwrap();
        let secret: Value = serde_json::from_str(&secret).unwrap();
        let secret = secret["secret"].as_str().unwrap();
        let (again, _) = run(&["enable", "--relay", &url]);
        assert_eq!((&again["registered_now"], &again["name"]), (&json!(false), &enabled["name"]));
        assert!(again["warning"].as_str().unwrap().contains("an older relay"));
        let (rotated, status) = run(&["rotate"]);
        assert_eq!((status, &rotated["previous_origin"]), (0, &enabled["origin"]));
        assert_ne!(rotated["name"], enabled["name"]);
        let (shown, _) = run(&["status"]);
        assert_eq!((&shown["name"], &shown["broker"]), (&rotated["name"], &json!({"running": false})));
        assert_eq!(shown["certificate_expired"], false);
        assert_eq!(run(&["disable"]).0["registered"], true);
        for answer in [&enabled, &again, &rotated, &shown] {
            assert!(!answer.to_string().contains(secret));
        }
        assert_eq!(run(&["disable", "--forget"]).0["forgot"], true);
        assert!(!folder.exists());
    }

    #[test]
    fn a_failed_certificate_keeps_the_registration() {
        let (_keep, folder) = private_folder();
        let folder = folder.join("relay");
        let fake = FakeRelay::start();
        let url = fake.url();
        fake.state.lock().certificate_errors = vec![(429, "rate_limited", Some(4000))];
        let (failed, status) = run_with(&fake, &folder, &["enable", "--relay", &url], None);
        assert_eq!((status, &failed["retry_after"], &failed["registered"]), (1, &json!(4000), &json!(true)));
        let (enabled, status) = run_with(&fake, &folder, &["enable", "--relay", &url], None);
        assert_eq!((status, &enabled["name"]), (0, &failed["name"]));
        assert_eq!(fake.state.lock().register_calls, 1);
    }

    #[test]
    fn a_running_broker_holds_the_relay() {
        let (_keep, folder) = private_folder();
        let folder = folder.join("relay");
        let fake = FakeRelay::start();
        let url = fake.url();
        let store = RelayStore::new(&folder);
        let origin = fake.enable(&store).config.origin();
        let _held = store.lock().unwrap();
        let (same, status) = run_with(&fake, &folder, &["enable", "--relay", &url], None);
        assert_eq!((status, &same["changed"]), (0, &json!(false)));
        for words in [&["rotate"][..], &["disable", "--forget"]] {
            assert_eq!(run_with(&fake, &folder, words, None).1, 1);
        }
        let next = |relay: Value, origin: &str| {
            let answer = json!({"ok": true, "relay": relay, "active_origin": origin});
            run_with(&fake, &folder, &["status"], Some(answer)).0["next"].clone()
        };
        assert_eq!(next(json!({"connected": true}), &origin), Value::Null);
        assert_eq!(next(Value::Null, &origin), "Restart the broker to use the relay.");
        let old = next(json!({"connected": true}), "https://old.akdbx.link");
        assert!(old.as_str().unwrap().starts_with("The running broker still uses https://old.akdbx.link;"));
        let moved = next(json!({"connected": true, "moved": ["x"]}), &origin);
        assert!(moved.as_str().unwrap().starts_with("The broker moved to this origin"));
    }

    #[test]
    fn an_untrusted_folder_is_refused_and_untrusted_files_can_be_forgotten() {
        use std::os::unix::fs::PermissionsExt;
        let (_keep, folder) = private_folder();
        let folder = folder.join("relay");
        let fake = FakeRelay::start();
        fake.enable(&RelayStore::new(&folder));
        std::fs::write(folder.join("relay.json"), "junk").unwrap();
        let (refused, status) = run_with(&fake, &folder, &["status"], None);
        let error = "the relay directory cannot be trusted: the saved relay configuration is malformed";
        assert_eq!((status, &refused["error"]), (2, &json!(error)));
        std::fs::set_permissions(&folder, PermissionsExt::from_mode(0o755)).unwrap();
        assert_eq!(run_with(&fake, &folder, &["disable", "--forget"], None).1, 2);
        std::fs::set_permissions(&folder, PermissionsExt::from_mode(0o700)).unwrap();
        assert_eq!(run_with(&fake, &folder, &["disable", "--forget"], None).1, 0);
    }

    #[test]
    fn a_broker_state_has_only_checked_and_short_values() {
        let state = |answer: Value| Value::Object(broker_state(&Scripted(Some(answer))));
        let relay =
            json!({"connected": false, "renewal_error": "e".repeat(400), "moved": ["m".repeat(300), 1]});
        let shown = state(json!({"ok": true, "relay": relay, "active_origin": "https://a_b"}));
        let wanted = json!({"running": true, "uses_relay": true, "connected": false,
                            "renewal_error": "e".repeat(300), "moved": ["m".repeat(200)]});
        assert_eq!(shown, wanted);
        assert_eq!(state(json!({"ok": false}))["uses_relay"], "unknown");
        assert_eq!(state(json!({"ok": true, "relay": null}))["uses_relay"], false);
    }
}
