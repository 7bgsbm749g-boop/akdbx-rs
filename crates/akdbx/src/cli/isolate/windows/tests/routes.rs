//! The SSH agent, the routes of pins and the secret sinks of the service.

use super::*;

const AGENT: &str = r"\\.\pipe\akdbx-alice-ssh";
const CDP: &str = r"C:\Users\alice\Chrome CDP";
const SINKS: &str = r"C:\Users\alice\AppData\Local\akdbx\sinks.json";
const COPY: &str = r"C:\Program Files\akdbx\akdbx-alice\sinks.json";

fn save_answers(lab: &Lab, browsers: Value) {
    let answers = json!({"vault": VAULT, "cdp_profile": CDP, "browsers": browsers});
    lab.file(SETUP_ANSWERS, answers.to_string());
}

fn save_sinks(lab: &Lab, key: &str) {
    let sink = json!({"entry_origin": "https://example.test", "field": "client_secret",
                      "path": r"C:\Users\alice\service\app.env", "key": key});
    let config =
        json!({"version": 1, "helper_pipe": r"\\.\pipe\akdbx-alice-sinks", "sinks": {"app-env": sink}});
    lab.file(SINKS, config.to_string());
}

#[test]
fn the_ssh_agent_is_added_kept_and_removed() {
    let lab = Lab::new();
    let result = lab.first(&["--ssh-agent"]).ok();
    let command = lab.command();
    assert!(command.ends_with(" --relay --default-fill-route extension --ssh-agent"));
    assert_eq!(result.answer["ssh_auth_sock"], AGENT);
    assert!(result.has("next", &format!("SSH_AUTH_SOCK={AGENT} ")));
    let again = lab.again(&[]).ok();
    assert_eq!((again.lines("changes").len(), &again.answer["ssh_auth_sock"]), (0, &json!(AGENT)));
    let off = lab.again(&["--no-ssh-agent"]).ok();
    assert_eq!(lab.command(), command.strip_suffix(" --ssh-agent").unwrap());
    assert!(off.has("changes", "change the Windows service") && off.has("changes", "restart the service"));
    assert_eq!((&off.answer["ssh_auth_sock"], &lab.record()["ssh_agent"]), (&Value::Null, &json!(false)));
    assert!(!off.has("next", "SSH_AUTH_SOCK"));
}

#[test]
fn an_agent_pipe_that_another_broker_holds_is_not_used() {
    let lab = Lab::new();
    lab.set(|script| {
        let service = Registered {
            command: "older".to_owned(),
            description: SERVICE_MARKER.to_owned(),
            state: State::Running,
            password: String::new(),
        };
        script.services.insert("akdbx-alice-ssh".to_owned(), service);
    });
    let moved = format!(r"\\.\pipe\{}-ssh", digest_name(USER_SID));
    assert_eq!(lab.first(&["--ssh-agent"]).ok().answer["ssh_auth_sock"], *moved);
    assert!(lab.command().ends_with(&format!(" --ssh-agent --ssh-agent-socket {moved}")));
}

#[test]
fn an_agent_that_did_not_start_is_not_recommended() {
    let lab = Lab::new();
    lab.set(|script| script.ping = Some(json!({"ok": true, "ssh_agent": false})));
    let result = lab.first(&["--ssh-agent"]).ok();
    assert_eq!(result.answer["ssh_auth_sock"], Value::Null);
    assert!(!result.has("next", "SSH_AUTH_SOCK") && result.has("notes", "Restart-Service -Name akdbx-alice"));
}

#[test]
fn the_cdp_profile_of_setup_reaches_the_service_and_the_next_steps() {
    let lab = Lab::new();
    save_answers(&lab, json!([]));
    let result = lab.first(&[]).ok();
    let command = lab.command();
    assert!(command.ends_with(&format!(
        r#" --relay --default-fill-route cdp --password-browser-profile "{CDP}" --card-browser-profile "{CDP}""#
    )));
    assert_eq!(lab.record()["applied_routes"], json!([CDP, "cdp"]));
    let start = format!("Pins use the CDP route by default, with the Chrome of {CDP}.");
    assert!(result.has("next", &start) && result.has("next", "so run akdbx 0.84.0 or newer as you."));
    // Without the answers the routes of the last run stay, and nobody says them again.
    lab.remove(SETUP_ANSWERS);
    let again = lab.again(&[]).ok();
    assert!(again.lines("changes").is_empty() && !again.has("next", "Pins use"));
    assert_eq!(lab.command(), command);
}

#[test]
fn a_paired_extension_stays_the_default_route() {
    let lab = Lab::new();
    save_answers(&lab, json!(["chrome"]));
    let result = lab.first(&[]).ok();
    assert!(lab.command().contains(" --default-fill-route extension --password-browser-profile "));
    let text = "Pins use the browser extension route by default. With --route cdp they use the Chrome of";
    assert!(result.has("next", text));
    let result = Lab::new().first(&[]).ok();
    assert!(result.has("next", "Pins use the browser extension route: akdbx setup saved no CDP profile"));
}

#[test]
fn a_changed_route_is_named_by_the_first_run_that_starts_the_service() {
    let lab = Lab::new();
    lab.first(&[]).ok();
    save_answers(&lab, json!([]));
    lab.set(|script| script.started = State::Stopped);
    lab.again(&[]).refused("stopped");
    let record = lab.record();
    assert_eq!(
        (&record["default_route"], &record["applied_routes"]),
        (&json!("cdp"), &json!([null, "extension"]))
    );
    lab.set(|script| script.started = State::Running);
    assert!(lab.again(&[]).ok().has("next", "Pins use the CDP route by default"));
}

#[test]
fn an_older_wheel_keeps_pins_on_the_extension() {
    let lab = Lab::new();
    save_answers(&lab, json!([]));
    let old = wheel_path("0.83.0");
    lab.file(&old, wheel_bytes("0.83.0"));
    let text = "The installed broker 0.83.0 has no CDP route";
    assert!(lab.first(&["--wheel", &old, "--dry-run"]).ok().has("next", text));
    let result = lab.first(&["--wheel", &old]).ok();
    assert!(result.has("next", text) && !result.has("next", "Pins use the"));
    assert_eq!(lab.record()["applied_routes"], json!([null, "extension"]));
    assert!(lab.first(&[]).ok().has("next", "Pins use the CDP route by default"));
}

#[test]
fn the_sink_configuration_of_the_helper_reaches_the_broker_account() {
    let lab = Lab::new();
    save_sinks(&lab, "CLIENT_SECRET");
    let result = lab.first(&["--secret-sinks", SINKS]).ok();
    assert_eq!(lab.read(COPY), lab.read(SINKS));
    assert_eq!(lab.node(COPY).sddl, format!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{ACCOUNT_SID})"));
    let text = r"its sinks: app-env (client_secret to C:\Users\alice\service\app.env)";
    assert!(result.lines("changes").iter().any(|line| line.starts_with("copy ") && line.ends_with(text)));
    assert!(lab.command().ends_with(&format!(" --secret-sinks \"{COPY}\"")));
    let helper = format!("akdbx windows-sink-helper \"{SINKS}\". Start it if it is not running");
    assert!(result.has("next", &helper));
    let again = lab.again(&[]).ok();
    assert!(again.lines("changes").is_empty() && again.has("next", &helper));
    // A changed file: a new copy, and the broker restarts to read it.
    save_sinks(&lab, "APP_SECRET");
    let changed = lab.again(&[]).ok();
    let verbs: Vec<_> = changed.lines("changes").iter().map(|line| line.split(' ').next().unwrap()).collect();
    assert_eq!((verbs, lab.read(COPY)), (vec!["copy", "restart"], lab.read(SINKS)));
    let off = lab.again(&["--no-secret-sinks"]).ok();
    assert!(off.has("changes", "remove the broker's sink configuration") && !lab.exists(COPY));
    assert!(!lab.command().contains("--secret-sinks") && lab.record()["secret_sinks"].is_null());
    lab.again(&["--secret-sinks", SINKS]).ok();
    assert!(lab.undo().ok().has("changes", "remove the broker's sink configuration") && !lab.exists(COPY));
}

#[test]
fn a_sink_configuration_that_fails_its_checks_changes_nothing() {
    let lab = Lab::new();
    lab.first(&["--secret-sinks", SINKS]).refused("does not exist");
    for text in [r#"{"version": 2}"#, "not json"] {
        lab.file(SINKS, text);
        lab.first(&["--secret-sinks", SINKS])
            .refused("invalid or unreadable private Windows sink configuration");
    }
    assert!(lab.script.borrow().accounts.is_empty() && !lab.exists(COPY));
}

#[test]
fn an_older_wheel_has_no_secret_sinks() {
    let lab = Lab::new();
    save_sinks(&lab, "CLIENT_SECRET");
    let old = wheel_path("0.84.0");
    lab.file(&old, wheel_bytes("0.84.0"));
    let text = "the broker that this run installs (0.84.0) has no secret sinks";
    lab.first(&["--wheel", &old, "--secret-sinks", SINKS]).refused(text);
    assert!(lab.script.borrow().accounts.is_empty());
    lab.first(&["--secret-sinks", SINKS]).ok();
    // Kept from the last run: the refusal comes before the older programs stop the broker.
    lab.first(&["--wheel", &old]).refused(text);
    assert_eq!(lab.calls(&["stop_service"]), [""; 0]);
    lab.first(&["--wheel", &old, "--no-secret-sinks"]).ok();
    assert!(!lab.command().contains("--secret-sinks"));
}
