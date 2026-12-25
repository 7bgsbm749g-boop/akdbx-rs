//! `codename`: the name that the broker's pages show instead of the computer name.
//!
//! The running broker saves and reads the codename in its own account, so the name in the answer is the one on
//! the pages, also for a broker in its own account. Without a running broker the command saves the file of this
//! account, which the broker reads for its next page.

use super::locate;
use super::output::{Step, say};
use super::receipt::Fields;
use super::request::{RequestError, Requests};
use crate::args::Matches;
use crate::broker_name::CodenameStore;
use crate::json::{self, Object, Value, json};
use crate::relay::equals;

/// It marks the broker's codename answers: an older broker answers something else, such as `vault locked`.
const PROTOCOL: u64 = 1;

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    let (answer, status) = match locate::trusted() {
        Ok(trusted) => answer(args, broker, trusted.is_some(), &CodenameStore::of_account()),
        Err(error) => (json::refused(format!("isolated setup: {error}")), 2),
    };
    say(&json::indented_sorted(&answer, 2));
    Ok(status)
}

/// The status of an answer. Only the status tells that the name itself was refused.
fn status(answer: &mut Object) -> i32 {
    if answer.succeeded() {
        return 0;
    }
    let invalid = answer.shift_remove("invalid").is_some_and(|invalid| match invalid {
        Value::Null => false,
        Value::Bool(flag) => flag,
        Value::Number(number) => number.as_f64() != Some(0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(fields) => !fields.is_empty(),
    });
    if invalid { 2 } else { 1 }
}

/// The answer and the status. `isolated`: the broker runs in its own account, which alone can write its file.
pub fn answer(args: &Matches, broker: &dyn Requests, isolated: bool, store: &CodenameStore) -> (Value, i32) {
    let operation = args.word("codename_command");
    let mut payload = json!({"action": "codename", "op": operation});
    if operation == "set" {
        payload["name"] = args.word("name").into();
    }
    let found = match broker.request(payload) {
        Ok(found) => Some(found),
        Err(RequestError::NotRunning) => None,
        Err(error) => {
            // The broker can run, and can have saved the name before its answer failed a check.
            let detail = match &error {
                RequestError::Value(_) | RequestError::Permission(_) => format!("{}: {error}", error.name()),
                _ => error.name().to_owned(),
            };
            let advice = match operation {
                "show" => "",
                _ => "; run 'akdbx codename show' to see the shown name",
            };
            let message = format!("the broker did not answer as expected ({detail}){advice}");
            return (json::refused(message), 1);
        }
    };
    let running = found.is_some();
    if let Some(mut found) = found.filter(|found| equals(found.get("codename_protocol"), PROTOCOL)) {
        found.shift_remove("version");
        found.shift_remove("codename_protocol");
        let status = status(&mut found);
        return (found.into(), status);
    }
    if isolated {
        let error = "the broker in its own account (isolated setup) did not answer this request; start it (akdbx \
                     0.94.0 or later) and run the command again";
        return (json!({"ok": false, "running": running, "error": error}), 1);
    }
    let mut result = store.apply(operation, args.text("name"));
    let status = status(&mut result);
    if running && result.succeeded() {
        let note =
            "the running broker is older than akdbx 0.94.0 and shows no name; restart it to show the name";
        result.insert("note".into(), note.into());
    }
    result.insert("running".into(), running.into());
    (result.into(), status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::commands;
    use crate::cli::request::Call;
    use crate::testing::private_folder;

    struct Scripted(fn() -> Result<Value, RequestError>);

    impl Requests for Scripted {
        fn call(&self, _payload: Object, _call: Call<'_>) -> Result<Object, RequestError> {
            (self.0)().map(|answer| answer.as_object().cloned().unwrap_or_default())
        }
    }

    const STOPPED: Scripted = Scripted(|| Err(RequestError::NotRunning));

    fn args(words: &[&str]) -> Matches {
        commands::parser()
            .parse(["codename"].iter().chain(words).map(Into::into))
            .unwrap_or_else(|exit| panic!("{}", exit.error))
    }

    #[test]
    fn a_stopped_broker_leaves_the_file_to_the_command() {
        let (_folder, path) = private_folder();
        let store = CodenameStore::new(&path.join("names"));
        let (set, status) = answer(&args(&["set", "Laptop"]), &STOPPED, false, &store);
        assert_eq!((status, &set["shown"], &set["running"]), (0, &json!("Laptop"), &json!(false)));
        let (refused, status) = answer(&args(&["set", "two  spaces"]), &STOPPED, false, &store);
        assert_eq!((status, refused.get("invalid")), (2, None));
        let (shown, _) = answer(&args(&["show"]), &STOPPED, false, &store);
        assert_eq!(shown["codename"], "Laptop");
        let (cleared, status) = answer(&args(&["clear"]), &STOPPED, false, &store);
        assert_eq!((status, &cleared["codename"]), (0, &Value::Null));
    }

    #[test]
    fn the_running_broker_answers_for_its_pages() {
        let (_folder, path) = private_folder();
        let store = CodenameStore::new(&path.join("names"));
        let set = args(&["set", "Laptop"]);
        let current =
            Scripted(|| Ok(json!({"ok": true, "shown": "Box", "codename_protocol": 1, "version": "1"})));
        assert_eq!(answer(&set, &current, true, &store), (json!({"ok": true, "shown": "Box"}), 0));
        let refused =
            Scripted(|| Ok(json!({"ok": false, "invalid": true, "error": "x", "codename_protocol": 1})));
        assert_eq!(answer(&set, &refused, false, &store), (json!({"ok": false, "error": "x"}), 2));
        let failed = Scripted(|| Err(RequestError::Permission("no peer".into())));
        let (failed, status) = answer(&set, &failed, false, &store);
        let error = "the broker did not answer as expected (PermissionError: no peer); run 'akdbx codename show' to \
                     see the shown name";
        assert_eq!((status, &failed["error"]), (1, &json!(error)));
        // None of these saved a file of this account.
        assert_eq!(store.read(), (None, None));
        let old = Scripted(|| Ok(json!({"ok": false, "error": "unknown action"})));
        assert_eq!(answer(&set, &old, true, &store).1, 1);
        let (noted, status) = answer(&set, &old, false, &store);
        assert!(status == 0 && noted["running"] == true && noted["note"].is_string());
    }
}
