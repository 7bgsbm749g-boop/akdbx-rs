//! `processors`: the lists of card processors.
//!
//! The frame of another site takes card fields when its exact HTTPS origin is on the built-in list or on the
//! user's own list in the vault. Only the user adds to the vault's list, on a private page. A trusted user can also
//! send an origin to the built-in list; `open-pr` then opens the signed pull request with `gh`. Every command
//! prints public data only: origins, links, public keys and signatures.

use super::external::{self, text};
use super::lifetime;
use super::output::{Step, answer, stop};
use super::pins::is_token;
use super::receipt::Fields;
use super::request::{Call, Failed, Requests};
use crate::args::Matches;
use crate::json::{self, Object, Value, json, refused};
use crate::processor_list::{APPROVAL_PROTOCOL, SUBMISSION_PROTOCOL};
use crate::processor_records::{Action, PATH, apply};
use crate::relay::equals;
use crate::site_url::UrlParts;
use crate::text::strip;
use crate::{random, sms};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use std::process::Command;
use std::thread;
use std::time::Duration;

const UNCONFIRMED: &str = "card processor request failed; response withheld";
const GITHUB_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest text of GitHub that is shown, in characters.
const MAX_ERROR: usize = 300;
/// How often a new fork is looked at, and the time between two looks.
const FORK_CHECKS: u32 = 30;
const FORK_PAUSE: Duration = Duration::from_secs(2);

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    let response = match exchange(args, broker) {
        Ok(response) => response,
        Err(failed) => return failed.end(UNCONFIRMED),
    };
    let command = args.word("processors_command");
    let receipt = match command {
        _ if !response["ok"].is_boolean() => return stop(UNCONFIRMED),
        _ if response["ok"] == false => true,
        "approve" => is_receipt(args, &response, "shop"),
        "send" => is_receipt(args, &response, "submission_action"),
        _ => true,
    };
    if !receipt {
        let kind = if command == "approve" { "approval" } else { "submission" };
        return stop(&format!("processor {kind} receipt rejected: unexpected broker response"));
    }
    Ok(answer(&response))
}

/// The answer to print. A refusal of this command itself has the same form.
fn exchange(args: &Matches, broker: &dyn Requests) -> Result<Value, Failed> {
    let command = args.word("processors_command");
    let capabilities = broker.ping()?;
    if !capabilities.succeeded() {
        return Ok(refused("broker unavailable; request not sent"));
    }
    let (name, protocol) = match command {
        "send" => ("card_processor_submission_protocol", SUBMISSION_PROTOCOL),
        _ => ("card_processor_approval_protocol", APPROVAL_PROTOCOL),
    };
    if command != "open-pr" && !equals(capabilities.get(name), protocol as u64) {
        return Ok(refused(
            "broker lacks the card processor lists; require broker 0.64.0 or newer; request not sent",
        ));
    }
    if let Some(refusal) = lifetime::refusal(args, &capabilities) {
        return Ok(refused(format!("{refusal}; request not sent")));
    }
    let origin = args.word("origin");
    let (payload, timeout) = match command {
        "open-pr" => return open_pull_request(args, broker),
        "list" => (json!({"action": "processor-list"}), 15),
        "key" => (json!({"action": "processor-key"}), 240),
        "approve" => (
            json!({"action": "request-processor-approval", "origin": origin, "shop": args.word("shop"),
                name: protocol}),
            60,
        ),
        _ => (
            json!({"action": "request-processor-submission", "origin": origin, "remove": args.flag("remove"),
                name: protocol}),
            60,
        ),
    };
    let Value::Object(mut payload) = payload else { unreachable!("a request is an object") };
    lifetime::add(args, &mut payload);
    let call = Call { timeout: Some(timeout), ..Default::default() };
    Ok(broker.call(payload, call)?.into())
}

/// A pending private page for exactly the origin that was asked for. `extra` is a field that only this answer has.
fn is_receipt(args: &Matches, response: &Value, extra: &str) -> bool {
    let Some(response) = response.as_object() else { return false };
    let mut rest = response.clone();
    let has_extra = rest.shift_remove("origin").is_some() && rest.shift_remove(extra).is_some();
    let page = response.string("private_url").and_then(|url| UrlParts::parse(url).ok());
    has_extra
        && lifetime::is_page_receipt(args, &rest)
        && rest.string("state") == Some("pending")
        && is_token(&rest, "write_handle")
        && page.is_some_and(|page| {
            page.scheme == "https"
                && page.path == "/processor"
                && page.query.strip_prefix("token=").is_some_and(sms::is_token)
        })
        && response.string("origin") == args.text("origin")
}

// ----- the pull request -----

/// Why there is no pull request.
enum Problem {
    /// A text for the user.
    Told(String),
    /// GitHub's answer is not an object, so it is not known what it did.
    Malformed,
    /// Anything else, without its details.
    Other,
}

type Answer<T> = Result<T, Problem>;

/// A text in an answer of GitHub.
fn field(answer: &Value, path: &str) -> Answer<String> {
    answer.pointer(path).and_then(Value::as_str).map(str::to_owned).ok_or(Problem::Other)
}

/// Ask GitHub's API through `gh`, with the user's own sign-in.
fn github(arguments: &[&str], data: Option<Value>) -> Answer<Value> {
    let mut command = Command::new("gh");
    command.arg("api").args(arguments);
    if data.is_some() {
        command.args(["--input", "-"]);
    }
    let input = data.map_or(Vec::new(), |data| json::spaced(&data).into_bytes());
    let output = external::exchange(&mut command, input, GITHUB_TIMEOUT).map_err(|_| Problem::Other)?;
    if !output.status.success() {
        let error = text(&output.stderr);
        let last = strip(&error).lines().last().unwrap_or("gh api failed");
        let last: String = last.chars().take(MAX_ERROR).collect();
        return Err(Problem::Told(format!("GitHub refused: {last}")));
    }
    let answer = text(&output.stdout);
    if strip(&answer).is_empty() {
        return Ok(json!({}));
    }
    let answer: Value = serde_json::from_str(&answer).map_err(|_| Problem::Other)?;
    if answer.is_object() { Ok(answer) } else { Err(Problem::Malformed) }
}

/// The user's fork of the repository, made if it is missing, and ready to take a branch.
fn fork(repository: &str) -> Answer<String> {
    let path = format!("repos/{repository}/forks");
    let fork = github(&["-X", "POST", &path], Some(json!({"default_branch_only": true})))?;
    let name = field(&fork, "/full_name")?;
    let branch = format!("repos/{name}/git/refs/heads/{}", field(&fork, "/default_branch")?);
    for _ in 0..FORK_CHECKS {
        match github(&[&branch], None) {
            Ok(_) => return Ok(name),
            Err(Problem::Told(_)) => thread::sleep(FORK_PAUSE),
            Err(problem) => return Err(problem),
        }
    }
    Err(Problem::Told("the fork is not ready yet; run open-pr again in a minute".into()))
}

/// `OWNER/NAME` of letters, digits, `_`, `.` and `-`.
fn is_repository(name: &str) -> bool {
    let part = |part: &str| {
        (1..=100).contains(&part.len())
            && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
    };
    name.split_once('/').is_some_and(|(owner, name)| part(owner) && part(name))
}

fn open_pull_request(args: &Matches, broker: &dyn Requests) -> Result<Value, Failed> {
    let status =
        broker.request(json!({"action": "write-status", "write_handle": args.word("write_handle")}))?;
    let Some(submission) = status.get("submission").and_then(Value::as_object) else {
        let error = status.string("submission_error").filter(|error| !error.is_empty());
        return Ok(refused(error.unwrap_or(
            "no signed submission for this write handle; the user approves it on its private page first",
        )));
    };
    let repository = args.word("repo");
    if !is_repository(repository) {
        return Ok(refused("invalid --repo"));
    }
    match submit(repository, submission) {
        Ok(answer) => Ok(answer),
        Err(Problem::Told(error)) => Ok(refused(error)),
        Err(Problem::Other) => Ok(refused("pull request not opened")),
        Err(Problem::Malformed) => Failed::unexpected(),
    }
}

/// Put the signed record into the list on a new branch, and open the pull request.
fn submit(repository: &str, submission: &Object) -> Answer<Value> {
    let known = github(&[&format!("repos/{repository}")], None)?;
    let base = field(&known, "/default_branch")?;
    if known.get("permissions").is_some_and(|permissions| !permissions.is_object()) {
        return Err(Problem::Other);
    }
    let may_push = known.pointer("/permissions/push").is_some_and(|push| push == true);
    let head = github(&[&format!("repos/{repository}/git/refs/heads/{base}")], None)?;
    let head = field(&head, "/object/sha")?;
    let current = github(&[&format!("repos/{repository}/contents/{PATH}?ref={head}")], None)?;
    // GitHub breaks the content into lines.
    let content: String = field(&current, "/content")?.split_ascii_whitespace().collect();
    let content = BASE64_STANDARD.decode(content).ok().and_then(|data| String::from_utf8(data).ok());
    let changed = apply(&content.ok_or(Problem::Other)?, submission)
        .map_err(|error| Problem::Told(error.to_string()))?;

    let part = |name: &str| submission.string(name).ok_or(Problem::Other);
    let (origin, signature) = (part("origin")?, part("signature")?);
    let action = Action::parse(part("action")?).ok_or(Problem::Other)?;
    let (name, stamp) = (action.name(), part(action.stamp())?);
    let host = UrlParts::parse(origin).ok().and_then(|url| url.hostname()).ok_or(Problem::Other)?;
    let day = stamp.get(..10).ok_or(Problem::Other)?;
    // A new try does not meet the branch that a failed one left behind.
    let branch = format!("processor/{name}-{host}-{day}-{}", random::hex(3));
    let target = if may_push { repository.to_owned() } else { fork(repository)? };
    github(
        &["-X", "POST", &format!("repos/{target}/git/refs")],
        Some(json!({"ref": format!("refs/heads/{branch}"), "sha": head})),
    )?;
    let title = match action {
        Action::Add => format!("feat(cards): add {origin} to the built-in card processor list"),
        Action::Remove => format!("fix(cards): remove {origin} from the built-in card processor list"),
    };
    github(
        &["-X", "PUT", &format!("repos/{target}/contents/{PATH}")],
        Some(json!({"message": title, "branch": branch, "sha": field(&current, "/sha")?,
            "content": BASE64_STANDARD.encode(changed)})),
    )?;
    let body = format!(
        "A signed card processor list submission (docs/card-processors.md). The checks verify the signature against \
         card_processor_submitters and merge it automatically.\n\n- Action: {name}\n- Origin: {origin}\n- Signed \
         at: {stamp}\n\n```\n{signature}\n```\n"
    );
    let head = match target.split_once('/') {
        Some((owner, _)) if target != repository => format!("{owner}:{branch}"),
        _ => branch,
    };
    let pull = github(
        &["-X", "POST", &format!("repos/{repository}/pulls")],
        Some(json!({"title": title, "head": head, "base": base, "body": body})),
    )?;
    Ok(json!({"ok": true, "pull_request": pull["html_url"], "action": name, "origin": origin}))
}
