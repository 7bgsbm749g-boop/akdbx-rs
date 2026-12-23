//! `approver` and `approve`: the passkey that approves fills above the fill budget.

use super::general::is_integer;
use super::output::{Step, answer_line, refuse};
use super::receipt::{Fields, has_at_most, link_path};
use super::request::{Failed, Requests};
use crate::args::Matches;
use crate::json::{Object, Value, has_only, json};
use crate::relay::equals;

const PROTOCOL: u64 = 1;
const APPROVER_PAGE: &str = "/approver";
const APPROVE_PAGE: &str = "/approve";

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    match exchange(args, broker) {
        Ok(response) => Ok(answer_line(&Value::Object(response))),
        Err(Failed::Stop(stop)) => Err(stop),
        Err(Failed::Request(_)) => refuse("approval request failed or its reply was rejected"),
    }
}

fn exchange(args: &Matches, broker: &dyn Requests) -> Result<Object, Failed> {
    let capabilities = broker.ping()?;
    if !capabilities.succeeded() || !equals(capabilities.get("fill_budget_protocol"), PROTOCOL) {
        refuse("broker has no fill budget; require broker 0.91.0 or newer")?;
    }
    let operation = args.text("approver_command");
    let response = broker.request(match operation {
        Some(operation) => json!({"action": format!("approver-{operation}")}),
        None => json!({"action": "approve", "handles": args.texts("handle"), "minutes": args.int("minutes"),
                       "label": args.word("label")}),
    })?;
    if is_receipt(operation, &response) { Ok(response) } else { Failed::unexpected() }
}

/// `operation` is the one of `approver`, or `None` for `approve`.
fn is_receipt(operation: Option<&str>, response: &Object) -> bool {
    let is_count = |name: &&str| is_integer(response, name);
    let is_link = |page| link_path(response, "private_url").as_deref() == Some(page);
    if !response.succeeded() {
        return response.string("error").is_some()
            && has_at_most(response, &["ok", "error", "unlock_url", "unlock_blocked"]);
    }
    match operation {
        Some("status") => {
            const COUNTS: [&str; 6] =
                ["approvers", "approvers_here", "recent_days", "new_per_day", "new_today", "approvals_total"];
            has_only(response, &[&COUNTS[..], &["ok", "enrolled", "approvals"]].concat())
                && response["enrolled"].is_boolean()
                && COUNTS.iter().all(is_count)
                && response["approvals"].is_array()
        }
        Some(_) => has_only(response, &["ok", "private_url"]) && is_link(APPROVER_PAGE),
        None => {
            has_only(response, &["ok", "private_url", "entries", "minutes"])
                && ["entries", "minutes"].iter().all(is_count)
                && is_link(APPROVE_PAGE)
        }
    }
}
