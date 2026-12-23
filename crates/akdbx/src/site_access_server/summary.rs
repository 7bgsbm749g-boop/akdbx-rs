//! Group a site's attempts by setup and rank them against a default setup.

use std::cmp::Reverse;
use std::collections::BTreeSet;

use indexmap::IndexMap;

use super::store::Row;
use crate::json::{Object, Value, json};
use crate::site_access::{
    Comparison, GOOD_RESULTS, compare, environment, full_sign_in, layer_cost, layers_added, lowers_security,
    payment_refused, setup_key, sign_in_of, skips_no_devtools,
};

/// The most setups, behaviours, near setups and attempts in one answer: it must stay small enough for an agent
/// to read whole.
pub const MAX_SETUPS: usize = 20;
pub const MAX_BEHAVIOURS: usize = 10;
pub const MAX_NEAR: usize = 5;
pub const MAX_ATTEMPTS: usize = 50;

/// Results of a check that was not tried: neither a pass nor a refusal.
const NEUTRAL_RESULTS: &[&str] = &["challenge_shown"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Passed,
    Refused,
    Untried,
}

impl Kind {
    /// A refused payment is a refusal, whatever the bot check's result.
    pub(super) fn of(record: &Value) -> Kind {
        match record["outcome"]["result"].as_str() {
            _ if payment_refused(record) => Kind::Refused,
            Some(result) if GOOD_RESULTS.contains(&result) => Kind::Passed,
            Some(result) if NEUTRAL_RESULTS.contains(&result) => Kind::Untried,
            _ => Kind::Refused,
        }
    }
}

/// What the attempts with a setup say about it. The order is the order of preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Verdict {
    Works,
    Mixed,
    Untried,
    Refused,
}

impl Verdict {
    fn name(self) -> &'static str {
        match self {
            Verdict::Works => "works",
            Verdict::Mixed => "mixed",
            Verdict::Untried => "untried",
            Verdict::Refused => "refused",
        }
    }
}

/// The attempts with one setup and one sign-in route.
#[derive(Default)]
struct Setup {
    action: String,
    id: String,
    sign_in: Value,
    full_sign_in: Option<bool>,
    setup: Value,
    results: Object,
    passed: usize,
    refused: usize,
    passed_installs: BTreeSet<String>,
    refused_installs: BTreeSet<String>,
    vendors: BTreeSet<String>,
    messages: BTreeSet<String>,
    challenges: BTreeSet<String>,
    task_blockers: BTreeSet<String>,
    /// How the attempts behaved (navigation, slider drag, result), counted.
    behaviours: IndexMap<[String; 3], usize>,
    first_day: String,
    last_day: String,
    last_pass_day: Option<String>,
    last_completed_day: Option<String>,
    task_completed: usize,
    payment_refusals: usize,
    /// Against the default setup, when there is one.
    compared: Option<Comparison>,
    layers: Vec<&'static str>,
    out_of_order: bool,
    lowers_security: Vec<String>,
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_owned()
}

impl Setup {
    fn new(record: &Value) -> Self {
        let sign_in = sign_in_of(record);
        Setup {
            action: text(&record["action"]),
            id: setup_key(&record["setup"]),
            full_sign_in: full_sign_in(&sign_in),
            sign_in,
            setup: environment(&record["setup"]),
            first_day: text(&record["date"]),
            ..Setup::default()
        }
    }

    fn add(&mut self, record: &Value, contributor: String) {
        let (check, outcome) = (&record["check"], &record["outcome"]);
        let (date, result) = (text(&record["date"]), text(&outcome["result"]));
        match Kind::of(record) {
            Kind::Passed => {
                self.passed += 1;
                self.passed_installs.insert(contributor);
                self.last_pass_day = self.last_pass_day.take().max(Some(date.clone()));
            }
            Kind::Refused => {
                self.refused += 1;
                self.refused_installs.insert(contributor);
            }
            Kind::Untried => {}
        }
        let count = self.results.get(&result).and_then(Value::as_u64).unwrap_or_default();
        self.results.insert(result.clone(), json!(count + 1));
        self.payment_refusals += usize::from(payment_refused(record));
        self.vendors.extend(check["vendors"].as_array().into_iter().flatten().map(text));
        self.messages.insert(text(&check["message"]));
        self.challenges.insert(text(&check["challenge"]));
        // The number of attempts in 24 hours is left out: it differs on every retry.
        let behaviour = &record["setup"]["behaviour"];
        let behaviour = [text(&behaviour["navigation"]), text(&behaviour["slider_drag"]), result];
        *self.behaviours.entry(behaviour).or_default() += 1;
        if outcome["task_completed"] == "yes" {
            self.task_completed += 1;
            self.last_completed_day = self.last_completed_day.take().max(Some(date.clone()));
        }
        if outcome["task_blocker"] != "none" {
            self.task_blockers.insert(text(&outcome["task_blocker"]));
        }
        if date < self.first_day {
            self.first_day.clone_from(&date);
        }
        if date > self.last_day {
            self.last_day = date;
        }
    }

    fn compare_with(&mut self, default: Option<&Value>) {
        if let Some(default) = default {
            self.compared = Some(compare(&self.setup, default));
            self.layers = layers_added(&self.setup, Some(default));
            self.out_of_order = skips_no_devtools(&self.setup, Some(default));
        }
        self.lowers_security = lowers_security(&self.setup, default);
    }

    fn verdict(&self) -> Verdict {
        match (self.passed > 0, self.refused > 0) {
            (true, false) => Verdict::Works,
            (true, true) => Verdict::Mixed,
            (false, true) => Verdict::Refused,
            (false, false) => Verdict::Untried,
        }
    }

    fn confirmed(&self) -> bool {
        let passed = self.passed >= self.refused;
        (if passed { &self.passed_installs } else { &self.refused_installs }).len() >= 2
    }

    fn changes(&self) -> &[Value] {
        self.compared.as_ref().map_or(&[], |compared| &compared.changes)
    }

    fn not_compared(&self) -> &[String] {
        self.compared.as_ref().map_or(&[], |compared| &compared.not_compared)
    }

    /// Passed only through a session that the browser already had, or may have had, at an identity provider.
    fn is_via_session(&self) -> bool {
        self.full_sign_in == Some(false)
    }

    fn behaviours(&self) -> Vec<Value> {
        let mut behaviours: Vec<(&[String; 3], &usize)> = self.behaviours.iter().collect();
        behaviours.sort_by_key(|(_, count)| Reverse(**count));
        let row = |([navigation, drag, result], count): (&[String; 3], &usize)| json!({"navigation": navigation, "slider_drag": drag, "result": result, "count": count});
        behaviours.into_iter().take(MAX_BEHAVIOURS).map(row).collect()
    }

    fn json(&self) -> Value {
        let mut item = json!({
            "action": self.action,
            "setup_id": self.id,
            "verdict": self.verdict().name(),
            "sign_in": self.sign_in,
            "full_sign_in": self.full_sign_in,
            "confirmed": self.confirmed(),
            "installs": {"passed": self.passed_installs.len(), "refused": self.refused_installs.len()},
            "results": self.results,
            "payment_refusals": self.payment_refusals,
            "task_completed": self.task_completed,
            "last_completed_day": self.last_completed_day,
            "task_blockers": self.task_blockers,
            "vendors": self.vendors,
            "messages": self.messages,
            "challenges": self.challenges,
            "behaviours": self.behaviours(),
            "first_day": self.first_day,
            "last_day": self.last_day,
            "last_pass_day": self.last_pass_day,
            "setup": self.setup,
        });
        if let Some(compared) = &self.compared {
            item["changes_from_default"] = json!(compared.changes);
            item["not_compared"] = json!(compared.not_compared);
            item["layers"] = json!(self.layers);
            item["out_of_order"] = json!(self.out_of_order);
        }
        item["lowers_security"] = json!(self.lowers_security);
        item
    }

    /// The sort key: the smallest first.
    fn rank(&self) -> impl Ord + use<> {
        // A passed check alone must not refresh the date of a completed login.
        let completed_login = self.action == "sign_in" && !self.is_via_session() && self.task_completed > 0;
        let day = if completed_login { &self.last_completed_day } else { &self.last_pass_day };
        (
            !completed_login,
            self.verdict(),
            // A pass through an existing provider session ranks after one that shows the whole sign-in.
            self.is_via_session(),
            Reverse(day.clone()),
            layer_cost(&self.layers),
            self.changes().len() + self.not_compared().len(),
            !self.confirmed(),
            Reverse(self.last_day.clone()),
        )
    }
}

/// Group a site's attempts by setup environment and sign-in route, then rank against a default setup.
///
/// The sign-in route is part of the group: a pass through a provider session that was already there
/// (`full_sign_in` false) never counts for, or is recommended as, a setup where the sign-in was done.
///
/// The answer puts the recommendation first and holds at most [`MAX_SETUPS`] setups and, only on request, a few
/// attempts.
pub fn summarize(rows: Vec<Row>, default: Option<&Value>, attempts_limit: usize) -> Object {
    let mut groups: IndexMap<(String, String, [String; 3]), Setup> = IndexMap::new();
    let mut attempts = Vec::new();
    let attempt_count = rows.len();
    for Row { record, contributor } in rows {
        let new = Setup::new(&record);
        if attempts.len() < attempts_limit.min(MAX_ATTEMPTS) {
            attempts.push(json!({
                "action": record["action"],
                "date": record["date"],
                "check": record["check"],
                "outcome": record["outcome"],
                "sign_in": new.sign_in,
                "full_sign_in": new.full_sign_in,
                "setup": record["setup"],
            }));
        }
        let route = ["route", "provider", "provider_session"].map(|key| text(&new.sign_in[key]));
        let group = groups.entry((new.action.clone(), new.id.clone(), route)).or_insert(new);
        group.add(&record, contributor);
    }
    let mut setups: Vec<Setup> = groups.into_values().collect();
    setups.iter_mut().for_each(|setup| setup.compare_with(default));
    setups.sort_by_cached_key(Setup::rank);
    let mut result = Object::new();
    if default.is_some() {
        result.insert("recommendation".to_owned(), recommend(&setups));
    }
    result.insert("setup_count".to_owned(), json!(setups.len()));
    result.insert("setups".to_owned(), setups.iter().take(MAX_SETUPS).map(Setup::json).collect());
    result.insert("attempt_count".to_owned(), json!(attempt_count));
    if attempts_limit > 0 {
        result.insert("attempts".to_owned(), json!(attempts));
    }
    result
}

const SESSION_MEANING: &str = " provider_session_passes lists setups that passed only through a session the \
    browser already had at an identity provider (or may have had): they show that the site let the setup through, \
    not that a fresh sign-in at the provider works. Use one only when your browser has a session at that provider \
    too; otherwise look the provider's site up as well.";

const NO_SETUP_MEANING: &str = "No setup has worked yet in the layer order. Start from the default setup (or, \
    when default_refused lists it, from its next layer) and add layers one at a time, in the schema order \
    (no_devtools before residential_ip), after each refusal. A setup with a refused payment counts as refused.";

const SETUP_MEANING: &str = "The verdict describes the site check. full_sign_in describes the route. \
    task_completed counts completed tasks. For ties, prefer earlier layers (no_devtools before residential_ip), \
    then the smallest change from the default setup. Add its layers in that order. Fields in not_compared are \
    missing from the default setup: check them yourself. A setup that lowers browser security, has a refused \
    payment, or adds residential_ip with DevTools still open (out_of_order) is never recommended. sign_in says how \
    its attempts reached the account; full_sign_in null means records from before the sign-in route was recorded, \
    which may have gone through a provider session.";

/// The highest ranked eligible setup and what failed near the default.
fn recommend(setups: &[Setup]) -> Value {
    // A refused payment rules a setup out for good, even when other attempts with it passed. A setup that took
    // the home IP with DevTools still on skipped a layer: it stays in `setups` only.
    let usable = setups.iter().filter(|setup| {
        matches!(setup.verdict(), Verdict::Works | Verdict::Mixed)
            && setup.lowers_security.is_empty()
            && setup.payment_refusals == 0
            && !setup.out_of_order
    });
    // A pass through a provider session that was already there shows nothing about a fresh sign-in: such setups
    // are listed apart, never recommended.
    let (via_session, working): (Vec<&Setup>, Vec<&Setup>) = usable.partition(|setup| setup.is_via_session());
    let near = || {
        let refused = |setup: &&Setup| setup.verdict() == Verdict::Refused || setup.payment_refusals > 0;
        setups.iter().filter(refused).filter(|setup| setup.changes().is_empty())
    };
    // One setup can have several sign-in routes (each its own group): name its id once.
    let mut default_refused: Vec<&str> = Vec::new();
    for setup in near().filter(|setup| setup.not_compared().is_empty()) {
        if default_refused.len() < MAX_NEAR && !default_refused.contains(&setup.id.as_str()) {
            default_refused.push(&setup.id);
        }
    }
    // Refused setups that differ from the default in nothing known: the fewest uncompared fields first, each
    // with what to check, so the answer stays small and needs no other list.
    let mut maybe: Vec<&Setup> = near().filter(|setup| !setup.not_compared().is_empty()).collect();
    maybe.sort_by_key(|setup| setup.not_compared().len());
    let maybe_count = maybe.len();
    let maybe = maybe.into_iter().take(MAX_NEAR);
    let maybe: Vec<Value> = maybe
        .map(|s| json!({"setup_id": s.id, "not_compared": s.not_compared(), "setup": s.setup}))
        .collect();
    let session = |setup: &&Setup| {
        json!({
            "setup_id": setup.id,
            "sign_in": setup.sign_in,
            "verdict": setup.verdict().name(),
            "task_completed": setup.task_completed,
            "last_completed_day": setup.last_completed_day,
            "confirmed": setup.confirmed(),
            "layers": setup.layers,
            "changes_from_default": setup.changes(),
            "not_compared": setup.not_compared(),
            "setup": setup.setup,
        })
    };
    let sessions: Vec<Value> = via_session.iter().take(MAX_NEAR).map(session).collect();
    let session_meaning = if sessions.is_empty() { "" } else { SESSION_MEANING };
    let Some(best) = working.first() else {
        return json!({
            "setup_id": null,
            "changes_from_default": [],
            "default_refused": default_refused,
            "default_maybe_refused": maybe,
            "default_maybe_refused_count": maybe_count,
            "provider_session_passes": sessions,
            "meaning": format!("{NO_SETUP_MEANING}{session_meaning}"),
        });
    };
    let ranking = match (best.action.as_str(), best.task_completed) {
        ("sign_in", 0) => {
            "No eligible setup has a recorded completed sign-in. This fallback passed a site check only. Prefer \
             works over mixed, then the latest pass. "
        }
        ("sign_in", _) => {
            "Completed sign-ins rank first, then works before mixed, then the latest completion. "
        }
        _ => "Prefer works over mixed, then the latest pass. ",
    };
    let is_good = |b: &Value| b["result"].as_str().is_some_and(|result| GOOD_RESULTS.contains(&result));
    let behaviours: Vec<Value> = best.behaviours().into_iter().filter(is_good).collect();
    json!({
        "setup_id": best.id,
        "verdict": best.verdict().name(),
        "confirmed": best.confirmed(),
        "task_completed": best.task_completed,
        "last_completed_day": best.last_completed_day,
        "last_pass_day": best.last_pass_day,
        "task_blockers": best.task_blockers,
        "sign_in": best.sign_in,
        "full_sign_in": best.full_sign_in,
        "layers": best.layers,
        "changes_from_default": best.changes(),
        "not_compared": best.not_compared(),
        "setup": best.setup,
        "behaviours": behaviours,
        "default_refused": default_refused,
        "default_maybe_refused": maybe,
        "default_maybe_refused_count": maybe_count,
        "provider_session_passes": sessions,
        "meaning": format!("{ranking}{SETUP_MEANING}{session_meaning}"),
    })
}
