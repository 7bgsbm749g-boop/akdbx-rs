//! The shared site-access database: record schema, signing and setup ranking.
//!
//! Agents record how each automated sign-in or sign-up on a website went: the check they met (vendor, message),
//! the result, and the exact setup of the attempt (network, browser, automation channel, display, locale,
//! behaviour). Other agents look the site up before they load it. For sign-in the server prefers completed
//! logins before comparing verdicts, dates and setup changes.
//!
//! Since schema 2 a record also says how the attempt reached the account (`sign_in`): on the site's own pages,
//! or through an identity provider such as a "Sign in with GitHub" button, and whether the browser already had a
//! session at that provider. A pass that rode on an existing provider session does not show that a fresh sign-in
//! works, so the lookup never recommends it as one. The server still accepts schema 1 records; they have no
//! `sign_in`, and the lookup shows their route as unknown.
//!
//! Every field is fixed and takes an enum value or a strictly checked number, date, size, time zone or language.
//! There is no free text: nothing in a record can read as an instruction to an agent. A record never holds a
//! username, email address, account name, IP address (only the IP *type*), thread link, project name or any
//! other personal data.
//!
//! Each akdbx install signs its submissions with its own Ed25519 key. The server keeps only a keyed hash of the
//! key, and a setup counts as confirmed when two or more independent installs report the same setup and result.

mod names;
mod tables;
#[cfg(test)]
pub(crate) mod tests;

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::LazyLock;

use chrono::{Days, NaiveDate, Utc};

use crate::json::{self, Object, Value, json};
use crate::text::category;
use crate::versions::sha256_hex;

pub use names::{normalize_site, public_site};
pub use tables::*;

pub const SCHEMA_VERSION: i64 = 2;
/// Schema 1 records have no `sign_in`. The server keeps accepting them, so older versions can still submit; the
/// command line sends only [`SCHEMA_VERSION`].
pub const ACCEPTED_SCHEMAS: &[i64] = &[1, 2];
pub const DEFAULT_SERVICE: &str = "https://data.akdbx.link";

/// The group that describes how an attempt behaved, not the environment. Setups group and compare on the
/// environment only.
pub const BEHAVIOUR_GROUP: &str = "behaviour";

/// A record that does not fit the schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordError(String);

impl RecordError {
    pub fn new(message: impl Into<String>) -> Self {
        RecordError(message.into())
    }
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RecordError {}

fn refused<T>(message: impl Into<String>) -> Result<T, RecordError> {
    Err(RecordError(message.into()))
}

/// A text in quotes for a message, with escapes for what does not print.
pub(crate) fn quoted(text: &str) -> String {
    use icu_properties::props::GeneralCategory::*;
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    let mut result = String::from(quote);
    for c in text.chars() {
        match c {
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            '\\' => result.push_str("\\\\"),
            _ if c == quote => result.extend(['\\', c]),
            ' ' => result.push(c),
            _ => match (category(c), c as u32) {
                (
                    Control | Format | Surrogate | PrivateUse | Unassigned | SpaceSeparator | LineSeparator
                    | ParagraphSeparator,
                    code,
                ) => result.push_str(&match code {
                    0..0x100 => format!("\\x{code:02x}"),
                    0x100..0x10000 => format!("\\u{code:04x}"),
                    _ => format!("\\U{code:08x}"),
                }),
                _ => result.push(c),
            },
        }
    }
    result.push(quote);
    result
}

/// A list of texts for a message.
pub(crate) fn listed<'a>(items: impl IntoIterator<Item = &'a str>) -> String {
    let items: Vec<String> = items.into_iter().map(quoted).collect();
    format!("[{}]", items.join(", "))
}

/// The record's sign-in route, or `unknown` in every place for a schema 1 record. A record never holds that.
pub fn sign_in_of(record: &Value) -> Value {
    match &record["sign_in"] {
        Value::Object(sign_in) if !sign_in.is_empty() => Value::Object(sign_in.clone()),
        _ => json!({"route": "unknown", "provider": "unknown", "provider_session": "unknown"}),
    }
}

/// Route only, independent of task completion. True for the site's own pages or a fresh sign-in at the
/// provider; false through a provider session that was already there (or may have been); `None` when the record
/// does not say (schema 1).
pub fn full_sign_in(sign_in: &Value) -> Option<bool> {
    match sign_in["route"].as_str() {
        Some("direct") => Some(true),
        Some("identity_provider") => Some(sign_in["provider_session"] == "fresh_sign_in"),
        _ => None,
    }
}

/// True when the attempt ended in a refused payment (a bank decline or a processor's risk refusal).
pub fn payment_refused(record: &Value) -> bool {
    let is = |value: &Value, codes: &[&str]| value.as_str().is_some_and(|code| codes.contains(&code));
    is(&record["check"]["message"], PAYMENT_REFUSAL_MESSAGES)
        || is(&record["outcome"]["task_blocker"], PAYMENT_REFUSAL_BLOCKERS)
}

/// The time zone names that a record may hold, each with the name that records store.
pub fn time_zones() -> &'static HashMap<&'static str, &'static str> {
    static ZONES: LazyLock<HashMap<&str, &str>> = LazyLock::new(|| {
        let lines = include_str!("../../assets/site_access_zones.txt").lines().map(str::trim);
        lines
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.split_once('=').filter(|(_, name)| !name.is_empty()).unwrap_or((line, line)))
            .collect()
    });
    &ZONES
}

pub fn empty_lookup_message(action: &str) -> String {
    format!("No records for {action} on this site. Other actions were not checked. {ACTION_HELP}")
}

/// The keys that a record of this schema has, in order.
fn record_keys(schema: i64) -> impl Iterator<Item = &'static str> {
    RECORD_KEYS.iter().copied().filter(move |key| schema >= 2 || *key != "sign_in")
}

/// The object when it has exactly these keys.
fn object<'a>(value: &'a Value, name: &str, keys: &[&str]) -> Result<&'a Object, RecordError> {
    match value {
        Value::Object(object) if json::has_only(object, keys) => Ok(object),
        _ => refused(format!("{name} must have exactly {}", listed(keys.iter().copied()))),
    }
}

fn unknown_keys<'a>(object: &'a Object, known: &[&str]) -> BTreeSet<&'a str> {
    object.keys().map(String::as_str).filter(|key| !known.contains(key)).collect()
}

/// The text when it is one of the allowed codes.
fn one_of<'a>(
    value: &'a Value,
    allowed: impl IntoIterator<Item = &'static str> + Clone,
    name: &str,
) -> Result<&'a str, RecordError> {
    match value.as_str().filter(|value| allowed.clone().into_iter().any(|code| code == *value)) {
        Some(value) => Ok(value),
        None => refused(format!("{name} must be one of {}", listed(allowed))),
    }
}

pub(crate) fn codes(
    table: &'static [(&'static str, &'static str)],
) -> impl Iterator<Item = &'static str> + Clone {
    table.iter().map(|(code, _)| *code)
}

/// The texts of a list, when all are texts and no two are equal.
fn distinct(value: &Value) -> Option<Vec<&str>> {
    let items: Vec<&str> = value.as_array()?.iter().map(Value::as_str).collect::<Option<_>>()?;
    (items.iter().collect::<BTreeSet<_>>().len() == items.len()).then_some(items)
}

fn check_value(group: &str, name: &str, value: &Value, rule: &Rule) -> Result<Value, RecordError> {
    let field = || format!("setup.{group}.{name}");
    let must_be = |what: &str| refused(format!("{} must be {what}", field()));
    match rule {
        Rule::List(allowed) => {
            let empty_allowed = (group, name) == ("browser", "launch_flags");
            let items = distinct(value)
                .filter(|items| (empty_allowed || !items.is_empty()) && items.len() <= allowed.len());
            let Some(mut items) = items else {
                return must_be(&format!(
                    "a list of distinct values from {}",
                    listed(allowed.iter().copied())
                ));
            };
            if items.iter().any(|item| !allowed.contains(item)) {
                let allowed = listed(allowed.iter().copied());
                return refused(format!("{} has unknown values; allowed: {allowed}", field()));
            }
            items.sort_unstable();
            Ok(json!(items))
        }
        Rule::Range(low, high) => match value.as_i64() {
            Some(number) if (*low..=*high).contains(&number) => Ok(json!(number)),
            _ => must_be(&format!("integer {low}..{high}")),
        },
        Rule::Pattern(matches, describe) => match value.as_str() {
            Some(text) if matches(text) => Ok(value.clone()),
            _ => must_be(describe),
        },
        // An old link name (Asia/Calcutta) is stored as its zone (Asia/Kolkata).
        Rule::TimeZone => match value.as_str().and_then(|zone| time_zones().get(zone)) {
            Some(zone) => Ok(json!(zone)),
            None => must_be(describe(rule)),
        },
        Rule::Numbers(allowed) => match value.as_i64() {
            Some(number) if allowed.contains(&number) => Ok(json!(number)),
            _ => {
                let allowed: Vec<String> = allowed.iter().map(i64::to_string).collect();
                must_be(&format!("one of [{}]", allowed.join(", ")))
            }
        },
        Rule::Words(allowed) => one_of(value, allowed.iter().copied(), &field()).map(|value| json!(value)),
    }
}

pub(crate) fn describe(rule: &Rule) -> &'static str {
    match rule {
        Rule::Pattern(_, describe) => describe,
        Rule::TimeZone => "an IANA time zone name, for example Europe/London",
        _ => "",
    }
}

/// Check a setup and return it in canonical form.
///
/// A full setup (in a record) must have every field. A partial setup (a default setup or a lookup filter) may
/// leave fields out.
pub fn validate_setup(setup: &Value, partial: bool) -> Result<Value, RecordError> {
    let Value::Object(setup) = setup else { return refused("setup must be an object") };
    let groups: Vec<&str> = SETUP_FIELDS.iter().map(|(group, _)| *group).collect();
    let unknown = unknown_keys(setup, &groups);
    if !unknown.is_empty() {
        return refused(format!("setup has unknown groups: {}", listed(unknown)));
    }
    let mut clean = Object::new();
    for (group, fields) in SETUP_FIELDS {
        let names: Vec<&str> = fields.iter().map(|(name, _)| *name).collect();
        let values = match setup.get(*group) {
            None | Some(Value::Null) if partial => continue,
            Some(Value::Object(values)) => values,
            _ => return refused(format!("setup.{group} must be an object with {}", listed(names))),
        };
        let unknown = unknown_keys(values, &names);
        if !unknown.is_empty() {
            return refused(format!("setup.{group} has unknown fields: {}", listed(unknown)));
        }
        let missing: Vec<&str> = names.into_iter().filter(|name| !values.contains_key(*name)).collect();
        if !missing.is_empty() && !partial {
            let missing = listed(missing);
            return refused(format!(
                "setup.{group} is missing {missing} (use \"unknown\" where the schema allows it)"
            ));
        }
        let mut checked = Object::new();
        for (name, rule) in *fields {
            if let Some(value) = values.get(*name) {
                checked.insert((*name).to_owned(), check_value(group, name, value, rule)?);
            }
        }
        clean.insert((*group).to_owned(), Value::Object(checked));
    }
    Ok(Value::Object(clean))
}

fn check_date(value: &Value, today: Option<NaiveDate>) -> Result<&str, RecordError> {
    let form = |text: &&str| {
        text.len() == 10
            && text.bytes().enumerate().all(|(place, b)| match place {
                4 | 7 => b == b'-',
                _ => b.is_ascii_digit(),
            })
    };
    let Some(text) = value.as_str().filter(form) else {
        return refused("date must be YYYY-MM-DD (the day only)");
    };
    let real = NaiveDate::parse_from_str(text, "%Y-%m-%d").ok().filter(|_| !text.starts_with("0000"));
    let Some(day) = real else { return refused("date must be a real day") };
    let last = today.unwrap_or_else(|| Utc::now().date_naive()) + Days::new(1);
    if day > last || text < "2024-01-01" {
        return refused("date must be between 2024-01-01 and today");
    }
    Ok(text)
}

fn validate_sign_in(sign_in: &Value) -> Result<Value, RecordError> {
    let sign_in = object(sign_in, "sign_in", SIGN_IN_KEYS)?;
    let route = one_of(&sign_in["route"], codes(SIGN_IN_ROUTES), "sign_in.route")?;
    let provider = one_of(&sign_in["provider"], PROVIDERS.iter().copied(), "sign_in.provider")?;
    let session = one_of(&sign_in["provider_session"], codes(PROVIDER_SESSIONS), "sign_in.provider_session")?;
    if route == "direct" && (provider, session) != ("none", "not_applicable") {
        return refused(
            r#"sign_in.route "direct" needs provider "none" and provider_session "not_applicable""#,
        );
    }
    if route == "identity_provider" && (provider == "none" || session == "not_applicable") {
        return refused(
            r#"sign_in.route "identity_provider" needs the provider and its provider_session (existing_session, fresh_sign_in or unknown)"#,
        );
    }
    Ok(json!({"route": route, "provider": provider, "provider_session": session}))
}

fn is_version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    let number =
        |part: &str, longest| (1..=longest).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
    matches!(parts[..], [major, minor, patch] if number(major, 3) && number(minor, 3) && number(patch, 4))
}

/// Check a full attempt record and return it in canonical form.
///
/// `schemas` are the schema versions to accept: the server takes [`ACCEPTED_SCHEMAS`]; the command line sends
/// only [`SCHEMA_VERSION`]. `today` is the current day, in UTC, for the check of the record's date.
pub fn validate_record(
    record: &Value,
    today: Option<NaiveDate>,
    schemas: &[i64],
) -> Result<Value, RecordError> {
    let Value::Object(record) = record else { return refused("record must be an object") };
    let schema = record.get("schema").unwrap_or(&Value::Null);
    let Some(version) = schema.as_i64().filter(|version| schemas.contains(version)) else {
        if (schema.as_f64() == Some(1.0) || *schema == true) && !schemas.contains(&1) {
            return refused(format!(
                "schema 1 records have no sign_in; this akdbx sends schema {SCHEMA_VERSION}: set \"schema\": 2 and add sign_in (`akdbx site-access schema` lists its values)"
            ));
        }
        let schemas: Vec<String> = schemas.iter().map(i64::to_string).collect();
        return refused(format!("schema must be {}", schemas.join(" or ")));
    };
    let keys: Vec<&str> = record_keys(version).collect();
    let unknown = unknown_keys(record, &keys);
    if !unknown.is_empty() {
        return refused(format!("record has unknown fields: {}", listed(unknown)));
    }
    let missing: Vec<&str> = keys.into_iter().filter(|key| !record.contains_key(*key)).collect();
    if !missing.is_empty() {
        return refused(format!("record is missing {}", listed(missing)));
    }
    let action = one_of(&record["action"], ACTIONS.iter().copied(), "action")?;
    let check = object(&record["check"], "check", CHECK_KEYS)?;
    let vendors = distinct(&check["vendors"])
        .filter(|vendors| vendors.len() <= 4 && vendors.iter().all(|vendor| VENDORS.contains(vendor)));
    let Some(mut vendors) = vendors else {
        let known = listed(VENDORS.iter().copied());
        return refused(format!("check.vendors must be a list (empty when no check was seen) of {known}"));
    };
    vendors.sort_unstable();
    let challenge = one_of(&check["challenge"], CHALLENGES.iter().copied(), "check.challenge")?;
    let message = one_of(&check["message"], codes(MESSAGES), "check.message")?;
    let stage = one_of(&check["stage"], STAGES.iter().copied(), "check.stage")?;
    let outcome = object(&record["outcome"], "outcome", OUTCOME_KEYS)?;
    let result = one_of(&outcome["result"], codes(RESULTS), "outcome.result")?;
    let completed = one_of(&outcome["task_completed"], TRISTATE.iter().copied(), "outcome.task_completed")?;
    let blocker = one_of(&outcome["task_blocker"], codes(TASK_BLOCKERS), "outcome.task_blocker")?;
    if matches!(result, "challenge_passed" | "challenge_failed" | "challenge_shown") && challenge == "none" {
        return refused("a challenge result needs check.challenge");
    }
    if result == "passed" && challenge != "none" {
        return refused(r#"result "passed" means no challenge; use "challenge_passed""#);
    }
    if completed == "yes" && !GOOD_RESULTS.contains(&result) {
        return refused(r#"task_completed "yes" needs result passed or challenge_passed"#);
    }
    if completed == "yes" && blocker != "none" {
        return refused(r#"task_completed "yes" needs task_blocker "none""#);
    }
    let client = record["client"].as_object().filter(|client| json::has_only(client, &["akdbx"]));
    let client = client.and_then(|client| client["akdbx"].as_str()).filter(|version| is_version(version));
    let Some(client) = client else { return refused(r#"client must be {"akdbx": "X.Y.Z"}"#) };
    let mut clean = json!({
        "schema": version,
        "site": public_site(record["site"].as_str().unwrap_or_default())?,
        "action": action,
        "date": check_date(&record["date"], today)?,
        "check": {"vendors": vendors, "challenge": challenge, "message": message, "stage": stage},
        "outcome": {"result": result, "task_completed": completed, "task_blocker": blocker},
        "setup": validate_setup(&record["setup"], false)?,
        "client": {"akdbx": client},
    });
    if version >= 2 {
        clean["sign_in"] = validate_sign_in(&record["sign_in"])?;
    }
    Ok(clean)
}

/// The exact bytes that a signature covers.
pub fn canonical_json(value: &Value) -> String {
    json::compact_sorted(value)
}

/// The setup without its behaviour group: what two attempts must share to count as the same setup.
pub fn environment(setup: &Value) -> Value {
    let mut setup = setup.clone();
    if let Value::Object(setup) = &mut setup {
        setup.shift_remove(BEHAVIOUR_GROUP);
    }
    setup
}

/// A short stable id of a setup's environment.
pub fn setup_key(setup: &Value) -> String {
    let mut key = sha256_hex(canonical_json(&environment(setup)).as_bytes());
    key.truncate(16);
    key
}

/// Every field of a setup, with its group.
fn fields(setup: &Value) -> impl Iterator<Item = (&str, &str, &Value)> {
    let groups = setup.as_object().into_iter().flatten();
    groups.flat_map(|(group, values)| {
        values
            .as_object()
            .into_iter()
            .flatten()
            .map(move |(name, value)| (group.as_str(), name.as_str(), value))
    })
}

/// The value of a field that is known.
fn known<'a>(setup: &'a Value, group: &str, name: &str) -> Option<&'a Value> {
    setup.get(group)?.get(name).filter(|value| !value.is_null() && *value != "unknown")
}

/// What differs between a setup and a (maybe partial) default setup.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Comparison {
    /// The fields with another known value: `{"field", "default", "setup"}`.
    pub changes: Vec<Value>,
    /// The fields that are not known on one side or both. They never count as equal, so a partial default never
    /// makes a setup look equal to it.
    pub not_compared: Vec<String>,
}

pub fn compare(setup: &Value, default: &Value) -> Comparison {
    let mut result = Comparison::default();
    for (group, name, value) in fields(setup) {
        let field = format!("{group}.{name}");
        match (known(default, group, name), known(setup, group, name)) {
            (Some(base), Some(_)) if base == value => {}
            (Some(base), Some(_)) => {
                result.changes.push(json!({"field": field, "default": base, "setup": value}));
            }
            _ => result.not_compared.push(field),
        }
    }
    result
}

/// The layers, in order, that `setup` has and `default` does not. A field that is unknown on either side shows
/// no layer.
pub fn layers_added(setup: &Value, default: Option<&Value>) -> Vec<&'static str> {
    let Some(default) = default else { return Vec::new() };
    let shows = |(group, name, sign): &(&str, &str, Sign)| {
        let (Some(value), Some(base)) = (known(setup, group, name), known(default, group, name)) else {
            return false;
        };
        let is = |value: &Value, values: &[&str]| value.as_str().is_some_and(|value| values.contains(&value));
        value != base
            && match sign {
                Sign::Changed => true,
                Sign::OneOf(values) => is(value, values) && !is(base, values),
            }
    };
    LAYERS.iter().filter(|layer| layer.signs.iter().any(shows)).map(|layer| layer.name).collect()
}

/// True when `setup` adds the home IP while DevTools stays open on a default with DevTools open. The layer order
/// puts `no_devtools` first, so such a setup is never recommended.
pub fn skips_no_devtools(setup: &Value, default: Option<&Value>) -> bool {
    let layers = layers_added(setup, default);
    layers.contains(&"residential_ip")
        && !layers.contains(&"no_devtools")
        && default.is_some_and(|default| default["automation"]["devtools_port"] == "open")
}

/// A sort key: the latest layer first, so a setup that needs only earlier layers ranks first (no DevTools before
/// a home IP), and fewer layers rank first among setups that need the same latest one.
pub fn layer_cost(names: &[&str]) -> Vec<usize> {
    let mut places: Vec<usize> =
        names.iter().filter_map(|name| LAYERS.iter().position(|layer| layer.name == *name)).collect();
    places.sort_unstable_by_key(|place| Reverse(*place));
    places
}

/// The security-reducing values that `setup` adds to `default`.
pub fn lowers_security(setup: &Value, default: Option<&Value>) -> Vec<String> {
    let texts = |setup: Option<&Value>, group: &str, name: &str| -> BTreeSet<String> {
        match setup.and_then(|setup| setup.get(group)).and_then(|values| values.get(name)) {
            Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
            Some(Value::String(text)) => BTreeSet::from([text.clone()]),
            _ => BTreeSet::new(),
        }
    };
    let mut found = Vec::new();
    for (group, name, bad) in SECURITY_REDUCING {
        let base = texts(default, group, name);
        let added = texts(Some(setup), group, name).into_iter();
        found.extend(added.filter(|value| bad.contains(&value.as_str()) && !base.contains(value)));
    }
    found
}

pub fn b64(data: &[u8]) -> String {
    akdbx_kdbx::encode64(data)
}

/// The bytes of a key or a signature in strict Base64.
pub fn unb64<const N: usize>(text: &Value) -> Result<[u8; N], RecordError> {
    let data = text.as_str().filter(|text| text.len() <= 200).and_then(akdbx_kdbx::decode64);
    let Some(data) = data else { return refused("bad base64 value") };
    data.try_into().or_else(|_| refused("bad key or signature length"))
}

fn table(pairs: &[(&str, &str)]) -> Value {
    Value::Object(pairs.iter().map(|(name, meaning)| ((*name).to_owned(), json!(meaning))).collect())
}

/// The whole schema as data, for `akdbx site-access schema` and the MCP tool.
pub fn schema_description() -> Value {
    let rule = |rule: &Rule| match rule {
        Rule::Words(values) => json!(values),
        Rule::Numbers(values) => json!(values),
        Rule::List(values) => json!({"list_of": values}),
        Rule::Range(low, high) => json!(format!("integer {low}..{high}")),
        Rule::Pattern(..) | Rule::TimeZone => json!(describe(rule)),
    };
    let group = |(group, fields): &(&str, &[(&str, Rule)])| {
        let fields: Object = fields.iter().map(|(name, value)| ((*name).to_owned(), rule(value))).collect();
        ((*group).to_owned(), Value::Object(fields))
    };
    let layer = |layer: &Layer| {
        let sets: Object = layer
            .sets
            .iter()
            .map(|(group, name, value)| {
                let value = match value {
                    Set::Word(value) => json!(value),
                    Set::List(values) => json!(values),
                };
                (format!("{group}.{name}"), value)
            })
            .collect();
        json!({"name": layer.name, "meaning": layer.meaning, "sets": sets})
    };
    json!({
        "schema": SCHEMA_VERSION,
        "accepted_schemas": ACCEPTED_SCHEMAS,
        "actions": ACTIONS,
        "check": {
            "vendors": {"list_of": VENDORS},
            "challenge": CHALLENGES,
            "message": table(MESSAGES),
            "stage": STAGES,
        },
        "outcome": {
            "result": table(RESULTS),
            "task_completed": TRISTATE,
            "task_blocker": table(TASK_BLOCKERS),
        },
        "sign_in": {
            "route": table(SIGN_IN_ROUTES),
            "provider": PROVIDERS,
            "provider_session": table(PROVIDER_SESSIONS),
        },
        "setup": SETUP_FIELDS.iter().map(group).collect::<Object>(),
        "layers": LAYERS.iter().map(layer).collect::<Vec<_>>(),
        "notes": table(NOTES),
    })
}
