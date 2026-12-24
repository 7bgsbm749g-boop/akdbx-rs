//! `site-access`: look up the shared site-access database, and contribute to it.
//!
//! Before a sign-in, sign-up or checkout an agent looks the site up. It records each attempt as the user's
//! preference allows: always, never or ask. `reset` removes all traces of a site and its check vendor from a
//! stopped browser profile before a new try. `withdraw` removes records that this install sent.
//!
//! Everything prints JSON. Nothing here needs the broker or the vault.

use super::files::{make_folder, write_private};
use super::http::{self, Response};
use super::output::{Step, Stop, answer, say, warn};
use crate::args::Matches;
use crate::json::{self, Object, Value, json};
use crate::profile_reset::{ResetError, ResetOptions, print_json_line, reset_profile};
use crate::relay::{os_error_name, os_error_text};
use crate::site_access::{
    ACTIONS, DEFAULT_SERVICE, PROVIDER_SESSIONS, PROVIDERS, RESULTS, RecordError, Rule, SCHEMA_VERSION,
    SETUP_FIELDS, SIGN_IN_ROUTES, STAGES, b64, canonical_json, codes, describe, empty_lookup_message, listed,
    normalize_site, quoted, schema_description, validate_record, validate_setup,
};
use crate::site_access_server::{MAX_WITHDRAW, SIGNATURE_DOMAIN, WITHDRAW_DOMAIN};
use crate::versions::sha256_hex;
use crate::{VERSION, clock, paths, random, text};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use ed25519_dalek::{Signer, SigningKey};
use std::collections::BTreeSet;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

const PREFERENCES: [&str; 3] = ["ask", "always", "never"];
const DEFAULT_PREFERENCE: &str = PREFERENCES[0];
const SERVICE_VARIABLE: &str = "AKDBX_SITE_ACCESS_URL";
const CONFIG_NAME: &str = "site-access.json";
const KEY_NAME: &str = "site-access-key.pem";
const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_ANSWER: u64 = 4 * 1024 * 1024;
const MAX_ERROR_ANSWER: u64 = 64 * 1024;
/// The start of an Ed25519 key in the PKCS#8 form; the 32 bytes of the key follow.
const PKCS8_START: [u8; 16] = [0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20];
const PEM_START: &str = "-----BEGIN PRIVATE KEY-----\n";
const PEM_END: &str = "\n-----END PRIVATE KEY-----\n";

/// Why a command has no result.
enum Problem {
    /// The error text and the status to end with.
    Refused(String, i32),
    /// The configuration cannot be used. The text goes to standard error.
    Setup(String),
    /// The answer to print, with its status.
    Answer(Value, i32),
    /// Everything is printed; the status to end with.
    Done(i32),
}

type Outcome<T> = Result<T, Problem>;

impl From<RecordError> for Problem {
    fn from(error: RecordError) -> Self {
        Problem::Refused(error.to_string(), 2)
    }
}

/// A system error with the file that it is about.
fn file_error(error: &io::Error, path: &Path) -> String {
    format!("{}: {}: {}", os_error_name(error), os_error_text(error), quoted(&path.to_string_lossy()))
}

fn on<'a>(path: &'a Path) -> impl FnOnce(io::Error) -> Problem + 'a {
    move |error| Problem::Refused(file_error(&error, path), 2)
}

pub fn run(args: &Matches) -> Step<i32> {
    let config = Config::load(paths::config_folder());
    match config.and_then(|config| command(args, config)) {
        Ok(value) => Ok(answer(&value)),
        Err(Problem::Answer(value, status)) => {
            say(&json::indented(&value, 2));
            Ok(status)
        }
        Err(Problem::Done(status)) => Ok(status),
        Err(Problem::Refused(error, status)) => {
            say(&json::indented(&json::refused(error), 2));
            Ok(status)
        }
        Err(Problem::Setup(error)) => {
            warn(&format!("akdbx site-access: {error}"));
            Err(Stop(1))
        }
    }
}

fn command(args: &Matches, mut config: Config) -> Outcome<Value> {
    match args.word("site_access_command") {
        "contribute" => {
            if let Some(value) = args.text("value") {
                config.values.insert("contribute".into(), value.into());
                config.save()?;
            }
            Ok(json!({"ok": true, "contribute": config.preference(), "default": DEFAULT_PREFERENCE}))
        }
        "default-setup" => {
            if args.flag("clear") {
                config.values.shift_remove("default_setup");
                config.save()?;
            } else if let Some(file) = args.text("set").filter(|file| !file.is_empty()) {
                let [setup] = &read_json(file)?[..] else {
                    return Err(Problem::Refused("the file must hold one setup object".into(), 2));
                };
                config.values.insert("default_setup".into(), validate_setup(setup, true)?);
                config.save()?;
            }
            Ok(json!({"ok": true, "default_setup": config.values.get("default_setup")}))
        }
        "template" => Err(Problem::Answer(template(&config), 0)),
        "schema" => Err(Problem::Answer(schema_description(), 0)),
        "key" => {
            let key = config.key()?;
            let note = if key.is_none() { "made on the first submit" } else { "public key fingerprint" };
            Ok(json!({"ok": true, "fingerprint": key.as_ref().map(fingerprint), "note": note}))
        }
        "lookup" => lookup(args, &config),
        "submit" => submit(args, &config),
        "withdraw" => withdraw(args, &config),
        _ => reset(args),
    }
}

// ----- the settings of this user -----

struct Config {
    folder: PathBuf,
    values: Object,
}

impl Config {
    fn load(folder: PathBuf) -> Outcome<Config> {
        let path = folder.join(CONFIG_NAME);
        let refused = |error: &str| Err(Problem::Setup(format!("cannot read {}: {error}", path.display())));
        let values = match std::fs::read(&path) {
            Ok(data) => match serde_json::from_slice(&data) {
                Ok(Value::Object(values)) => values,
                Ok(_) => Object::new(),
                Err(error) => return refused(&error.to_string()),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => Object::new(),
            Err(error) => {
                let error = format!("{}: {}", os_error_text(&error), quoted(&path.to_string_lossy()));
                return refused(&error);
            }
        };
        Ok(Config { folder, values })
    }

    fn save(&self) -> Outcome<()> {
        let path = self.folder.join(CONFIG_NAME);
        let text = json::indented_sorted(&json!(self.values), 2) + "\n";
        write_file(&path, text.as_bytes()).map_err(|error| Problem::Refused(error, 2))
    }

    /// Whether attempts are shared.
    fn preference(&self) -> &str {
        let value = self.values.get("contribute").and_then(Value::as_str);
        value.filter(|value| PREFERENCES.contains(value)).unwrap_or(DEFAULT_PREFERENCE)
    }

    /// This install's signing key, when it has one.
    fn key(&self) -> Outcome<Option<SigningKey>> {
        let path = self.folder.join(KEY_NAME);
        let text = match std::fs::read(&path) {
            Ok(text) => Zeroizing::new(text),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(on(&path)(error)),
        };
        let key = std::str::from_utf8(&text).ok().and_then(read_key);
        let refused = || Problem::Setup(format!("{} is not an Ed25519 key", path.display()));
        key.map(Some).ok_or_else(refused)
    }

    /// The signing key, made on first use.
    fn new_key(&self) -> Outcome<SigningKey> {
        if let Some(key) = self.key()? {
            return Ok(key);
        }
        let key = SigningKey::from_bytes(&Zeroizing::new(random::bytes()));
        let data = Zeroizing::new([&PKCS8_START[..], key.as_bytes()].concat());
        let text = Zeroizing::new(BASE64_STANDARD.encode(&*data));
        let text = Zeroizing::new([PEM_START, &text, PEM_END].concat());
        let path = self.folder.join(KEY_NAME);
        write_file(&path, text.as_bytes()).map_err(|error| Problem::Refused(error, 2))?;
        Ok(key)
    }

    fn service(&self, args: &Matches) -> Outcome<String> {
        let filled = |url: &String| !url.is_empty();
        let url = args
            .text("service")
            .map(str::to_owned)
            .filter(filled)
            .or_else(|| std::env::var(SERVICE_VARIABLE).ok().filter(filled))
            .or_else(|| self.values.get("service")?.as_str().map(str::to_owned).filter(filled))
            .unwrap_or_else(|| DEFAULT_SERVICE.to_owned());
        let local = ["https://", "http://127.0.0.1", "http://localhost"];
        if !local.iter().any(|start| url.starts_with(start)) {
            let error = "the service URL must be https:// (or http://127.0.0.1 for tests)";
            return Err(Problem::Setup(error.into()));
        }
        Ok(url.trim_end_matches('/').to_owned())
    }
}

/// An Ed25519 key in a PEM file.
fn read_key(text: &str) -> Option<SigningKey> {
    let body = text.trim().strip_prefix(PEM_START.trim())?.strip_suffix(PEM_END.trim())?;
    let body = Zeroizing::new(body.split_ascii_whitespace().collect::<String>());
    let data = Zeroizing::new(BASE64_STANDARD.decode(&*body).ok()?);
    let key = data.strip_prefix(&PKCS8_START[..])?;
    Some(SigningKey::from_bytes(key.try_into().ok()?))
}

fn fingerprint(key: &SigningKey) -> String {
    sha256_hex(key.verifying_key().as_bytes())[..16].to_owned()
}

/// Sign the content together with a one-time number and the time.
fn signed(name: &str, content: Value, domain: &[u8], key: &SigningKey) -> Value {
    let payload =
        json!({"v": 1, name: content, "nonce": random::hex(16), "submitted_at": clock::wall() as i64});
    let signature = key.sign(&[domain, canonical_json(&payload).as_bytes()].concat());
    json!({"payload": payload, "public_key": b64(key.verifying_key().as_bytes()),
           "signature": b64(&signature.to_bytes())})
}

// ----- the service -----

/// What the service answered: its status, or `None` when it is not known what the service did.
struct Reply {
    status: Option<u16>,
    answer: Value,
}

impl Reply {
    fn field(&self, name: &str) -> Option<&Value> {
        self.answer.get(name)
    }

    /// The service's error text, else `other`.
    fn error(&self, other: &str) -> Value {
        self.field("error").cloned().unwrap_or_else(|| other.into())
    }

    fn status_text(&self) -> String {
        self.status.map_or("HTTP None".into(), |status| format!("HTTP {status}"))
    }
}

fn post(url: &str, body: &Value) -> Reply {
    let read = |mut response: Response| {
        let status = response.status;
        let limit = if status < 300 { MAX_ANSWER } else { MAX_ERROR_ANSWER };
        let answer = response.body(limit).and_then(|data| {
            if data.is_empty() {
                return Ok(json!({}));
            }
            serde_json::from_slice(&data).map_err(|error| format!("the answer is not JSON: {error}"))
        });
        match answer {
            Ok(answer) => Ok(Reply { status: Some(status), answer }),
            // A broken error body still has its status.
            Err(_) if status >= 300 => {
                Ok(Reply { status: Some(status), answer: json::refused(format!("HTTP {status}")) })
            }
            Err(error) => Err(error),
        }
    };
    http::send("POST", url, Some(&json::spaced(body)), TIMEOUT).and_then(read).unwrap_or_else(|error| Reply {
        status: None,
        answer: json::refused(format!("site-access service unreachable: {error}")),
    })
}

// ----- the commands -----

/// The JSON values of a file, or of standard input for `-`: one value, or one in each line.
fn read_json(file: &str) -> Outcome<Vec<Value>> {
    let refused = |error: &str| Problem::from(RecordError::new(error));
    let mut data = Vec::new();
    if file == "-" {
        io::stdin().read_to_end(&mut data).map_err(on(Path::new("-")))?;
    } else {
        data = std::fs::read(file).map_err(on(Path::new(file)))?;
    }
    let content = String::from_utf8(data).map_err(|_| refused("the file is not UTF-8 text"))?;
    let content = text::strip(&content);
    if content.is_empty() {
        return Err(refused("the file is empty"));
    }
    if let Ok(value) = serde_json::from_str(content) {
        return Ok(vec![value]);
    }
    let lines = content.lines().enumerate().filter(|(_, line)| !text::strip(line).is_empty());
    lines
        .map(|(place, line)| {
            serde_json::from_str(line).map_err(|_| refused(&format!("line {} is not JSON", place + 1)))
        })
        .collect()
}

fn today() -> String {
    chrono::Utc::now().format("%Y-%m-%d").to_string()
}

/// Fill in the schema, the client and the date of a record that has none.
fn complete(mut record: Value) -> Value {
    if let Value::Object(record) = &mut record {
        let mut fill = |name: &str, value: Value| {
            record.entry(name).or_insert(value);
        };
        fill("schema", SCHEMA_VERSION.into());
        fill("client", json!({"akdbx": VERSION}));
        fill("date", today().into());
    }
    record
}

/// A record to fill in, with the default setup in it.
fn template(config: &Config) -> Value {
    let one_of = |values: &mut dyn Iterator<Item = &'static str>| format!("<one of {}>", listed(values));
    let hint = |rule: &Rule| match rule {
        Rule::List(_) => json!([]),
        Rule::Words(words) if words.contains(&"unknown") => json!("unknown"),
        Rule::Words(words) => json!(one_of(&mut words.iter().copied())),
        Rule::Numbers(numbers) => {
            let numbers: Vec<String> = numbers.iter().map(ToString::to_string).collect();
            json!(format!("<one of [{}]>", numbers.join(", ")))
        }
        Rule::Range(low, high) => json!(format!("<integer {low}..{high}>")),
        Rule::Pattern(..) | Rule::TimeZone => json!(format!("<{}>", describe(rule))),
    };
    let default = config.values.get("default_setup");
    let group = |(group, fields): &(&str, &[(&str, Rule)])| {
        let given = default.and_then(|default| default.get(*group));
        let value = |(name, rule): &(&str, Rule)| {
            let value = given.and_then(|given| given.get(*name)).cloned();
            ((*name).to_owned(), value.unwrap_or_else(|| hint(rule)))
        };
        ((*group).to_owned(), Value::Object(fields.iter().map(value).collect()))
    };
    let provider = listed(PROVIDERS[1..].iter().copied());
    let session = listed(codes(PROVIDER_SESSIONS).filter(|session| *session != "not_applicable"));
    json!({
        "schema": SCHEMA_VERSION,
        "site": "<example.com>",
        "action": one_of(&mut ACTIONS.iter().copied()),
        "date": today(),
        "check": {"vendors": [], "challenge": "none", "message": "none",
                  "stage": one_of(&mut STAGES.iter().copied())},
        "outcome": {"result": one_of(&mut codes(RESULTS)), "task_completed": "unknown", "task_blocker": "none"},
        "sign_in": {"route": one_of(&mut codes(SIGN_IN_ROUTES)),
                    "provider": format!("<none when the route is direct, else one of {provider}>"),
                    "provider_session": format!("<not_applicable when the route is direct, else one of {session}>")},
        "setup": SETUP_FIELDS.iter().map(group).collect::<Object>(),
        "client": {"akdbx": VERSION},
    })
}

/// A setup that says something.
fn is_filled(setup: &Value) -> bool {
    match setup {
        Value::Null | Value::Bool(false) => false,
        Value::Object(setup) => !setup.is_empty(),
        _ => true,
    }
}

fn lookup(args: &Matches, config: &Config) -> Outcome<Value> {
    let mut default = config.values.get("default_setup").cloned();
    if let Some(file) = args.text("default_setup").filter(|file| !file.is_empty()) {
        default = Some(validate_setup(read_json(file)?.first().unwrap_or(&Value::Null), true)?);
    }
    let default = default.filter(is_filled);
    let (site, action) = (normalize_site(args.word("site"))?, args.word("action"));
    let mut body = json!({"site": site, "action": action});
    if let Some(default) = &default {
        body["default_setup"] = default.clone();
    }
    if let Some(attempts) = args.int("attempts").filter(|attempts| *attempts != 0) {
        body["attempts"] = json!(attempts);
    }
    let reply = post(&(config.service(args)? + "/v1/lookup"), &body);
    if reply.status != Some(200) {
        let error = reply.error(&reply.status_text());
        return Err(Problem::Answer(json!({"ok": false, "error": error, "site": site}), 1));
    }
    let Value::Object(mut found) = reply.answer else { return Err(mismatch(&site, action)) };
    if found.get("site") != Some(&json!(site)) || found.get("action") != Some(&json!(action)) {
        return Err(mismatch(&site, action));
    }
    found.insert("ok".into(), true.into());
    if default.is_none() {
        let note = "No default setup was supplied. See task_completed and last_completed_day for each entry in \
                    setups. For a personalized recommendation, pass --default-setup FILE or save a setup with \
                    `akdbx site-access default-setup --set FILE`.";
        found.insert("default_setup_note".into(), note.into());
    }
    if found.get("setups").and_then(Value::as_array).is_none_or(Vec::is_empty) {
        found.insert("meaning".into(), empty_lookup_message(action).into());
    }
    Ok(found.into())
}

fn mismatch(site: &str, action: &str) -> Problem {
    let error = "lookup response does not match the requested site and action";
    Problem::Answer(json!({"ok": false, "error": error, "site": site, "action": action}), 1)
}

fn submit(args: &Matches, config: &Config) -> Outcome<Value> {
    // Only the current schema: an agent always says how the attempt reached the account.
    let records = read_json(args.word("file"))?
        .into_iter()
        .map(|record| validate_record(&complete(record), None, &[SCHEMA_VERSION]))
        .collect::<Result<Vec<Value>, RecordError>>()?;
    if args.flag("check") {
        let sites: BTreeSet<&str> = records.iter().filter_map(|record| record["site"].as_str()).collect();
        return Ok(json!({"ok": true, "checked": records.len(), "sites": sites}));
    }
    let choice = config.preference();
    if choice == "never" {
        let error = "the contribution preference is \"never\": nothing was sent. The user can change it with \
                     `akdbx site-access contribute ask` or `always`.";
        let refusal = json!({"ok": false, "error": error, "contribute": choice, "sent": 0});
        return Err(Problem::Answer(refusal, 3));
    }
    if choice == "ask" && !args.flag("user_approved") {
        let error = "the contribution preference is \"ask\": ask the user first, then run again with \
                     --user-approved (or set `contribute always` / `never` if the user chooses that).";
        let refusal =
            json!({"ok": false, "error": error, "contribute": choice, "sent": 0, "records": records.len()});
        return Err(Problem::Answer(refusal, 3));
    }
    let key = config.new_key()?;
    let url = config.service(args)? + "/v1/attempts";
    let mut results = Vec::new();
    let mut sent = 0;
    for record in &records {
        let reply = post(&url, &signed("record", record.clone(), SIGNATURE_DOMAIN, &key));
        let mut result = json!({"site": record["site"], "action": record["action"], "status": reply.status});
        for name in ["added", "record_id", "setup_id", "error", "note"] {
            if let Some(value) = reply.field(name) {
                result[name] = value.clone();
            }
        }
        results.push(result);
        sent += usize::from(reply.status == Some(200));
        if reply.status.is_none() {
            break;
        }
    }
    Ok(json!({"ok": sent == records.len(), "sent": sent, "of": records.len(), "install": fingerprint(&key),
              "results": results}))
}

fn withdraw(args: &Matches, config: &Config) -> Outcome<Value> {
    let refused = |error: String| Err(Problem::Refused(error, 2));
    let mut ids: Vec<&str> = Vec::new();
    for id in args.texts("record_ids") {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let bad: Vec<&str> = ids.iter().filter(|id| !super::receipt::is_hex(id, 16)).copied().collect();
    if !bad.is_empty() {
        return refused(format!("a record_id is 16 lower-case hex characters: {}", listed(bad)));
    }
    if ids.len() > MAX_WITHDRAW {
        return refused(format!("withdraw at most {MAX_WITHDRAW} records at a time"));
    }
    let save = args.path("save");
    if let Some(path) = save.filter(|path| path.exists()) {
        return refused(format!("{} exists; name a new file", path.display()));
    }
    let Some(key) = config.key()? else {
        let error = "this install has no signing key, so it has sent no records";
        return Err(Problem::Refused(error.into(), 1));
    };
    let url = config.service(args)? + "/v1/withdraw";
    let reply = post(&url, &signed("withdraw", json!(ids), WITHDRAW_DOMAIN, &key));
    let records = reply
        .field("records")
        .and_then(Value::as_array)
        .filter(|records| records.len() >= ids.len() && reply.field("withdrawn") == Some(&json!(ids)));
    let install = fingerprint(&key);
    let records = match (reply.status, records) {
        (Some(200), Some(records)) => records,
        (None | Some(200 | 500..), _) => {
            // The service may have removed them before its answer was lost; it gives them again on another try.
            let other = format!("{}: the answer did not hold the withdrawn records", reply.status_text());
            let next = "Run the same command again: a retry gets the records this install already withdrew.";
            return Ok(json!({"ok": false, "error": reply.error(&other), "outcome": "unknown",
                             "install": install, "next": next}));
        }
        _ => {
            let error = reply.error(&reply.status_text());
            return Ok(json!({"ok": false, "error": error, "withdrawn": [], "install": install}));
        }
    };
    let mut result = json!({"ok": true, "withdrawn": ids, "install": install, "records": records});
    if let Some(path) = save {
        let lines: String = records.iter().map(|record| json::spaced(record) + "\n").collect();
        // The service has removed the records already, so they are printed whatever happens to the file.
        match write_file(path, lines.as_bytes()) {
            Ok(()) => result["saved"] = json!(path.to_string_lossy()),
            Err(error) => {
                result["ok"] = json!(false);
                result["save_error"] = json!(error);
            }
        }
    }
    Ok(result)
}

/// Write a private file, or tell which path failed.
fn write_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(folder) = path.parent().filter(|folder| !folder.as_os_str().is_empty()) {
        make_folder(folder).map_err(|error| file_error(&error, folder))?;
    }
    write_private(path, data, 0o600).map_err(|error| file_error(&error, path))
}

fn reset(args: &Matches) -> Outcome<Value> {
    let texts = |name: &str| args.texts(name).into_iter().map(str::to_owned).collect::<Vec<String>>();
    let sites = args.texts("sites").into_iter().map(normalize_site).collect::<Result<Vec<_>, _>>()?;
    let vendors = if args.flag("no_vendors") { vec![] } else { texts("vendors") };
    let options = ResetOptions {
        sites,
        vendors: (args.flag("no_vendors") || !vendors.is_empty()).then_some(vendors),
        extra_folders: args.paths("extra_dir").into_iter().map(Path::to_owned).collect(),
        profile_directory: args.text("profile_directory").map(str::to_owned),
        dry_run: args.flag("dry_run"),
        force_unlocked: args.flag("force_unlocked"),
    };
    let profile = args.path("profile").unwrap_or(Path::new(""));
    let report = reset_profile(profile, &options, &mut print_json_line);
    match report {
        // Each step and the result are printed already.
        Ok(report) => Err(Problem::Done(if report.ok { 0 } else { 1 })),
        Err(ResetError::Io { path, error }) => Err(on(&path)(error)),
        Err(error) => Err(Problem::Refused(error.to_string(), 2)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::Clock;
    use crate::site_access::tests::{default_setup, passed, record};
    use crate::site_access_server::{App, RateLimiter, Server, Store};
    use crate::testing::private_folder;
    use tempfile::TempDir;

    /// An install with its own configuration folder.
    struct Install {
        folder: PathBuf,
        _keep: TempDir,
    }

    impl Install {
        fn new() -> Self {
            let (keep, folder) = private_folder();
            Install { folder, _keep: keep }
        }

        /// The answer of a command and its status.
        fn run(&self, words: &[&str]) -> (Value, i32) {
            let words = ["site-access"].iter().chain(words).copied();
            let args = crate::cli::commands::parser().parse(words.map(Into::into)).unwrap();
            match Config::load(self.folder.clone()).and_then(|config| command(&args, config)) {
                Ok(answer) => {
                    let status = if answer["ok"] == true { 0 } else { 1 };
                    (answer, status)
                }
                Err(Problem::Answer(answer, status)) => (answer, status),
                Err(Problem::Refused(error, status)) => (json::refused(error), status),
                Err(Problem::Setup(error)) => (json!({"setup": error}), 1),
                Err(Problem::Done(status)) => (Value::Null, status),
            }
        }

        fn write(&self, name: &str, text: &str) -> String {
            let path = self.folder.join(name);
            std::fs::write(&path, text).unwrap();
            path.to_str().unwrap().to_owned()
        }

        fn submit(&self, service: &str, records: &[Value], options: &[&str]) -> (Value, i32) {
            let lines: String = records.iter().map(|record| json::spaced(record) + "\n").collect();
            let file = self.write("records", &lines);
            self.run(&[&["submit", "--service", service, &file], options].concat())
        }
    }

    /// The address of a new database server.
    fn service(folder: &Path) -> String {
        let store = Store::open(&folder.join("db.sqlite3")).ok().unwrap();
        let app = App::new(store, RateLimiter::default(), Clock::wall());
        let server = Server::bind(app, "127.0.0.1", 0).unwrap();
        let address = server.address().unwrap();
        std::thread::spawn(move || server.run());
        format!("http://{address}")
    }

    fn sign_up() -> Value {
        let mut record = passed(json!({}));
        record["date"] = today().into();
        record
    }

    /// Nothing listens on this port.
    const CLOSED: &str = "http://127.0.0.1:9";

    #[test]
    fn a_key_file_keeps_its_key_and_is_private() {
        let install = Install::new();
        assert_eq!(install.run(&["key"]).0["fingerprint"], Value::Null);
        let config = Config::load(install.folder.clone()).ok().unwrap();
        let key = config.new_key().ok().unwrap();
        assert_eq!(config.new_key().ok().unwrap().to_bytes(), key.to_bytes());
        assert_eq!(install.run(&["key"]).0["fingerprint"], fingerprint(&key));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = install.folder.join(KEY_NAME).metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        install.write(KEY_NAME, "not a key");
        assert!(install.run(&["key"]).0["setup"].as_str().unwrap().ends_with("is not an Ed25519 key"));
    }

    #[test]
    fn a_key_of_openssl_is_read() {
        // The private key of the first test vector in RFC 8032, section 7.1.
        let text = "-----BEGIN PRIVATE KEY-----\n\
                    MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n\
                    -----END PRIVATE KEY-----\n";
        let key = read_key(text).unwrap();
        let public = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        assert_eq!(
            key.verifying_key().as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>(),
            public
        );
        assert!(read_key(&text.replace("MC4C", "MC4D")).is_none());
    }

    #[test]
    fn the_preference_decides_whether_a_record_is_sent() {
        let install = Install::new();
        let (asked, status) = install.submit(CLOSED, &[sign_up()], &[]);
        assert_eq!((asked["contribute"].as_str(), asked["sent"].as_i64(), status), (Some("ask"), Some(0), 3));
        assert_eq!(install.run(&["contribute", "never"]).0["contribute"], "never");
        let (never, status) = install.submit(CLOSED, &[sign_up()], &["--user-approved"]);
        assert_eq!((never["contribute"].as_str(), status), (Some("never"), 3));
        // Neither try made a key, so nothing was signed.
        assert!(!install.folder.join(KEY_NAME).exists());
        assert_eq!(install.run(&["contribute", "always"]).1, 0);
        let (sent, status) = install.submit(CLOSED, &[sign_up()], &["--user-approved"]);
        assert_eq!((sent["ok"].as_bool(), sent["sent"].as_i64(), status), (Some(false), Some(0), 1));
        assert!(sent["results"][0]["status"].is_null());
    }

    #[test]
    fn a_check_fills_in_the_schema_the_client_and_the_date() {
        let install = Install::new();
        let mut record = record(json!({}));
        for name in ["schema", "client", "date"] {
            record.as_object_mut().unwrap().shift_remove(name);
        }
        let (checked, status) = install.submit(CLOSED, &[record], &["--check"]);
        assert_eq!((checked, status), (json!({"ok": true, "checked": 1, "sites": ["npmjs.com"]}), 0));
    }

    #[test]
    fn a_template_holds_the_saved_default_setup() {
        let install = Install::new();
        let setup = json!({"network": {"ip_type": "datacenter"}, "locale": {"timezone": "Europe/London"}})
            .to_string();
        let file = install.write("setup", &setup);
        assert_eq!(install.run(&["default-setup", "--set", &file]).1, 0);
        let template = install.run(&["template"]).0;
        assert_eq!(template["setup"]["network"]["ip_type"], "datacenter");
        assert_eq!(template["setup"]["network"]["route"], "unknown");
        install.write("setup", &setup.replace("datacenter", "satellite"));
        assert_eq!(install.run(&["default-setup", "--set", &file]).1, 2);
        assert_eq!(install.run(&["default-setup", "--clear"]).0["default_setup"], Value::Null);
    }

    #[test]
    fn a_record_is_found_and_then_withdrawn_into_a_file() {
        let (_keep, folder) = private_folder();
        let service = service(&folder);
        let (install, other) = (Install::new(), Install::new());
        let (sent, status) = install.submit(&service, &[sign_up()], &["--user-approved"]);
        assert_eq!((sent["sent"].as_i64(), status), (Some(1), 0), "{sent}");
        let id = sent["results"][0]["record_id"].as_str().unwrap().to_owned();
        // The same record of the same install counts once.
        let again = install.submit(&service, &[sign_up()], &["--user-approved"]).0;
        assert_eq!(again["results"][0]["added"], false);

        let setup = install.write("setup", &default_setup().to_string());
        let lookup = |action: &str| {
            let words = ["lookup", "www.npmjs.com", "--action", action, "--service", &service];
            install.run(&[&words[..], &["--default-setup", &setup]].concat()).0
        };
        let found = lookup("sign_up");
        assert_eq!((found["site"].as_str(), found["attempt_count"].as_i64()), (Some("npmjs.com"), Some(1)));
        assert!(found["ok"] == true && found.get("default_setup_note").is_none());
        // The records of one action say nothing about another one.
        let empty = lookup("sign_in");
        assert_eq!(empty["setups"], json!([]));
        assert!(empty["meaning"].as_str().unwrap().contains("No records for sign_in"));

        // Only the install that sent a record can withdraw it.
        assert_eq!(other.run(&["withdraw", &id, "--service", &service]).1, 1);
        other.submit(CLOSED, &[sign_up()], &["--user-approved"]);
        assert_eq!(other.run(&["withdraw", &id, "--service", &service]).0["withdrawn"], json!([]));
        let file = install.folder.join("withdrawn/records.jsonl");
        let words = ["withdraw", &id, "--service", &service, "--save", file.to_str().unwrap()];
        let (gone, status) = install.run(&words);
        assert_eq!((gone["withdrawn"].clone(), status), (json!([id]), 0), "{gone}");
        let saved: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(json!([saved]), gone["records"]);
        assert_eq!(lookup("sign_up")["setups"], json!([]));
        // The file is not written over.
        assert_eq!(install.run(&words).1, 2);
    }

    #[test]
    fn an_answer_for_another_site_or_action_is_not_shown() {
        use std::io::{BufRead, BufReader, Write};
        for reply in [
            r#"{"site": "npmjs.com", "action": "sign_up", "recommendation": {}}"#,
            r#"{"site": "example.com", "action": "sign_in", "recommendation": {}}"#,
            r#"{"site": "npmjs.com", "recommendation": {}}"#,
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let service = format!("http://{}", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let mut stream = BufReader::new(listener.accept().unwrap().0);
                let (mut line, mut length) = (String::new(), 0);
                while stream.read_line(&mut line).unwrap() > 2 {
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    line.clear();
                }
                stream.read_exact(&mut vec![0; length]).unwrap();
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", reply.len());
                stream.get_mut().write_all((head + reply).as_bytes()).unwrap();
            });
            let words = ["lookup", "www.npmjs.com", "--action", "sign_in", "--service", &service];
            let (answer, status) = Install::new().run(&words);
            server.join().unwrap();
            assert!(
                status == 1 && answer["ok"] == false && answer.get("recommendation").is_none(),
                "{answer}"
            );
            assert!(answer["site"] == "npmjs.com" && answer["action"] == "sign_in");
        }
    }

    #[test]
    fn the_service_needs_https_except_on_this_computer() {
        let words = ["lookup", "npmjs.com", "--action", "sign_in", "--service", "http://site-access.test"];
        let answer = Install::new().run(&words).0;
        assert!(answer["setup"].as_str().unwrap().starts_with("the service URL must be https://"));
    }
}
