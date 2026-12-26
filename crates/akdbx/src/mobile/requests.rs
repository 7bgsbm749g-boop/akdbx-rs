//! The signed requests of a paired phone: list the accounts of a site, deliver one, sign in with a passkey or make one.
//!
//! A phone first asks for a challenge and then signs its request with it. Every refusal looks the same, except that a
//! phone which proved the paired key learns why the attestation of that key is refused.

use super::{ANNOUNCE_LIFETIME, Grant, MAX_ANNOUNCED, Mobile, code};
use crate::android_attestation::describe_with;
use crate::android_remote;
use crate::broker::{Broker, EntryRef};
use crate::broker_identity::canonical_origin;
use crate::entries::{modified, passwordless_method};
use crate::fill_log::Note;
use crate::json::{self, Object, Value, has_only, json};
use crate::passkey_window::{Destination, usable};
use crate::passkeys::{Attachment, CreateOptions, GetOptions, Stored, credential_bytes, on_origin, stored};
use crate::public_suffix::registrable_domain;
use crate::quick_unlock::unb64u;
use crate::random;
use crate::site_url::{Origin, https_origin};
use crate::text::truncate;
use crate::totp;
use crate::versions::{hex, in_groups, live_entries, sha256_hex};
use akdbx_kdbx::{Entry, Vault};
use hmac::{Hmac, KeyInit, Mac};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The start of every text that the phone's key signs or that names the phone.
pub(super) const DOMAIN: &[u8] = b"akdbx-android-v1\0";
/// The length of a P-256 public key as a SubjectPublicKeyInfo.
const PUBLIC_KEY_BYTES: usize = 91;
/// The longest binary value of a request.
const MAX_BINARY: usize = 96 * 1024;
const MAX_CHAIN: usize = 16;
const CHALLENGE_LIFETIME: f64 = 60.0;
const SELECTION_LIFETIME: f64 = 120.0;
const CREATE_LIFETIME: f64 = 600.0;
/// The most live challenges, account lists and registrations of one phone.
const MAX_LIVE: usize = 32;
const MAX_CHOICES: usize = 256;
/// The longest account name, and the longest title that a list shows.
const MAX_NAME: usize = 256;
/// The characters of a selection that name its account list.
const LOOKUP: usize = 32;
/// The route of the fill log for a delivery to a paired phone: the phone asked for it, not a command.
const PHONE_ROUTE: &str = "android-phone";

/// The answer to a phone. It can hold a password, so its text is wiped.
pub(super) struct Reply {
    pub is_ok: bool,
    pub body: Zeroizing<String>,
}

impl Reply {
    pub fn denied() -> Self {
        Reply { is_ok: false, body: Zeroizing::new(r#"{"ok": false}"#.to_owned()) }
    }

    fn of(value: &Value) -> Self {
        Reply { is_ok: value["ok"] == true, body: Zeroizing::new(json::spaced(value)) }
    }

    /// An accepted request with texts that can be secret.
    fn delivery(fields: &[(&str, &str)]) -> Self {
        // A byte takes at most six in an escape. A buffer that grows would leave its old bytes in free memory.
        let size: usize = fields.iter().map(|(name, value)| 6 * (name.len() + value.len()) + 8).sum();
        let mut body = Zeroizing::new(String::with_capacity(size + 16));
        body.push_str(r#"{"ok": true"#);
        for (name, value) in fields {
            body.push_str(", ");
            json::string(name, true, &mut body);
            body.push_str(": ");
            json::string(value, true, &mut body);
        }
        body.push('}');
        Reply { is_ok: true, body }
    }
}

fn binary(value: Option<&Value>) -> Option<Vec<u8>> {
    unb64u(value?.as_str()?, MAX_BINARY)
}

fn prune<K>(items: &mut HashMap<K, f64>, now: f64) {
    items.retain(|_, until| *until > now);
}

/// The hash that names a phone and is shown as its code. Each app has its own `domain`.
pub(super) fn device_hash(domain: &[u8], tls_key: &[u8], public_key: &[u8]) -> String {
    let mut text = [domain, tls_key, public_key].concat();
    text = sha256_hex(&text).into_bytes();
    text.truncate(32);
    String::from_utf8(text).unwrap_or_default()
}

/// What a phone asks for on a site.
enum Asked {
    Get(GetOptions),
    Create(CreateOptions),
    Password,
    Totp,
}

/// Put the text of a binary value into the form that the browser extension sends.
fn tag(object: &mut Object, key: &str) -> Option<()> {
    let value = object.get_mut(key)?;
    *value = json!({"$b64": value.take()});
    Some(())
}

/// The WebAuthn options of a request and the site that they are for.
fn passkey_options(request: &Object, creates: bool) -> Option<(Asked, Origin)> {
    let mut data: Object = serde_json::from_str(request.get("options")?.as_str()?).ok()?;
    let rp_id = if creates { data.get("rp")?.get("id") } else { data.get("rpId") };
    let rp_id = rp_id?.as_str()?.to_owned();
    let is_name =
        |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-');
    if !(1..=253).contains(&rp_id.len())
        || !rp_id.bytes().all(is_name)
        || registrable_domain(&rp_id).is_none()
    {
        return None;
    }
    let origin = request.get("origin")?.as_str()?;
    let client_hash = request.get("hash").filter(|hash| !hash.is_null());
    let is_key_hash = |hash: &str| {
        hash.len() == 43
            && hash.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    };
    let site = if origin.strip_prefix("android:apk-key-hash:").is_some_and(is_key_hash) {
        // The provider checked the package and its certificate against the asset links of the site.
        if client_hash.is_some() {
            return None;
        }
        Origin { secure: true, host: rp_id.clone(), port: 443 }
    } else {
        if binary(client_hash)?.len() != 32 {
            return None;
        }
        web_site(origin)?
    };
    tag(&mut data, "challenge")?;
    if creates {
        tag(data.get_mut("user")?.as_object_mut()?, "id")?;
    }
    if let Some(items) = data.get_mut(if creates { "excludeCredentials" } else { "allowCredentials" }) {
        for item in items.as_array_mut()? {
            tag(item.as_object_mut()?, "id")?;
        }
    }
    let asked = if creates {
        let options = CreateOptions::parse(&data, &site).ok()?;
        if options.attachment == Attachment::CrossPlatform {
            return None;
        }
        Asked::Create(options)
    } else {
        Asked::Get(GetOptions::parse(&data, &site).ok()?)
    };
    Some((asked, site))
}

/// The exact HTTPS origin of a web site.
fn web_site(origin: &str) -> Option<Origin> {
    let site = canonical_origin(origin).ok()?;
    if site == origin { https_origin(origin).ok() } else { None }
}

/// An entry that can answer the request, with the name that the account list shows.
struct Candidate {
    entry: Entry,
    name: String,
    passkey: Option<Stored>,
}

impl Asked {
    /// Whether an entry can answer. An error ends the whole request.
    fn candidate(&self, vault: &Vault, entry: Entry, site: &Origin) -> Result<Option<Candidate>, ()> {
        let name = entry.username(vault).unwrap_or_default().to_owned();
        let fits = match self {
            Asked::Get(options) => {
                let passkey = stored(vault, entry).filter(|passkey| passkey.rp_id == options.rp_id);
                let Some(passkey) = passkey else { return Ok(None) };
                let is_allowed = options.allow.is_empty()
                    || options.allow.contains(&credential_bytes(&passkey.credential_id).ok_or(())?);
                let name = if passkey.username.is_empty() { name } else { passkey.username.clone() };
                return Ok(is_allowed.then_some(Candidate { entry, name, passkey: Some(passkey) }));
            }
            Asked::Password => {
                passwordless_method(vault, entry).is_none()
                    && entry.password(vault).is_some_and(|password| !password.is_empty())
            }
            Asked::Totp => totp::configured(vault, entry),
            Asked::Create(_) => false,
        };
        let fits = fits && on_origin(vault, entry, site);
        Ok(fits.then_some(Candidate { entry, name, passkey: None }))
    }

    /// The name of the delivery in the fill log.
    fn mode(&self) -> &'static str {
        match self {
            Asked::Totp => "totp",
            Asked::Password => "password",
            _ => "passkey",
        }
    }
}

/// One signed request of an attested phone. The caller holds the vault lock, which puts the choice of an account, a
/// registration and the change of a grant in one order.
struct Call<'a> {
    broker: &'a Broker,
    grant: &'a Grant,
    /// The request without its challenge, attestation and selection.
    request: Object,
    asked: Asked,
    site: Origin,
    now: f64,
}

impl Mobile {
    /// Remember the device hash of a phone for its short code. When the table is full a new phone is refused, and none
    /// is dropped.
    fn announce(&self, device: &str) -> Option<Reply> {
        let now = self.clock.now();
        let mut phones = self.phones.lock();
        phones.prune_announced(now);
        if !phones.announced.contains_key(device) && phones.announced.len() >= MAX_ANNOUNCED {
            return None;
        }
        phones.announced.insert(device.to_owned(), now + ANNOUNCE_LIFETIME);
        Some(Reply::of(&json!({"ok": true, "code": code::short_code(device)?})))
    }

    fn is_current(&self, device: &str, grant: &Arc<Grant>) -> bool {
        self.phones.lock().grants.get(device).is_some_and(|current| Arc::ptr_eq(current, grant))
    }

    /// Answer a request that came over the broker's own TLS with this key. `None` is a refusal.
    pub(super) fn call(&self, broker: &Broker, body: Value, tls_key: &[u8]) -> Option<Reply> {
        let Value::Object(mut body) = body else { return None };
        let is_remote = body.shift_remove("remote") == Some(Value::Bool(true));
        let domain = if is_remote { android_remote::DOMAIN } else { DOMAIN };
        let public_key = binary(body.get("public"))?;
        if public_key.len() != PUBLIC_KEY_BYTES || tls_key.is_empty() {
            return None;
        }
        let device = device_hash(domain, tls_key, &public_key);
        if has_only(&body, &["public", "announce"]) && !is_remote {
            // The phone asks for its short code before the pairing. This grants nothing.
            return if body["announce"] == true { self.announce(&device) } else { None };
        }
        // The approval page named what one app may do: the other app cannot use that approval.
        let grant = self.phones.lock().grants.get(&device).cloned()?;
        if grant.remote.is_some() != is_remote {
            return None;
        }
        if has_only(&body, &["public"]) {
            return grant.new_challenge(self.clock.now());
        }
        let message = body.get("message")?.as_str()?;
        let signature = Signature::from_der(&binary(body.get("signature"))?).ok()?;
        let key = VerifyingKey::from_public_key_der(&public_key).ok()?;
        key.verify(&[domain, message.as_bytes()].concat(), &signature).ok()?;
        let mut request: Object = serde_json::from_str(message).ok()?;
        let challenge = request.remove("nonce")?;
        let until = grant.state.lock().challenges.remove(challenge.as_str()?)?;
        if until <= self.clock.now() {
            return None;
        }
        if let Some(remote) = &grant.remote {
            // No use of the vault: a merge that holds the vault for minutes does not end the session.
            let phones = self.phones.lock();
            phones.active_grant(broker, &device).filter(|current| Arc::ptr_eq(current, &grant))?;
            return Some(Reply::of(&remote.lock().phone(&request, self.clock.now())));
        }
        let chain = request.remove("attestation");
        let is_status = request.get("kind").is_some_and(|kind| kind == "status");
        let is_attested = grant.state.lock().attested.is_some();
        if !is_attested {
            // Only a status request with the attestation runs before the key is attested.
            let chain = chain.as_ref()?.as_array().filter(|chain| is_status && chain.len() <= MAX_CHAIN)?;
            let chain: Vec<Vec<u8>> = chain.iter().map(|item| binary(Some(item))).collect::<Option<_>>()?;
            let challenge = Sha256::digest([DOMAIN, tls_key].concat());
            let rules = *self.rules.read();
            let attested = match describe_with(&chain, &public_key, &challenge, rules) {
                Ok(attested) => attested,
                // An older app can learn what its key does not show.
                Err(error) => return Some(Reply::of(&json::refused(format!("attestation: {error}")))),
            };
            let phones = self.phones.lock();
            phones.grants.get(&device).filter(|current| Arc::ptr_eq(current, &grant))?;
            grant.state.lock().attested = Some(attested);
        }
        broker.use_vault(!is_status, || {
            if !self.is_current(&device, &grant) {
                return None;
            }
            if is_status { grant.status() } else { Call::run(broker, &grant, request, self.clock.now()) }
        })
    }
}

impl Grant {
    fn new_challenge(&self, now: f64) -> Option<Reply> {
        let mut state = self.state.lock();
        prune(&mut state.challenges, now);
        if state.challenges.len() >= MAX_LIVE {
            return None;
        }
        let challenge = random::url_safe(32);
        state.challenges.insert(challenge.clone(), now + CHALLENGE_LIFETIME);
        Some(Reply::of(&json!({"ok": true, "nonce": challenge})))
    }

    fn status(&self) -> Option<Reply> {
        let key = self.state.lock().attested?.to_json();
        Some(Reply::of(&json!({"ok": true, "passwords": self.pairing.passwords,
                               "register": self.pairing.register, "key": key})))
    }
}

impl Call<'_> {
    fn run(broker: &Broker, grant: &Grant, mut request: Object, now: f64) -> Option<Reply> {
        let selected = request.remove("selection").filter(|selected| !selected.is_null());
        let kind = request.get("kind")?.as_str()?;
        let (asked, site) = match kind {
            "get" | "create" => passkey_options(&request, kind == "create")?,
            "password" | "totp" if grant.pairing.passwords => {
                let site = web_site(request.get("origin")?.as_str()?)?;
                (if kind == "totp" { Asked::Totp } else { Asked::Password }, site)
            }
            _ => return None,
        };
        // A phone with a limit to some sites gets nothing on others.
        if !code::covers(&grant.pairing.sites, &site.to_string()) {
            return None;
        }
        if let Asked::Create(options) = &asked {
            let is_allowed = grant.pairing.register && selected.is_none();
            return if is_allowed {
                create(broker, grant, &request, options, &site.to_string(), now)
            } else {
                None
            };
        }
        let call = Call { broker, grant, request, asked, site, now };
        match selected {
            None => call.list(),
            Some(selected) => call.deliver(selected.as_str()?),
        }
    }

    /// The keyed hash of one account of a list. A changed entry, phone, caller or request gives another one.
    fn reference(&self, lookup: &str, vault: &Vault, found: &Candidate) -> Option<String> {
        let entry = found.entry;
        let facts = json!([
            self.grant.pairing.device,
            self.broker.writes.revision(),
            entry.uuid(vault).map(|uuid| uuid.to_string()),
            modified(vault, entry).map(|time| time.to_rfc3339()),
            entry.title(vault),
            found.name,
            found.passkey.as_ref().map(|passkey| &passkey.credential_id),
        ]);
        let mut mac = Hmac::<Sha256>::new_from_slice(&*self.grant.key).ok()?;
        mac.update(lookup.as_bytes());
        mac.update(json::spaced_sorted(&json!(self.request)).as_bytes());
        mac.update(json::spaced(&facts).as_bytes());
        Some(format!("{lookup}{}", hex(&mac.finalize().into_bytes())))
    }

    /// The entries that can answer, in the order of the vault.
    fn candidates<'v>(&'v self, vault: &'v Vault) -> impl Iterator<Item = Result<Candidate, ()>> + 'v {
        let groups = &self.grant.groups;
        live_entries(vault)
            .into_iter()
            .filter(move |entry| {
                usable(vault, *entry) && (groups.is_empty() || in_groups(vault, *entry, groups))
            })
            .filter_map(move |entry| self.asked.candidate(vault, entry, &self.site).transpose())
    }

    /// List the accounts. This delivers no secret.
    fn list(&self) -> Option<Reply> {
        let lookup = random::hex(LOOKUP / 2);
        {
            let mut state = self.grant.state.lock();
            prune(&mut state.selections, self.now);
            if state.selections.len() >= MAX_LIVE {
                return None;
            }
            state.selections.insert(lookup.clone(), self.now + SELECTION_LIFETIME);
        }
        let open = self.broker.vault()?;
        let vault = &open.vault;
        let mut choices = Vec::new();
        for found in self.candidates(vault) {
            let found = found.ok()?;
            if found.name.chars().count() > MAX_NAME || choices.len() >= MAX_CHOICES {
                continue;
            }
            let title = truncate(found.entry.title(vault).unwrap_or_default(), MAX_NAME);
            choices.push(json!({"selection": self.reference(&lookup, vault, &found)?,
                                "username": found.name, "title": title}));
        }
        Some(Reply::of(&json!({"ok": true, "choices": choices})))
    }

    /// Deliver the account that the user chose from a list, once.
    fn deliver(&self, selected: &str) -> Option<Reply> {
        let lookup = selected.get(..LOOKUP)?;
        {
            let mut state = self.grant.state.lock();
            prune(&mut state.selections, self.now);
            state.selections.get(lookup)?;
        }
        let open = self.broker.vault()?;
        let vault = &open.vault;
        for found in self.candidates(vault) {
            let found = found.ok()?;
            let reference = self.reference(lookup, vault, &found)?;
            if !bool::from(reference.as_bytes().ct_eq(selected.as_bytes())) {
                continue;
            }
            self.grant.state.lock().selections.remove(lookup);
            let reply = self.answer(vault, &found)?;
            self.log(&EntryRef { open: open.clone(), entry: found.entry });
            return Some(reply);
        }
        None
    }

    fn answer(&self, vault: &Vault, found: &Candidate) -> Option<Reply> {
        match &self.asked {
            Asked::Password => {
                let password = found.entry.password(vault)?;
                Some(Reply::delivery(&[("username", &found.name), ("password", password)]))
            }
            Asked::Totp => {
                let configuration = totp::read_configuration(vault, found.entry).ok()?;
                let code = totp::code_at(&configuration, self.broker.wall_clock.now()).ok()?;
                Some(Reply::delivery(&[("code", &code)]))
            }
            Asked::Get(options) => {
                let origin = self.request.get("origin")?.as_str()?;
                let client_hash = match self.request.get("hash") {
                    None => None,
                    hash => Some(<[u8; 32]>::try_from(binary(hash)?).ok()?),
                };
                let passkey = found.passkey.as_ref()?;
                let credential = passkey.sign_hash(origin, &options.challenge, client_hash).ok()?;
                Some(Reply::of(&json!({"ok": true, "credential": credential})))
            }
            Asked::Create(_) => None,
        }
    }

    /// Add the line of a delivery to the fill log. It names no fill session.
    fn log(&self, entry: &EntryRef) {
        // It counts as a use of the entry for the fill budget: the user approved it on the phone.
        self.broker.fill_approvals.note_use(entry);
        let mut note = Note::default();
        note.mode = Some(self.asked.mode().to_owned());
        note.add_entry(entry.vault(), entry.entry);
        let log = &self.broker.fill_log;
        let session = log.begin(&Object::new());
        let mut target = Object::new();
        target.insert("target_url".to_owned(), json!(self.site.to_string()));
        let answer = json!({"ok": true, "android_delivery": PHONE_ROUTE});
        log.record(PHONE_ROUTE, &target, Some(&answer), &note, session.as_deref());
    }
}

/// Make a passkey and save it. A phone with a limit to groups saves it in the first one, where it can use it.
fn create(
    broker: &Broker,
    grant: &Grant,
    request: &Object,
    options: &CreateOptions,
    site: &str,
    now: f64,
) -> Option<Reply> {
    {
        // A repeat of the same registration must not save another key.
        let mut state = grant.state.lock();
        prune(&mut state.creates, now);
        let key = (options.rp_id.clone(), options.challenge.clone());
        if state.creates.contains_key(&key) || state.creates.len() >= MAX_LIVE {
            return None;
        }
        state.creates.insert(key, now + CREATE_LIFETIME);
    }
    let origin = request.get("origin")?.as_str()?;
    let destination = Destination::New { title: options.rp_id.clone() };
    let phone = Some((site, grant.groups.as_slice()));
    let mut credential = broker.passkey_window.save(broker, options, origin, &destination, phone).ok()?;
    if request.contains_key("hash") {
        // The caller made the client data itself.
        credential["response"]["clientDataJSON"] = json!("");
    }
    Some(Reply::of(&json!({"ok": true, "credential": credential})))
}
