//! What a person does in the extension: the popup's list, its fill, and the passkey requests.
//!
//! Only the popup's own path of a click sends `match` and `release`; the extension refuses them from any other
//! context. The list has metadata only. A release returns the values of one chosen entry, once, and sealed.

use super::channel::Channel;
use super::facts::{Facts, Place, card_route, facts, identity_route, is_pin_id, login_origin};
use super::hub::{ExtensionHub, drop_oldest, unlock_url};
use super::refusals::{ExtensionError, REFUSED, Result, require};
use super::versions::{POPUP_SMS, POPUP_TOTP};
use super::*;
use crate::broker::{Broker, EntryRef, OpenVault};
use crate::cards;
use crate::entries::{self, allowed_origins, is_card, is_identity, is_secret_record, passwordless_method};
use crate::field_rules::{CARD_FIELDS, IDENTITY_FIELDS};
use crate::identities;
use crate::json::{self, Object, SecretObject, Value, has_only, json, refused};
use crate::passkey_window;
use crate::random;
use crate::sms;
use crate::text::is_control;
use crate::totp;
use crate::versions::live_entries;
use akdbx_kdbx::Entry;
use std::sync::Arc;
use zeroize::Zeroizing;

const NOT_PAIRED: &str = "extension not paired; open the pairing page from the extension";
const NOT_SUPPORTED: &str = "extension request refused; page, frame or field not supported";
const MAX_ROLES: usize = 16;
const MAX_VALUE: usize = 4096;
const MAX_LABEL: usize = 1024;

/// What a row of the popup's list stands for.
#[derive(Clone)]
enum Choice {
    Login(EntryRef),
    Totp(EntryRef),
    Card(EntryRef),
    Identity(EntryRef),
    /// A texted code by its number in the inbox.
    Sms(String),
}

impl Choice {
    fn kind(&self) -> &'static str {
        match self {
            Choice::Login(_) => "login",
            Choice::Totp(_) => "totp",
            Choice::Card(_) => "card",
            Choice::Identity(_) => "identity",
            Choice::Sms(_) => "sms",
        }
    }
}

/// One row that the popup got, bound to the document that asked.
pub(super) struct Selection {
    choice: Choice,
    channel: String,
    facts: Facts,
    expires: f64,
}

/// A texted code that a release took from the inbox.
pub(super) struct Restore {
    text: sms::Message,
    channel: String,
    expires: f64,
}

type Values = Vec<(String, Zeroizing<String>)>;

impl ExtensionHub {
    /// Answer a request that the extension sends by itself.
    pub fn popup(&self, broker: &Broker, channel: &Channel, message: &Object) -> Value {
        match self.answer(broker, channel, message) {
            Ok(answer) => answer,
            Err(ExtensionError::Failed) => refused("extension request failed"),
            Err(_) => refused(NOT_SUPPORTED),
        }
    }

    fn answer(&self, broker: &Broker, channel: &Channel, message: &Object) -> Result<Value> {
        let op = message.get("op").unwrap_or(&Value::Null);
        if op == "state" {
            require(has_only(message, &["type", "id", "op"]))?;
            let mut answer = Object::from_iter([("ok".to_owned(), json!(true))]);
            if let Value::Object(state) = self.state_message(broker, channel, None) {
                answer.extend(state);
            }
            return Ok(Value::Object(answer));
        }
        if !self.state.lock().is_paired(channel) {
            return Ok(refused(NOT_PAIRED));
        }
        if broker.locked() {
            let mut answer = refused("vault locked");
            if let Some(url) = unlock_url(broker) {
                answer["unlock_url"] = json!(url);
            }
            return Ok(answer);
        }
        let op = match op {
            Value::Array(_) | Value::Object(_) => return Err(ExtensionError::Failed),
            op => op.as_str().unwrap_or_default(),
        };
        match op {
            // The page's call for a pin that an agent armed.
            "passkey" => broker.answer_with_vault(true, || broker.passkeys.answer(broker, channel, message)),
            // The browser used up such a pin and failed before the broker could answer.
            "passkey-note" => broker.passkeys.note(broker, channel, message),
            "passkey-offer" | "passkey-window-details" | "passkey-window-wait" | "passkey-decide" => {
                passkey_window_request(broker, channel, op, message)
            }
            "match" => broker.answer_with_vault(true, || self.list(broker, channel, message)),
            "release" => broker.answer_with_vault(true, || self.release(broker, channel, message)),
            "restore" => broker.answer_with_vault(true, || self.restore(broker, channel, message)),
            _ => Err(REFUSED),
        }
    }

    // ----- the list -----

    fn list(&self, broker: &Broker, channel: &Channel, message: &Object) -> Result<Value> {
        let kind = message.get("kind").unwrap_or(&Value::Null);
        let mut keys = vec!["type", "id", "op", "tab_id", "document_id", "top_url", "chain", "kind"];
        let mut probe = None;
        if kind == "totp" {
            keys.push("probe_id");
            let id = message.get("probe_id").and_then(Value::as_str).filter(|id| is_pin_id(id));
            probe = Some(id.ok_or(REFUSED)?);
        }
        require(has_only(message, &keys))?;
        let facts = facts(&Place::of(message), false)?;
        let open = broker.vault().ok_or(ExtensionError::Failed)?;
        let rows = match kind {
            Value::Array(_) | Value::Object(_) => return Err(ExtensionError::Failed),
            kind => match kind.as_str().unwrap_or_default() {
                "login" => login_rows(&open, &facts, false)?,
                "totp" => {
                    require(facts.chain.depth() == 1 && channel.supports(POPUP_TOTP))?;
                    let mut rows = login_rows(&open, &facts, true)?;
                    if channel.supports(POPUP_SMS) {
                        rows.extend(text_rows(broker));
                    }
                    rows
                }
                "card" => self.card_rows(broker, &open, &facts)?,
                "identity" => identity_rows(&open, &facts)?,
                _ => return Err(REFUSED),
            },
        };
        let listed = self.issue(channel, &facts, bounded(rows));
        // The list is sealed, so a relay cannot join a shown label to another handle.
        let mut sealed = json!({"tab_id": facts.tab_id, "document_id": facts.document_id,
                                "chain": facts.chain.value, "kind": kind});
        if let Some(probe) = probe {
            sealed["probe_id"] = json!(probe);
        }
        let values = SecretObject::new().value("entries", &Value::Array(listed));
        Ok(json!({"ok": true, "sealed": channel.seal(values, &sealed, "match")}))
    }

    /// Give each row a handle for one use in this document.
    fn issue(&self, channel: &Channel, facts: &Facts, rows: Vec<(Object, Choice)>) -> Vec<Value> {
        let now = self.clock.now();
        let mut state = self.state.lock();
        state.selections.retain(|_, selection| selection.expires > now);
        let mut listed = Vec::with_capacity(rows.len());
        for (mut item, choice) in rows {
            drop_oldest(&mut state.selections, MAX_MATCH_HANDLES);
            let handle = random::hex(32);
            let selection = Selection {
                choice,
                channel: channel.id.clone(),
                facts: facts.clone(),
                expires: now + MATCH_TTL,
            };
            state.selections.insert(handle.clone(), selection);
            item.insert("handle".into(), json!(handle));
            listed.push(Value::Object(item));
        }
        listed
    }

    fn card_rows(
        &self,
        broker: &Broker,
        open: &Arc<OpenVault>,
        facts: &Facts,
    ) -> Result<Vec<(Object, Choice)>> {
        let vault = &open.vault;
        card_route(&facts.chain, &broker.approved_processors())?;
        let now = broker.wall_clock.now();
        let cards = live_entries(vault).into_iter().filter(|entry| is_card(vault, *entry));
        let row = |entry| {
            let card = cards::metadata(vault, entry).ok()?;
            // A card that is over can fill nothing.
            cards::value_for(vault, entry, "cc-number", None, now).ok()?;
            let mut item = Object::new();
            item.insert("title".into(), json!(card.title));
            item.insert("brand".into(), json!(card.brand.name()));
            item.insert("last_four".into(), json!(card.last_four));
            Some((item, Choice::Card(reference(open, entry))))
        };
        Ok(cards.filter_map(row).collect())
    }

    // ----- the values of one row -----

    /// The values of one chosen entry, bound to the document that listed it.
    fn release(&self, broker: &Broker, channel: &Channel, message: &Object) -> Result<Value> {
        let keys =
            ["type", "id", "op", "handle", "tab_id", "document_id", "top_url", "chain", "roles", "formats"];
        require(has_only(message, &keys))?;
        let handle = message["handle"].as_str().unwrap_or_default();
        let selection = self.state.lock().selections.shift_remove(handle);
        let selection = selection.ok_or(REFUSED)?;
        require(selection.expires > self.clock.now() && selection.channel == channel.id)?;
        // After a navigation or in another frame the popup lists again.
        require(facts(&Place::of(message), false)? == selection.facts)?;
        let roles = Roles::parse(&message["roles"], &message["formats"])?;
        let chain = &selection.facts.chain;
        let values = match &selection.choice {
            Choice::Login(entry) => login_values(broker, entry, &selection.facts, &roles)?,
            Choice::Totp(entry) => match totp_value(broker, entry, &selection.facts, &roles)? {
                Some(code) => vec![("totp".to_owned(), code)],
                None => return Ok(refused("TOTP near expiry; open akdbx again after the code changes")),
            },
            Choice::Sms(id) => {
                require(roles.is_code() && chain.depth() == 1 && channel.supports(POPUP_SMS))?;
                match self.take_text(broker, channel, id) {
                    Some(values) => values,
                    None => return Ok(refused("text expired or already used; open akdbx again")),
                }
            }
            Choice::Card(entry) => self.card_values(broker, entry, &selection.facts, &roles)?,
            Choice::Identity(entry) => {
                identity_route(chain)?;
                Self::identity_values(entry, &roles)?
            }
        };
        require(!values.is_empty())?;
        let mut sealed = SecretObject::new();
        for (role, value) in &values {
            require(
                value.chars().count() <= MAX_VALUE && !value.chars().any(|c| is_control(c) && c != '\n'),
            )?;
            sealed = sealed.text(role, value);
        }
        // The extension fills only when these facts equal its own.
        let authorized = json!({
            "tab_id": selection.facts.tab_id, "document_id": selection.facts.document_id, "chain": chain.value,
            "kind": selection.choice.kind(), "roles": message["roles"], "formats": message["formats"],
        });
        let sealed = channel.seal(sealed, &authorized, &format!("release:{handle}"));
        Ok(json!({"ok": true, "sealed": sealed}))
    }

    /// Take a texted code from the inbox. This is its only use, and only the token that goes out sealed with it puts
    /// it back.
    fn take_text(&self, broker: &Broker, channel: &Channel, id: &str) -> Option<Values> {
        let text = broker.sms.take(id).ok()?;
        let token = random::hex(32);
        let values = vec![
            ("code".to_owned(), text.code.clone()),
            ("restore".to_owned(), Zeroizing::new(token.clone())),
        ];
        let now = self.clock.now();
        let restore = Restore { text, channel: channel.id.clone(), expires: now + RESTORE_TTL };
        let mut state = self.state.lock();
        state.restores.retain(|_, restore| restore.expires > now);
        drop_oldest(&mut state.restores, MAX_RESTORES);
        state.restores.insert(token, restore);
        Some(values)
    }

    fn card_values(&self, broker: &Broker, entry: &EntryRef, facts: &Facts, roles: &Roles) -> Result<Values> {
        let vault = entry.vault();
        card_route(&facts.chain, &broker.approved_processors())?;
        let mut values = Values::new();
        for role in &roles.names {
            require(CARD_FIELDS.contains(role))?;
            let now = broker.wall_clock.now();
            match cards::value_for(vault, entry.entry, role, roles.format(role), now) {
                Ok(value) => values.push(((*role).to_owned(), value)),
                // A card can be without its security code.
                Err(_) => require(*role == "cc-csc")?,
            }
        }
        Ok(values)
    }

    /// The details that the identity has. An empty one is left out and never made up.
    fn identity_values(entry: &EntryRef, roles: &Roles) -> Result<Values> {
        require(roles.formats.is_empty())?;
        let mut values = Values::new();
        for role in &roles.names {
            require(IDENTITY_FIELDS.contains(role))?;
            if let Some(value) = identities::value_for(entry.vault(), entry.entry, role) {
                values.push(((*role).to_owned(), value));
            }
        }
        Ok(values)
    }

    /// Give a texted code that never reached its field back to the inbox, once.
    fn restore(&self, broker: &Broker, channel: &Channel, message: &Object) -> Result<Value> {
        require(has_only(message, &["type", "id", "op", "token"]))?;
        let token = message["token"].as_str().ok_or(REFUSED)?;
        let restore = {
            let mut state = self.state.lock();
            // A relay that saw the handle does not know the token, and another browser cannot use it.
            require(state.restores.get(token).is_some_and(|restore| restore.channel == channel.id))?;
            state.restores.shift_remove(token).ok_or(REFUSED)?
        };
        require(restore.expires > self.clock.now())?;
        broker.sms.restore(restore.text);
        broker.wake_sweeper();
        Ok(json!({"ok": true}))
    }
}

/// A page's passkey call without an agent's pin, for the person's window.
fn passkey_window_request(broker: &Broker, channel: &Channel, op: &str, message: &Object) -> Result<Value> {
    let window = &broker.passkey_window;
    require(channel.supports(passkey_window::EXTENSION_VERSION))?;
    let keys: &[&str] = match op {
        "passkey-offer" => &["type", "id", "op", "sealed"],
        "passkey-decide" => &["type", "id", "op", "request_id", "sealed"],
        _ => &["type", "id", "op", "request_id"],
    };
    require(has_only(message, keys))?;
    match op {
        // A page that asks is no activity of the person. A sign-in after the click is.
        "passkey-offer" => broker.session.run(
            false,
            |_| false,
            || window.offer(broker, channel, &message["sealed"]),
            || Ok(broker.locked_answer()),
        ),
        "passkey-window-details" => {
            broker.answer_with_vault(false, || window.details(broker, channel, &message["request_id"]))
        }
        "passkey-window-wait" => window.wait(broker, channel, &message["request_id"]),
        _ => window.decide(broker, channel, &message["request_id"], &message["sealed"]),
    }
}

fn reference(open: &Arc<OpenVault>, entry: Entry) -> EntryRef {
    EntryRef { open: open.clone(), entry }
}

/// The logins of the field's site, or those of them with an authenticator.
fn login_rows(open: &Arc<OpenVault>, facts: &Facts, totp: bool) -> Result<Vec<(Object, Choice)>> {
    let vault = &open.vault;
    let origin = login_origin(&facts.chain)?;
    let mut rows = Vec::new();
    for entry in live_entries(vault) {
        if is_card(vault, entry)
            || is_identity(vault, entry)
            || is_secret_record(vault, entry)
            || !allowed_origins(vault, entry).contains(&origin)
            || totp && !totp::configured(vault, entry)
        {
            continue;
        }
        let title = entry.title(vault).unwrap_or_default();
        let username = entry.username(vault).unwrap_or_default();
        let mut item = Object::new();
        item.insert("title".into(), json!(title));
        item.insert("username".into(), json!(username));
        if passwordless_method(vault, entry).is_some() {
            item.insert("passwordless".into(), json!(true));
        }
        let entry = reference(open, entry);
        rows.push((item, if totp { Choice::Totp(entry) } else { Choice::Login(entry) }));
    }
    Ok(rows)
}

/// The unexpired texts, newest first and without their codes.
///
/// A text names no site that the broker could check. The popup shows its sender and masked preview, and the user
/// picks the one that this site sent.
fn text_rows(broker: &Broker) -> Vec<(Object, Choice)> {
    let received = broker.sms.wait_receipt(&sms::Wait::default(), &|| true).ok();
    let Some(Value::Array(texts)) = received.and_then(|mut received| received.shift_remove("messages"))
    else {
        return Vec::new();
    };
    let row = |mut text: Value| {
        let id = text["id"].as_str()?.to_owned();
        let mut item = Object::from_iter([("kind".to_owned(), json!("sms"))]);
        for key in ["source", "sender", "preview", "code_length", "age_seconds"] {
            item.insert(key.to_owned(), text[key].take());
        }
        Some((item, Choice::Sms(id)))
    };
    texts.into_iter().take(MAX_POPUP_TEXTS).filter_map(row).collect()
}

fn identity_rows(open: &Arc<OpenVault>, facts: &Facts) -> Result<Vec<(Object, Choice)>> {
    let vault = &open.vault;
    identity_route(&facts.chain)?;
    let identities = live_entries(vault)
        .into_iter()
        .filter(|entry| is_identity(vault, *entry) && entry.field(vault, entries::IDENTITY) == Some("v1"));
    let row = |entry: Entry| {
        let title = json!(entry.title(vault).unwrap_or_default());
        (Object::from_iter([("title".to_owned(), title)]), Choice::Identity(reference(open, entry)))
    };
    Ok(identities.map(row).collect())
}

/// The first rows that fit in one message, without a row of a very long label.
fn bounded(rows: Vec<(Object, Choice)>) -> Vec<(Object, Choice)> {
    let mut budget = MATCH_BUDGET;
    let handle = "0".repeat(64);
    let fits = |(item, _): &(Object, Choice)| {
        let mut item = item.clone();
        let short = item.values().all(|value| value.as_str().is_none_or(|text| text.len() <= MAX_LABEL));
        item.insert("handle".into(), json!(handle));
        let size = json::compact(&Value::Object(item)).len() + 1;
        let fits = short && size <= budget;
        if fits {
            budget -= size;
        }
        fits
    };
    rows.into_iter().filter(fits).take(MAX_ENTRIES).collect()
}

/// The fields that the popup asks for, and the format of some of them.
struct Roles<'a> {
    names: Vec<&'a str>,
    formats: &'a Object,
}

impl<'a> Roles<'a> {
    fn parse(roles: &'a Value, formats: &'a Value) -> Result<Self> {
        let roles = roles.as_array().filter(|roles| (1..=MAX_ROLES).contains(&roles.len())).ok_or(REFUSED)?;
        if roles.iter().any(|role| role.is_array() || role.is_object()) {
            return Err(ExtensionError::Failed);
        }
        let mut names = Vec::with_capacity(roles.len());
        for role in roles {
            let role = role.as_str().ok_or(REFUSED)?;
            require(!names.contains(&role))?;
            names.push(role);
        }
        let formats = formats.as_object().ok_or(REFUSED)?;
        require(formats.iter().all(|(role, format)| names.contains(&role.as_str()) && format.is_string()))?;
        Ok(Roles { names, formats })
    }

    fn format(&self, role: &str) -> Option<&'a str> {
        self.formats.get(role)?.as_str()
    }

    fn is_code(&self) -> bool {
        self.names == ["totp"] && self.formats.is_empty()
    }
}

fn login_values(broker: &Broker, entry: &EntryRef, facts: &Facts, roles: &Roles) -> Result<Values> {
    let (vault, entry) = (entry.vault(), entry.entry);
    require(
        roles.names.iter().all(|role| ["username", "password"].contains(role)) && roles.formats.is_empty(),
    )?;
    require(allowed_origins(vault, entry).contains(&login_origin(&facts.chain)?))?;
    let password = roles.names.contains(&"password");
    require(!password || passwordless_method(vault, entry).is_none() && !is_secret_record(vault, entry))?;
    let mut values = Values::new();
    for role in &roles.names {
        let value = if *role == "username" { entry.username(vault) } else { entry.password(vault) };
        let value = value.unwrap_or_default();
        broker.check_credential_text(&[value]).map_err(|_| ExtensionError::Failed)?;
        if !value.is_empty() {
            values.push(((*role).to_owned(), Zeroizing::new(value.to_owned())));
        }
    }
    Ok(values)
}

/// The present code, or `None` when it ends too soon to be of use.
fn totp_value(
    broker: &Broker,
    entry: &EntryRef,
    facts: &Facts,
    roles: &Roles,
) -> Result<Option<Zeroizing<String>>> {
    let (vault, entry) = (entry.vault(), entry.entry);
    require(roles.is_code() && facts.chain.depth() == 1)?;
    require(allowed_origins(vault, entry).contains(&login_origin(&facts.chain)?))?;
    let failed = |_| ExtensionError::Failed;
    let configuration = totp::read_configuration(vault, entry).map_err(failed)?;
    let (now, period) = (broker.wall_clock.now(), f64::from(configuration.period));
    if period - now.rem_euclid(period) < f64::from(totp::MIN_VALIDITY) {
        return Ok(None);
    }
    totp::code_at(&configuration, now).map(Some).map_err(failed)
}
