//! The extension route with a scripted extension. It answers the calls of the broker from a synthetic model of the
//! browser's tabs, and it opens and checks every sealed message with keys that it derives by itself.

mod captures;
mod elements;
mod pairing;
mod passwords;
mod popup;

use super::hub::State;
use super::*;
use crate::browser_slots::PinError;
use crate::card_processor::CheckoutKind;
use crate::cards;
use crate::entries::{CARD, IDENTITY};
use crate::field_targets::{FieldPin, FieldTargets, Fill, PinContext};
use crate::identities::property_key;
use crate::json::{Object, Value, json};
use crate::processor_list;
use crate::protocol::ProtocolError;
use crate::quick_unlock::{b64u, unb64u};
use crate::random;
use crate::relay::new_key;
use crate::target_error::{TargetError, failure};
use crate::testing::Bench;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use akdbx_kdbx::{NewEntry, Vault};
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use parking_lot::{Mutex, MutexGuard};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

const PASSWORD: &str = "Synthetic-only password 42!";
const USERNAME: &str = "synthetic.user@example.test";
const CARD_VALUES: [&str; 5] = ["Synthetic Holder", "4111111111111111", "09", "2099", "123"];
const NUMBER: &str = CARD_VALUES[1];
const TOP: &str = "https://shop.example.com/checkout";
const LOGIN: &str = "https://www.example.com/login";
const SECRET_SITE: &str = "https://dashboard.example.com/keys";

/// The keys of an extension: its own derivation, with the version that it reports.
pub(crate) struct ExtensionKeys {
    private: SecretKey,
    public: [u8; seal::POINT],
}

impl ExtensionKeys {
    pub(crate) fn new() -> Self {
        let private = new_key();
        let public = private.public_key().to_sec1_point(false).as_bytes().try_into().unwrap();
        ExtensionKeys { private, public }
    }

    fn cipher(&self, purpose: &str, version: Option<&str>, broker: &[u8]) -> Aes256Gcm {
        let peer = PublicKey::from_sec1_bytes(broker).unwrap();
        let shared = p256::ecdh::diffie_hellman(self.private.to_nonzero_scalar(), peer.as_affine());
        let bound = version.map_or(String::new(), |version| format!("/{version}"));
        let info = [purpose.as_bytes(), bound.as_bytes(), &self.public, broker].concat();
        let mut key = [0; 32];
        Hkdf::<Sha256>::new(Some(&[0; 32]), shared.raw_secret_bytes()).expand(&info, &mut key).unwrap();
        Aes256Gcm::new_from_slice(&key).unwrap()
    }

    pub(crate) fn open(
        &self,
        version: Option<&str>,
        broker: &[u8],
        sealed: &Value,
        context: &str,
    ) -> Option<Value> {
        let part = |key: &str| unb64u(sealed[key].as_str().unwrap(), 1 << 20).unwrap();
        let nonce: [u8; 12] = part("iv").try_into().unwrap();
        let payload = Payload { msg: &part("data"), aad: context.as_bytes() };
        let cipher = self.cipher("akdbx-extension-v1", version, broker);
        Some(serde_json::from_slice(&cipher.decrypt(&Nonce::from(nonce), payload).ok()?).unwrap())
    }

    pub(crate) fn seal(&self, version: Option<&str>, broker: &[u8], payload: &Value, context: &str) -> Value {
        let nonce: [u8; 12] = random::bytes();
        let text = payload.to_string();
        let payload = Payload { msg: text.as_bytes(), aad: context.as_bytes() };
        let cipher = self.cipher("akdbx-extension-capture-v1", version, broker);
        json!({"iv": b64u(&nonce), "data": b64u(&cipher.encrypt(&Nonce::from(nonce), payload).unwrap())})
    }
}

#[derive(Clone)]
pub(crate) struct Document {
    id: String,
    url: String,
    parent: Option<String>,
}

pub(crate) fn page(id: &str, url: &str) -> Document {
    Document { id: id.to_owned(), url: url.to_owned(), parent: None }
}

pub(crate) fn frame(id: &str, url: &str, parent: &str) -> Document {
    Document { parent: Some(parent.to_owned()), ..page(id, url) }
}

type Reply = Box<dyn Fn(&str, &Object) -> Option<Value> + Send>;

/// What the browser has and what it does.
#[derive(Default)]
pub(crate) struct Model {
    /// The first document of a tab is its top one.
    pub(crate) tabs: BTreeMap<i64, Vec<Document>>,
    pub(crate) pins: BTreeMap<String, Value>,
    made: usize,
    pub(crate) filled: Vec<Value>,
    pub(crate) calls: Vec<String>,
    /// The state that a fill reports; `filled` without one.
    fill_state: Option<&'static str>,
    /// What the element of a read pin shows.
    secret: Option<String>,
    pin_reason: Option<Value>,
    explain: Option<Value>,
    /// The source origin of the element that owns a card frame.
    owner_origin: Option<Value>,
    /// Answers in place of the model.
    pub(crate) reply: Option<Reply>,
    /// The chain of a frame with the digest of its address.
    chain: Option<Value>,
}

impl Model {
    fn chain(&self, payload: &Object) -> Value {
        if let Some(chain) = &self.chain {
            return chain.clone();
        }
        let documents = payload["tab_id"].as_i64().and_then(|tab| self.tabs.get(&tab));
        let find = |id: &str| documents?.iter().find(|document| document.id == id);
        let mut chain = Vec::new();
        let mut next = payload["document_id"].as_str().and_then(find);
        while let Some(document) = next {
            chain.insert(0, json!({"document_id": document.id, "url": document.url}));
            next = document.parent.as_deref().and_then(find);
        }
        if chain.is_empty() { Value::Null } else { Value::Array(chain) }
    }

    /// The tabs that show the address of a frame list.
    fn shown(&self, payload: &Object) -> Vec<(&i64, &Vec<Document>)> {
        let wanted = |tab: &i64| payload["tab_id"].is_null() || payload["tab_id"] == *tab;
        let tabs = self.tabs.iter();
        tabs.filter(|(tab, documents)| wanted(tab) && payload["top_url"] == *documents[0].url).collect()
    }

    fn frames(&self, payload: &Object) -> Value {
        let frame = |document: &Document| {
            json!({"document_id": document.id, "parent_document_id": document.parent, "url": document.url,
                   "visible_fields": {"password": 1, "text": 1}})
        };
        let tabs: Vec<Value> = self
            .shown(payload)
            .into_iter()
            .map(|(tab, documents)| {
                json!({"tab_id": tab, "frames": documents.iter().map(frame).collect::<Vec<_>>()})
            })
            .collect();
        json!({"ok": true, "tabs": tabs})
    }

    fn pin(&mut self, payload: &Object) -> Value {
        if let Some(reason) = &self.pin_reason {
            return json!({"ok": false, "reason": reason});
        }
        let chain = self.chain(payload);
        if chain[0]["url"] != payload["top_url"] || payload["spec"]["selector"] == "#missing" {
            return json!({"ok": false});
        }
        self.made += 1;
        let id = format!("{:032x}", self.made);
        self.pins.insert(id.clone(), json!({"kind": payload["kind"], "spec": payload["spec"]}));
        let mut answer = json!({"ok": true, "pin_id": id, "chain": chain});
        if let Some(owner) = &self.owner_origin {
            answer["owner_origin"] = owner.clone();
        }
        answer
    }
}

/// An extension behind the connection of a native host.
pub(crate) struct Fake {
    model: Mutex<Model>,
    pub(crate) keys: ExtensionKeys,
    channel: OnceLock<Weak<Channel>>,
}

impl Fake {
    /// Fill or read a pinned element, after a check that the broker sealed exactly the facts of this pin.
    fn act(&self, op: &str, payload: &Object, channel: &Channel) -> Value {
        let mut model = self.model.lock();
        let id = payload["pin_id"].as_str().unwrap();
        let same = model.chain(payload) == payload["chain"];
        let Some(pin) = model.pins.remove(id).filter(|_| same) else { return json!({"state": "refused"}) };
        let version = channel.version.as_deref().filter(|_| channel.supports_capture());
        let broker = channel.broker_public_key();
        let sealed = self.keys.open(version, broker, &payload["sealed"], &format!("{op}:{id}")).unwrap();
        let facts = &sealed["facts"];
        assert_eq!(
            *facts,
            json!({"tab_id": payload["tab_id"], "document_id": payload["document_id"], "chain": payload["chain"],
                   "kind": pin["kind"], "pin_id": id, "spec": pin["spec"], "max_age_ms": payload["max_age_ms"]})
        );
        if op == "fill" {
            let state = model.fill_state.unwrap_or("filled");
            if state == "filled" {
                model.filled.push(sealed["values"].clone());
            }
            return json!({"state": state});
        }
        assert_eq!(sealed["values"], json!({}));
        let Some(secret) = &model.secret else { return json!({"state": "refused"}) };
        let bound = json!({"tab_id": facts["tab_id"], "document_id": facts["document_id"],
                           "chain": facts["chain"], "pin_id": id});
        let value = json!({"value": secret, "facts": bound});
        json!({"state": "read", "sealed": self.keys.seal(version, broker, &value, &format!("capture:{id}"))})
    }

    fn answer(&self, op: &str, payload: &Object, channel: &Channel) -> Value {
        {
            let mut model = self.model.lock();
            model.calls.push(op.to_owned());
            if let Some(answer) = model.reply.as_ref().and_then(|reply| reply(op, payload)) {
                return answer;
            }
        }
        match op {
            "frames" => self.model.lock().frames(payload),
            "pin" => self.model.lock().pin(payload),
            "fill" | "read" => self.act(op, payload, channel),
            "check-totp" => json!({"ok": true}),
            "explain" => {
                let model = self.model.lock();
                let mut answer = model.explain.clone().unwrap_or(json!({"ok": false}));
                if answer["ok"] == true && answer.get("chain").is_none() {
                    answer["chain"] = model.chain(payload);
                }
                answer
            }
            "release" => {
                self.model.lock().pins.remove(payload["pin_id"].as_str().unwrap());
                json!({"ok": true})
            }
            _ => json!({"ok": false}),
        }
    }
}

struct Link(Arc<Fake>);

impl HostConnection for Link {
    fn send(&self, message: &Value, _timeout: Duration) -> Result<(), ProtocolError> {
        // No message has a value outside of a sealed text.
        let text = message.to_string();
        assert!(![PASSWORD, NUMBER].iter().any(|secret| text.contains(secret)));
        let channel = self.0.channel.get().and_then(Weak::upgrade).unwrap();
        if message["type"] == "call" {
            let mut payload = message.as_object().unwrap().clone();
            let id = payload.shift_remove("id").unwrap();
            let answer = self.0.answer(message["op"].as_str().unwrap(), &payload, &channel);
            channel.resolve(json!({"id": id, "result": answer}).as_object().unwrap().clone());
        }
        Ok(())
    }

    fn wait_readable(&self, _timeout: Duration) -> bool {
        false
    }

    fn receive(&self, _timeout: Duration) -> Result<Object, ProtocolError> {
        Err(ProtocolError::Refused("no message"))
    }

    fn close(&self) {}
}

/// A browser whose extension is attached.
pub(crate) struct Browser {
    pub(crate) fake: Arc<Fake>,
    pub(crate) channel: Arc<Channel>,
}

impl Browser {
    pub(crate) fn model(&self) -> MutexGuard<'_, Model> {
        self.fake.model.lock()
    }

    pub(crate) fn page(&self, tab: i64) -> String {
        format!("{}.{tab}", self.channel.id)
    }

    pub(crate) fn open(&self, sealed: &Value, context: &str) -> Option<Value> {
        let version = self.channel.version.as_deref().filter(|_| self.channel.supports_capture());
        self.fake.keys.open(version, self.channel.broker_public_key(), sealed, context)
    }

    pub(crate) fn called(&self, op: &str) -> usize {
        self.model().calls.iter().filter(|call| *call == op).count()
    }

    /// Whether the broker or the browser holds a pin.
    pub(crate) fn holds(&self, lab: &Lab) -> bool {
        !lab.state().pins.is_empty() || !self.model().pins.is_empty()
    }
}

impl Browser {
    /// Seal a value for the broker as the extension does.
    pub(crate) fn seal(&self, payload: &Value, context: &str) -> Value {
        self.fake.keys.seal(
            self.channel.version.as_deref(),
            self.channel.broker_public_key(),
            payload,
            context,
        )
    }
}

/// How an extension attaches.
pub(crate) struct As<'a> {
    pub(crate) browser: &'static str,
    pub(crate) version: Option<&'a str>,
    pub(crate) stale: bool,
    pub(crate) paired: bool,
}

impl Default for As<'_> {
    fn default() -> Self {
        As { browser: "helium", version: Some(built_version()), stale: false, paired: true }
    }
}

pub(crate) struct Lab {
    pub(crate) bench: Bench,
}

impl Lab {
    /// A broker with one login for `LOGIN`.
    pub(crate) fn new() -> Lab {
        let lab = Lab::empty();
        lab.add(|vault| login(vault, "Login", USERNAME, PASSWORD, LOGIN));
        lab
    }

    pub(crate) fn empty() -> Lab {
        let lab = Lab { bench: Bench::new() };
        let hub = &lab.bench.broker.extension;
        let routes =
            |kind| Arc::new(Routes(Arc::new(RoutedTargets::new(NoBrowser(kind), hub.clone(), None, None))));
        lab.bench.broker.cards.targets.set(routes(CheckoutKind::Card));
        lab.bench.broker.identities.targets.set(routes(CheckoutKind::Identity));
        lab
    }

    fn cards() -> Lab {
        let lab = Lab::empty();
        lab.add(card);
        lab
    }

    pub(crate) fn add(&self, change: impl FnOnce(&mut Vault)) {
        self.bench.change_open(change);
    }

    fn hub(&self) -> &Arc<ExtensionHub> {
        &self.bench.broker.extension
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.hub().state.lock()
    }

    pub(crate) fn attach(&self, tabs: &[(i64, Vec<Document>)]) -> Browser {
        self.attach_as(As::default(), tabs)
    }

    pub(crate) fn attach_as(&self, how: As<'_>, tabs: &[(i64, Vec<Document>)]) -> Browser {
        let model = Model { tabs: tabs.iter().cloned().collect(), ..Model::default() };
        let keys = ExtensionKeys::new();
        let fake = Arc::new(Fake { model: Mutex::new(model), keys, channel: OnceLock::new() });
        let public = fake.keys.private.public_key();
        let link = Box::new(Link(fake.clone()));
        let channel = Channel::new(link, how.browser, (&public, fake.keys.public), how.version, how.stale);
        let channel = Arc::new(channel);
        fake.channel.set(Arc::downgrade(&channel)).unwrap();
        let mut state = self.state();
        state.channels.insert(channel.id.clone(), channel.clone());
        if how.paired {
            state.approved.push(channel.digest);
        }
        drop(state);
        Browser { fake, channel }
    }

    pub(crate) fn ask(&self, request: Value, more: Value) -> Value {
        self.bench.ask(with(request, more))
    }

    pub(crate) fn handle(&self, action: &str, query: &str) -> Value {
        let mut request = json!({"action": action, "query": query});
        match action {
            "search-cards" => request["card_protocol"] = json!(1),
            "search-identities" => request["identity_protocol"] = json!(1),
            _ => {}
        }
        let found = self.bench.ask(request);
        found["entries"][0]["handle"].clone()
    }

    pub(crate) fn pin_password(
        &self,
        browser: &Browser,
        tab: i64,
        document: &str,
        top: &str,
        more: Value,
    ) -> Value {
        self.ask(
            json!({"action": "pin-password-target", "password_protocol": 1, "page_id": browser.page(tab),
                   "frame_id": document, "top_url": top, "selector": "#password", "mode": "password",
                   "route": "extension"}),
            more,
        )
    }

    /// Fill the login into a pin.
    fn fill(&self, mode: &str, pin: &Value) -> Value {
        let handle = self.handle("search", "Login");
        self.bench.ask(json!({"action": "fill", "handle": handle, "mode": mode, "target": pin["target"],
                              "target_protocol": 1}))
    }

    pub(crate) fn popup(&self, browser: &Browser, op: &str, more: Value) -> Value {
        let message = with(json!({"type": "request", "id": "p1", "op": op}), more);
        self.hub().popup(&self.bench.broker, &browser.channel, message.as_object().unwrap())
    }
}

/// The debugging route of a broker without a browser.
struct NoBrowser(CheckoutKind);

enum NoPin {}

impl FieldPin for NoPin {
    fn field(&self) -> &str {
        match *self {}
    }
}

impl FieldTargets for NoBrowser {
    type Pin = NoPin;

    fn kind(&self) -> CheckoutKind {
        self.0
    }

    fn capabilities(&self) -> Object {
        Object::new()
    }

    fn pin(&self, _request: &Object, _context: PinContext<'_>) -> Result<Value, PinError> {
        Err(TargetError::Unavailable.into())
    }

    fn take(&self, _token: &str) -> Result<NoPin, TargetError> {
        Err(TargetError::Unavailable)
    }

    fn fill(&self, pin: NoPin, _fill: &Fill<'_>) -> Value {
        match pin {}
    }

    fn prune(&self) {}

    fn clear(&self) {}

    fn close(&self) {}
}

/// Put more keys into an object. A null takes a key away.
pub(crate) fn with(mut object: Value, more: Value) -> Value {
    let Value::Object(more) = more else { panic!("an object") };
    for (key, value) in more {
        if value.is_null() {
            object.as_object_mut().unwrap().shift_remove(&key);
        } else {
            object[key] = value;
        }
    }
    object
}

pub(crate) fn login(vault: &mut Vault, title: &str, username: &str, password: &str, url: &str) {
    let root = vault.root_group().unwrap();
    vault.add_entry(root, NewEntry { title, username, password, url: Some(url), ..NewEntry::default() });
}

fn card(vault: &mut Vault) {
    let root = vault.root_group().unwrap();
    let entry = vault.add_entry(root, NewEntry { title: "Card", ..NewEntry::default() });
    entry.set_field(vault, CARD, "v1", None);
    for (key, value) in cards::FIELDS.iter().zip(CARD_VALUES) {
        entry.set_field(vault, key, value, Some(true));
    }
}

fn identity(vault: &mut Vault, title: &str, values: &[(&str, &str)]) {
    let root = vault.root_group().unwrap();
    let entry = vault.add_entry(root, NewEntry { title, ..NewEntry::default() });
    entry.set_field(vault, IDENTITY, "v1", None);
    for (field, value) in values {
        entry.set_field(vault, &property_key(field), value, Some(true));
    }
}

/// Put a processor on the user's own list in the vault.
fn approve(lab: &Lab, origin: &str) {
    lab.add(|vault| {
        processor_list::append_origin(vault, origin, "shop.example.com", "2026-01-01T00:00:00Z").unwrap();
    });
}

fn withdraw(lab: &Lab) {
    lab.add(|vault| {
        let entry = processor_list::list_entry(vault).unwrap();
        entry.set_field(vault, "Notes", "", None);
    });
    assert!(lab.bench.broker.approved_processors().is_empty());
}

/// The version before the fourth part, with another build.
pub(crate) fn other_build() -> String {
    format!("{}.65535", *EXTENSION_VERSION)
}

/// The answer of a pin, which has a new token.
fn pinned(answer: &Value) -> Value {
    assert_eq!(answer["target"].as_str().map(str::len), Some(64), "{answer}");
    json!({"ok": true, "target": answer["target"], "expires_in": 30, "target_delivery": DELIVERY})
}

fn stripe(kind: &str) -> String {
    format!("https://js.stripe.com/v3/elements-inner-{kind}-{}.html", "a".repeat(32))
}
