//! The attached connections and what they authorized.

use super::channel::Channel;
use super::pins::ExtensionPin;
use super::popup::{Restore, Selection};
use super::refusals::{REFUSED, Result, require};
use super::versions::{self, built_version, valid_extension_version};
use super::*;
use crate::broker::Broker;
use crate::broker_identity::Identity;
use crate::clock::Clock;
use crate::json::{Object, Value, has_only, json, refused};
use crate::quick_unlock::b64u;
use crate::threads;
use indexmap::IndexMap;
use parking_lot::Mutex;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

/// The first part of the hub's status, which is the same for as long as the program runs.
static LASTING_PARTS: LazyLock<Object> = LazyLock::new(|| {
    let version = |version| json!(versions::text(version));
    let parts = [
        ("extension_protocol", json!(PROTOCOL)),
        ("extension_delivery", json!(DELIVERY)),
        ("extension_id", json!(EXTENSION_ID)),
        ("extension_totp_protocol", json!(1)),
        ("extension_totp_min_version", version(versions::TOTP)),
        ("extension_popup_totp_protocol", json!(1)),
        ("extension_popup_totp_min_version", version(versions::POPUP_TOTP)),
        ("extension_popup_sms_protocol", json!(1)),
        ("extension_popup_sms_min_version", version(versions::POPUP_SMS)),
        ("extension_code_protocol", json!(1)),
        ("extension_code_min_version", version(versions::CODE)),
        ("extension_qr_capture_min_version", version(versions::QR)),
        ("extension_qr_capture_firefox_min_version", version(versions::FIREFOX_QR)),
        ("extension_read_focus_min_version", version(versions::READ_FOCUS)),
        ("extension_totp_alternation_min_version", version(versions::TOTP_ALTERNATION)),
        ("extension_totp_split_min_version", version(versions::TOTP_SPLIT)),
        ("extension_focus_refusal_min_version", version(versions::FOCUS_REFUSAL)),
        ("extension_capture_protocol", json!(CAPTURE_PROTOCOL)),
        ("extension_capture_delivery", json!(CAPTURE_DELIVERY)),
        ("fill_routes", json!(FillRoute::ALL.map(FillRoute::name))),
    ];
    parts.map(|(name, value)| (name.to_owned(), value)).into_iter().collect()
});

/// The hash of an extension's public key.
pub type Digest = [u8; 32];

pub(super) struct Pending {
    pub digest: Digest,
    pub expires: f64,
}

/// The hub's tables, each in the order of its additions, so that the oldest go first at a limit.
#[derive(Default)]
pub(super) struct State {
    pub channels: IndexMap<String, Arc<Channel>>,
    pub approved: Vec<Digest>,
    /// The approval pages by their token.
    pub pairings: IndexMap<String, Pending>,
    pub pins: IndexMap<String, ExtensionPin>,
    pub selections: IndexMap<String, Selection>,
    /// The texts of finished releases by their sealed token.
    pub restores: IndexMap<String, Restore>,
    pub closed: bool,
    /// The broker's signed origin statement, when it has a public address.
    identity: Option<Arc<Identity>>,
}

impl State {
    pub fn is_paired(&self, channel: &Channel) -> bool {
        self.approved.contains(&channel.digest)
    }

    /// The connections that can get a value.
    pub fn paired_channels(&self) -> impl Iterator<Item = &Arc<Channel>> {
        self.channels.values().filter(|channel| self.is_paired(channel) && !channel.is_closed())
    }
}

/// Make room for one more item in a table of `limit`.
pub(super) fn drop_oldest<T>(table: &mut IndexMap<String, T>, limit: usize) {
    while table.len() >= limit {
        table.shift_remove_index(0);
    }
}

/// Connections, pairings, pins and popup selections of the extension route.
pub struct ExtensionHub {
    pub default_route: FillRoute,
    pub(super) clock: Clock,
    pub(super) state: Mutex<State>,
    /// Orders an approval or a paired connection against a subscription to pairings, so neither misses the other.
    pub(super) paired: Mutex<()>,
}

impl ExtensionHub {
    pub fn new(clock: Clock, default_route: FillRoute) -> Self {
        ExtensionHub { default_route, clock, state: Mutex::default(), paired: Mutex::new(()) }
    }

    /// Use a new signed origin statement, and send it to every attached extension.
    pub fn set_identity(&self, broker: &Broker, identity: Option<Arc<Identity>>) {
        self.state.lock().identity = identity;
        self.refresh(broker);
    }

    /// The identity that signed the origin of the private pages.
    pub fn identity(&self) -> Option<Arc<Identity>> {
        self.state.lock().identity.clone()
    }

    // ----- capabilities and state -----

    /// The fields of the broker's status.
    pub fn capabilities(&self, broker: &Broker) -> Value {
        let (channels, identity) = {
            let state = self.state.lock();
            let channels: Vec<_> =
                state.channels.values().map(|channel| (channel.clone(), state.is_paired(channel))).collect();
            (channels, state.identity.clone())
        };
        let browsers: Vec<Value> = channels
            .iter()
            .map(|(channel, paired)| {
                json!({"browser": channel.browser, "paired": paired, "version": channel.version,
                       "version_status": channel.status().name()})
            })
            .collect();
        let mut state = LASTING_PARTS.clone();
        let more = [
            ("default_fill_route", json!(self.default_route.name())),
            ("extension_host_browsers", json!(BROWSERS)),
            ("extension_connected", json!(!channels.is_empty())),
            ("extension_paired", json!(channels.iter().any(|(_, paired)| *paired))),
            ("extension_version_expected", json!(built_version())),
            ("extension_browsers", json!(browsers)),
        ];
        state.extend(more.map(|(name, value)| (name.to_owned(), value)));
        let mut pairing = Vec::new();
        for (channel, _) in channels.iter().filter(|(_, paired)| !paired) {
            let info = self.pairing_info(broker, &channel.digest);
            if info.url.is_some() {
                pairing.push(info.json(Some(channel.browser)));
            }
        }
        if !pairing.is_empty() {
            state.insert("extension_pairing".into(), Value::Array(pairing));
        }
        if let Some(identity) = identity {
            state.insert("extension_trust".into(), identity.summary());
        }
        Value::Object(state)
    }

    /// What the extension knows about this broker.
    pub(super) fn state_message(&self, broker: &Broker, channel: &Channel, kind: Option<&str>) -> Value {
        let (paired, identity) = {
            let state = self.state.lock();
            (state.is_paired(channel), state.identity.clone())
        };
        let locked = broker.locked();
        let mut message = Object::new();
        if let Some(kind) = kind {
            message.insert("type".into(), json!(kind));
        }
        let facts = json!({"channel": channel.id, "paired": paired, "locked": locked, "protocol": PROTOCOL,
                           "broker_public_key": b64u(channel.broker_public_key())});
        if let Value::Object(facts) = facts {
            message.extend(facts);
        }
        if let Some(identity) = identity {
            // The broker's identity key signs this, so a host that relays it cannot change it.
            message.insert("identity".into(), identity.message());
            // The extension seals captured secrets only to a broker key that this signs.
            let signature = identity.sign_channel(channel.broker_public_key(), &channel.public_key);
            message.insert("channel_signature".into(), json!(signature));
        }
        if !paired {
            message.insert("pairing".into(), self.pairing_info(broker, &channel.digest).json(None));
        }
        if let Some(url) = unlock_url(broker).filter(|_| locked) {
            message.insert("unlock_url".into(), json!(url));
        }
        Value::Object(message)
    }

    /// Send the new state after an unlock, a lock or an approval.
    pub fn refresh(&self, broker: &Broker) {
        let channels: Vec<_> = self.state.lock().channels.values().cloned().collect();
        for channel in channels {
            let _ = channel.send(&self.state_message(broker, &channel, Some("state")));
        }
    }

    // ----- the end of what a person or an agent chose -----

    /// The entries of an earlier revision of the vault cannot be filled any more.
    pub fn clear_selections(&self) {
        let selections = std::mem::take(&mut self.state.lock().selections);
        drop(selections);
    }

    /// End every pin, selection and pairing link, as a lock does.
    pub fn clear_targets(&self) {
        let (pins, selections, restores) = {
            let mut state = self.state.lock();
            state.pairings.clear();
            let pins = std::mem::take(&mut state.pins);
            (pins, std::mem::take(&mut state.selections), std::mem::take(&mut state.restores))
        };
        // The end of a pin sends a message, so it happens without the lock.
        drop((pins, selections, restores));
    }

    // ----- attached connections -----

    /// Serve one connection of a native host until it closes.
    pub fn attach(
        self: &Arc<Self>,
        broker: &Arc<Broker>,
        connection: Box<dyn HostConnection>,
        request: &Object,
    ) {
        const TIME: Duration = Duration::from_secs(5);
        let refusal = json!({"type": "error", "error": "extension attach refused"});
        let Ok(request) = AttachRequest::parse(request) else {
            let _ = connection.send(&refusal, TIME);
            return;
        };
        {
            let state = self.state.lock();
            if state.closed || state.channels.len() >= MAX_CHANNELS {
                drop(state);
                let _ = connection.send(&refusal, TIME);
                return;
            }
        }
        let (key, raw) = &request.public_key;
        let channel =
            Arc::new(Channel::new(connection, request.browser, (key, *raw), request.version, request.stale));
        let added = {
            let mut state = self.state.lock();
            let room = !state.closed && state.channels.len() < MAX_CHANNELS;
            if room {
                state.channels.insert(channel.id.clone(), channel.clone());
            }
            room
        };
        if added {
            // A failure of one connection must not leave it in the table.
            let _ = catch_unwind(AssertUnwindSafe(|| self.serve(broker, &channel)));
        } else {
            let _ = channel.send(&refusal);
        }
        self.detach(&channel);
    }

    fn detach(&self, channel: &Arc<Channel>) {
        let pins: Vec<_> = {
            let mut state = self.state.lock();
            state.channels.shift_remove(&channel.id);
            let ended = |_: &String, pin: &mut ExtensionPin| Arc::ptr_eq(pin.channel(), channel);
            state.pins.extract_if(.., ended).collect()
        };
        channel.close();
        drop(pins);
    }

    fn serve(self: &Arc<Self>, broker: &Arc<Broker>, channel: &Arc<Channel>) {
        if channel.send(&self.state_message(broker, channel, Some("attached"))).is_err() {
            return;
        }
        // An approved key that attaches (again) can be used now: wake the waits for it.
        self.announce(broker, &[channel.digest]);
        while !channel.is_closed() {
            if !channel.wait_readable(Duration::from_secs(1)) {
                if self.state.lock().closed {
                    return;
                }
                continue;
            }
            let Ok(message) = channel.receive() else { return };
            match message.get("type").and_then(Value::as_str) {
                Some("reply") => channel.resolve(message),
                Some("request") => self.spawn_request(broker, channel, message),
                _ => return,
            }
        }
    }

    /// End all connections and take no new ones.
    pub fn close(&self) {
        let channels: Vec<_> = {
            let mut state = self.state.lock();
            state.closed = true;
            state.channels.values().cloned().collect()
        };
        for channel in channels {
            channel.close();
        }
    }

    fn spawn_request(self: &Arc<Self>, broker: &Arc<Broker>, channel: &Arc<Channel>, message: Object) {
        let waits = message.get("op").is_some_and(|op| op == "passkey-window-wait");
        let slots = if waits { &channel.passkey_waits } else { &channel.requests };
        let id = message.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
        let Some(slot) = slots.take() else {
            respond(channel, &id, refused("extension request refused; busy"));
            return;
        };
        let (hub, broker, channel) = (self.clone(), broker.clone(), channel.clone());
        let work = move || {
            let _slot = slot;
            let answer = catch_unwind(AssertUnwindSafe(|| hub.popup(&broker, &channel, &message)));
            respond(&channel, &id, answer.unwrap_or_else(|_| refused("extension request failed")));
        };
        // A thread that cannot start frees its place, and the extension's own time limit ends the request.
        let _ = threads::start(work);
    }
}

/// The link that unlocks the vault. A blocked one is never offered: the agent replaces it after it asked the user.
pub(super) fn unlock_url(broker: &Broker) -> Option<String> {
    broker.unlock_url().filter(|url| !url.is_empty() && !broker.unlock_blocked())
}

fn respond(channel: &Channel, id: &str, result: Value) {
    if (1..=64).contains(&id.chars().count()) {
        let _ = channel.send(&json!({"type": "response", "id": id, "result": result}));
    }
}

struct AttachRequest<'a> {
    browser: &'static str,
    public_key: (p256::PublicKey, [u8; seal::POINT]),
    /// An extension of an early build reports no version.
    version: Option<&'a str>,
    stale: bool,
}

impl<'a> AttachRequest<'a> {
    fn parse(request: &'a Object) -> Result<Self> {
        let mut keys = vec!["action", "extension_protocol", "extension_id", "browser", "public_key"];
        for key in ["extension_version", "extension_stale"] {
            if request.contains_key(key) {
                keys.push(key);
            }
        }
        let stale = request.get("extension_stale");
        require(
            has_only(request, &keys)
                && stale.is_none_or(|stale| *stale == true)
                && request["extension_protocol"].as_i64() == Some(PROTOCOL)
                && request["extension_id"] == EXTENSION_ID,
        )?;
        let browser = BROWSERS.into_iter().find(|name| request["browser"] == *name).ok_or(REFUSED)?;
        let public_key = request["public_key"].as_str().and_then(seal::public_key).ok_or(REFUSED)?;
        let version = match request.get("extension_version") {
            None => None,
            Some(version) => {
                Some(version.as_str().filter(|version| valid_extension_version(version)).ok_or(REFUSED)?)
            }
        };
        Ok(AttachRequest { browser, public_key, version, stale: stale.is_some() })
    }
}
