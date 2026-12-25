//! The pairing of an extension's key, which the user approves on a private page.

use super::hub::{Digest, ExtensionHub, Pending, State, drop_oldest};
use super::{MAX_PAIRINGS, PAIRING_TTL};
use crate::broker::Broker;
use crate::json::{Object, Value, json};
use crate::notifications::StateError;
use crate::notifications::pairing::PairingNotifications;
use crate::random;
use crate::web::pairing::LONGEST_TOKEN;
use sha2::{Digest as _, Sha256};

const CODE_PREFIX: &[u8] = b"akdbx-pairing-code\0";
/// Without the letters and digits that look alike.
const CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// The code that the popup and the approval page both compute from the hash of the key.
pub fn pairing_code(digest: &[u8]) -> String {
    let hash = Sha256::new().chain_update(CODE_PREFIX).chain_update(digest).finalize();
    let mut code: String =
        hash.iter().take(8).map(|byte| char::from(CODE_ALPHABET[usize::from(byte % 32)])).collect();
    code.insert(4, '-');
    code
}

/// The code and the private approval link of a key that is not paired.
pub(super) struct PairingInfo {
    code: String,
    pub url: Option<String>,
}

impl PairingInfo {
    pub fn json(self, browser: Option<&str>) -> Value {
        let mut info = Object::new();
        if let Some(browser) = browser {
            info.insert("browser".into(), json!(browser));
        }
        info.insert("code".into(), json!(self.code));
        if let Some(url) = self.url {
            info.insert("url".into(), json!(url));
        }
        Value::Object(info)
    }
}

impl State {
    fn approve(&mut self, digest: Digest) {
        if self.approved.contains(&digest) {
            return;
        }
        while self.approved.len() >= MAX_PAIRINGS {
            self.approved.remove(0);
        }
        self.approved.push(digest);
    }
}

fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.chars().count() <= LONGEST_TOKEN
}

impl ExtensionHub {
    pub(super) fn pairing_info(&self, broker: &Broker, digest: &Digest) -> PairingInfo {
        let now = self.clock.now();
        let token = {
            let mut state = self.state.lock();
            state.pairings.retain(|_, pending| pending.expires > now);
            let known = state.pairings.iter().find(|(_, pending)| pending.digest == *digest);
            match known.map(|(token, _)| token.clone()) {
                Some(token) => token,
                None => {
                    drop_oldest(&mut state.pairings, MAX_PAIRINGS);
                    let token = random::url_safe(32);
                    let pending = Pending { digest: *digest, expires: now + PAIRING_TTL };
                    state.pairings.insert(token.clone(), pending);
                    token
                }
            }
        };
        let base = broker.writes.public_base().filter(|base| base.starts_with("https://"));
        // A blocked unlock link also blocks pairing: both take the master password.
        let base = base.filter(|_| !broker.unlock_blocked());
        let url = base.map(|base| format!("{}/extension/pair?token={token}", base.trim_end_matches('/')));
        PairingInfo { code: pairing_code(digest), url }
    }

    fn pending(&self, token: &str) -> Option<Digest> {
        let now = self.clock.now();
        let state = self.state.lock();
        let pending = state.pairings.get(token).filter(|_| valid_token(token))?;
        (pending.expires > now).then_some(pending.digest)
    }

    /// The code that the approval page shows, or `None` for an unknown or late token.
    pub fn pairing_code(&self, token: &str) -> Option<String> {
        self.pending(token).map(|digest| pairing_code(&digest))
    }

    /// Whether this approval page is live.
    pub fn pairing_issued(&self, token: &str) -> bool {
        self.pending(token).is_some()
    }

    /// End every approval page. When the unlock link is blocked or replaced, a page from before must not get the
    /// attempts of the new link.
    pub fn revoke_pairings(&self) {
        self.state.lock().pairings.clear();
    }

    /// Pair the key of an approval page, after the page checked the master password.
    ///
    /// The page belongs to the key and not to one connection. It still works while the extension connects again, and
    /// the key is paired when it attaches.
    pub fn approve(&self, broker: &Broker, token: &str) -> bool {
        {
            let _paired = self.paired.lock();
            let digest = {
                let now = self.clock.now();
                let mut state = self.state.lock();
                let pending = state.pairings.shift_remove(token).filter(|pending| pending.expires > now);
                let Some(pending) = pending else { return false };
                state.approve(pending.digest);
                pending.digest
            };
            self.announce_one(broker, &digest);
        }
        self.refresh(broker);
        true
    }

    /// The paired keys, for the next broker of this unit.
    pub fn approved(&self) -> Vec<Digest> {
        self.state.lock().approved.clone()
    }

    /// Take the paired keys of the last broker of this unit.
    pub fn restore_approved(&self, digests: &[Digest]) {
        let mut state = self.state.lock();
        for digest in &digests[digests.len().saturating_sub(MAX_PAIRINGS)..] {
            state.approve(*digest);
        }
    }

    /// Wake the waits for these keys when they are approved and attached.
    pub fn announce(&self, broker: &Broker, digests: &[Digest]) {
        let _paired = self.paired.lock();
        for digest in digests {
            self.announce_one(broker, digest);
        }
    }

    /// The caller holds `paired`. The event means that the browser can fill now, so without a connection it waits
    /// for the key's next one.
    fn announce_one(&self, broker: &Broker, digest: &Digest) {
        let browser = {
            let state = self.state.lock();
            state.paired_channels().find(|channel| channel.digest == *digest).map(|channel| channel.browser)
        };
        if let Some(browser) = browser {
            broker.pairing_notifications.publish_paired(&pairing_code(digest), browser);
        }
    }

    /// Register a webhook for a pairing. No approval can fall between the check and the registration.
    pub fn subscribe_paired(
        &self,
        notifications: &PairingNotifications,
        request: &Object,
    ) -> Result<Value, StateError> {
        let _paired = self.paired.lock();
        notifications.subscribe_pairing(request, |code| {
            let state = self.state.lock();
            let mut channels = state.paired_channels();
            let wanted = |digest: &Digest| code.is_none_or(|code| pairing_code(digest) == code);
            channels.find(|channel| wanted(&channel.digest)).map(|channel| channel.browser.to_owned())
        })
    }
}
