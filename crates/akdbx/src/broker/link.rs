//! The private unlock link and its total number of failed attempts.
//!
//! A link allows three failed attempts in total, not in a period. The failure that reaches the limit blocks the
//! link at once: its token stops working, and the subscriptions that asked for it hear about the block. Time never
//! ends a link. The block is saved beside the notification state, so a restart keeps it, and only a new link that
//! the user confirmed replaces it. A started attempt counts at once, so attempts at the same time cannot try more
//! passwords than the limit. Only wrong credentials count as a failure.

use super::Broker;
use super::dispatch::UNLOCK_LINK_MAX_FAILURES as MAX_FAILURES;
use crate::clock::Clock;
use crate::fill_approvals::{APPROVE_ROUTE, APPROVER_ROUTE, SETUP_ROUTE};
use crate::notifications::UnlockNotifications;
use crate::page_results::PageResults;
use crate::quick_unlock::{QuickUnlock, vault_id};
use crate::random;
use crate::site_url::UrlParts;
use crate::writes::Kind;
use parking_lot::{Mutex, MutexGuard};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use subtle::ConstantTimeEq;

const TOKEN_BYTES: usize = 32;
/// The longest token that a page is asked about.
const LONGEST_TOKEN: usize = 128;

/// The kind of write whose token a save or approval page carries.
fn write_kind(path: &str) -> Option<Kind> {
    Some(match path {
        "/write" => Kind::Password,
        "/totp" | "/totp/import" => Kind::Totp,
        "/card" => Kind::Card,
        "/identity" => Kind::Identity,
        "/url" => Kind::Url,
        "/processor" => Kind::Processor,
        "/app" => Kind::App,
        _ => return None,
    })
}

/// The state of an attempt or of a request with its token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkStatus {
    Invalid,
    Blocked,
    Unlocked,
    Ready,
}

/// One place in the number of attempts, taken before the slow key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Attempt(u64);

/// The cleared block could not be saved, so the link stays blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockNotCleared;

struct Token {
    token: String,
    failures: u32,
    pending: BTreeSet<Attempt>,
    next_attempt: u64,
}

pub struct UnlockLink {
    /// The vault file that this link opens.
    pub database: PathBuf,
    pub keyfile: Option<PathBuf>,
    base: String,
    token: Mutex<Token>,
    /// Changed only with `token` and the broker's state held, so either lock gives a stable view.
    blocked: AtomicBool,
    /// False while a block holds only in memory, because its save failed.
    block_saved: AtomicBool,
    /// Grows with each block and new link. An approval page that was made before then stops working.
    generation: AtomicU64,
    /// Held for one whole unlock attempt, and for a lock of the vault.
    unlock_lock: Mutex<()>,
    notifications: Arc<UnlockNotifications>,
    /// The security keys that can open this vault.
    pub quick: QuickUnlock,
    /// The replies to the forms of the private pages, for a page that loses one.
    pub results: PageResults,
}

fn new_token() -> String {
    random::url_safe(TOKEN_BYTES)
}

fn same_text(given: &str, token: &str) -> bool {
    given.as_bytes().ct_eq(token.as_bytes()).into()
}

impl UnlockLink {
    /// `base` is the HTTPS origin of the private pages.
    pub fn new(
        notifications: Arc<UnlockNotifications>,
        database: PathBuf,
        keyfile: Option<PathBuf>,
        base: String,
        wall_clock: Clock,
        clock: Clock,
    ) -> Self {
        // A saved block that cannot be read or trusted counts as a block, until the user confirms a new link.
        let blocked = notifications.load_unlock_blocked().unwrap_or(true);
        let token = Token {
            token: new_token(),
            failures: if blocked { MAX_FAILURES } else { 0 },
            pending: BTreeSet::new(),
            next_attempt: 0,
        };
        let vault = vault_id(Some(&database));
        UnlockLink {
            quick: QuickUnlock::new(notifications.clone(), vault, wall_clock),
            results: PageResults::new(clock),
            database,
            keyfile,
            base,
            token: Mutex::new(token),
            blocked: AtomicBool::new(blocked),
            block_saved: AtomicBool::new(true),
            generation: AtomicU64::new(0),
            unlock_lock: Mutex::new(()),
            notifications,
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    /// One unlock attempt or one lock of the vault at a time.
    pub fn lock_unlocks(&self) -> MutexGuard<'_, ()> {
        self.unlock_lock.lock()
    }

    pub fn is_blocked(&self) -> bool {
        self.blocked.load(Ordering::SeqCst)
    }

    pub fn is_block_saved(&self) -> bool {
        self.block_saved.load(Ordering::SeqCst)
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    fn url_of(&self, token: &Token) -> String {
        format!("{}/?token={}", self.base.trim_end_matches('/'), token.token)
    }

    /// The private address of the unlock page.
    pub fn url(&self) -> String {
        self.url_of(&self.token.lock())
    }

    /// The host name of the pages, which their security keys are bound to. An IP address cannot be one.
    pub fn rp_id(&self) -> Option<String> {
        rp_id(&self.base)
    }

    /// The origin of the link, without its token.
    pub fn origin(&self) -> Option<String> {
        let parts = UrlParts::parse(&self.base).ok()?;
        Some(format!("{}://{}", parts.scheme, parts.netloc))
    }

    pub fn token_matches(&self, token: &str) -> bool {
        same_text(token, &self.token.lock().token)
    }

    /// Whether the broker made this token for this page and it still works.
    ///
    /// Only a request with such a token keeps its reply, so requests with invented tokens cannot push real replies
    /// out of their store. This waits for no lock that slow work holds. Pages of other components have their own
    /// check.
    pub fn issued(&self, broker: &Broker, path: &str, token: &str) -> bool {
        if token.is_empty() || token.chars().count() > LONGEST_TOKEN {
            return false;
        }
        match path {
            "/" => self.token_matches(token),
            "/quick-unlock" => self.quick.issued(token),
            APPROVER_ROUTE | SETUP_ROUTE | APPROVE_ROUTE => broker.fill_approvals.issued(path, token),
            _ => write_kind(path).is_some_and(|kind| broker.writes.issued(token, kind)),
        }
    }

    /// Check the token of a request, the block and the lock state together. A caller builds its answer from the
    /// token that it got, so an old token never learns of a new one.
    pub fn request_status(&self, broker: &Broker, token: &str) -> LinkStatus {
        let state = self.token.lock();
        if !same_text(token, &state.token) {
            LinkStatus::Invalid
        } else if self.is_blocked() {
            LinkStatus::Blocked
        } else if !broker.locked() {
            LinkStatus::Unlocked
        } else {
            LinkStatus::Ready
        }
    }

    /// The failed attempts that are left.
    pub fn remaining(&self) -> u32 {
        MAX_FAILURES.saturating_sub(self.token.lock().failures)
    }

    /// Count an attempt before the slow key derivation. `None` when no attempt is left. The number belongs to the
    /// link and not to a caller, so a stolen link cannot keep its owner out for a time: it can only block itself.
    pub fn reserve_attempt(&self) -> Option<Attempt> {
        let mut state = self.token.lock();
        if self.is_blocked() || state.failures as usize + state.pending.len() >= MAX_FAILURES as usize {
            return None;
        }
        state.next_attempt += 1;
        let attempt = Attempt(state.next_attempt);
        state.pending.insert(attempt);
        Some(attempt)
    }

    /// Check an attempt again when its turn comes. One that is not ready is over.
    pub fn attempt_status(&self, broker: &Broker, attempt: Attempt, token: &str) -> LinkStatus {
        let mut state = self.token.lock();
        // An unlock before this one replaced the token, and the page of this attempt still gets its result.
        let status = if !broker.locked() {
            LinkStatus::Unlocked
        } else if self.is_blocked() {
            LinkStatus::Blocked
        } else if !state.pending.contains(&attempt) || !same_text(token, &state.token) {
            LinkStatus::Invalid
        } else {
            return LinkStatus::Ready;
        };
        state.pending.remove(&attempt);
        status
    }

    /// As [`UnlockLink::attempt_status`] for the attempt of another page. `authorized` checks its own token under
    /// this lock, so a token from before a block or a new link never gets new attempts.
    pub fn pairing_status(&self, attempt: Attempt, authorized: impl FnOnce() -> bool) -> LinkStatus {
        let mut state = self.token.lock();
        let status = if self.is_blocked() {
            LinkStatus::Blocked
        } else if !state.pending.contains(&attempt) || !authorized() {
            LinkStatus::Invalid
        } else {
            return LinkStatus::Ready;
        };
        state.pending.remove(&attempt);
        status
    }

    /// Count a wrong password or key. True when it blocked the link.
    pub fn record_failure(&self, broker: &Broker, attempt: Attempt) -> bool {
        let mut state = self.token.lock();
        if !state.pending.remove(&attempt) {
            return false;
        }
        state.failures += 1;
        if self.is_blocked() || state.failures < MAX_FAILURES {
            return false;
        }
        // The broker's state lock also guards a new subscription: it gets the event, or its receipt says that the
        // link is blocked.
        broker.with_unlock_state(|_| {
            self.blocked.store(true, Ordering::SeqCst);
            self.generation.fetch_add(1, Ordering::SeqCst);
            if self.notifications.save_unlock_blocked(true).is_err() {
                self.block_saved.store(false, Ordering::SeqCst);
                eprintln!(
                    "akdbx: the unlock link is blocked, but the block could not be saved; a broker restart \
                     would undo it. Check the broker's state folder."
                );
            }
            broker.revoke_pairings();
            self.notifications.publish_blocked();
        });
        true
    }

    pub fn record_success(&self, attempt: Attempt) {
        self.quick.end_challenges();
        let mut state = self.token.lock();
        state.pending.remove(&attempt);
        state.token = new_token();
        state.failures = 0;
        // A saved block that stays only asks for one more confirmation after a restart.
        let _ = self.notifications.save_unlock_blocked(false);
    }

    /// End an attempt that did not get as far as a check of the credentials.
    pub fn cancel_attempt(&self, attempt: Attempt) {
        self.token.lock().pending.remove(&attempt);
    }

    /// Replace a blocked link with a new token and new attempts, and return its private address. `None` when the
    /// link is not blocked. When the cleared block cannot be saved the link stays blocked: a restart must never
    /// undo a block without a word. The caller must have the user's confirmation.
    pub fn new_link(&self, broker: &Broker) -> Result<Option<String>, BlockNotCleared> {
        let mut state = self.token.lock();
        if !self.is_blocked() || !state.pending.is_empty() {
            return Ok(None);
        }
        self.notifications.save_unlock_blocked(false).map_err(|_| BlockNotCleared)?;
        // A pairing link from before now must not get the new attempts.
        broker.revoke_pairings();
        self.generation.fetch_add(1, Ordering::SeqCst);
        state.token = new_token();
        state.failures = 0;
        self.block_saved.store(true, Ordering::SeqCst);
        let url = self.url_of(&state);
        broker.with_unlock_state(|shown| {
            self.blocked.store(false, Ordering::SeqCst);
            *shown = Some(url.clone());
        });
        Ok(Some(url))
    }
}

/// The WebAuthn relying party of a page origin: its host name, never an IP address.
pub fn rp_id(base: &str) -> Option<String> {
    let host = UrlParts::parse(base).ok()?.hostname()?;
    let numeric = host.bytes().all(|c| c.is_ascii_digit() || c == b'.') || host.contains(':');
    (!host.is_empty() && !numeric).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::Settings;
    use crate::json::{Value, json};
    use crate::testing::private_folder;
    use std::path::Path;

    fn broker(state: Option<&Path>) -> Arc<Broker> {
        let broker =
            Broker::start(Settings { notification_state: state.map(Into::into), ..Settings::default() })
                .unwrap();
        broker.serve_link("/synthetic/vault.kdbx".into(), None, "https://node.example:9443".to_owned());
        broker
    }

    fn ask(broker: &Broker, request: Value) -> Value {
        broker.dispatch(request.as_object().unwrap(), Some(&|| true))
    }

    fn fail(broker: &Broker, times: u32) -> bool {
        let link = broker.link().unwrap();
        (0..times).any(|_| link.record_failure(broker, link.reserve_attempt().unwrap()))
    }

    #[test]
    fn three_failures_block_the_link_until_a_confirmed_new_one() {
        let (_folder, base) = private_folder();
        let state = base.join("state");
        let broker = broker(Some(&state));
        let link = broker.link().unwrap();
        let url = link.url();
        assert_eq!(ask(&broker, json!({"action": "search"}))["unlock_url"], json!(url));
        let old = url.rsplit('=').next().unwrap().to_owned();
        assert_eq!(link.request_status(&broker, &old), LinkStatus::Ready);
        assert!(!fail(&broker, 2));
        assert_eq!(link.remaining(), 1);
        assert!(fail(&broker, 1));
        assert_eq!(link.request_status(&broker, &old), LinkStatus::Blocked);
        assert_eq!(link.reserve_attempt(), None);
        let locked = ask(&broker, json!({"action": "search"}));
        assert_eq!(locked, json!({"ok": false, "error": "vault locked", "unlock_blocked": true}));
        let status = ask(&broker, json!({"action": "ping"}));
        assert_eq!(status["unlock_origin"], "https://node.example:9443");
        assert!(status.get("unlock_url").is_none());

        // A restart keeps the block, with no attempt left.
        let restarted = super::tests::broker(Some(&state));
        assert!(restarted.link().unwrap().is_blocked() && restarted.link().unwrap().remaining() == 0);

        let refused = ask(&broker, json!({"action": "new-unlock-link"}));
        assert_eq!(refused["ok"], false);
        let new = ask(&broker, json!({"action": "new-unlock-link", "user_confirmed": true}));
        assert_eq!((&new["ok"], &new["locked"]), (&json!(true), &json!(true)));
        assert_ne!(new["unlock_url"], json!(url));
        assert_eq!(link.request_status(&broker, &old), LinkStatus::Invalid);
        assert_eq!(link.remaining(), 3);
        assert_eq!(link.generation(), 2);
        let again = ask(&broker, json!({"action": "new-unlock-link", "user_confirmed": true}));
        assert_eq!(again["error"], "the current unlock link is not blocked; no link created");
    }

    #[test]
    fn running_attempts_count_and_a_success_starts_again() {
        let broker = broker(None);
        let link = broker.link().unwrap();
        let attempts: Vec<Attempt> = (0..3).map(|_| link.reserve_attempt().unwrap()).collect();
        assert_eq!(link.reserve_attempt(), None);
        link.cancel_attempt(attempts[0]);
        assert_eq!(link.attempt_status(&broker, attempts[0], "x"), LinkStatus::Invalid);
        let token = link.url().rsplit('=').next().unwrap().to_owned();
        assert_eq!(link.attempt_status(&broker, attempts[1], &token), LinkStatus::Ready);
        link.record_success(attempts[1]);
        // The token changed, so the attempt that still runs is over.
        assert_eq!(link.attempt_status(&broker, attempts[2], &token), LinkStatus::Invalid);
        assert_eq!(link.remaining(), 3);
        assert_eq!(link.pairing_status(link.reserve_attempt().unwrap(), || true), LinkStatus::Ready);
    }

    #[test]
    fn only_a_host_name_is_a_relying_party() {
        assert_eq!(rp_id("https://node.example:9443").as_deref(), Some("node.example"));
        assert_eq!(rp_id("https://127.0.0.1:9443"), None);
        assert_eq!(rp_id("https://[::1]:9443"), None);
    }
}
