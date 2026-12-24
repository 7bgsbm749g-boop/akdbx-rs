//! The open vault's start and end.

use super::link::UnlockLink;
use super::{Broker, OpenVault};
use crate::extension_route::Digest;
use crate::field_targets::FieldTargets;
use crate::json::{Value, refused};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Ends the drained session also when a step of the lock panics. Until then nothing is admitted.
struct Closing<'a>(&'a Broker);

impl Drop for Closing<'_> {
    fn drop(&mut self) {
        self.0.session.closed();
    }
}

impl Broker {
    /// Put an unlocked vault into service. False when one is open already.
    pub fn unlock(&self, vault: OpenVault) -> bool {
        {
            let mut state = self.state.lock();
            if state.vault.is_some() {
                return false;
            }
            state.vault = Some(Arc::new(vault));
            self.session.opened(None);
            // Under the state lock, as a new subscription: it gets the event, or its receipt says that the vault
            // is open.
            self.unlock_notifications.publish(None, None);
        }
        self.extension.refresh(self);
        true
    }

    /// Lock because someone asked for it.
    pub fn lock(&self) {
        self.close(false, None::<fn(&Arc<OpenVault>, Duration)>);
    }

    /// Lock when the idle time is over and no work runs.
    pub fn lock_if_due(&self) {
        self.close(true, None::<fn(&Arc<OpenVault>, Duration)>);
    }

    /// Lock, and give the session to `capture` in the same step: the vault and the idle time that is left. This is
    /// no lock request of its own.
    pub fn lock_and_capture<T>(&self, capture: impl FnOnce(&Arc<OpenVault>, Duration) -> T) -> Option<T> {
        self.close(false, Some(capture))
    }

    pub fn lock_requests(&self) -> u64 {
        self.locks.load(Ordering::SeqCst)
    }

    /// Open the session that an earlier broker gave, with its idle time and its paired extensions. `remaining` is read under the unlock
    /// lock, because an unlock attempt can hold that lock for a key derivation. Refused when the vault is open,
    /// the link is blocked, the idle time is over, or a lock request came after `expected_locks`.
    pub fn restore(
        &self,
        vault: OpenVault,
        expected_locks: u64,
        approved: &[Digest],
        remaining: impl FnOnce() -> Option<Duration>,
    ) -> bool {
        {
            let _unlocks = self.link().map(UnlockLink::lock_unlocks);
            let mut state = self.state.lock();
            let Some(left) = remaining().filter(|left| !left.is_zero()) else { return false };
            if state.vault.is_some() || self.lock_requests() != expected_locks || self.unlock_blocked() {
                return false;
            }
            state.vault = Some(Arc::new(vault));
            self.session.opened(Some(left));
            self.extension.restore_approved(approved);
            self.unlock_notifications.publish(None, None);
        }
        // A browser that attached before now was not paired then, so the waits for it have to hear of it.
        self.extension.announce(self, approved);
        self.extension.refresh(self);
        true
    }

    /// Run one use of a credential that does not come as a request on the socket. The operation has the vault lock.
    /// Without `activity` it does not restart the idle timer.
    pub fn answer_with_vault<E>(
        &self,
        activity: bool,
        operation: impl FnOnce() -> Result<Value, E>,
    ) -> Result<Value, E> {
        self.session.run(
            activity,
            |answer: &Result<Value, E>| answer.as_ref().is_ok_and(|answer| answer["ok"] == true),
            || {
                let _vault = self.lock_vault();
                if self.recovery_required() {
                    return Ok(refused("save outcome uncertain; restart and unlock"));
                }
                operation()
            },
            || Ok(self.locked_answer()),
        )
    }

    /// Run an operation that needs the usable vault, for a client that does not send requests. `None` when the
    /// vault is locked or a save has an unknown result. Without `activity` it does not restart the idle timer.
    pub fn use_vault<T>(&self, activity: bool, operation: impl FnOnce() -> Option<T>) -> Option<T> {
        let run = || {
            let _vault = self.lock_vault();
            if self.recovery_required() { None } else { operation() }
        };
        self.session.run(activity, Option::is_some, run, || None)
    }

    /// Let the admitted work end, then drop the vault and everything that it authorized.
    fn close<T>(
        &self,
        only_if_due: bool,
        capture: Option<impl FnOnce(&Arc<OpenVault>, Duration) -> T>,
    ) -> Option<T> {
        let link = self.link();
        let _unlocks = link.map(UnlockLink::lock_unlocks);
        let deadline = {
            let mut session = self.session.state();
            if only_if_due && (!session.due() || session.active_work > 0) {
                return None;
            }
            if capture.is_none() {
                self.locks.fetch_add(1, Ordering::SeqCst);
            }
            let deadline = session.deadline?;
            self.session.drain(&mut session);
            session.deadline.unwrap_or(deadline)
        };
        let captured = self.drop_vault(link, deadline, capture);
        self.extension.refresh(self);
        captured
    }

    /// End everything of the drained session.
    fn drop_vault<T>(
        &self,
        link: Option<&UnlockLink>,
        deadline: Instant,
        capture: Option<impl FnOnce(&Arc<OpenVault>, Duration) -> T>,
    ) -> Option<T> {
        let _closing = Closing(self);
        let _vault = self.lock_vault();
        // The last unlock made a new token. Its address is the one that locked answers name from now on.
        let url = link.map(UnlockLink::url);
        let (captured, handles) = {
            let mut state = self.state.lock();
            let vault = state.vault.take();
            let left = deadline.saturating_duration_since(Instant::now());
            let captured = capture.and_then(|capture| Some(capture(vault.as_ref()?, left)));
            if url.is_some() {
                state.unlock_url = url;
            }
            (captured, std::mem::take(&mut state.handles))
        };
        drop(handles);
        self.ssh.clear();
        self.sms.clear();
        if let Some(link) = link {
            // A security key setup belongs to the unlock that made its page.
            link.quick.end_setups();
            link.quick.end_challenges();
        }
        self.writes.invalidate_revision(self, None);
        self.writes.keep_receipts();
        self.windows.clear();
        self.native.close();
        self.passwords.clear();
        self.android.clear();
        self.card_targets.clear();
        self.identity_targets.clear();
        self.code_targets.clear();
        self.extension.clear_targets();
        self.mobile.revoke_all();
        self.passkey_window.clear();
        captured
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::Settings;
    use crate::json::json;
    use akdbx_kdbx::{Cipher, Kdf, Vault};

    fn open() -> OpenVault {
        let vault = Vault::create(Some("p"), None, Cipher::Aes256, Kdf::Aes { rounds: 1 }, 4).unwrap();
        OpenVault { vault: vault.into(), store: None }
    }

    #[test]
    fn a_lock_ends_the_session_and_a_hand_over_keeps_its_time() {
        let broker = Broker::start(Settings { vault: Some(open()), ..Settings::default() }).unwrap();
        assert!(!broker.unlock(open()));
        let (left, requests) = (broker.lock_and_capture(|_, left| left).unwrap(), broker.lock_requests());
        assert!(broker.locked() && left > Duration::from_secs(3590) && requests == 0);
        assert!(!broker.restore(open(), requests, &[], || Some(Duration::ZERO)));
        assert!(broker.restore(open(), requests, &[], || Some(left)));
        broker.lock();
        // The lock request came after the hand-over started.
        assert!(!broker.restore(open(), requests, &[], || Some(left)));
        assert!(broker.unlock(open()));
        broker.lock_if_due();
        assert!(!broker.locked());
        let answer = broker.dispatch(json!({"action": "lock"}).as_object().unwrap(), Some(&|| true));
        assert_eq!(answer, json!({"ok": true, "locked": true}));
        assert!(broker.locked());
    }
}
