//! The open vault's start and end.

use super::{Broker, OpenVault};
use crate::json::{Value, refused};
use std::sync::Arc;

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
        }
        self.extension.refresh(self);
        true
    }

    /// Run one use of a credential that does not come as a request on the socket. The operation has the vault lock.
    /// Without `activity` it does not restart the idle timer.
    pub fn use_vault<E>(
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

    /// Let the admitted work end, then drop the vault and everything that it authorized.
    pub fn lock(&self) {
        {
            let mut session = self.session.state();
            if session.deadline.is_none() {
                return;
            }
            self.session.drain(&mut session);
        }
        {
            let _vault = self.lock_vault();
            {
                let mut state = self.state.lock();
                state.vault = None;
                state.handles.clear();
            }
            self.writes.invalidate_revision(self, None);
            self.writes.keep_receipts();
            self.extension.clear_targets();
            self.passkey_window.clear();
        }
        self.session.closed();
        self.extension.refresh(self);
    }
}
