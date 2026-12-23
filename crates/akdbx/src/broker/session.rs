//! The open vault's start and end.

use super::{Broker, OpenVault};
use std::sync::Arc;

impl Broker {
    /// Put an unlocked vault into service. False when one is open already.
    pub fn unlock(&self, vault: OpenVault) -> bool {
        let mut state = self.state.lock();
        if state.vault.is_some() {
            return false;
        }
        state.vault = Some(Arc::new(vault));
        self.session.opened(None);
        true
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
            self.ssh.clear();
        }
        self.session.closed();
    }
}
