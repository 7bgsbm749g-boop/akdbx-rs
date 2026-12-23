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
        }
        self.session.closed();
    }
}
