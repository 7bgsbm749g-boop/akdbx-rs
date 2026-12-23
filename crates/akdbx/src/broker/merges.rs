//! What a merge needs of the broker.

use super::settings::Owner;
use crate::merge::MergeBroker;
use crate::persistence::VaultStore;
use akdbx_kdbx::Vault;
use std::sync::Arc;

impl MergeBroker for Owner {
    fn with_vault_lock(&self, operation: &mut dyn FnMut()) -> bool {
        let Some(broker) = self.broker() else { return false };
        let vault = broker.try_lock_vault();
        if vault.is_some() {
            operation();
        }
        vault.is_some()
    }

    fn vault(&self) -> Option<Arc<Vault>> {
        Some(self.broker()?.vault()?.vault.clone())
    }

    fn store(&self) -> Option<Arc<VaultStore>> {
        self.broker()?.vault()?.store.clone()
    }

    fn replace_vault(&self, vault: Arc<Vault>) {
        if let Some(broker) = self.broker() {
            broker.replace_vault(vault);
        }
    }

    fn invalidate_revision(&self) {
        if let Some(broker) = self.broker() {
            broker.writes.invalidate_revision(&broker, None);
        }
    }
}
