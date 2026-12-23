//! The broker: it holds the open vault, answers without secrets, and delivers a secret only into a checked field.
//!
//! Lock order: the unlock link, the vault session, the vault lock, then the short locks (`state`, the write
//! store and those of the components). A short lock is never held while another component runs.

mod dispatch;
mod search;
#[cfg(unix)]
pub mod serve;
mod session;

use crate::clock::Clock;
use crate::entries::Fields;
use crate::extension_route::{ExtensionHub, FillRoute};
use crate::failure::{Failure, Outcome};
use crate::json::Value;
use crate::passkey_window::PasskeyWindow;
use crate::passkeys::PasskeyManager;
use crate::persistence::VaultStore;
use crate::random;
use crate::site_url::Origin;
use crate::text;
use crate::vault_lock::VaultSession;
use crate::writes::{Kind, Writes};
use akdbx_kdbx::{Entry, Vault};
use indexmap::IndexMap;
use parking_lot::{Mutex, ReentrantMutex, ReentrantMutexGuard};
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_CREDENTIAL_CHARACTERS: usize = 64 * 1024;
const MAX_CREDENTIAL_BYTES: usize = 64 * 1024;
const MAX_OUTSTANDING_HANDLES: usize = 1024;
pub const HANDLE_TTL: f64 = 300.0;

/// One revision of the open vault. A save makes a new one, so a reader always sees one whole state.
pub struct OpenVault {
    pub vault: Vault,
    /// `None` for a vault that cannot be saved.
    pub store: Option<Arc<VaultStore>>,
}

/// An entry in one revision of the vault.
#[derive(Clone)]
pub struct EntryRef {
    pub open: Arc<OpenVault>,
    pub entry: Entry,
}

impl EntryRef {
    pub fn vault(&self) -> &Vault {
        &self.open.vault
    }

    pub fn uuid(&self) -> Option<Uuid> {
        self.entry.uuid(self.vault())
    }
}

/// Where the credential of a fill comes from.
pub enum Source {
    Entry(EntryRef),
    /// A generated password that is not in the vault yet, for one origin.
    Generated {
        password: Zeroizing<String>,
        origin: Origin,
    },
}

struct Handle {
    entry: EntryRef,
    expires: f64,
}

#[derive(Default)]
struct State {
    vault: Option<Arc<OpenVault>>,
    /// In the order of their issue, so that the oldest go first at the limit.
    handles: IndexMap<String, Handle>,
}

pub struct Broker {
    pub session: VaultSession,
    pub clock: Clock,
    pub wall_clock: Clock,
    pub handle_ttl: f64,
    /// Every change of the vault and every operation that needs one revision of it holds this lock.
    vault_lock: ReentrantMutex<()>,
    /// The fill queue: one delivery at a time.
    pub keyboard_lock: Mutex<()>,
    state: Mutex<State>,
    pub writes: Writes,
    /// Fills, captures and passkeys through the browser extension.
    pub extension: Arc<ExtensionHub>,
    pub passkeys: PasskeyManager,
    /// The same passkeys, which a person approves in the extension's window.
    pub passkey_window: PasskeyWindow,
}

impl Broker {
    pub fn new(vault: Option<OpenVault>, lock_timeout: u64, clock: Clock, wall_clock: Clock) -> Broker {
        Broker {
            session: VaultSession::new(lock_timeout, vault.is_some()),
            extension: Arc::new(ExtensionHub::new(clock.clone(), FillRoute::default())),
            passkeys: PasskeyManager::default(),
            passkey_window: PasskeyWindow::default(),
            clock,
            wall_clock,
            handle_ttl: HANDLE_TTL,
            vault_lock: ReentrantMutex::new(()),
            keyboard_lock: Mutex::new(()),
            state: Mutex::new(State { vault: vault.map(Arc::new), ..Default::default() }),
            writes: Writes::default(),
        }
    }

    pub fn lock_vault(&self) -> ReentrantMutexGuard<'_, ()> {
        self.vault_lock.lock()
    }

    pub fn try_lock_vault(&self) -> Option<ReentrantMutexGuard<'_, ()>> {
        self.vault_lock.try_lock()
    }

    /// The present revision of the open vault.
    pub fn vault(&self) -> Option<Arc<OpenVault>> {
        self.state.lock().vault.clone()
    }

    pub fn locked(&self) -> bool {
        self.state.lock().vault.is_none()
    }

    /// An earlier save or merge has an unknown result.
    pub fn recovery_required(&self) -> bool {
        self.vault().and_then(|open| open.store.clone()).is_some_and(|store| store.recovery_required())
    }

    /// Put a new revision in place of the open vault. The caller holds the vault lock.
    pub fn replace_vault(&self, vault: Vault) {
        let mut state = self.state.lock();
        let store = state.vault.as_ref().and_then(|open| open.store.clone());
        state.vault = Some(Arc::new(OpenVault { vault, store }));
    }

    /// Change a copy of the vault and save it, checked and encrypted. An error leaves the vault as it was.
    /// The caller holds the vault lock, and makes the earlier writes stale after its own bookkeeping.
    pub fn commit(
        &self,
        mutate: impl FnOnce(&mut Vault) -> Outcome<()>,
        verify: impl FnOnce(&Vault) -> Outcome<()>,
    ) -> Outcome<()> {
        let open = self.vault().ok_or(Failure::Other)?;
        let store = open.store.as_ref().ok_or(Failure::Other)?;
        let saved = store.commit(&open.vault, mutate, verify)?;
        self.replace_vault(saved);
        Ok(())
    }

    // ----- handles -----

    /// A random reference to an entry for the agent. It is good for one use within its time.
    pub fn new_handle(&self, entry: EntryRef) -> String {
        let handle = random::hex(32);
        let now = self.clock.now();
        let mut state = self.state.lock();
        state.handles.retain(|_, item| item.expires > now);
        while state.handles.len() >= MAX_OUTSTANDING_HANDLES {
            state.handles.shift_remove_index(0);
        }
        state.handles.insert(handle.clone(), Handle { entry, expires: now + self.handle_ttl });
        handle
    }

    /// Take the entry of a handle. This uses up the handle, also when the operation then fails.
    pub fn resolve(&self, handle: Option<&Value>) -> Outcome<EntryRef> {
        let handle = handle.and_then(Value::as_str).ok_or(Failure::from("invalid handle"))?;
        let now = self.clock.now();
        let item = {
            let mut state = self.state.lock();
            state.handles.retain(|_, item| item.expires > now);
            state.handles.shift_remove(handle)
        };
        let item = item.ok_or(Failure::from("unknown or expired handle; search again"))?;
        self.note_entry(&item.entry);
        Ok(item.entry)
    }

    /// The entry of a live handle, without using it up.
    pub fn peek(&self, handle: Option<&Value>) -> Option<EntryRef> {
        let state = self.state.lock();
        let item = state.handles.get(handle?.as_str()?)?;
        (item.expires > self.clock.now()).then(|| item.entry.clone())
    }

    pub fn clear_handles(&self) {
        self.state.lock().handles.clear();
    }

    /// Refuse text that a keyboard route could read as a control, and text beyond the delivery budget.
    pub fn check_credential_text(&self, values: &[&str]) -> Outcome<()> {
        for value in values {
            if value.len() > MAX_CREDENTIAL_BYTES || value.chars().count() > MAX_CREDENTIAL_CHARACTERS {
                return Err("credential text exceeds delivery budget".into());
            }
            if value.chars().any(text::is_control) {
                return Err("unsafe credential text".into());
            }
        }
        Ok(())
    }

    // ----- hooks for the components -----

    /// Tell the page subscriptions how a private write ended.
    pub fn publish_write(&self, _handle: &str, _kind: Kind, _private_page: bool, _state: &str) {}

    /// The entries that a person selected in a browser belong to an earlier revision now.
    pub fn clear_selections(&self) {
        self.extension.clear_selections();
    }

    /// The number of the present unlock link. Approval pages end with the link that made them.
    pub fn link_generation(&self) -> u64 {
        0
    }

    /// Tell the fill log which entry the running fill uses.
    fn note_entry(&self, _entry: &EntryRef) {}

    /// The fill log names the staged entry of a generated password.
    pub fn note_generated(&self, _values: &Fields, _mode: &'static str) {}

    pub fn fill(&self, _source: Source, _request: &crate::json::Object, _ready: &dyn Fn() -> bool) -> Value {
        crate::json::refused("autofill failed")
    }
}
