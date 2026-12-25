//! The broker: it holds the open vault, answers without secrets, and delivers a secret only into a checked field.
//!
//! Lock order: the unlock link, the vault session, the vault lock, then the short locks (the link's token, `state`,
//! the write store and those of the components). A short lock is never held while another component runs, except
//! where a change of the unlock link and its notice must be one step.

mod dispatch;
mod fill;
pub mod link;
mod merges;
mod search;
#[cfg(unix)]
pub mod serve;
#[cfg(windows)]
#[path = "serve_windows.rs"]
pub mod serve;
mod session;
pub mod settings;
mod sms;
mod sweep;
mod workers;

use crate::android_route::AndroidTargets;
use crate::broker_identity::Identity;
use crate::browser_card::BrowserCards;
use crate::browser_code::BrowserCodes;
use crate::browser_identity::BrowserIdentities;
use crate::browser_password::BrowserPasswords;
use crate::cards::Cards;
use crate::clock::Clock;
use crate::desktop_lock::{LockEvents, Lockable};
use crate::entries::Fields;
use crate::extension_route::{Digest, ExtensionHub, RoutedTargets};
use crate::failure::{Failure, Outcome};
use crate::fill_approvals::FillApprovals;
use crate::fill_log::{FillLog, Note};
use crate::identities::Identities;
use crate::json::Value;
use crate::merge::MergeManager;
use crate::mobile::Mobile;
use crate::native_fields::NativeFields;
use crate::notifications::{
    CardSaveNotifications, PairingNotifications, SmsNotifications, UnlockNotifications, WriteNotifications,
};
use crate::passkey_window::PasskeyWindow;
use crate::passkeys::PasskeyManager;
use crate::persistence::{OpenError, VaultStore};
use crate::random;
use crate::relay::RelayClient;
use crate::secrets_capture::SecretCaptures;
use crate::site_url::Origin;
use crate::sms::SmsInbox;
use crate::ssh_keys::SshKeys;
use crate::target::WindowRoute;
use crate::text;
use crate::unlock_keys::UnlockKeys;
use crate::vault_lock::VaultSession;
use crate::writes::{Kind, Writes};
use akdbx_kdbx::{Entry, Vault};
use indexmap::IndexMap;
use link::UnlockLink;
use parking_lot::{Mutex, ReentrantMutex, ReentrantMutexGuard};
pub use settings::Settings;
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_CREDENTIAL_CHARACTERS: usize = 64 * 1024;
const MAX_CREDENTIAL_BYTES: usize = 64 * 1024;
const MAX_OUTSTANDING_HANDLES: usize = 1024;
pub const HANDLE_TTL: f64 = 300.0;

/// One revision of the open vault. A save makes a new one, so a reader always sees one whole state.
pub struct OpenVault {
    pub vault: Arc<Vault>,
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
    /// The private address that a locked answer names.
    unlock_url: Option<String>,
}

thread_local! {
    /// What the fill log learns about the fill that this thread runs.
    static NOTE: RefCell<Option<Note>> = const { RefCell::new(None) };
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
    /// Set once, when the private pages start.
    link: OnceLock<UnlockLink>,
    /// The lock requests that this broker took. One that comes while a session is handed over ends the hand-over.
    locks: AtomicU64,
    pub windows: Box<dyn WindowRoute>,
    pub native: Arc<NativeFields>,
    pub passwords: BrowserPasswords,
    pub android: Arc<AndroidTargets>,
    /// The fields of cards, identities and codes, on every route.
    pub card_targets: Arc<RoutedTargets<BrowserCards>>,
    pub identity_targets: Arc<RoutedTargets<BrowserIdentities>>,
    pub code_targets: RoutedTargets<BrowserCodes>,
    pub fill_log: FillLog,
    pub fill_approvals: FillApprovals,
    pub unlock_notifications: Arc<UnlockNotifications>,
    pub card_save_notifications: CardSaveNotifications,
    pub write_notifications: WriteNotifications,
    pub pairing_notifications: PairingNotifications,
    pub sms: SmsInbox,
    pub sms_notifications: Arc<SmsNotifications>,
    pub cards: Cards,
    pub identities: Identities,
    /// Fills, captures and passkeys through the browser extension.
    pub extension: Arc<ExtensionHub>,
    /// The paired phones.
    pub mobile: Mobile,
    pub passkeys: PasskeyManager,
    /// The same passkeys, which a person approves in the extension's window.
    pub passkey_window: PasskeyWindow,
    pub ssh: SshKeys,
    pub merges: MergeManager,
    pub secrets: SecretCaptures,
    /// The client that brings the relay's connections to the private pages.
    relay: OnceLock<Arc<RelayClient>>,
    /// The sources of lock events, and whether this broker hears them.
    pub lock_events: LockEvents,
    /// The session of an earlier broker is opened in the background: a locked status is not final.
    restoring: AtomicBool,
    sweeper: sweep::Sweeper,
}

/// Open a vault file with the password, the configured key file and the keys of the page.
pub fn open_vault(
    database: &Path,
    password: Option<&str>,
    keyfile: Option<&Path>,
    keys: Option<&UnlockKeys>,
) -> Result<OpenVault, OpenError> {
    let store = VaultStore::new(database)?;
    let vault = store.open(password, keyfile, keys)?;
    Ok(OpenVault { vault: Arc::new(vault), store: Some(Arc::new(store)) })
}

impl Lockable for Broker {
    fn lock(&self) {
        Broker::lock(self);
    }

    fn lock_if_due(&self) {
        Broker::lock_if_due(self);
    }

    fn session(&self) -> &VaultSession {
        &self.session
    }

    fn lock_events(&self) -> &LockEvents {
        &self.lock_events
    }
}

impl Broker {
    pub fn is_restoring(&self) -> bool {
        self.restoring.load(Ordering::SeqCst)
    }

    pub fn set_restoring(&self, restoring: bool) {
        self.restoring.store(restoring, Ordering::SeqCst);
    }

    /// The signed origin that the paired browser extensions follow.
    pub fn set_identity(&self, identity: Identity) {
        self.extension.set_identity(self, Some(Arc::new(identity)));
    }

    /// The route of the pins that name none.
    pub fn default_route(&self) -> &str {
        self.extension.default_route.name()
    }

    /// The digests of the keys of the paired browser extensions.
    pub fn approved_extensions(&self) -> Vec<Digest> {
        self.extension.approved()
    }

    pub fn lock_vault(&self) -> ReentrantMutexGuard<'_, ()> {
        self.vault_lock.lock()
    }

    pub fn try_lock_vault(&self) -> Option<ReentrantMutexGuard<'_, ()>> {
        self.vault_lock.try_lock()
    }

    /// The vault lock, or `None` when a long operation such as a merge still holds it after this time.
    pub fn try_lock_vault_for(&self, time: Duration) -> Option<ReentrantMutexGuard<'_, ()>> {
        self.vault_lock.try_lock_for(time)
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
    pub fn replace_vault(&self, vault: impl Into<Arc<Vault>>) {
        let mut state = self.state.lock();
        let store = state.vault.as_ref().and_then(|open| open.store.clone());
        state.vault = Some(Arc::new(OpenVault { vault: vault.into(), store }));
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
        self.new_handles(vec![entry]).remove(0)
    }

    /// One handle for each of a few entries, in their order.
    pub fn new_handles(&self, entries: Vec<EntryRef>) -> Vec<String> {
        let names: Vec<_> = entries.iter().map(|_| random::hex(32)).collect();
        let now = self.clock.now();
        let mut state = self.state.lock();
        state.handles.retain(|_, item| item.expires > now);
        let excess = (state.handles.len() + names.len()).saturating_sub(MAX_OUTSTANDING_HANDLES);
        let excess = excess.min(state.handles.len());
        state.handles.drain(..excess);
        let expires = now + self.handle_ttl;
        let handles = entries.into_iter().map(|entry| Handle { entry, expires });
        state.handles.extend(names.iter().cloned().zip(handles));
        names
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

    // ----- the unlock link -----

    /// Start the private pages at `base`: from now on the vault can be opened there.
    pub fn serve_link(&self, database: PathBuf, keyfile: Option<PathBuf>, base: String) -> &UnlockLink {
        self.link.get_or_init(|| {
            let notifications = self.unlock_notifications.clone();
            let link = UnlockLink::new(
                notifications,
                database,
                keyfile,
                base.clone(),
                self.wall_clock.clone(),
                self.clock.clone(),
            );
            // The fill budget and its passkeys belong to one vault file, as the security keys do.
            self.fill_approvals.set_vault(link.quick.vault());
            self.state.lock().unlock_url = Some(link.url());
            self.writes.set_public_base(Some(base));
            self.merges.set_database(Some(link.database.clone()));
            link
        })
    }

    /// Report the state of this relay client in the broker's status.
    pub fn set_relay(&self, client: Arc<RelayClient>) {
        let _ = self.relay.set(client);
    }

    pub fn link(&self) -> Option<&UnlockLink> {
        self.link.get()
    }

    /// The present link used all its failed attempts.
    pub fn unlock_blocked(&self) -> bool {
        self.link().is_some_and(UnlockLink::is_blocked)
    }

    /// The number of the present unlock link. Approval pages end with the link that made them.
    pub fn link_generation(&self) -> u64 {
        self.link().map_or(0, UnlockLink::generation)
    }

    pub fn unlock_url(&self) -> Option<String> {
        self.state.lock().unlock_url.clone()
    }

    /// Change the unlock link in one step with the state that a new unlock subscription reads. The change gets the
    /// private address that locked answers name.
    fn with_unlock_state(&self, change: impl FnOnce(&mut Option<String>)) {
        change(&mut self.state.lock().unlock_url);
    }

    /// A blocked or replaced link ends every pairing page.
    fn revoke_pairings(&self) {
        self.fill_approvals.revoke_pairings();
        self.mobile.revoke_pages();
        self.extension.revoke_pairings();
    }

    // ----- hooks for the components -----

    /// Tell the page subscriptions how a private write ended.
    pub fn publish_write(&self, handle: &str, kind: Kind, private_page: bool, state: &str) {
        if kind == Kind::Card {
            self.card_save_notifications.publish_save(handle, state);
        }
        if private_page {
            self.write_notifications.publish_save(handle, state);
        }
    }

    /// The entries that a person selected in a browser belong to an earlier revision now.
    pub fn clear_selections(&self) {
        self.extension.clear_selections();
    }

    /// Tell the fill log which entry the running fill uses.
    fn note_entry(&self, entry: &EntryRef) {
        self.note_fill(|note| note.add_entry(entry.vault(), entry.entry));
    }

    /// The fill log names the staged entry of a generated password.
    pub fn note_generated(&self, values: &Fields, mode: &'static str) {
        self.note_fill(|note| {
            note.title = Some(values.get("title").cloned());
            note.site = Some(values.get("url").cloned());
            note.mode = Some(mode.to_owned());
        });
    }

    /// Tell the fill log about the fill that this thread runs. Without one this does nothing.
    pub fn note_fill(&self, change: impl FnOnce(&mut Note)) {
        NOTE.with_borrow_mut(|note| note.as_mut().map(change));
    }
}
