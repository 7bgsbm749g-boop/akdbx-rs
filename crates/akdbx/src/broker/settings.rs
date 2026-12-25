//! How a broker starts, and the parts that it is made of.

use super::{Broker, HANDLE_TTL, OpenVault, State};
use crate::android_route::{self, AndroidTargets};
use crate::browser_card::BrowserCards;
use crate::browser_code::BrowserCodes;
use crate::browser_identity::BrowserIdentities;
use crate::browser_password::BrowserPasswords;
use crate::browser_password::endpoint::Profile;
use crate::browser_slots::BrowserSlots;
use crate::cards::{self, Cards, Route};
use crate::clock::Clock;
use crate::desktop_lock::LockEvents;
use crate::extension_route::{ExtensionHub, FillRoute, RoutedTargets, Routes};
use crate::fill_approvals::FillApprovals;
use crate::fill_log::FillLog;
use crate::identities::{self, Identities};
use crate::merge::MergeManager;
use crate::mobile::Mobile;
use crate::native_fields::{FillFields, NativeFields};
use crate::notifications::{
    CardSaveNotifications, Options, PairingNotifications, SmsNotifications, StateError, StatePaths,
    UnlockNotifications, WriteNotifications,
};
use crate::passkey_window::PasskeyWindow;
use crate::passkeys::PasskeyManager;
use crate::secrets_capture::SecretCaptures;
use crate::sink_helper;
use crate::sms::SmsInbox;
use crate::ssh_keys::SshKeys;
use crate::target::{self, WindowRoute};
use crate::vault_lock::VaultSession;
use crate::writes::{self, Writes};
use parking_lot::{Mutex, ReentrantMutex};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, OnceLock, Weak};

pub struct Settings {
    /// A vault that is open from the start.
    pub vault: Option<OpenVault>,
    /// The idle seconds after which the vault locks.
    pub lock_timeout: u64,
    pub clock: Clock,
    pub wall_clock: Clock,
    pub password_browser_profile: Option<PathBuf>,
    pub card_browser_profile: Option<PathBuf>,
    /// A folder of agent desktop slots, in place of the single profiles. Each pin request then names its slot.
    pub browser_profile_root: Option<PathBuf>,
    /// The waiting subscriptions of the broker. The other private state lies beside this file.
    pub notification_state: Option<PathBuf>,
    pub state_paths: StatePaths,
    pub sms_sources: Option<PathBuf>,
    pub android_devices: Option<PathBuf>,
    /// Where a saved secret may be delivered.
    pub sinks: sink_helper::Config,
    /// How windows get their keys. `None` takes the way of this system.
    pub windows: Option<Box<dyn WindowRoute>>,
    /// The route of a fill in a browser whose request names none.
    pub fill_route: FillRoute,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            vault: None,
            lock_timeout: 3600,
            clock: Clock::monotonic(),
            wall_clock: Clock::wall(),
            password_browser_profile: None,
            card_browser_profile: None,
            browser_profile_root: None,
            notification_state: None,
            state_paths: StatePaths::default(),
            sms_sources: None,
            android_devices: None,
            sinks: sink_helper::Config::default(),
            windows: None,
            fill_route: FillRoute::default(),
        }
    }
}

#[derive(Debug)]
pub enum StartError {
    /// Settings that exclude each other.
    Settings(&'static str),
    /// Saved state that cannot be read or trusted.
    State(StateError),
    /// Other state that cannot be read or trusted.
    Text(String),
    Io(std::io::Error),
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StartError::Settings(message) => f.write_str(message),
            StartError::State(error) => error.fmt(f),
            StartError::Text(message) => f.write_str(message),
            StartError::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for StartError {}

impl From<StateError> for StartError {
    fn from(error: StateError) -> Self {
        StartError::State(error)
    }
}

/// The same path with more text at its end.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(suffix);
    name.into()
}

/// The broker as its own parts reach it: they are made before it.
#[derive(Clone, Default)]
pub(super) struct Owner(Arc<OnceLock<Weak<Broker>>>);

impl Owner {
    pub fn broker(&self) -> Option<Arc<Broker>> {
        self.0.get().and_then(Weak::upgrade)
    }
}

/// Ends the subscriptions of a page at its deadline.
fn expiry(owner: &Owner, end: fn(&Broker, &str)) -> Arc<dyn Fn(&str) + Send + Sync> {
    let owner = owner.clone();
    Arc::new(move |handle| {
        if let Some(broker) = owner.broker() {
            end(&broker, handle);
        }
    })
}

impl Broker {
    pub fn new(vault: Option<OpenVault>, lock_timeout: u64, clock: Clock, wall_clock: Clock) -> Arc<Broker> {
        Broker::start(Settings { vault, lock_timeout, clock, wall_clock, ..Settings::default() })
            .expect("a broker without saved state always starts")
    }

    pub fn start(settings: Settings) -> Result<Arc<Broker>, StartError> {
        let Settings { clock, wall_clock, .. } = settings;
        let single = settings.password_browser_profile.is_some() || settings.card_browser_profile.is_some();
        if settings.browser_profile_root.is_some() && single {
            return Err(StartError::Settings(
                "use either a browser profile root or single browser profiles, not both",
            ));
        }
        let slots = settings.browser_profile_root.as_deref().map(BrowserSlots::new);
        let slots = slots.transpose().map_err(StartError::Io)?;
        let owner = Owner::default();
        let state = |suffix: &str| {
            let path = settings.notification_state.as_deref();
            let path = path.map(|path| if suffix.is_empty() { path.into() } else { beside(path, suffix) });
            let mut options = Options::new(path);
            options.clock = clock.clone();
            options
        };
        let unlock_notifications = Arc::new(UnlockNotifications::new(state(""), settings.state_paths)?);
        let card_expiry = expiry(&owner, |broker, handle| {
            broker.end_page(handle, |state| broker.card_save_notifications.publish_save(handle, state));
        });
        let write_expiry = expiry(&owner, |broker, handle| {
            broker.end_page(handle, |state| broker.write_notifications.publish_save(handle, state));
        });
        let sms = SmsInbox::open(settings.sms_sources.as_deref(), clock.clone(), wall_clock.clone())
            .map_err(|error| StartError::Text(error.to_string()))?;
        let sms_notifications = Arc::new(SmsNotifications::new(state(".sms"))?);
        let events = sms_notifications.clone();
        sms.on_text(move |source, message| events.publish_text(source, message));
        let events = sms_notifications.clone();
        sms.on_any_text(move |source, message, result| events.publish_any(source, message, result));
        let fields = FillFields { card: &cards::FILL_FIELDS, identity: identities::FILL_FIELDS };
        let extension = Arc::new(ExtensionHub::new(clock.clone(), settings.fill_route));
        let native = Arc::new(NativeFields::new(clock.clone(), fields));
        let android = Arc::new(AndroidTargets::new(
            settings.android_devices,
            clock.clone(),
            android_route::services(&cards::FILL_FIELDS, identities::ANDROID_FILL_FIELDS),
        ));
        let card_profile = settings.card_browser_profile.map(Profile::Folder);
        let other_profile =
            settings.password_browser_profile.clone().map(Profile::Folder).or_else(|| card_profile.clone());
        let apps = Some((native.clone(), android.clone()));
        let card_targets = Arc::new(RoutedTargets::new(
            BrowserCards::new(card_profile, slots.clone(), clock.clone()),
            extension.clone(),
            apps.clone(),
        ));
        let identity_targets = Arc::new(RoutedTargets::new(
            BrowserIdentities::new(other_profile.clone(), slots.clone(), clock.clone()),
            extension.clone(),
            apps,
        ));
        // The text commands look for a code field of an application or a device by themselves.
        let codes = BrowserCodes::new(other_profile, slots.clone(), clock.clone());
        let code_targets = RoutedTargets::new(codes, extension.clone(), None);
        let broker = Arc::new(Broker {
            session: VaultSession::new(settings.lock_timeout, settings.vault.is_some()),
            handle_ttl: HANDLE_TTL,
            vault_lock: ReentrantMutex::new(()),
            keyboard_lock: Mutex::new(()),
            state: Mutex::new(State { vault: settings.vault.map(Arc::new), ..Default::default() }),
            writes: Writes::default(),
            cards: Cards { targets: Route::new(Routes(card_targets.clone())) },
            identities: Identities { targets: Route::new(Routes(identity_targets.clone())) },
            extension,
            mobile: Mobile::new(clock.clone()),
            passkeys: PasskeyManager::default(),
            passkey_window: PasskeyWindow::default(),
            ssh: SshKeys::default(),
            lock_events: LockEvents::default(),
            restoring: AtomicBool::new(false),
            sweeper: Default::default(),
            merges: MergeManager::new(Arc::new(owner.clone())),
            secrets: SecretCaptures::new(settings.sinks),
            relay: OnceLock::new(),
            sms,
            link: OnceLock::new(),
            locks: AtomicU64::new(0),
            windows: settings.windows.unwrap_or_else(|| target::platform(clock.clone(), slots.clone())),
            native,
            passwords: BrowserPasswords::new(
                settings.password_browser_profile.map(Profile::Folder),
                slots,
                clock.clone(),
            ),
            android,
            card_targets,
            identity_targets,
            code_targets,
            fill_log: FillLog::new(wall_clock.clone()),
            fill_approvals: FillApprovals::new(unlock_notifications.clone(), wall_clock.clone()),
            card_save_notifications: CardSaveNotifications::new(state(".card-saves"), card_expiry)?,
            write_notifications: WriteNotifications::new(state(".writes"), write_expiry)?,
            pairing_notifications: PairingNotifications::new(state(".pairings"))?,
            sms_notifications,
            unlock_notifications,
            clock,
            wall_clock,
        });
        let _ = owner.0.set(Arc::downgrade(&broker));
        Ok(broker)
    }

    /// The deadline of a save page came: report its result, or that its time is over.
    fn end_page(&self, handle: &str, publish: impl FnOnce(&str)) {
        let _vault = self.lock_vault();
        let state = self.writes.state_of(handle).filter(|state| *state != writes::State::Pending);
        publish(state.map_or("expired", |state| state.name()));
    }

    /// Save the waiting subscriptions and stop their deliveries, each as far as it can.
    pub fn close_notifications(&self) {
        let _ = self.unlock_notifications.close();
        let _ = self.card_save_notifications.close();
        let _ = self.write_notifications.close();
        let _ = self.pairing_notifications.close();
        let _ = self.sms_notifications.close();
    }

    /// Send the notices that a restart held back. Call this only when the broker's socket listens. A notice about
    /// a blocked link was lost with the restart, so the waiting subscriptions get it again.
    pub fn resume_notifications(&self) {
        self.card_save_notifications.resume();
        self.write_notifications.resume();
        if self.unlock_blocked() {
            self.unlock_notifications.publish_blocked();
        }
    }
}
