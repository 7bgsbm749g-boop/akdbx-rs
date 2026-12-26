//! The paired Android phones: one approved credential provider each, for one unlock of the broker.
//!
//! The device hash that a phone shows commits to both the public key of the page server's TLS certificate and the
//! signing key in the phone's Keystore, and the phone pins that TLS key on every later connection. Only the command
//! line makes a pairing link. The private page behind it lets the provider vouch for the Android caller and for the
//! presence of the user, as the browser extension does for a browser. No client can download the vault here.
//!
//! The first signed call after the approval must have the attestation of the phone's key
//! ([`crate::android_attestation`]): the key is in the secure hardware, needs the user's biometric or screen lock for
//! each use, and belongs to the official app. Until then the grant answers nothing. Each password, code or passkey
//! sign-in that a phone receives adds a line to the fill log.
//!
//! AKDBX Remote is another app with its own signing domain. Its grant reaches only [`crate::android_remote`]: no vault
//! entry, and no attested key, because it answers the broker with no user at the screen and also runs on emulators.
//!
//! Lock order: the vault lock, then the table of phones, then the state of one grant. A blocked unlock link revokes the
//! pairing pages with the broker's state lock held, so nothing here reads the open vault while it holds the table.

pub mod code;
mod requests;
mod routes;
#[cfg(all(test, target_os = "linux"))]
mod tests;

pub use routes::PhoneRoutes;

use crate::android_attestation::{AttestedKey, Rules};
use crate::android_remote::{self, Assistance};
use crate::broker::Broker;
use crate::clock::Clock;
use crate::entries::group_for;
use crate::fill_approvals::Approved;
use crate::json::{self, Object, Value, json, refused};
use crate::notifications::StateError;
use crate::notifications::pairing::is_device;
use crate::random;
use akdbx_kdbx::Vault;
use parking_lot::{Mutex, RwLock};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

/// The private page that pairs a phone, and the address of the phone's own requests.
pub const PAIR_ROUTE: &str = "/android/pair";
pub const API_ROUTE: &str = "/android/v1";
/// The requests of the command line that need no open vault.
pub const CONTROL: [&str; 5] =
    ["android-pair", "android-unpair", "android-pairing-status", "android-remote-pair", "android-remote"];

/// The seconds that a pairing link works.
const LINK_LIFETIME: f64 = 600.0;
const MAX_PENDING: usize = 16;
/// A phone that announced its key can be paired by its short code for this long; at most this many at once.
const ANNOUNCE_LIFETIME: f64 = 1800.0;
const MAX_ANNOUNCED: usize = 64;
/// The wait for the vault before a pairing link is made without a check of its groups.
const GROUP_CHECK_WAIT: Duration = Duration::from_secs(1);

const NOT_A_CODE: &str = "use the device code shown by AKDBX, such as ABCD-EFGH";
const UNKNOWN_CODE: &str = "no phone shows this code: in AKDBX select Show device code (or connect to the broker \
                            again), then run the command again within 30 minutes";
const SHARED_CODE: &str = "more than one phone shows this code: in AKDBX select Show full code, then run the command \
                           with those 32 digits";
const NO_GROUP: &str =
    "each group must name exactly one vault group outside the recycle bin, by its full path";

/// What a pairing link asks the user to approve.
#[derive(Clone)]
struct Pairing {
    device: String,
    until: f64,
    passwords: bool,
    register: bool,
    /// Without a site or a group there is no limit.
    sites: Vec<String>,
    groups: Vec<String>,
    /// The code as the phone shows it.
    shown: String,
    /// For AKDBX Remote, which gets no vault entry.
    is_remote: bool,
}

/// The approved rights of one phone, until the vault locks.
struct Grant {
    pairing: Pairing,
    /// The named groups by their identity, so that a rename or a move keeps them.
    groups: Vec<Uuid>,
    /// Makes the references to the accounts that the phone may choose.
    key: Zeroizing<[u8; 32]>,
    state: Mutex<GrantState>,
    /// The sessions of AKDBX Remote. The provider has none.
    remote: Option<Mutex<Assistance>>,
}

#[derive(Default)]
struct GrantState {
    /// Each signed request uses up one challenge.
    challenges: HashMap<String, f64>,
    /// The registrations of the last minutes, so that a repeated one makes no second key.
    creates: HashMap<(String, Vec<u8>), f64>,
    /// The account lists that the phone may still choose from.
    selections: HashMap<String, f64>,
    attested: Option<AttestedKey>,
}

#[derive(Default)]
struct Phones {
    /// By the token of the link.
    pending: HashMap<String, Pairing>,
    /// By the device hash.
    grants: HashMap<String, Arc<Grant>>,
    /// Phones that asked for a short code. This needs no secret, only the TLS connection.
    announced: HashMap<String, f64>,
}

/// What the private page shows of a pairing.
struct PairingView {
    is_remote: bool,
    code: String,
    rights: Vec<&'static str>,
    scope: Vec<String>,
}

pub struct Mobile {
    clock: Clock,
    phones: Mutex<Phones>,
    /// What the attestation of a phone's key must show.
    pub rules: RwLock<Rules<'static>>,
    /// The page server ends TLS itself, so that a phone can pin its key.
    serves_https: AtomicBool,
}

/// The groups of a vault by their paths. A path that names no group, or more than one, is refused.
fn find_groups(vault: &Vault, paths: &[String]) -> Result<Vec<Uuid>, &'static str> {
    let all = vault.groups();
    let find = |path: &String| {
        let uuid = group_for(vault, path, true).ok()?.uuid(vault)?;
        (all.iter().filter(|group| group.uuid(vault) == Some(uuid)).count() == 1).then_some(uuid)
    };
    paths.iter().map(find).collect::<Option<_>>().ok_or(NO_GROUP)
}

/// The site hosts and group paths of a pairing request.
fn limits(request: &Object) -> Result<(Vec<String>, Vec<String>), String> {
    let list = |name| match request.get(name) {
        None => Some(Vec::new()),
        // Another value than a text is no site and no group, as an empty text.
        Some(items) => Some(items.as_array()?.iter().map(|item| item.as_str().unwrap_or_default()).collect()),
    };
    match (list("sites"), list("groups")) {
        (Some(sites), Some(groups)) => code::limits(&sites, &groups),
        _ => Err(code::too_many()),
    }
}

/// A right that a request gives unless it says otherwise.
fn allows(request: &Object, name: &str) -> bool {
    request.get(name).is_none_or(|value| *value == Value::Bool(true))
}

impl Phones {
    fn prune_announced(&mut self, now: f64) {
        self.announced.retain(|_, until| *until > now);
    }

    fn is_pending(&self, device: &str, now: f64) -> bool {
        self.pending.values().any(|item| item.device == device && item.until > now)
    }

    /// The device hash that a short code names. Only one phone may show the code.
    fn resolve(&mut self, short: &str, now: f64) -> Result<String, &'static str> {
        self.prune_announced(now);
        let pending = self.pending.values().filter(|item| item.until > now).map(|item| &item.device);
        let known: BTreeSet<&String> =
            self.announced.keys().chain(self.grants.keys()).chain(pending).collect();
        let mut found = known.into_iter().filter(|device| code::short_code(device).as_deref() == Some(short));
        match (found.next(), found.next()) {
            (None, _) => Err(UNKNOWN_CODE),
            (Some(device), None) => Ok(device.clone()),
            _ => Err(SHARED_CODE),
        }
    }
}

impl Mobile {
    pub fn new(clock: Clock) -> Self {
        Mobile {
            clock,
            phones: Mutex::default(),
            rules: RwLock::new(Rules::default()),
            serves_https: AtomicBool::new(false),
        }
    }

    /// The page server now ends TLS itself.
    pub fn set_https(&self) {
        self.serves_https.store(true, Ordering::SeqCst);
    }

    // ----- requests of the command line -----

    /// Answer one of [`CONTROL`].
    pub fn control(&self, broker: &Broker, action: &str, request: &Object) -> Value {
        let given = request.get("device").and_then(Value::as_str).unwrap_or_default();
        let short = code::is_short(given).then_some(given);
        let device = match short {
            Some(short) => self.phones.lock().resolve(short, self.clock.now()),
            None if is_device(given) => Ok(given.to_owned()),
            None => Err(NOT_A_CODE),
        };
        let device = match device {
            Ok(device) => device,
            Err(error) => return refused(error),
        };
        let mut answer = match action {
            "android-pairing-status" => return self.status(broker, &device),
            "android-remote" => return self.assist(broker, request, &device),
            "android-unpair" => {
                let grant = {
                    let mut phones = self.phones.lock();
                    phones.pending.retain(|_, item| item.device != device);
                    phones.grants.remove(&device)
                };
                if grant.is_some_and(|grant| grant.remote.is_none()) {
                    // A request that already has the vault ends before the answer. It also needs the table.
                    drop(broker.lock_vault());
                }
                json!({"ok": true, "device": device})
            }
            _ => match self.stage(broker, request, &device, short, action == "android-remote-pair") {
                Ok(answer) => answer,
                Err(error) => return refused(error),
            },
        };
        if let Some(short) = short {
            answer["code"] = json!(short);
        }
        answer
    }

    fn status(&self, broker: &Broker, device: &str) -> Value {
        let phones = self.phones.lock();
        let grant = phones.active_grant(broker, device);
        let has = |right: fn(&Pairing) -> bool| grant.is_some_and(|grant| right(&grant.pairing));
        json!({"ok": true, "device": device, "paired": grant.is_some(),
               "pending": phones.is_pending(device, self.clock.now()),
               "register": has(|pairing| pairing.register), "passwords": has(|pairing| pairing.passwords)})
    }

    /// A request of the command line for the session of a phone with AKDBX Remote.
    fn assist(&self, broker: &Broker, request: &Object, device: &str) -> Value {
        let phones = self.phones.lock();
        let remote = phones.active_grant(broker, device).and_then(|grant| grant.remote.as_ref());
        match remote {
            Some(remote) => remote.lock().control(request, self.clock.now()),
            None => refused("this device is not paired: run akdbx android remote-pair CODE"),
        }
    }

    /// Make a pairing link.
    fn stage(
        &self,
        broker: &Broker,
        request: &Object,
        device: &str,
        short: Option<&str>,
        is_remote: bool,
    ) -> Result<Value, String> {
        let base = broker.writes.public_base();
        let (sites, groups) = if is_remote { Default::default() } else { limits(request)? };
        // An early answer when the vault is open and not busy. The approval checks the groups again in any case.
        if !groups.is_empty()
            && let Some(_vault) = broker.try_lock_vault_for(GROUP_CHECK_WAIT)
            && let Some(open) = broker.vault()
        {
            find_groups(&open.vault, &groups)?;
        }
        let is_served = !broker.unlock_blocked() && self.serves_https.load(Ordering::SeqCst);
        let Some(base) = base.filter(|base| !base.is_empty() && is_served) else {
            return Err("an unblocked broker HTTPS listener is required for Android pairing".to_owned());
        };
        let now = self.clock.now();
        let mut phones = self.phones.lock();
        phones.pending.retain(|_, item| item.until > now && item.device != device);
        if phones.pending.len() >= MAX_PENDING {
            return Err("too many pending Android pairings".to_owned());
        }
        let token = random::url_safe(32);
        let mut answer = json!({"ok": true, "device": device,
                                "pairing_url": format!("{base}{PAIR_ROUTE}?token={token}")});
        answer["sites"] = json!(sites);
        answer["groups"] = json!(groups);
        let pairing = Pairing {
            device: device.to_owned(),
            until: now + LINK_LIFETIME,
            passwords: !is_remote && allows(request, "passwords"),
            register: !is_remote && allows(request, "register"),
            sites,
            groups,
            shown: short.map_or_else(|| code::in_fours(device), str::to_owned),
            is_remote,
        };
        phones.pending.insert(token, pairing);
        Ok(answer)
    }

    /// Register a webhook for the pairing of one phone.
    ///
    /// The table stays locked until the registration, so no approval can fall between the check and it. A new link can
    /// exist beside the old grant until the user approves the new rights.
    pub fn subscribe_paired(&self, broker: &Broker, request: &Object) -> Result<Value, StateError> {
        let device = request.get("code").and_then(Value::as_str).unwrap_or_default();
        let phones = self.phones.lock();
        let paired =
            phones.active_grant(broker, device).is_some() && !phones.is_pending(device, self.clock.now());
        broker.pairing_notifications.subscribe_android(request, paired)
    }

    // ----- the private page -----

    /// `None` for a link that is over.
    fn pairing_view(&self, token: &str) -> Option<PairingView> {
        let phones = self.phones.lock();
        let item = phones.pending.get(token).filter(|item| item.until > self.clock.now())?;
        if item.is_remote {
            let rights = vec![
                "Show the phone to your agent and let it tap, scroll and type there, each time you allow a session on \
                 the phone",
            ];
            let scope = [
                "One app or the whole device: you choose on the phone for each session",
                "Nothing in your vault",
            ];
            return Some(PairingView {
                is_remote: true,
                code: item.shown.clone(),
                rights,
                scope: scope.map(str::to_owned).to_vec(),
            });
        }
        let mut rights = vec!["Sign in with passkeys"];
        if item.register {
            rights.push("Create passkeys");
        }
        if item.passwords {
            rights.push("Receive passwords and authenticator codes");
        }
        // In quotes, so that a group name with a comma or spaces cannot look like another group.
        let names: Vec<String> = item.groups.iter().map(|group| json::canonical(&json!(group))).collect();
        let sites = item.sites.iter().map(|site| format!("{site} and its subdomains"));
        let groups = names.iter().map(|name| format!("Entries in the group {name} and its subgroups"));
        let mut scope: Vec<String> = sites.chain(groups).collect();
        if scope.is_empty() {
            scope.push("Every site and entry in your vault".to_owned());
        }
        if let Some(first) = names.first().filter(|_| item.register) {
            scope.push(format!("New passkeys go to the group {first}"));
        }
        Some(PairingView { is_remote: false, code: item.shown.clone(), rights, scope })
    }

    /// Whether this token is a live link.
    pub fn issued(&self, token: &str) -> bool {
        self.pairing_view(token).is_some()
    }

    /// Whether this token is a link for AKDBX Remote.
    fn is_remote(&self, token: &str) -> bool {
        self.phones.lock().pending.get(token).is_some_and(|item| item.is_remote)
    }

    /// The longest body that a phone may send now.
    fn body_limit(&self) -> usize {
        let now = self.clock.now();
        let phones = self.phones.lock();
        let mut remotes = phones.grants.values().filter_map(|grant| grant.remote.as_ref());
        if remotes.any(|remote| remote.lock().awaits_screen(now)) {
            android_remote::MAX_SCREEN_BODY
        } else {
            routes::MAX_BODY
        }
    }

    /// Give a phone its rights, after the page checked the vault credentials.
    fn approve(&self, broker: &Broker, token: &str) -> Approved {
        let _vault = broker.lock_vault();
        let open = broker.vault();
        let mut phones = self.phones.lock();
        let pairing = phones.pending.remove(token).filter(|item| item.until > self.clock.now());
        let (Some(pairing), Some(open)) = (pairing, open) else { return Approved::Gone };
        let groups = match find_groups(&open.vault, &pairing.groups) {
            Ok(groups) => groups,
            Err(error) => return Approved::Failed(error),
        };
        let device = pairing.device.clone();
        let key = Zeroizing::new(random::bytes());
        let remote = pairing.is_remote.then(Mutex::default);
        let body = if pairing.is_remote {
            "<p>Approved. Start a session in AKDBX Remote on the phone. The pairing lasts until the vault locks or the \
             broker restarts.</p>"
        } else {
            "<p>Approved. Select Check approval on the phone to finish the pairing. It lasts until the vault locks or \
             the broker restarts.</p>"
        };
        let grant = Grant { pairing, groups, key, state: Mutex::default(), remote };
        phones.grants.insert(device.clone(), Arc::new(grant));
        // With the table still locked: a subscription comes before this or finds the grant.
        broker.pairing_notifications.publish(Some(&device), None);
        Approved::Page { title: "Android approval granted", body: body.to_owned() }
    }

    /// End every pairing link. A link from before a block or a new unlock link must not get the new attempts.
    pub fn revoke_pages(&self) {
        self.phones.lock().pending.clear();
    }

    /// End every link and every grant, at a lock of the vault.
    pub fn revoke_all(&self) {
        let mut phones = self.phones.lock();
        phones.pending.clear();
        phones.grants.clear();
    }
}

impl Phones {
    /// A lock stops the use of the vault before it clears the grants, and a grant ends with that use.
    fn active_grant(&self, broker: &Broker, device: &str) -> Option<&Arc<Grant>> {
        let session = broker.session.state();
        // Running work can still renew an idle time that is over.
        let ended =
            session.closing || session.deadline.is_none() || session.due() && session.active_work == 0;
        if ended { None } else { self.grants.get(device) }
    }
}
