//! `serve`: run the broker with its private pages, the relay, the SSH agent and the lock watch.

mod handoff;

use super::locate::UnlockOrigin;
use super::output::{Step, Stop, stop, warn};
use super::relay::EXTENSION_FOLLOWS;
use super::request::same_origin;
use crate::args::Matches;
use crate::broker::serve::serve;
use crate::broker::{Broker, Settings};
use crate::broker_identity::{self, IdentityError, IdentityStore};
use crate::desktop_lock::watch_locks;
use crate::extension_route::{ExtensionRoutes, FillRoute};
use crate::local_https::{LoopbackHttpsServer, is_loopback_origin};
use crate::mobile::PhoneRoutes;
use crate::notifications::{StateError, StatePaths};
use crate::relay::{
    self, ClientOptions, Endpoint, Held, LockError, Refresh, RefreshOptions, RelayClient, RelayConfig,
    RelayStore,
};
use crate::runtime::{serves_another_user, set_client_uid};
use crate::ssh_agent::{self, AgentServer};
use crate::web::{
    AllRoutes, LocalPage, Parts, UnixPageServer, start_local_unlock_server, start_unlock_server,
};
use crate::{devtools_handoff, memory_guard, paths, runtime, secrets_capture, versions};
use handoff::Offer;
use sha2::{Digest, Sha256};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::flag;
use signal_hook::low_level::pipe;
use std::ffi::OsString;
use std::io;
use std::net::TcpListener;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// How long each thread of the relay client may take to end.
const RELAY_STOP: Duration = Duration::from_secs(5);

/// The path of an option, with the user's home folder in place of `~`.
fn expanded(args: &Matches, name: &str) -> Option<PathBuf> {
    args.path(name).map(paths::expand_user)
}

/// The same path with more text at its end.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(suffix);
    name.into()
}

// ----- the files of the broker's state -----

/// The saved state of a broker in the user's persistent state folder. The runtime folder with the socket is
/// cleared at a logout or a restart of the computer. Each socket has its own file.
fn persistent_state(socket: &Path, kind: &str) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let root = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from).filter(|root| root.is_absolute());
    let root = root.unwrap_or_else(|| paths::home().unwrap_or_default().join(".local/state"));
    let socket = broker_identity::real_path(socket).unwrap_or_else(|_| paths::absolute(socket));
    let key = versions::hex(&Sha256::digest(socket.as_os_str().as_bytes()));
    root.join("akdbx").join(format!("{kind}-{key}.json"))
}

/// The files of a broker at this socket.
struct State {
    notifications: PathBuf,
    paths: StatePaths,
    sms_sources: PathBuf,
}

impl State {
    fn of(args: &Matches, socket: &Path) -> State {
        // The other files lie beside a notification state that the user chose.
        let chosen = args.path("notification_state").map(Path::to_owned);
        let sms_sources = expanded(args, "sms_sources")
            .or_else(|| chosen.as_deref().map(|path| beside(&paths::expand_user(path), ".sms-sources")))
            .unwrap_or_else(|| persistent_state(socket, "sms-sources"));
        let blocked = chosen.is_none().then(|| persistent_state(socket, "unlock-blocked"));
        State {
            notifications: chosen.unwrap_or_else(|| beside(socket, ".unlock-notifications.json")),
            paths: StatePaths { blocked, ..StatePaths::default() },
            sms_sources,
        }
    }
}

/// The command that repairs a folder which failed its check: the folder that others can replace, else the state
/// folder.
fn folder_fix(problem: &runtime::RuntimeError, folder: &Path) -> String {
    match problem {
        runtime::RuntimeError::UntrustedAncestor(reason, path) if reason.contains("replaceable") => {
            format!("chmod go-w {}", path.display())
        }
        _ => format!("chmod 700 {}", folder.display()),
    }
}

/// Refuse to start on a saved block of the unlock link that cannot be trusted. Such a file must neither block a
/// broker without a way out nor unblock it without a word.
fn check_unlock_block(broker: &Broker) -> Step<()> {
    let notifications = &broker.unlock_notifications;
    let path = notifications.blocked_path().unwrap_or_default();
    let folder = path.parent().unwrap_or(Path::new("/"));
    let Err(error) = notifications.load_unlock_blocked() else {
        if let Some(problem) = notifications.unlock_block_folder_problem() {
            let fix = folder_fix(&problem, folder);
            warn(&format!(
                "akdbx: cannot save a blocked unlock link in {} ({problem}). The unlock link still blocks after \
                 three failed attempts, but only until the broker stops. To keep a block across restarts, make \
                 each folder private to you (for example: {fix}), or start with --notification-state FILE in a \
                 private folder.",
                folder.display()
            ));
        }
        return Ok(());
    };
    // The error of a folder names the folder. The error of a file has no detail.
    let (detail, fix) = match &error {
        StateError::Folder(problem) => (format!(" ({problem})"), folder_fix(problem, folder)),
        _ => (String::new(), format!("chmod 700 {}", folder.display())),
    };
    warn(&format!(
        "refusing to start: the saved unlock-link block {} cannot be trusted{detail}. {} and each folder above it \
         must be owned by you or root and not writable by group or others (for example: {fix}), and the file must \
         be a regular file you own with mode 0600. Fix the permissions, or start with --notification-state FILE \
         in a private folder.",
        path.display(),
        folder.display()
    ));
    broker.close_notifications();
    Err(Stop(2))
}

// ----- the relay -----

/// The relay that serves the private pages. Its lock keeps another broker away.
struct Relay {
    config: RelayConfig,
    store: RelayStore,
    moved: Vec<String>,
    _lock: Held,
}

/// The enabled relay of this account, unless the options name another origin.
fn saved_relay(args: &Matches, origin: &UnlockOrigin) -> Step<Option<(RelayConfig, RelayStore)>> {
    let required = args.flag("relay");
    if origin.explicit && !required {
        return Ok(None);
    }
    let Some(store) = RelayStore::of_account() else { return Ok(None) };
    let load = || {
        let config = store.load()?.filter(|config| config.enabled);
        let certificate = config.as_ref().map(|config| store.certificate(&config.name)).transpose()?;
        Ok(config.map(|config| (config, certificate.flatten())))
    };
    let (config, certificate) = match load() {
        Err(_) if !required && !store.folder.exists().unwrap_or(true) => return Ok(None),
        Err::<_, relay::FolderError>(error) => {
            return stop(&format!(
                "refusing to start: the saved relay configuration cannot be trusted ({error}). Fix it, run \
                 'akdbx relay disable --forget', or start with --unlock-origin."
            ));
        }
        Ok(None) if required => {
            return stop("--relay needs an enabled relay: run 'akdbx relay enable' first");
        }
        Ok(None) => return Ok(None),
        Ok(Some(found)) => found,
    };
    if origin.explicit && !same_origin(&origin.origin, &config.origin()) {
        return stop(&format!(
            "--relay sets the origin itself ({}): remove --unlock-origin and --unlock-url",
            config.origin()
        ));
    }
    if ["tls_cert", "tls_key", "local_port"].iter().any(|name| args.is_set(name)) {
        return stop(
            "the akdbx relay is enabled: it sets the origin, the certificate and the loopback port itself. Remove \
             --tls-cert, --tls-key and --local-port, or run 'akdbx relay disable', or set --unlock-origin to serve \
             without the relay",
        );
    }
    if certificate.is_none() {
        let rotating = store.load_rotation().is_ok_and(|rotation| rotation.is_some());
        let next = if rotating { "rotate' again to finish the new name" } else { "enable' again" };
        return stop(&format!("the relay has no usable certificate yet: run 'akdbx relay {next}"));
    }
    Ok(Some((config, store)))
}

/// Take the relay's present public port and control address. A failed check keeps the saved ones.
///
/// A session that waits for this broker has a short time, so the whole check then has one deadline. A later answer
/// changes nothing: only this start saves what it uses.
fn refresh(store: &RelayStore, config: &RelayConfig, hurry: bool) -> Refresh {
    #[cfg(target_os = "linux")]
    if hurry {
        use crate::restart_handoff::{RELAY_DEADLINE, RELAY_TIMEOUT};
        let (sender, receiver) = std::sync::mpsc::channel();
        let (thread_store, saved) = (store.clone(), config.clone());
        let check = move || {
            let options = RefreshOptions { timeout: RELAY_TIMEOUT, save: false, ..RefreshOptions::default() };
            let _ = sender.send(relay::refresh(&thread_store, &saved, options));
        };
        let started = std::thread::Builder::new().name("akdbx-relay-check".to_owned()).spawn(check);
        let answer = started.ok().and_then(|_| receiver.recv_timeout(RELAY_DEADLINE).ok());
        return answer.map_or_else(
            || Refresh {
                config: config.clone(),
                changes: Vec::new(),
                warning: Some(
                    "the relay did not answer in time at a restart; keeping the saved values".to_owned(),
                ),
            },
            |answer| relay::commit(store, config, answer),
        );
    }
    let _ = hurry;
    relay::refresh(store, config, RefreshOptions::default())
}

fn open_relay(args: &Matches, origin: &UnlockOrigin, hurry: bool) -> Step<Option<Relay>> {
    let Some((config, store)) = saved_relay(args, origin)? else { return Ok(None) };
    let lock = match store.lock() {
        Ok(lock) => lock,
        Err(LockError::Busy) => {
            return stop("refusing to start: another akdbx broker uses the relay now");
        }
        Err(LockError::Folder(error)) => {
            return stop(&format!(
                "refusing to start: the relay directory cannot be trusted ({error}). Fix it, run 'akdbx relay \
                 disable --forget', or start with --unlock-origin."
            ));
        }
    };
    let Refresh { config, changes, warning } = refresh(&store, &config, hurry);
    if let Some(warning) = warning {
        warn(&format!("akdbx relay: warning: {warning}"));
    }
    for change in &changes {
        warn(&format!("akdbx relay: {change}"));
    }
    let present = config.origin();
    if !changes.is_empty() {
        if origin.explicit && !same_origin(&origin.origin, &present) {
            warn(&format!(
                "warning: --unlock-origin names the old relay origin {}; this broker now serves {present}. Remove \
                 --unlock-origin.",
                origin.origin
            ));
        }
        warn(&format!("akdbx relay: the private pages moved to {present}. {EXTENSION_FOLLOWS}"));
    }
    let inherited = std::env::var("AKDBX_UNLOCK_ORIGIN").unwrap_or_default();
    let inherited = crate::text::strip(&inherited).trim_end_matches('/');
    if !inherited.is_empty() && !same_origin(inherited, &present) {
        // This broker does not use the variable, but the other commands do, and would refuse its links.
        warn(&format!(
            "warning: AKDBX_UNLOCK_ORIGIN is {inherited}, but this broker serves the relay origin {present}. Other \
             akdbx commands with this variable will refuse its links: unset AKDBX_UNLOCK_ORIGIN or set it to the \
             relay origin."
        ));
    }
    Ok(Some(Relay { config, store, moved: changes, _lock: lock }))
}

/// A port of 127.0.0.1 that is free now.
fn free_port() -> std::io::Result<u16> {
    Ok(TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port())
}

// ----- the private pages -----

/// How the browser reaches the private pages.
struct Pages {
    /// The origin of the pages.
    base: String,
    /// The loopback page with its own TLS. Without it a proxy brings the requests to a socket.
    https: Option<LocalHttps>,
}

struct LocalHttps {
    certificate: Option<PathBuf>,
    key: Option<PathBuf>,
    port: Option<i64>,
}

impl Pages {
    fn of(args: &Matches, origin: &UnlockOrigin, relay: Option<&Relay>) -> Step<Pages> {
        const UNLOCK_URL: &str =
            "--unlock-url belongs to the Tailscale Serve socket route; the HTTPS page uses --unlock-origin";
        let url = args.text("unlock_url");
        if let Some(relay) = relay {
            if url.is_some() {
                return stop(UNLOCK_URL);
            }
            let port = free_port().or_else(|error| stop(&format!("no free loopback port: {error}")))?;
            let certificate = Some(relay.store.tls_path());
            let https = LocalHttps { key: certificate.clone(), certificate, port: Some(port.into()) };
            return Ok(Pages { base: relay.config.origin(), https: Some(https) });
        }
        let base = url.filter(|url| !url.is_empty()).unwrap_or(&origin.origin).to_owned();
        let (certificate, key) = (args.path("tls_cert"), args.path("tls_key"));
        let port = args.int("local_port");
        if certificate.is_none() && key.is_none() {
            if port.is_some() || is_loopback_origin(&base) {
                return stop("a loopback unlock origin or --local-port needs --tls-cert and --tls-key");
            }
            return Ok(Pages { base, https: None });
        }
        if url.is_some() {
            return stop(UNLOCK_URL);
        }
        let https = LocalHttps { certificate: certificate.map(Into::into), key: key.map(Into::into), port };
        Ok(Pages { base: origin.origin.clone(), https: Some(https) })
    }

    fn start(
        &self,
        broker: &Arc<Broker>,
        database: &Path,
        keyfile: Option<&Path>,
        socket: &Path,
    ) -> Step<PageServer> {
        let (database, keyfile) = (database.to_owned(), keyfile.map(Path::to_owned));
        let phones = Arc::new(PhoneRoutes::new(broker.clone()));
        let routes = AllRoutes(vec![Arc::new(ExtensionRoutes::new(broker.clone())), phones]);
        let parts = Parts { routes: Arc::new(routes), ..Parts::default() };
        let Some(https) = &self.https else {
            let started = start_unlock_server(broker, database, keyfile, socket, &self.base, parts);
            let (server, url) = started.map_err(|error| failed(&error))?;
            return Ok(PageServer { url, listener: Listener::Socket(server) });
        };
        let page = LocalPage {
            public_base_url: &self.base,
            certificate: https.certificate.as_deref(),
            private_key: https.key.as_deref(),
            local_port: https.port,
            capture_socket: Some(socket),
        };
        let started = start_local_unlock_server(broker, database, keyfile, page, parts, |_| Ok(()));
        let Ok((server, url)) = started else {
            broker.close_notifications();
            return stop(
                "could not start HTTPS unlock; check origin, local port, TLS files and permissions (key mode \
                 0600), and that no other broker uses this port or socket",
            );
        };
        Ok(PageServer { url, listener: Listener::Https(server) })
    }
}

/// The running pages.
struct PageServer {
    url: String,
    listener: Listener,
}

enum Listener {
    Socket(UnixPageServer),
    Https(LoopbackHttpsServer),
}

impl PageServer {
    fn shutdown(&mut self) {
        match &mut self.listener {
            Listener::Socket(server) => server.shutdown(),
            Listener::Https(server) => server.shutdown(),
        }
    }
}

/// The socket of the private pages. With HTTPS of its own the broker takes only the captures of the browser's
/// native host there.
#[cfg(not(target_os = "macos"))]
fn page_socket(args: &Matches, socket: &Path) -> Step<PathBuf> {
    Ok(args.path("unlock_socket").map_or_else(
        || {
            let old = socket.file_name().is_some_and(|name| name == "agentic-kdbx.sock");
            socket.with_file_name(if old { "agentic-kdbx-unlock.sock" } else { "akdbx-unlock.sock" })
        },
        Path::to_owned,
    ))
}

/// The socket of the private pages, after a check of its folder and of the folder of the broker's socket.
#[cfg(target_os = "macos")]
fn page_socket(args: &Matches, socket: &Path) -> Step<PathBuf> {
    use crate::macos;
    let is_default = super::locate::default_socket().is_ok_and(|default| default == socket);
    let pages = args.path("unlock_socket").map_or_else(|| macos::page_socket(socket), Path::to_owned);
    let refusal = match macos::prepare_runtime(socket, is_default) {
        Err(error) => Some(error.to_string()),
        Ok(()) if pages == socket => Some("capture socket must differ from the broker socket".to_owned()),
        Ok(()) => macos::prepare_runtime(&pages, false).err().map(|error| error.to_string()),
    };
    refusal.map_or(Ok(pages), |error| stop(&format!("macOS runtime directory refused: {error}")))
}

/// Sign the origin of the private pages for the browser extension. A failure never stops the broker: an extension
/// then keeps the origin that it trusts, and opens no link on another one.
fn announce_identity(broker: &Broker, socket: &Path) {
    const KEPT: &str = "Extensions keep the origin they trust.";
    let Some(base) = broker.writes.public_base() else { return };
    let announce = || {
        let folder = broker_identity::default_directory()
            .ok_or_else(|| IdentityError::Io(std::io::ErrorKind::NotFound.into()))?;
        IdentityStore::new(&folder, &broker_identity::file_name(socket)?)?.announce(&base)
    };
    match announce() {
        Err(IdentityError::Io(error)) => warn(&format!(
            "warning: the browser extension cannot follow an origin change: the broker identity could not be loaded \
             or saved ({}). {KEPT}",
            relay::os_error_name(&error)
        )),
        Err(error) => {
            warn(&format!("warning: the browser extension cannot follow an origin change: {error}. {KEPT}"));
        }
        Ok(identity) => {
            if identity.changed {
                warn(&format!(
                    "Browser extension: this broker signed its origin {} (sequence {}). A paired extension at \
                     version 0.3.0 or later follows it at its next connection.",
                    identity.origin, identity.seq
                ));
            }
            broker.set_identity(identity);
        }
    }
}

// ----- the signals -----

/// The signals that end the broker in order. Without a handler SIGTERM ends the process at once.
struct Signals {
    interrupted: Arc<AtomicBool>,
    terminated: Arc<AtomicBool>,
    /// It can be read after a signal.
    end: UnixStream,
}

impl Signals {
    fn new(handles_termination: bool) -> io::Result<Signals> {
        let (end, sender) = UnixStream::pair()?;
        let signals = Signals { interrupted: Arc::default(), terminated: Arc::default(), end };
        // A second Ctrl-C ends a broker whose shutdown takes too long.
        flag::register_conditional_shutdown(SIGINT, 128 + SIGINT, signals.interrupted.clone())?;
        flag::register(SIGINT, signals.interrupted.clone())?;
        pipe::register(SIGINT, sender.try_clone()?)?;
        if handles_termination {
            flag::register(SIGTERM, signals.terminated.clone())?;
            pipe::register(SIGTERM, sender)?;
        }
        Ok(signals)
    }
}

// ----- the broker -----

/// The options that name the browser profiles. The slots of a root replace the single profiles.
fn browser_profiles(args: &Matches) -> Step<[Option<PathBuf>; 3]> {
    let [password, card, root] = ["password_browser_profile", "card_browser_profile", "browser_profile_root"]
        .map(|name| args.path(name).map(Path::to_owned));
    if root.is_some() && (password.is_some() || card.is_some()) {
        return stop(
            "--browser-profile-root replaces --password-browser-profile and --card-browser-profile (and their \
             AKDBX_* variables): give only the root",
        );
    }
    Ok([password, card, root])
}

fn start_broker(args: &Matches, socket: &Path, profiles: [Option<PathBuf>; 3]) -> Step<Arc<Broker>> {
    let given = args.word("default_fill_route");
    let route = devtools_handoff::default_route(given, profiles.iter().any(Option::is_some));
    if route != given {
        warn(
            "a broker in its own account on macOS with no CDP profile fills web pages over the extension route by \
             default",
        );
    }
    let sinks = args.path("secret_sinks").map(|path| path.to_string_lossy());
    let sinks = secrets_capture::load_config(sinks.as_deref())
        .or_else(|error| stop(&format!("secret sink configuration refused: {error}")))?;
    let State { notifications, paths, sms_sources } = State::of(args, socket);
    let [password_browser_profile, card_browser_profile, browser_profile_root] = profiles;
    let settings = Settings {
        lock_timeout: args.int("lock_timeout").and_then(|time| time.try_into().ok()).unwrap_or(3600),
        password_browser_profile,
        card_browser_profile,
        browser_profile_root,
        notification_state: Some(notifications),
        state_paths: paths,
        sms_sources: Some(sms_sources),
        // A broker in its own account has no adb server of the user's devices.
        android_devices: args.path("android_devices").filter(|_| !serves_another_user()).map(Path::to_owned),
        sinks,
        fill_route: FillRoute::parse(route).unwrap_or_default(),
        ..Settings::default()
    };
    Broker::start(settings).or_else(|_| {
        stop("could not open the private SMS source state; fix or move it, or use --sms-sources")
    })
}

/// An error that the broker cannot start or go on with.
fn failed(error: &dyn std::fmt::Display) -> Stop {
    warn(&format!("akdbx: {error}"));
    Stop(1)
}

fn start_relay(broker: &Broker, relay: &Relay, server: &PageServer) -> Step<Arc<RelayClient>> {
    let config = relay.config.clone();
    let endpoint = Endpoint::parse(&config.relay).map_err(|error| failed(&error))?;
    let certificate = relay.store.certificate(&config.name).ok().flatten();
    let options = ClientOptions { moved: relay.moved.clone(), ..ClientOptions::default() };
    // The relay brings its connections to the loopback page, which has a TLS of its own.
    let Listener::Https(pages) = &server.listener else {
        return Err(failed(&"the relay needs the loopback HTTPS page"));
    };
    let reload = pages.reloader();
    let reload = Box::new(move |path: &Path| reload(path, path));
    let client =
        RelayClient::new(endpoint, config, relay.store.clone(), pages.port(), reload, certificate, options);
    client.start().map_err(|error| failed(&error))?;
    broker.set_relay(client.clone());
    warn(&format!(
        "Relay: the private pages open at {} on any device, through {}. TLS ends in this broker; the relay cannot \
         read the traffic.",
        relay.config.origin(),
        relay.config.relay
    ));
    Ok(client)
}

fn start_agent(args: &Matches, broker: &Arc<Broker>, socket: &Path) -> Option<AgentServer> {
    let chosen = args.path("ssh_agent_socket");
    if chosen.is_none() && !args.flag("ssh_agent") {
        return None;
    }
    let endpoint = chosen.map_or_else(|| ssh_agent::default_endpoint(socket), Path::to_owned);
    match AgentServer::start(&endpoint, broker.clone()) {
        Ok(server) => {
            warn(&format!(
                "SSH agent: SSH_AUTH_SOCK={} (keys stay in the broker; locked vault: no keys).",
                endpoint.display()
            ));
            broker.ssh.set_agent_endpoint(Some(endpoint));
            Some(server)
        }
        Err(_) => {
            warn(
                "could not start the SSH agent endpoint; check that no other broker uses it and that its folder is \
                 private; the broker runs without it",
            );
            None
        }
    }
}

/// Everything of the broker that listens or connects besides its own socket.
struct Servers {
    broker: Arc<Broker>,
    agent: Option<AgentServer>,
    relay: Option<Arc<RelayClient>>,
    pages: PageServer,
}

impl Servers {
    fn stop_relay(&mut self) {
        if let Some(relay) = self.relay.take() {
            relay.stop(RELAY_STOP);
        }
    }

    fn stop(mut self) {
        if let Some(mut agent) = self.agent.take() {
            agent.stop();
        }
        self.stop_relay();
        self.broker.passwords.close();
        self.pages.shutdown();
    }
}

fn link_message(args: &Matches, broker: &Broker, url: &str) -> String {
    if broker.unlock_blocked() {
        // The link is of no use now, so its address is not printed.
        "Vault locked. The unlock link is blocked after three failed authentication attempts. Ask the user whether \
         they made the failed attempts and want a new link; only after the user confirms, run: akdbx \
         new-unlock-link --user-confirmed"
            .to_owned()
    } else if args.flag("no_print_unlock_link") {
        // The log of a service must not keep the token of the link.
        "Vault locked. Run 'akdbx status' to get the private unlock link.".to_owned()
    } else {
        format!("Vault locked. Open the private HTTPS page: {url}")
    }
}

/// Run the broker until a signal ends it.
pub fn run(args: &Matches, origin: &UnlockOrigin, socket: &Path) -> Step<i32> {
    // Before any socket or state folder exists: a broker in its own account serves this user.
    let client = args.int("client_uid").map(|uid| uid.try_into().unwrap_or(0));
    set_client_uid(client).or_else(|error| stop(&format!("--client-uid: {error}")))?;
    if args.is_set("client_sid") {
        return stop("--client-sid: the client SID is a Windows option; use --client-uid on Linux");
    }
    // SAFETY: the command has not started any thread yet.
    let offer = unsafe { Offer::of_process() };
    let database = expanded(args, "database").unwrap_or_default();
    let keyfile = expanded(args, "keyfile");
    let relay = open_relay(args, origin, offer.is_pending())?;
    // Before the vault opens: other programs of this account must not read the memory of the broker.
    if memory_guard::block_memory_reads().is_err() {
        return stop(
            "could not block other programs of this user from reading the broker memory; the broker did not start",
        );
    }
    let mut handoff = offer.take();
    let page_socket = page_socket(args, socket)?;
    let profiles = browser_profiles(args)?;
    if args.flag("yes_on_fill") {
        warn(
            "Warning: --yes-on-fill is deprecated and has no effect; fills no longer require terminal approval.",
        );
    }
    let pages = Pages::of(args, origin, relay.as_ref())?;
    let broker = start_broker(args, socket, profiles)?;
    check_unlock_block(&broker)?;
    let server = pages.start(&broker, &database, keyfile.as_deref(), &page_socket)?;
    announce_identity(&broker, socket);
    warn(&link_message(args, &broker, &server.url));
    let client = relay.as_ref().map(|relay| start_relay(&broker, relay, &server)).transpose()?;
    let agent = start_agent(args, &broker, socket);
    let mut servers = Servers { broker: broker.clone(), agent, relay: client, pages: server };
    let signals = Signals::new(handoff.is_possible()).map_err(|error| failed(&error))?;
    warn(&format!("Broker ready at {}; Ctrl-C locks it.", socket.display()));
    let watcher = watch_locks(broker.clone()).map_err(|error| failed(&error))?;
    handoff.restore(&broker, &database, keyfile.as_deref());
    let served = serve(socket, &broker, Some(signals.end.as_fd()));
    if signals.terminated.load(Ordering::SeqCst) {
        // The relay client can take seconds to stop, and the next broker has a short time from the capture.
        servers.stop_relay();
        if handoff.give(&broker, &database, keyfile.as_deref()) {
            warn("Broker locked. A restart of this unit keeps the session; a stop drops it.");
        }
    }
    // The lock watch runs until the servers are down, so a lock in that time still counts.
    servers.stop();
    let watch_ended = watcher.stop();
    handoff.finish(&broker, watch_ended);
    served.map_err(|error| failed(&error))?;
    if signals.interrupted.load(Ordering::SeqCst) {
        warn("\nBroker locked.");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::commands;
    use crate::testing::private_folder;

    fn serve_args(more: &[&str]) -> Matches {
        let words = ["serve", "/v.kdbx"].iter().chain(more).map(OsString::from);
        commands::parser().parse(words).unwrap_or_else(|exit| panic!("{}", exit.error))
    }

    #[test]
    fn each_socket_has_its_own_state() {
        let (_folder, path) = private_folder();
        let (first, second) = (path.join("a.sock"), path.join("b.sock"));
        let args = serve_args(&[]);
        let state = State::of(&args, &first);
        assert_eq!(state.notifications, path.join("a.sock.unlock-notifications.json"));
        let blocked = state.paths.blocked.expect("a file for the block");
        let name = blocked.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("unlock-blocked-") && name.len() == "unlock-blocked-.json".len() + 64);
        assert_ne!(State::of(&args, &second).paths.blocked, Some(blocked.clone()));
        // A link to the folder names the same broker.
        let link = path.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(State::of(&args, &link.join("a.sock")).paths.blocked, Some(blocked));
    }

    #[test]
    fn a_chosen_notification_state_moves_the_other_files() {
        let state = State::of(&serve_args(&["--notification-state", "/n/state.json"]), Path::new("/r/s"));
        assert_eq!(state.notifications, Path::new("/n/state.json"));
        assert_eq!(state.paths.blocked, None);
        assert_eq!(state.sms_sources, Path::new("/n/state.json.sms-sources"));
        let sources = &["--notification-state", "/n/state.json", "--sms-sources", "/x/sms"];
        assert_eq!(State::of(&serve_args(sources), Path::new("/r/s")).sms_sources, Path::new("/x/sms"));
    }

    #[test]
    fn the_repair_of_a_folder_names_the_folder_that_others_can_replace() {
        let folder = Path::new("/state/akdbx");
        let untrusted = |reason| runtime::RuntimeError::UntrustedAncestor(reason, PathBuf::from("/state"));
        assert_eq!(folder_fix(&untrusted("replaceable by others"), folder), "chmod go-w /state");
        assert_eq!(folder_fix(&untrusted("owned by another user"), folder), "chmod 700 /state/akdbx");
    }
}
