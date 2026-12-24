//! What `serve` does on Linux and macOS: the state folders, the sockets and the signals.

use super::{LocalHttps, Pages, Relay, State, beside, expanded};
use crate::args::Matches;
use crate::broker::Broker;
use crate::broker::serve::serve;
use crate::cli::locate::UnlockOrigin;
use crate::cli::output::{Step, stop, warn};
use crate::local_https::is_loopback_origin;
use crate::notifications::{StateError, StatePaths, UnlockNotifications};
use crate::runtime::{self, RuntimeError, set_client_uid};
use crate::{broker_identity, paths, versions};
use sha2::{Digest, Sha256};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::flag;
use signal_hook::low_level::pipe;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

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

impl State {
    pub(super) fn of(args: &Matches, socket: &Path) -> io::Result<State> {
        // The other files lie beside a notification state that the user chose.
        let chosen = args.path("notification_state").map(Path::to_owned);
        let sms_sources = expanded(args, "sms_sources")
            .or_else(|| chosen.as_deref().map(|path| beside(&paths::expand_user(path), ".sms-sources")))
            .unwrap_or_else(|| persistent_state(socket, "sms-sources"));
        let blocked = chosen.is_none().then(|| persistent_state(socket, "unlock-blocked"));
        Ok(State {
            notifications: chosen.unwrap_or_else(|| beside(socket, ".unlock-notifications.json")),
            paths: StatePaths { blocked, ..StatePaths::default() },
            sms_sources,
        })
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

/// Say why a block of the unlock link would not last, if its folder cannot keep it.
pub(super) fn check_block_folder(notifications: &UnlockNotifications, folder: &Path) {
    let Some(problem) = notifications.unlock_block_folder_problem() else { return };
    let fix = folder_fix(&problem, folder);
    warn(&format!(
        "akdbx: cannot save a blocked unlock link in {} ({problem}). The unlock link still blocks after three failed \
         attempts, but only until the broker stops. To keep a block across restarts, make each folder private to you \
         (for example: {fix}), or start with --notification-state FILE in a private folder.",
        folder.display()
    ));
}

/// The detail of a refused block file, and the rules that it must follow.
pub(super) fn block_rules(error: &StateError, folder: &Path) -> (String, String) {
    // The error of a folder names the folder. The error of a file has no detail.
    let (detail, fix) = match error {
        StateError::Folder(problem) => (format!(" ({problem})"), folder_fix(problem, folder)),
        _ => (String::new(), format!("chmod 700 {}", folder.display())),
    };
    let rules = format!(
        "{} and each folder above it must be owned by you or root and not writable by group or others (for example: \
         {fix}), and the file must be a regular file you own with mode 0600",
        folder.display()
    );
    (detail, rules)
}

impl Pages {
    pub(super) fn of(args: &Matches, origin: &UnlockOrigin, relay: Option<&Relay>) -> Step<Pages> {
        const UNLOCK_URL: &str =
            "--unlock-url belongs to the Tailscale Serve socket route; the HTTPS page uses --unlock-origin";
        let url = args.text("unlock_url");
        if let Some(relay) = relay {
            if url.is_some() {
                return stop(UNLOCK_URL);
            }
            return Pages::of_relay(relay);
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
}

/// The socket of the private pages. With HTTPS of its own the broker takes only the captures of the browser's
/// native host there.
#[cfg(not(target_os = "macos"))]
pub(super) fn page_socket(args: &Matches, socket: &Path) -> Step<PathBuf> {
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
pub(super) fn page_socket(args: &Matches, socket: &Path) -> Step<PathBuf> {
    use crate::macos;
    let is_default = crate::cli::locate::default_socket().is_ok_and(|default| default == socket);
    let pages = args.path("unlock_socket").map_or_else(|| macos::page_socket(socket), Path::to_owned);
    let refusal = match macos::prepare_runtime(socket, is_default) {
        Err(error) => Some(error.to_string()),
        Ok(()) if pages == socket => Some("capture socket must differ from the broker socket".to_owned()),
        Ok(()) => macos::prepare_runtime(&pages, false).err().map(|error| error.to_string()),
    };
    refusal.map_or(Ok(pages), |error| stop(&format!("macOS runtime directory refused: {error}")))
}

/// The signals that end the broker in order. Without a handler SIGTERM ends the process at once.
pub(super) struct Ending {
    interrupted: Arc<AtomicBool>,
    terminated: Arc<AtomicBool>,
    /// It can be read after a signal.
    end: UnixStream,
}

impl Ending {
    pub fn new(handles_termination: bool) -> io::Result<Ending> {
        let (end, sender) = UnixStream::pair()?;
        let ending = Ending { interrupted: Arc::default(), terminated: Arc::default(), end };
        // A second Ctrl-C ends a broker whose shutdown takes too long.
        flag::register_conditional_shutdown(SIGINT, 128 + SIGINT, ending.interrupted.clone())?;
        flag::register(SIGINT, ending.interrupted.clone())?;
        pipe::register(SIGINT, sender.try_clone()?)?;
        if handles_termination {
            flag::register(SIGTERM, ending.terminated.clone())?;
            pipe::register(SIGTERM, sender)?;
        }
        Ok(ending)
    }

    /// Whether another program ends this broker and says that it is ready.
    pub fn by_service(&self) -> bool {
        false
    }

    /// Serve the socket until the end.
    pub fn serve(&self, socket: &Path, broker: &Arc<Broker>) -> Result<(), RuntimeError> {
        serve(socket, broker, Some(self.end.as_fd()))
    }

    pub fn terminated(&self) -> bool {
        self.terminated.load(Ordering::SeqCst)
    }

    pub fn interrupted(&self) -> bool {
        self.interrupted.load(Ordering::SeqCst)
    }
}

/// Take the desktop user of a broker in its own account.
pub(super) fn set_client(args: &Matches) -> Step<()> {
    let client = args.int("client_uid").map(|uid| uid.try_into().unwrap_or(0));
    set_client_uid(client).or_else(|error| stop(&format!("--client-uid: {error}")))?;
    if args.is_set("client_sid") {
        return stop("--client-sid: the client SID is a Windows option; use --client-uid on Linux");
    }
    Ok(())
}

pub(super) const NO_STATE: &str =
    "could not open the private SMS source state; fix or move it, or use --sms-sources";
pub(super) const NO_PAGES: &str = "could not start HTTPS unlock; check origin, local port, TLS files and permissions (key mode 0600), and that no \
     other broker uses this port or socket";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::commands;
    use crate::testing::private_folder;
    use std::ffi::OsString;

    fn serve_args(more: &[&str]) -> Matches {
        let words = ["serve", "/v.kdbx"].iter().chain(more).map(OsString::from);
        commands::parser().parse(words).unwrap_or_else(|exit| panic!("{}", exit.error))
    }

    #[test]
    fn each_socket_has_its_own_state() {
        let (_folder, path) = private_folder();
        let (first, second) = (path.join("a.sock"), path.join("b.sock"));
        let args = serve_args(&[]);
        let state = State::of(&args, &first).unwrap();
        assert_eq!(state.notifications, path.join("a.sock.unlock-notifications.json"));
        let blocked = state.paths.blocked.expect("a file for the block");
        let name = blocked.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("unlock-blocked-") && name.len() == "unlock-blocked-.json".len() + 64);
        assert_ne!(State::of(&args, &second).unwrap().paths.blocked, Some(blocked.clone()));
        // A link to the folder names the same broker.
        let link = path.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(State::of(&args, &link.join("a.sock")).unwrap().paths.blocked, Some(blocked));
    }

    #[test]
    fn a_chosen_notification_state_moves_the_other_files() {
        let state =
            State::of(&serve_args(&["--notification-state", "/n/state.json"]), Path::new("/r/s")).unwrap();
        assert_eq!(state.notifications, Path::new("/n/state.json"));
        assert_eq!(state.paths.blocked, None);
        assert_eq!(state.sms_sources, Path::new("/n/state.json.sms-sources"));
        let sources = &["--notification-state", "/n/state.json", "--sms-sources", "/x/sms"];
        assert_eq!(
            State::of(&serve_args(sources), Path::new("/r/s")).unwrap().sms_sources,
            Path::new("/x/sms")
        );
    }

    #[test]
    fn the_repair_of_a_folder_names_the_folder_that_others_can_replace() {
        let folder = Path::new("/state/akdbx");
        let untrusted = |reason| runtime::RuntimeError::UntrustedAncestor(reason, PathBuf::from("/state"));
        assert_eq!(folder_fix(&untrusted("replaceable by others"), folder), "chmod go-w /state");
        assert_eq!(folder_fix(&untrusted("owned by another user"), folder), "chmod 700 /state/akdbx");
    }
}
