//! What `serve` does on Windows: the state folder, the pipes, and the end by a service or Ctrl-C.

use super::{LocalHttps, Pages, Relay, State, beside, expanded};
use crate::args::Matches;
use crate::broker::Broker;
use crate::broker::serve::serve;
use crate::cli::locate::UnlockOrigin;
use crate::cli::output::{Step, stop};
use crate::notifications::{StateError, StatePaths, UnlockNotifications};
use crate::runtime::{service_stop, set_client_sid};
use crate::windows::console;
use crate::windows::files::local_app_data;
use crate::windows::handle::Event;
use crate::windows::pipe::own_pipe;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

impl State {
    /// A pipe has no folder, so the files lie in a private folder of the user.
    pub(super) fn of(args: &Matches, socket: &Path) -> io::Result<State> {
        let chosen = expanded(args, "notification_state");
        let mut paths = StatePaths::default();
        let notifications = if let Some(chosen) = chosen {
            chosen
        } else {
            let folder = local_app_data()?.join("akdbx");
            // The name of the default pipe changes at each sign-in, but the choices of the user must stay.
            if socket.to_string_lossy().to_lowercase() == own_pipe()?.to_string_lossy().to_lowercase() {
                paths.offer = Some(folder.join("quick-unlock-offer-default.json"));
                paths.quick = Some(folder.join("quick-unlock-default.json"));
            }
            let mut name = OsString::from(socket.file_name().unwrap_or_default());
            name.push(".unlock-notifications.json");
            folder.join(name)
        };
        let sms_sources =
            expanded(args, "sms_sources").unwrap_or_else(|| beside(&notifications, ".sms-sources"));
        Ok(State { notifications, paths, sms_sources })
    }
}

/// The folder of a block is checked when the block is saved.
pub(super) fn check_block_folder(_notifications: &UnlockNotifications, _folder: &Path) {}

/// The detail of a refused block file, and the rules that it must follow.
pub(super) fn block_rules(_error: &StateError, folder: &Path) -> (String, String) {
    let rules = format!(
        "{} must be a folder that only this user, SYSTEM and administrators can access, and the file must be private \
         to this user",
        folder.display()
    );
    (String::new(), rules)
}

impl Pages {
    /// Windows has only the loopback HTTPS page. A missing certificate fails its start.
    pub(super) fn of(args: &Matches, origin: &UnlockOrigin, relay: Option<&Relay>) -> Step<Pages> {
        if let Some(relay) = relay {
            return Pages::of_relay(relay);
        }
        let https = LocalHttps {
            certificate: args.path("tls_cert").map(Into::into),
            key: args.path("tls_key").map(Into::into),
            port: args.int("local_port"),
        };
        Ok(Pages { base: origin.origin.clone(), https: Some(https) })
    }
}

/// The capture pipe has its name from the pipe of the broker.
pub(super) fn page_socket(_args: &Matches, socket: &Path) -> Step<PathBuf> {
    Ok(socket.to_owned())
}

/// What ends the broker: the service that runs it, or the first Ctrl-C.
pub(super) struct Ending {
    end: Arc<Event>,
    by_service: bool,
}

impl Ending {
    pub fn new(_handles_termination: bool) -> io::Result<Ending> {
        Ok(match service_stop() {
            Some(end) => Ending { end, by_service: true },
            None => Ending { end: console::interrupt()?, by_service: false },
        })
    }

    /// Whether another program ends this broker and says that it is ready.
    pub fn by_service(&self) -> bool {
        self.by_service
    }

    /// Serve the pipe until the end.
    pub fn serve(&self, pipe: &Path, broker: &Arc<Broker>) -> io::Result<()> {
        serve(pipe, broker, Some(&self.end))
    }

    pub fn terminated(&self) -> bool {
        false
    }

    pub fn interrupted(&self) -> bool {
        !self.by_service && self.end.is_set()
    }
}

/// Take the desktop user of a broker in its own account.
pub(super) fn set_client(args: &Matches) -> Step<()> {
    if args.is_set("client_uid") {
        return stop("--client-uid: the client UID must be another, non-root user (Linux or macOS)");
    }
    set_client_sid(args.text("client_sid")).or_else(|error| stop(&format!("--client-sid: {error}")))
}

pub(super) const NO_STATE: &str = "could not open the private notification state; use --notification-state with a file in a folder that only this \
     user, SYSTEM and administrators can access";
pub(super) const NO_PAGES: &str = "could not start Windows HTTPS unlock; check origin, local port, TLS files, permissions, and that no other \
     broker uses this pipe";
