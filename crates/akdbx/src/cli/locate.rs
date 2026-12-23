//! Where a command finds the broker: its socket, its account and the origin of its private pages.

use super::output::{Step, Stop, stop, warn};
use super::request::DEFAULT_UNLOCK_ORIGIN;
#[cfg(unix)]
use crate::args::{self, repr};
use crate::args::{Matches, Value};
use crate::client_trust::{self, TrustError, Trusted};
use crate::relay::{self, RelayStore};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;

/// The broker that the administrator set for this user.
pub fn trusted() -> Result<Option<Trusted>, TrustError> {
    #[cfg(unix)]
    return client_trust::load(crate::runtime::own_uid());
    #[cfg(not(unix))]
    return client_trust::load();
}

/// The UID of the broker: the administrator's, then the environment's, then the own one.
#[cfg(unix)]
pub fn broker_uid(args: &mut Matches) -> Step<()> {
    const VARIABLE: &str = "AKDBX_BROKER_UID";
    if args.is_set("broker_uid") {
        return Ok(());
    }
    let uid = match trusted() {
        Err(error) => return stop(&format!("isolated setup: {error}")),
        Ok(Some(trusted)) => Value::Int(trusted.broker_uid.into()),
        Ok(None) => match std::env::var_os(VARIABLE) {
            None => Value::Int(crate::runtime::own_uid().into()),
            Some(uid) => args::int(&uid).map_err(|_| {
                let uid = repr(&uid.to_string_lossy());
                let message = format!("argument --broker-uid: invalid int value in {VARIABLE}: {uid}");
                super::usage_error(&message)
            })?,
        },
    };
    args.set("broker_uid", Some(uid));
    Ok(())
}

#[cfg(windows)]
pub fn broker_uid(args: &mut Matches) -> Step<()> {
    if args.is_set("broker_uid") {
        return stop(
            "--broker-uid applies only to Linux and macOS; Windows takes the broker account from the trust file \
             of an isolated setup",
        );
    }
    Ok(())
}

/// The origin of the private pages, and how it was found.
#[derive(Debug, Clone)]
pub struct UnlockOrigin {
    pub origin: String,
    /// An option, the administrator or the environment names it.
    pub explicit: bool,
    /// The administrator's file could not be read, and no option names an origin in its place.
    pub untrusted: Option<TrustError>,
}

/// The option, the administrator's origin (not for `serve`), the environment, an enabled relay, the default.
///
/// `serve` and every other command find it in the same way, so that a command trusts the relay's origin without
/// a copy of it in the configuration.
pub fn unlock_origin(args: &Matches) -> UnlockOrigin {
    let given = |name: &str| args.text(name).filter(|value| !value.is_empty()).map(str::to_owned);
    let serve = args.word("command") == "serve";
    let option = given("unlock_origin");
    let mut untrusted = None;
    let trusted = if serve { Ok(None) } else { trusted() };
    let trusted = trusted.unwrap_or_else(|error| {
        untrusted = option.is_none().then_some(error);
        None
    });
    // `serve --relay` takes the relay's origin: an inherited variable must not change it.
    let variable = || {
        let relay = serve && args.flag("relay");
        (!relay)
            .then(|| std::env::var("AKDBX_UNLOCK_ORIGIN").ok())
            .flatten()
            .filter(|value| !value.is_empty())
    };
    let explicit = option
        .or_else(|| trusted.and_then(|trusted| trusted.unlock_origin))
        .or_else(variable)
        .or_else(|| given("unlock_url").filter(|_| serve));
    let saved = || RelayStore::of_account().and_then(|store| relay::saved_origin(&store));
    UnlockOrigin {
        explicit: explicit.is_some(),
        origin: explicit.or_else(saved).unwrap_or_else(|| DEFAULT_UNLOCK_ORIGIN.to_owned()),
        untrusted,
    }
}

/// The socket in the options, or the default one.
pub fn socket(args: &mut Matches) -> Step<PathBuf> {
    if let Some(socket) = args.path("socket") {
        return Ok(socket.to_owned());
    }
    let socket = default_socket().map_err(|error| {
        warn(&match error {
            Some(error) => format!("isolated setup: {error}"),
            None => "could not locate default broker socket; use --socket".to_owned(),
        });
        Stop(2)
    })?;
    args.set("socket", Some(Value::Path(socket.clone())));
    Ok(socket)
}

/// The socket of the user's broker. The administrator's file comes first: it names the socket of a broker in its
/// own account.
#[cfg(not(windows))]
pub fn default_socket() -> Result<PathBuf, Option<TrustError>> {
    if let Some(trusted) = trusted().map_err(Some)? {
        return Ok(trusted.socket);
    }
    if cfg!(target_os = "macos") {
        // `/tmp` is a symbolic link on macOS.
        let home = crate::paths::home().ok_or(None)?;
        return Ok(home.join("Library/Application Support/akdbx/run/s"));
    }
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").filter(|runtime| !runtime.is_empty()) {
        let [canonical, legacy] = candidates(Path::new(&runtime));
        return Ok(first_present([&canonical, &legacy])?.unwrap_or(&canonical).to_owned());
    }
    // A command over SSH often has no XDG_RUNTIME_DIR, but the user's broker listens in that folder.
    if let Some(found) = system_runtime()
        .and_then(|runtime| candidates(&runtime).into_iter().find(|candidate| is_socket(candidate)))
    {
        return Ok(found);
    }
    let base = PathBuf::from(format!("/tmp/akdbx-{}", crate::runtime::own_uid()));
    let (canonical, legacy) = (base.join("akdbx.sock"), base.join("agentic-kdbx.sock"));
    Ok(first_present([&canonical, &legacy])?.unwrap_or(&canonical).to_owned())
}

/// The pipe of the user's broker, which has the logon session in its name.
#[cfg(windows)]
pub fn default_socket() -> Result<PathBuf, Option<TrustError>> {
    match trusted().map_err(Some)? {
        Some(trusted) => Ok(trusted.socket),
        None => crate::windows::pipe::own_pipe().map_err(|_| None),
    }
}

/// The present name of the socket and the one of old releases, which stays in use during an upgrade.
#[cfg(not(windows))]
fn candidates(runtime: &Path) -> [PathBuf; 2] {
    [runtime.join("akdbx/akdbx.sock"), runtime.join("agentic-kdbx/agentic-kdbx.sock")]
}

#[cfg(not(windows))]
fn first_present(paths: [&PathBuf; 2]) -> Result<Option<&PathBuf>, Option<TrustError>> {
    for path in paths {
        match path.symlink_metadata() {
            Ok(_) => return Ok(Some(path)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(None),
        }
    }
    Ok(None)
}

#[cfg(not(windows))]
fn is_socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    path.symlink_metadata().is_ok_and(|info| info.file_type().is_socket())
}

/// `/run/user/UID`, only when it is this user's own folder that nobody else can write.
#[cfg(not(windows))]
fn system_runtime() -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let uid = crate::runtime::own_uid();
    let folder = PathBuf::from(format!("/run/user/{uid}"));
    let info = folder.symlink_metadata().ok()?;
    (info.is_dir() && info.uid() == uid && info.mode() & 0o022 == 0).then_some(folder)
}
