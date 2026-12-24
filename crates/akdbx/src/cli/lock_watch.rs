//! The watch of the login session for a macOS broker in its own account.

use super::request::Client;

/// Report the locks of this login session until Ctrl-C.
#[cfg(unix)]
pub fn run(client: &Client) -> i32 {
    use crate::desktop_lock::Stop;
    use crate::{lock_watch, macos_lock_helper};
    use std::sync::Arc;
    use std::time::Duration;

    let stop = Arc::new(Stop::default());
    let ending = stop.clone();
    super::process::on_interrupt(move || ending.set());
    let connect = || {
        let timeout = Some(Duration::from_secs(5));
        super::request::connect(&client.socket, client.broker_uid, timeout).map_err(|error| error.to_string())
    };
    lock_watch::run(&client.socket, client.broker_uid, &connect, &macos_lock_helper::command, &stop)
}

#[cfg(not(unix))]
pub fn run(_client: &Client) -> i32 {
    eprintln!("akdbx lock-watch is for a macOS broker in its own account");
    2
}
