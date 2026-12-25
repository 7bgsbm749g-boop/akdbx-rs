//! The desktop user of a broker in its own account, and the service that runs such a broker.

use crate::windows::handle::Event;
use crate::windows::security::check_client_sid;
use parking_lot::Mutex;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

static CLIENT_SID: Mutex<Option<String>> = Mutex::new(None);

/// Serve another user's desktop: this process runs in the broker's own account.
pub fn set_client_sid(sid: Option<&str>) -> Result<(), &'static str> {
    if let Some(sid) = sid {
        check_client_sid(sid)?;
    }
    *CLIENT_SID.lock() = sid.map(str::to_owned);
    Ok(())
}

/// The desktop user that this broker in its own account serves. Its pipes let that user read and write only.
pub fn client_sid() -> Option<String> {
    CLIENT_SID.lock().clone()
}

pub fn serves_another_user() -> bool {
    CLIENT_SID.lock().is_some()
}

/// An absolute path without `.` and `..`, as text only: it follows no link.
pub fn absolute(path: &Path) -> io::Result<PathBuf> {
    std::path::absolute(path)
}

type Started = Arc<dyn Fn() + Send + Sync>;

#[derive(Default)]
struct Service {
    stop: Option<Arc<Event>>,
    started: Option<Started>,
}

static SERVICE: Mutex<Service> = Mutex::new(Service { stop: None, started: None });

/// This broker runs as a Windows service, which sets `stop` to end it. `started` is called once the broker's pipe
/// listens.
pub fn set_service(stop: Option<Arc<Event>>, started: Option<Started>) {
    *SERVICE.lock() = Service { stop, started };
}

/// The event that ends a broker in a Windows service; `None` for any other broker.
pub fn service_stop() -> Option<Arc<Event>> {
    SERVICE.lock().stop.clone()
}

/// Tell the service that runs this broker, if any, that the broker's pipe listens.
pub fn service_started() {
    let started = SERVICE.lock().started.clone();
    if let Some(started) = started {
        started();
    }
}
